import json
import subprocess
import sys
import time


class HeartbeatService:
    def __init__(self, config, logger, clock=None):
        self.config = config
        self.logger = logger
        self._clock = clock or time.time
        self.interval = config.get("agent", {}).get("heartbeat_interval", 300)
        self._edr_tracker = None
        self._exe_hash_cache = None

    def process_commands(self, heartbeat_data, inventory_service, client, logger, config_path, app_logger, screen_service=None):
        """Execute heartbeat-delivered commands through the governed path.

        This legacy channel is not a bypass: commands go through the
        same CommandExecutor as the poller, so allowlist, payload
        validation, dry-run, screen consent and Ed25519 signed-envelope
        authorization (device/tenant/action/params/expiry/nonce/
        approval) all apply. Channel authentication alone never
        authorizes execution. Dedup/nonce state is the same persistent
        store the poller uses.
        """
        if not heartbeat_data:
            return
        commands = heartbeat_data.get("commands", [])
        if not commands:
            return None
        from vant.modules.commands.executor import CommandExecutor, map_server_status
        from vant.modules.commands.poller import default_state_path
        from vant.modules.commands.state import TERMINAL_STATUSES, CommandStateStore

        config = dict(self.config)
        if config_path:
            config.setdefault("_config_path", config_path)
        try:
            store = CommandStateStore(default_state_path(config),
                                      clock=self._clock)
        except Exception as exc:
            # Corrupt dedup/nonce state: fail closed, execute nothing.
            logger.error("command.state_unavailable error=%s; refusing", exc)
            for cmd in commands:
                if isinstance(cmd, dict) and cmd.get("command_id"):
                    client.send_command_result(
                        str(cmd["command_id"]), "failed",
                        {"internal_status": "rejected",
                         "error_code": "state_unavailable"},
                        {"code": "state_unavailable",
                         "message": "command state unavailable; fail-closed",
                         "retryable": True})
            return None
        executor = CommandExecutor(
            config, logger_=logger, screen_service=screen_service,
            inventory_service=inventory_service, client=client,
            config_path=config_path, state_store=store, clock=self._clock)

        action_result = None
        for cmd in commands:
            if not isinstance(cmd, dict) or not cmd.get("command_id"):
                logger.warning("command.invalid_no_id skipped")
                continue
            cmd_id = str(cmd["command_id"])
            cmd_type = str(cmd.get("command_type") or "")
            logger.info("command.received type=%s id=%s", cmd_type, cmd_id)
            claimed, record = store.claim(cmd_id, cmd_type)
            if not claimed:
                # Redelivery: never re-execute; re-report stored outcome.
                if record.get("status") in TERMINAL_STATUSES:
                    client.send_command_result(
                        cmd_id, map_server_status(record["status"]),
                        record.get("result") or {}, record.get("error") or "")
                else:
                    client.send_command_result(
                        cmd_id, "failed", {"internal_status": "failed"},
                        {"code": "interrupted",
                         "message": "agent restarted during execution; "
                                    "not re-executed",
                         "retryable": True})
                continue
            outcome = executor.execute(cmd)
            store.complete(cmd_id, outcome.status, outcome.result,
                           outcome.error)
            payload = outcome.to_server_payload()
            client.send_command_result(
                cmd_id, payload["status"], payload["result"],
                outcome.error or "")
            store.mark_reported(cmd_id)
            if outcome.action in ("restart", "stop"):
                return outcome.action
            if outcome.action == "reload":
                action_result = "reload"
        return action_result

    def _collect_processes(self):
        from pathlib import Path

        from vant.modules.telemetry.edr import ProcessTracker
        from vant.modules.telemetry.hashing import ExecutableHashCache
        from vant.modules.telemetry.process import collect_process_telemetry

        monitoring = self.config.get("monitoring", {})
        process_cfg = monitoring.get("processes", {})
        if not bool(process_cfg.get("enabled", False)):
            return {"processes": [], "connections": [], "collector_status": "disabled"}
        if self._exe_hash_cache is None:
            self._exe_hash_cache = ExecutableHashCache()
        result = collect_process_telemetry(
            include_command_line=bool(process_cfg.get("include_command_line", False)),
            include_user=bool(process_cfg.get("include_user", True)),
            hash_user=bool(process_cfg.get("hash_user", False)),
            hash_executables=bool(process_cfg.get("hash_executables", False)),
            exe_hash_cache=self._exe_hash_cache,
            max_processes=process_cfg.get("max_processes", 5000),
            max_connections=process_cfg.get("max_connections", 10000),
        )
        # Genealogy diff (create/exit, connection open/close) against the
        # previous snapshot; state persists across restarts when the
        # config path is known so exits are not lost on agent restart.
        if self._edr_tracker is None:
            config_path = self.config.get("_config_path")
            state_path = (
                str(Path(config_path).parent / ".vant_state" / "edr_state.json")
                if config_path else None
            )
            self._edr_tracker = ProcessTracker(state_path)
        diff = self._edr_tracker.observe(result)
        result["events"] = diff["events"]
        result["baseline"] = diff["baseline"]
        if result.get("collector_status") not in ("collected", "degraded"):
            result["collector_status"] = "collected"
        return result

    def _apply_config(self, config_data, config_path, logger):
        from vant.config import save_config

        updates = {}
        # server/commands/screen_share are local-only: a remote push must
        # not repoint the agent, enable commands or grant screen consent.
        for section in ["inventory", "collectors", "dlp", "agent", "monitoring", "logging"]:
            if section in config_data:
                updates[section] = config_data[section]

        if updates:
            try:
                save_config(config_path, updates)
                logger.info("config.applied sections=%s", list(updates.keys()))
            except Exception as e:
                logger.error("config.apply error=%s", e)

    def _list_services(self):
        if sys.platform.startswith("win"):
            return self._list_services_windows()
        return self._list_services_linux()

    def _list_services_linux(self):
        services = []
        try:
            result = subprocess.run(
                ["systemctl", "list-units", "--type=service", "--all",
                 "--no-pager", "--no-legend", "--plain", "--output=json"],
                capture_output=True, text=True, timeout=15,
            )
            if result.returncode == 0 and result.stdout.strip().startswith("["):
                import json as _json
                units = _json.loads(result.stdout)
                for u in units:
                    svc_name = u.get("unit", "").replace(".service", "")
                    if not svc_name:
                        continue
                    services.append({
                        "name": svc_name,
                        "description": u.get("description", ""),
                        "load_state": u.get("load", ""),
                        "active_state": u.get("active", ""),
                        "sub_state": u.get("sub", ""),
                        "uptime": "",
                        "apt_update": False,
                    })
            else:
                for line in result.stdout.strip().split("\n"):
                    parts = line.split(None, 4)
                    if len(parts) >= 4:
                        svc_name = parts[0].replace(".service", "")
                        services.append({
                            "name": svc_name,
                            "description": parts[4].strip() if len(parts) > 4 else "",
                            "load_state": parts[1],
                            "active_state": parts[2],
                            "sub_state": parts[3],
                            "uptime": "",
                            "apt_update": False,
                        })
        except Exception:
            pass

        try:
            apt_updates = self._list_apt_updates()
            packages = apt_updates.get("packages", [])
        except Exception:
            packages = []

        apt_pkg_names = {u.get("package", "") for u in packages}
        for svc in services:
            svc["apt_update"] = svc["name"] in apt_pkg_names

        return {"services": services, "apt_updates": packages}

    def _list_services_windows(self):
        services = []
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-Command",
                 "Get-Service | Select-Object Name,DisplayName,Status,StartType | ConvertTo-Json -Compress"],
                capture_output=True, text=True, timeout=15,
                creationflags=subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0,
            )
            if result.returncode == 0 and result.stdout.strip():
                data = json.loads(result.stdout)
                if isinstance(data, dict):
                    data = [data]
                for svc in data:
                    services.append({
                        "name": svc.get("Name", ""),
                        "description": svc.get("DisplayName", ""),
                        "active_state": svc.get("Status", "Unknown").lower(),
                        "sub_state": svc.get("StartType", "Unknown"),
                        "load_state": "loaded",
                        "uptime": "",
                        "apt_update": False,
                    })
        except Exception:
            pass
        return {"services": services, "apt_updates": []}

    def _list_apt_updates(self):
        if sys.platform.startswith("win"):
            return {"packages": []}
        packages = []
        try:
            result = subprocess.run(
                ["apt", "list", "--upgradable"],
                capture_output=True, text=True, timeout=30,
            )
            if result.returncode == 0:
                for line in result.stdout.strip().split("\n")[1:]:
                    if "/" in line:
                        pkg_name = line.split("/")[0]
                        parts = line.split()
                        if len(parts) >= 2:
                            current = parts[1] if "[" in parts[1] else ""
                            available = parts[-1].replace("]", "")
                        else:
                            current = ""
                            available = ""
                        packages.append({
                            "package": pkg_name,
                            "current": current,
                            "available": available,
                        })
        except Exception:
            pass
        return {"packages": packages}
