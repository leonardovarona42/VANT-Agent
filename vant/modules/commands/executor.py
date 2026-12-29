"""Governed SOAR/EDR command executor (agent issues #13, #6, server #32).

Governance rules enforced here, regardless of what the server sends:

* Allowlist of command types. ``run_script`` and every shell-like type are
  *always* rejected; local config can only narrow the allowlist, never add
  a type the agent does not implement as a governed handler.
* Payloads are schema-validated per type (size-capped, unknown/forbidden
  keys rejected). No payload string is ever passed to a shell.
* Expiry: ``created_at`` + TTL. Missing/invalid/future timestamps fail
  closed. A payload ``expires_at`` may shorten, never extend, the TTL.
* Tenant/agent binding: if the payload carries ``tenant_id``/``agent_id``
  they must match local config.
* Destructive actions (restart/stop/push_config/block_ip/screen share)
  are simulated while ``commands.dry_run`` is true (the default).
* Screen sharing additionally requires explicit *local* consent in config
  (``screen_share.consent_granted: true``); a remote command can never
  grant consent, and ``push_config`` cannot modify consent/commands/server
  sections. Stopping a share is always allowed.
* ``update_agent`` is rejected until signed update packages exist server
  side (see docs/COMMANDS.md, contract gaps).
* Signed authorization (#13/#16): by default every command must carry a
  valid Ed25519-signed envelope (see signing.py) binding command id,
  device, tenant, action, params, expiry, nonce and approval_id.
  Channel authentication (bearer token) is not authorization: unsigned,
  expired, replayed (nonce reuse, persisted across restarts) or
  other-device/other-tenant commands are rejected before any handler.
  Destructive types additionally require a signed ``approval_id``.
  ``commands.signing.required: false`` is an explicit, insecure local
  migration opt-out; it is never the default.

Internal statuses are richer than the server's; ``to_server_payload`` maps
accepted/running -> received; rejected/expired are first-class server
states now (SIEM #43) and are reported as-is with the structured error.
The signed params may carry ``dry_run: true`` (server-side dry-run): it
can only make execution safer than local config, never the reverse, and
``requested_by`` in params must differ from the envelope approver.
"""
import json
import logging
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

from vant.modules.commands.firewall import (
    FirewallValidationError,
    default_adapter,
    validate_block_request,
)
from vant.modules.commands.signing import (
    CommandSignatureError,
    verify_command_signature,
)

logger = logging.getLogger("vant-agent.commands")

# Types with a governed handler in this module.
KNOWN_TYPES = {
    "update_inventory",
    "collect_processes",
    "collect_logs",
    "list_services",
    "list_apt_updates",
    "push_config",
    "restart_agent",
    "stop_agent",
    "update_agent",
    "start_screen_share",
    "stop_screen_share",
    "block_ip",
    "unblock_ip",
    "query_process",
    "collect_evidence",
    "quarantine_file",
    "release_quarantine",
}

# Never executed, even if local config tries to allowlist them.
FORBIDDEN_TYPES = {
    "run_script", "run_command", "shell", "exec", "execute", "powershell",
    "cmd", "bash", "sh", "script", "eval",
}

READ_ONLY_TYPES = {
    "update_inventory", "collect_processes", "list_services", "list_apt_updates",
    "query_process",
}
DESTRUCTIVE_TYPES = {
    "push_config", "restart_agent", "stop_agent", "block_ip", "unblock_ip",
    "start_screen_share", "quarantine_file", "release_quarantine",
    "collect_evidence",
}
# Types that require a signed approval_id inside the envelope (#16).
APPROVAL_REQUIRED_TYPES = DESTRUCTIVE_TYPES | {"update_agent"}

SERVER_STATUS_MAP = {
    "pending": "pending",
    "sent": "sent",
    "received": "received",
    "accepted": "received",
    "running": "received",
    "completed": "completed",
    "failed": "failed",
    "rejected": "rejected",
    "expired": "expired",
    "cancelled": "cancelled",
}

_METADATA_KEYS = {
    "reason", "incident_id", "approval_id", "requested_by", "tenant_id",
    "agent_id", "expires_at", "ttl_seconds", "dry_run",
}
_ALLOWED_KEYS = {
    "update_inventory": set(),
    "collect_processes": set(),
    "collect_logs": {"max_lines"},
    "list_services": set(),
    "list_apt_updates": set(),
    "push_config": {"config"},
    "restart_agent": set(),
    "stop_agent": set(),
    "update_agent": {"version"},
    "start_screen_share": {"duration_seconds"},
    "stop_screen_share": set(),
    "block_ip": {"target", "ip", "cidr", "direction", "protocol", "port"},
    "unblock_ip": {"target", "ip", "cidr", "direction", "protocol", "port", "rule_name"},
    "query_process": {"pid"},
    "collect_evidence": {"paths"},
    "quarantine_file": {"path"},
    "release_quarantine": {"quarantine_id"},
}
_FORBIDDEN_PAYLOAD_KEYS = {
    "script", "command", "cmd", "shell", "powershell", "exec", "code",
    "password", "secret", "token", "auth_token", "service_secret",
}
_PUSH_CONFIG_SECTIONS = {"inventory", "collectors", "dlp", "agent", "monitoring", "logging"}
_MAX_PAYLOAD_BYTES = 64 * 1024
_CLOCK_SKEW_SECONDS = 300


def map_server_status(status):
    return SERVER_STATUS_MAP.get(str(status), "failed")


@dataclass
class CommandOutcome:
    command_id: str
    command_type: str
    status: str  # completed | failed | rejected | expired
    result: dict = field(default_factory=dict)
    error: dict = None  # {code, message, retryable}
    lease_id: str = ""

    @property
    def action(self):
        """Lifecycle signal for main: 'restart' | 'stop' | 'reload' | None."""
        return self.result.get("action")

    def to_server_payload(self):
        result = dict(self.result)
        result.setdefault("internal_status", self.status)
        if self.error:
            result.setdefault("error_code", self.error.get("code"))
        return {
            "command_id": self.command_id,
            "status": map_server_status(self.status),
            "result": result,
            "error": json.dumps(self.error, sort_keys=True) if self.error else "",
            "lease_id": self.lease_id,
        }


class _Reject(Exception):
    def __init__(self, code, message, status="rejected"):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status


def _parse_timestamp(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str) and value.strip():
        text = value.strip()
        try:
            return float(text)
        except ValueError:
            pass
        try:
            dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    return None


def screen_consent_granted(config):
    """Explicit local consent only: the literal boolean True in config."""
    for section in ("screen_share", "screen"):
        cfg = config.get(section, {}) or {}
        if cfg.get("consent_granted") is True:
            return True
    return False


class CommandExecutor:
    def __init__(
        self,
        config,
        logger_=None,
        screen_service=None,
        inventory_service=None,
        client=None,
        config_path=None,
        handlers=None,
        firewall_adapter=None,
        state_store=None,
        clock=None,
        audit=None,
    ):
        self.config = config or {}
        self.logger = logger_ or logger
        self.screen_service = screen_service
        self.inventory_service = inventory_service
        self.client = client
        self.config_path = config_path
        self.handlers = handlers or {}
        self.state_store = state_store
        self._clock = clock or time.time
        self._audit = audit
        self._screen_timer = None

        cmd_cfg = self.config.get("commands", {}) or {}
        self.dry_run = cmd_cfg.get("dry_run", True) is not False
        self.ttl_seconds = int(cmd_cfg.get("command_ttl_seconds", 900))
        configured = cmd_cfg.get("allowed_types") or []
        if configured:
            # Local config may only narrow the governed set.
            self.allowed_types = {str(t) for t in configured} & KNOWN_TYPES
        else:
            self.allowed_types = set(KNOWN_TYPES)

        fw_cfg = cmd_cfg.get("firewall", {}) or {}
        self.firewall_max_ttl = int(fw_cfg.get("max_ttl_seconds", 86400))
        allow_real = (not self.dry_run) and fw_cfg.get("allow_real") is True
        self.firewall = firewall_adapter or default_adapter(
            allow_real=allow_real, clock=self._clock
        )
        if firewall_adapter is not None and not allow_real:
            # An injected adapter still cannot go real without both opt-ins.
            self.firewall.allow_real = False

        signing_cfg = cmd_cfg.get("signing", {}) or {}
        # Fail-closed default: signing is required unless local config
        # explicitly opts out with the literal boolean False.
        self.signing_required = signing_cfg.get("required") is not False
        keys = signing_cfg.get("public_keys", {}) or {}
        self.signing_public_keys = {
            str(k): str(v) for k, v in keys.items()} if isinstance(keys, dict) else {}
        self.signing_max_lifetime = int(
            signing_cfg.get("max_lifetime_seconds", self.ttl_seconds))
        self._seen_nonces_memory = set()

        screen_cfg = self.config.get("screen_share", {}) or {}
        self.screen_max_duration = max(
            60, min(int(screen_cfg.get("max_duration_seconds", 900)), 1800)
        )

    # -- helpers ---------------------------------------------------------
    @property
    def tenant_id(self):
        cmd_cfg = self.config.get("commands", {}) or {}
        return str(self.config.get("_tenant_id") or "")

    @property
    def agent_id(self):
        return str(
            self.config.get("agent", {}).get("id")
            or self.config.get("_agent_id")
            or getattr(self.inventory_service, "agent_id", "")
            or ""
        )

    def _audit_log(self, event, **fields):
        self.logger.info("command.audit event=%s %s", event,
                         " ".join(f"{k}={v}" for k, v in sorted(fields.items())))
        if self._audit:
            try:
                self._audit(event, fields)
            except Exception:
                pass

    def _check_expiry(self, command, payload, now):
        created = _parse_timestamp(command.get("created_at"))
        if created is None:
            raise _Reject("invalid_created_at",
                          "created_at missing or unparseable; failing closed",
                          status="expired")
        if created > now + _CLOCK_SKEW_SECONDS:
            raise _Reject("created_at_in_future",
                          "created_at is in the future beyond clock skew",
                          status="expired")
        deadline = created + self.ttl_seconds
        payload_expiry = _parse_timestamp(payload.get("expires_at"))
        if payload_expiry is not None:
            deadline = min(deadline, payload_expiry)
        if now > deadline:
            raise _Reject("command_expired",
                          f"command expired at {int(deadline)} (ttl={self.ttl_seconds}s)",
                          status="expired")

    def _validate_payload(self, command_type, payload):
        if payload is None:
            payload = {}
        if not isinstance(payload, dict):
            raise _Reject("invalid_payload", "payload must be an object")
        try:
            size = len(json.dumps(payload).encode("utf-8"))
        except (TypeError, ValueError):
            raise _Reject("invalid_payload", "payload is not JSON-serializable")
        if size > _MAX_PAYLOAD_BYTES:
            raise _Reject("payload_too_large", f"payload exceeds {_MAX_PAYLOAD_BYTES} bytes")

        def scan(obj):
            if isinstance(obj, dict):
                for key, val in obj.items():
                    if str(key).lower() in _FORBIDDEN_PAYLOAD_KEYS:
                        raise _Reject("forbidden_payload_key",
                                      f"payload key not allowed: {key}")
                    scan(val)
            elif isinstance(obj, list):
                for item in obj:
                    scan(item)

        # push_config values are scanned separately (section-aware); the
        # generic forbidden-key scan still applies inside them.
        scan(payload)

        allowed = _ALLOWED_KEYS.get(command_type, set()) | _METADATA_KEYS
        unknown = set(payload) - allowed
        if unknown:
            raise _Reject("unknown_payload_keys",
                          f"unknown payload keys for {command_type}: {sorted(unknown)}")
        for key in ("reason", "incident_id", "approval_id", "requested_by"):
            if key in payload and not isinstance(payload[key], str):
                raise _Reject("invalid_payload", f"{key} must be a string")
        return payload

    def _check_binding(self, payload):
        tenant = payload.get("tenant_id")
        if tenant is not None and str(tenant) != self.tenant_id:
            raise _Reject("tenant_mismatch", "command tenant does not match local tenant")
        agent = payload.get("agent_id")
        if agent is not None and self.agent_id and str(agent) != self.agent_id:
            raise _Reject("agent_mismatch", "command agent does not match this agent")

    # -- main entry --------------------------------------------------------
    def execute(self, command):
        if not isinstance(command, dict):
            return CommandOutcome("", "", "rejected", {},
                                  {"code": "invalid_command",
                                   "message": "command must be an object",
                                   "retryable": False})
        command_id = str(command.get("command_id") or "")
        command_type = str(command.get("command_type") or "")
        try:
            if not command_id:
                raise _Reject("missing_command_id", "command_id is required")
            if command_type in FORBIDDEN_TYPES:
                raise _Reject("forbidden_command_type",
                              f"{command_type} is never executed by the agent")
            if command_type not in KNOWN_TYPES:
                raise _Reject("unknown_command_type",
                              f"unknown command type: {command_type or '<empty>'}")
            if command_type not in self.allowed_types:
                raise _Reject("command_type_not_allowed",
                              f"{command_type} disabled by local allowlist")
            # Structural pre-check only (shape/size); nothing in the
            # payload is trusted until the signature verifies below.
            raw_payload = command.get("payload")
            if raw_payload is not None and not isinstance(raw_payload, dict):
                raise _Reject("invalid_payload", "payload must be an object")
            if raw_payload is not None:
                try:
                    raw_size = len(json.dumps(raw_payload).encode("utf-8"))
                except (TypeError, ValueError):
                    raise _Reject("invalid_payload",
                                  "payload is not JSON-serializable")
                if raw_size > _MAX_PAYLOAD_BYTES:
                    raise _Reject("payload_too_large",
                                  f"payload exceeds {_MAX_PAYLOAD_BYTES} bytes")
            envelope = self._verify_signature(command, command_type)
            payload = self._validate_payload(command_type, command.get("payload"))
            self._check_binding(payload)
            if envelope is not None:
                created = _parse_timestamp(command.get("created_at"))
                if created is not None and int(created) != envelope["issued_at"]:
                    raise _Reject(
                        "created_at_mismatch",
                        "created_at differs from signed issued_at",
                        status="expired")
                payload_expiry = _parse_timestamp(payload.get("expires_at"))
                if payload_expiry is not None and self._clock() > payload_expiry:
                    raise _Reject("command_expired",
                                  "payload expires_at has passed",
                                  status="expired")
            else:
                self._check_expiry(command, payload, self._clock())
            # Signed params.dry_run=true simulates even when local config
            # opted into live; local dry-run always wins the other way.
            effective_dry_run = self.dry_run or payload.get("dry_run") is True
            result = self._dispatch(command_type, payload,
                                    dry_run=effective_dry_run)
            outcome = CommandOutcome(command_id, command_type, "completed", result)
        except _Reject as rej:
            outcome = CommandOutcome(
                command_id, command_type, rej.status, {},
                {"code": rej.code, "message": rej.message, "retryable": False},
            )
        except Exception as exc:  # handler failure: report, never crash poller
            self.logger.exception("command.handler_failed type=%s id=%s",
                                  command_type, command_id)
            outcome = CommandOutcome(
                command_id, command_type, "failed", {},
                {"code": "handler_error", "message": str(exc)[:500],
                 "retryable": True},
            )
        outcome.lease_id = str(command.get("lease_id") or "")
        self._audit_log("executed", command_id=command_id, type=command_type,
                        status=outcome.status, dry_run=self.dry_run,
                        signed=self.signing_required)
        return outcome

    def _verify_signature(self, command, command_type):
        """Verify signed envelope + claim nonce; None if opted out.

        The nonce is claimed only after the signature and all binding
        checks pass, so an attacker cannot burn a legitimate nonce with
        a forged envelope, and a replayed envelope is rejected even
        under a fresh command_id.
        """
        if not self.signing_required:
            self.logger.warning(
                "commands.signing_disabled_by_local_config type=%s; "
                "channel authentication is being trusted as authorization",
                command_type)
            return None
        try:
            envelope = verify_command_signature(
                command,
                public_keys=self.signing_public_keys,
                device_id=self.agent_id,
                tenant_id=self.tenant_id,
                now=self._clock(),
                max_lifetime_seconds=self.signing_max_lifetime,
                approval_required_for=APPROVAL_REQUIRED_TYPES,
            )
        except CommandSignatureError as exc:
            raise _Reject(exc.code, exc.message,
                          status="expired" if exc.code == "command_expired"
                          else "rejected")
        requested_by = str((command.get("payload") or {}).get(
            "requested_by") or "")
        if requested_by and envelope.get("approver") \
                and requested_by == str(envelope["approver"]):
            raise _Reject(
                "self_approval",
                "requester cannot approve their own destructive command")
        if self.state_store is not None:
            claimed = self.state_store.claim_nonce(
                envelope["nonce"], envelope["command_id"],
                envelope["expires_at"])
        else:
            claimed = envelope["nonce"] not in self._seen_nonces_memory
            if claimed:
                self._seen_nonces_memory.add(envelope["nonce"])
        if not claimed:
            raise _Reject("nonce_replay",
                          "signed envelope nonce was already used; "
                          "replay rejected")
        self._audit_log(
            "signature_verified", command_id=envelope["command_id"],
            type=command_type, key_id=envelope["key_id"],
            approval_id=envelope["approval_id"] or "-",
            approver=envelope["approver"] or "-")
        return envelope

    def _dispatch(self, command_type, payload, dry_run=None):
        if dry_run is None:
            dry_run = self.dry_run
        # Injected handlers may only serve read-only types; destructive
        # actions always go through the governed paths below so a handler
        # can never bypass consent, firewall validation or dry-run.
        handler = self.handlers.get(command_type)
        if handler is not None and command_type in READ_ONLY_TYPES | {"collect_logs"}:
            return handler(payload) or {"status": "ok"}

        if command_type in ("query_process", "collect_evidence",
                            "quarantine_file", "release_quarantine"):
            return self._edr_action(command_type, payload, dry_run=dry_run)
        if command_type in READ_ONLY_TYPES:
            return self._read_only(command_type, payload)
        if command_type == "collect_logs":
            raise _Reject("not_implemented",
                          "collect_logs has no governed handler yet; "
                          "refusing to fake success")
        if command_type == "update_agent":
            raise _Reject("unsigned_update_refused",
                          "update_agent requires signed packages and server "
                          "approval workflow (contract gap); not executed")
        if command_type in ("restart_agent", "stop_agent"):
            action = "restart" if command_type == "restart_agent" else "stop"
            if dry_run:
                return self._simulate(command_type, payload)
            return {"status": "ok", "action": action}
        if command_type == "push_config":
            return self._push_config(payload, dry_run=dry_run)
        if command_type in ("block_ip", "unblock_ip"):
            return self._firewall(command_type, payload, dry_run=dry_run)
        if command_type == "start_screen_share":
            return self._screen_start(payload, dry_run=dry_run)
        if command_type == "stop_screen_share":
            return self._screen_stop(payload)
        raise _Reject("unknown_command_type", command_type)  # unreachable

    def _simulate(self, command_type, payload):
        result = {"status": "simulated", "dry_run": True, "command_type": command_type}
        if command_type in ("block_ip", "unblock_ip"):
            # Validate + build the plan even when simulating.
            return self._firewall(command_type, payload)
        if command_type == "start_screen_share":
            return self._screen_start(payload)
        if command_type == "push_config":
            self._validate_push_config(payload)
        return result

    # -- read-only handlers --------------------------------------------------
    def _heartbeat_helpers(self):
        from vant.modules.heartbeat.service import HeartbeatService
        if getattr(self, "_heartbeat_service", None) is None:
            self._heartbeat_service = HeartbeatService(self.config, self.logger)
        return self._heartbeat_service

    def _read_only(self, command_type, payload):
        if command_type == "update_inventory":
            if not self.inventory_service:
                raise _Reject("handler_unavailable", "inventory service unavailable")
            self.inventory_service.collect_and_submit(self.client, self.logger)
            return {"status": "ok"}
        if command_type == "collect_processes":
            result = self._heartbeat_helpers()._collect_processes()
            if result.get("collector_status") == "disabled":
                return {"status": "disabled", "process_count": 0}
            if self.inventory_service and getattr(self.inventory_service, "agent_id", None):
                self.inventory_service.upload_processes(
                    self.client, self.inventory_service.agent_id, result, self.logger
                )
            return {"status": "ok", "process_count": len(result.get("processes", [])),
                    "connection_count": len(result.get("connections", []))}
        if command_type == "list_services":
            return self._heartbeat_helpers()._list_services()
        if command_type == "list_apt_updates":
            return self._heartbeat_helpers()._list_apt_updates()
        raise _Reject("unknown_command_type", command_type)

    # -- push_config ---------------------------------------------------------
    def _validate_push_config(self, payload):
        config_data = payload.get("config")
        if not isinstance(config_data, dict) or not config_data:
            raise _Reject("invalid_payload", "push_config requires a non-empty config object")
        bad_sections = set(config_data) - _PUSH_CONFIG_SECTIONS
        if bad_sections:
            # server/commands/screen_share consent are local-only: a remote
            # command must not repoint the agent or grant itself consent.
            raise _Reject("forbidden_config_section",
                          f"sections not remotely configurable: {sorted(bad_sections)}")
        return config_data

    def _push_config(self, payload, dry_run=None):
        config_data = self._validate_push_config(payload)
        if self.dry_run if dry_run is None else dry_run:
            return {"status": "simulated", "dry_run": True,
                    "sections": sorted(config_data)}
        if not self.config_path:
            raise _Reject("handler_unavailable", "config path unknown; cannot apply")
        self._heartbeat_helpers()._apply_config(config_data, self.config_path, self.logger)
        return {"status": "applied", "sections": sorted(config_data), "action": "reload"}

    # -- firewall ------------------------------------------------------------
    def _firewall(self, command_type, payload, dry_run=None):
        if dry_run is None:
            dry_run = self.dry_run
        try:
            req = validate_block_request(payload, max_ttl=self.firewall_max_ttl)
        except FirewallValidationError as exc:
            raise _Reject("invalid_firewall_target", str(exc))
        if command_type == "block_ip":
            block = self.firewall.block(req, dry_run=dry_run)
            if self.state_store is not None:
                self.state_store.record_block(block["rule_name"], block)
            self._audit_log("firewall_block", rule=block["rule_name"],
                            target=block["target"], dry_run=block["dry_run"],
                            expires_at=int(block["expires_at"]))
            return {"status": "simulated" if block["dry_run"] else "blocked", **block}
        # unblock_ip: rollback of a previous block (or explicit rule name).
        rule_name = payload.get("rule_name")
        if rule_name is not None and not (
            isinstance(rule_name, str) and rule_name.startswith("vant-block-")
        ):
            raise _Reject("invalid_rule_name", "rule_name must be a vant-block-* rule")
        result = self.firewall.unblock(req, rule_name=rule_name, dry_run=dry_run)
        if self.state_store is not None:
            stored = self.state_store.get_block(result["rule_name"])
            if result["dry_run"] and stored and not stored.get("dry_run", True):
                # Kernel rule still exists; dropping its record would
                # orphan a real block with no TTL bookkeeping.
                result["state_kept"] = True
            else:
                self.state_store.remove_block(result["rule_name"])
        self._audit_log("firewall_unblock", rule=result["rule_name"],
                        target=result["target"], dry_run=result["dry_run"])
        return {"status": "simulated" if result["dry_run"] else "unblocked", **result}

    def reconcile_firewall(self, now=None):
        """Reconcile persisted blocks with the kernel (TTL/restart).

        Expired blocks are removed (and dropped from state only once
        actually removed, or if they were only simulated), still-valid
        real blocks missing from the kernel are re-applied, and orphan
        VANT rules without a state record are removed. In dry-run the
        kernel is never touched and real blocks keep their state.
        """
        if self.state_store is None:
            return {"expired": [], "reapplied": [], "orphans_removed": [],
                    "kept": [], "errors": {}}
        blocks = self.state_store.list_blocks()
        reconcile = getattr(self.firewall, "reconcile", None)
        if reconcile is None:  # foreign adapter: expiry bookkeeping only
            expired = [name for name in self.state_store.expired_blocks(now)
                       if blocks[name].get("dry_run", True)]
            for name in expired:
                self.state_store.remove_block(name)
            return {"expired": expired, "reapplied": [],
                    "orphans_removed": [], "kept": [], "errors": {}}
        result = reconcile(blocks, dry_run=self.dry_run, now=now)
        for rule_name in result["expired"]:
            self.state_store.remove_block(rule_name)
            self._audit_log("firewall_block_expired", rule=rule_name,
                            target=(blocks.get(rule_name) or {}).get("target"))
        for rule_name in result["reapplied"]:
            self._audit_log("firewall_block_reapplied", rule=rule_name,
                            target=(blocks.get(rule_name) or {}).get("target"))
        for rule_name in result["orphans_removed"]:
            self._audit_log("firewall_orphan_removed", rule=rule_name)
        for rule_name, error in result["errors"].items():
            self.logger.warning("firewall.reconcile_error rule=%s error=%s",
                                rule_name, error)
        return result

    def expire_firewall_blocks(self, now=None):
        """Rollback blocks whose TTL elapsed. Returns expired rule names."""
        return self.reconcile_firewall(now=now)["expired"]

    # -- EDR actions (#6) ------------------------------------------------------
    def _edr_action(self, command_type, payload, dry_run=None):
        from vant.modules.commands.edr_actions import (
            EDRActionError, Quarantine, collect_evidence, query_process,
        )
        if dry_run is None:
            dry_run = self.dry_run
        edr_cfg = (self.config.get("commands", {}) or {}).get("edr", {}) or {}
        allow_roots = edr_cfg.get("allow_roots") or []
        allow_real = (not dry_run) and edr_cfg.get("allow_real_quarantine") is True
        try:
            if command_type == "query_process":
                return query_process(payload.get("pid"))
            if command_type == "collect_evidence":
                paths = payload.get("paths")
                if not isinstance(paths, list) or not paths:
                    raise _Reject("invalid_payload", "paths must be a non-empty list")
                return collect_evidence(paths, allow_roots)
            quarantine = Quarantine(
                edr_cfg.get("quarantine_dir") or ".vant_quarantine", allow_roots)
            if command_type == "quarantine_file":
                result = quarantine.quarantine(
                    payload.get("path"), dry_run=dry_run, allow_real=allow_real)
            else:
                result = quarantine.release(
                    payload.get("quarantine_id"), dry_run=dry_run,
                    allow_real=allow_real)
            self._audit_log(command_type, dry_run=result["dry_run"],
                            quarantine_id=result["quarantine_id"])
            return result
        except EDRActionError as exc:
            raise _Reject("edr_action_rejected", str(exc))

    # -- screen sharing --------------------------------------------------------
    def _screen_start(self, payload, dry_run=None):
        duration = payload.get("duration_seconds", self.screen_max_duration)
        if isinstance(duration, bool) or not isinstance(duration, (int, float)):
            raise _Reject("invalid_payload", "duration_seconds must be a number")
        duration = int(duration)
        if duration <= 0 or duration > self.screen_max_duration:
            raise _Reject("invalid_payload",
                          f"duration_seconds must be in 1..{self.screen_max_duration}")
        if self.dry_run if dry_run is None else dry_run:
            self._audit_log("screen_share_simulated", duration_seconds=duration)
            return {"status": "simulated", "dry_run": True,
                    "duration_seconds": duration, "consent": "not_requested"}
        if self.screen_service is None:
            raise _Reject("handler_unavailable", "screen service unavailable")
        started = self.screen_service.start()
        if started is False:
            raise _Reject("screen_consent_missing",
                          "screen service refused: local consent not granted")
        self._audit_log("screen_share_started", duration_seconds=duration,
                        indicator="active")
        if self._screen_timer is not None:
            self._screen_timer.cancel()
        self._screen_timer = threading.Timer(duration, self._screen_auto_stop)
        self._screen_timer.daemon = True
        self._screen_timer.start()
        return {"status": "screen_sharing_started", "duration_seconds": duration,
                "consent": "local", "indicator": "active"}

    def _screen_auto_stop(self):
        self._screen_timer = None
        was_active = bool(getattr(self.screen_service, "is_active", False))
        if self.screen_service is not None:
            self.screen_service.stop()
        self._audit_log("screen_share_auto_stopped", was_active=was_active)

    def _screen_stop(self, payload):
        # Stopping is always allowed, consent or not, dry-run or not.
        if self._screen_timer is not None:
            self._screen_timer.cancel()
            self._screen_timer = None
        was_active = bool(getattr(self.screen_service, "is_active", False))
        if self.screen_service is not None:
            self.screen_service.stop()
        self._audit_log("screen_share_stopped", was_active=was_active)
        return {"status": "screen_sharing_stopped", "was_active": was_active}
