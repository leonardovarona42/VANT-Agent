"""Best-effort, policy-driven endpoint vulnerability inventory.

This collector does not claim to be a CVE scanner: it inventories installed
software and evaluates it against administrator-supplied version rules. OS
patch inventory is Windows-only. Missing platform facilities are reported as
capability status, never silently interpreted as a clean endpoint.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

from vant.modules.collectors.base import CollectorBase


_VERSION_PARTS = re.compile(r"\d+|[A-Za-z]+")


_PRERELEASE = {"dev": 0, "alpha": 1, "a": 1, "beta": 2, "b": 2, "rc": 3, "pre": 3, "preview": 3}

def _version_key(value: str) -> tuple:
    """Comparable tokenized version; numeric segments compare numerically.

    Prerelease suffixes sort before the release: 2.0rc1 < 2.0 < 2.0.1.
    A release marker (9, "") is appended when no prerelease tag exists so
    tuple-length comparison never makes a prerelease look newer.
    """
    parts = _VERSION_PARTS.findall(str(value))
    key = []
    prerelease = False
    for part in parts:
        low = part.lower()
        if part.isdigit():
            key.append((1, int(part), ""))
        elif low in _PRERELEASE:
            prerelease = True
            key.append((0, _PRERELEASE[low], low))
        else:
            key.append((2, 0, low))
    if not prerelease:
        key.append((9, 0, ""))
    return tuple(key)


class VulnscanCollector(CollectorBase):
    source_type = "vulnscan"

    def __init__(self, cfg, agent_cfg):
        super().__init__(cfg, agent_cfg)
        configured = (agent_cfg or {}).get("state_dir")
        self.state_dir = Path(configured).expanduser() if configured else Path.home() / ".vant" / "state"
        self.state_file = self.state_dir / "vulnscan_state.json"
        self.state = self._load_state()
        self.interval = max(60.0, float((agent_cfg or {}).get("interval_seconds", 300)))
        self.last_run = None

    def _load_state(self) -> dict[str, Any]:
        try:
            with self.state_file.open("r", encoding="utf-8") as stream:
                value = json.load(stream)
            return value if isinstance(value, dict) else {}
        except (OSError, ValueError, TypeError):
            return {}

    def _save_state(self) -> None:
        try:
            self.state_dir.mkdir(parents=True, exist_ok=True)
            temporary = self.state_file.with_suffix(".tmp")
            with temporary.open("w", encoding="utf-8") as stream:
                json.dump(self.state, stream, indent=2, sort_keys=True)
            os.replace(temporary, self.state_file)
        except OSError:
            # Collection must not fail because local state storage is read-only.
            return

    @staticmethod
    def _run(argv: list[str], timeout: int = 20) -> str:
        try:
            result = subprocess.run(
                argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, text=True, timeout=timeout,
                check=False, shell=False,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            return result.stdout if result.returncode == 0 else ""
        except (OSError, subprocess.SubprocessError):
            return ""

    def _get_installed_kbs(self) -> list[str]:
        """Return installed Windows KBs; other OSes expose no KB inventory."""
        if os.name != "nt":
            return []
        output = self._run([
            "powershell", "-NoProfile", "-NonInteractive", "-Command",
            "Get-HotFix | Select-Object -ExpandProperty HotFixID | ConvertTo-Json -Compress",
        ])
        try:
            values = json.loads(output or "[]")
            if isinstance(values, str):
                values = [values]
            return sorted({str(value).strip().upper() for value in values if str(value).strip()})
        except (ValueError, TypeError):
            return []

    def _get_installed_software(self) -> list[dict[str, str]]:
        """Inventory packages using native package databases without invoking installers."""
        if os.name == "nt":
            output = self._run([
                "powershell", "-NoProfile", "-NonInteractive", "-Command",
                "$ErrorActionPreference='SilentlyContinue'; "
                "Get-ItemProperty 'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',"
                "'HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*' "
                "| Where-Object {$_.DisplayName} "
                "| Select-Object @{n='name';e={$_.DisplayName}},"
                "@{n='version';e={$_.DisplayVersion}} | ConvertTo-Json -Compress",
            ])
            try:
                values = json.loads(output or "[]")
                if isinstance(values, dict):
                    values = [values]
                return [
                    {"name": str(item["name"]), "version": str(item["version"])}
                    for item in values
                    if item.get("name") and item.get("version")
                ]
            except (ValueError, TypeError, KeyError):
                return []

        if shutil.which("dpkg-query"):
            output = self._run(["dpkg-query", "-W", "-f=${binary:Package}\\t${Version}\\n"], timeout=30)
            packages = []
            for line in output.splitlines():
                name, separator, version = line.partition("\t")
                if separator and name and version:
                    packages.append({"name": name, "version": version})
            return packages

        if shutil.which("rpm"):
            output = self._run(["rpm", "-qa", "--qf", "%{NAME}\\t%{VERSION}-%{RELEASE}\\n"], timeout=30)
            packages = []
            for line in output.splitlines():
                name, separator, version = line.partition("\\t")
                if separator and name and version:
                    packages.append({"name": name, "version": version})
            return packages
        return []

    def collect(self) -> list[dict[str, Any]]:
        cfg = self.cfg or {}
        vuln_cfg = cfg.get("vulnscan", cfg)
        if not vuln_cfg.get("enabled", False):
            return []
        now = time.monotonic()
        if self.last_run is not None and now - self.last_run < self.interval:
            return []
        self.last_run = now

        installed_kbs = self._get_installed_kbs()
        installed_software = self._get_installed_software()
        events: list[dict[str, Any]] = []
        observed = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

        if os.name == "nt":
            required_kbs = vuln_cfg.get("required_kbs", [])
            if isinstance(required_kbs, str):
                required_kbs = [required_kbs]
            for kb in required_kbs:
                normalized = str(kb).strip().upper()
                if normalized and normalized not in installed_kbs:
                    events.append(self._event(
                        "vuln.missing_kb", f"Missing security update: {normalized}",
                        {"kb_id": normalized}, observed,
                    ))

        by_name: dict[str, list[dict[str, str]]] = {}
        for item in installed_software:
            by_name.setdefault(item["name"].casefold(), []).append(item)
        for rule in vuln_cfg.get("vulnerable_software", []):
            if not isinstance(rule, dict):
                continue
            name, maximum = str(rule.get("name", "")).strip(), str(rule.get("max_version", "")).strip()
            if not name or not maximum:
                continue
            for installed in by_name.get(name.casefold(), []):
                # Rules use normalized version tokens; unparseable values are
                # skipped rather than guessed vulnerable or safe.
                if _VERSION_PARTS.findall(installed["version"]) and _VERSION_PARTS.findall(maximum):
                    if _version_key(installed["version"]) <= _version_key(maximum):
                        events.append(self._event(
                            "vuln.vulnerable_software",
                            f"Vulnerable software detected: {name} {installed['version']}",
                            {"software_name": name, "installed_version": installed["version"],
                             "max_safe_version": maximum},
                            observed,
                        ))

        self.state = {
            "last_scan_utc": observed,
            "platform": os.name,
            "software_count": len(installed_software),
            "kb_inventory_supported": os.name == "nt",
            "package_inventory_supported": bool(installed_software),
        }
        self._save_state()
        return events

    @staticmethod
    def _event(category: str, message: str, payload: dict[str, Any], observed: str) -> dict[str, Any]:
        return {
            "source_type": "vulnscan", "source_name": "vulnscan",
            "event_category": category, "message": message, "severity": "high",
            "event_time": observed, "host_name": "", "host_ip": "",
            "raw_payload": payload, "tags": ["vuln", category],
        }
