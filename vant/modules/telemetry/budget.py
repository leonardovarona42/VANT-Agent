"""Cross-platform resource budgets and capability reporting (#3/#4/#12).

Budgets are enforced cooperatively: collectors ask the tracker whether a
cycle may run and how many events/bytes it may emit.  Queue pressure
throttles low-severity collection instead of exhausting the endpoint
(#7).  Unsupported features report an explicit capability status, never
a silent zero.
"""
from __future__ import annotations

import platform
import time
from dataclasses import dataclass, field


def _clamp(value, lo, hi, default):
    try:
        return max(lo, min(type(default)(value), hi))
    except (TypeError, ValueError):
        return default


@dataclass
class ResourceBudget:
    max_events_per_cycle: int = 1000
    max_bytes_per_cycle: int = 1024 * 1024
    max_cycle_seconds: float = 30.0
    min_interval_seconds: float = 15.0
    cpu_percent_limit: float = 25.0
    memory_mb_limit: int = 512

    @classmethod
    def from_config(cls, cfg):
        cfg = cfg or {}
        return cls(
            max_events_per_cycle=_clamp(cfg.get("max_events_per_cycle"), 1, 50000, 1000),
            max_bytes_per_cycle=_clamp(cfg.get("max_bytes_per_cycle"), 1024, 64 * 1024 * 1024, 1024 * 1024),
            max_cycle_seconds=_clamp(cfg.get("max_cycle_seconds"), 0.1, 600.0, 30.0),
            min_interval_seconds=_clamp(cfg.get("min_interval_seconds"), 0.0, 86400.0, 15.0),
            cpu_percent_limit=_clamp(cfg.get("cpu_percent_limit"), 1.0, 100.0, 25.0),
            memory_mb_limit=_clamp(cfg.get("memory_mb_limit"), 32, 16384, 512),
        )


@dataclass
class BudgetTracker:
    budget: ResourceBudget = field(default_factory=ResourceBudget)
    _last_run: float = None
    dropped_low_severity: int = 0
    cycles_throttled: int = 0

    def may_run(self, now=None):
        now = time.monotonic() if now is None else now
        if self._last_run is not None and now - self._last_run < self.budget.min_interval_seconds:
            self.cycles_throttled += 1
            return False
        self._last_run = now
        return True

    def apply(self, events, queue_pressure=0.0):
        """Bound a cycle's events by count/bytes and queue pressure.

        queue_pressure is 0..1 (queued_bytes / max_bytes).  Above 0.8
        only high/critical events pass; drops are counted, not silent.
        """
        import json
        out, size = [], 0
        for event in events or []:
            severity = str((event or {}).get("severity", "info")).lower()
            if queue_pressure > 0.8 and severity not in ("high", "critical", "error"):
                self.dropped_low_severity += 1
                continue
            if len(out) >= self.budget.max_events_per_cycle:
                self.dropped_low_severity += 1
                continue
            encoded = len(json.dumps(event, default=str).encode())
            if size + encoded > self.budget.max_bytes_per_cycle and out:
                self.dropped_low_severity += 1
                continue
            size += encoded
            out.append(event)
        return out

    def metrics(self):
        return {"dropped_low_severity": self.dropped_low_severity,
                "cycles_throttled": self.cycles_throttled,
                "budget": vars(self.budget)}


def capability_report(system=None):
    """Honest per-OS capability matrix (#3/#11/#12/#18)."""
    system = system or platform.system()
    windows = system == "Windows"
    linux = system == "Linux"
    def cap(supported, note):
        return {"status": "supported" if supported else "unsupported", "note": note}
    return {
        "os": system or "unknown",
        "architecture": platform.machine(),
        "python": platform.python_version(),
        "capabilities": {
            "process_telemetry": cap(True, "psutil; command line opt-in"),
            "network_connections": cap(True, "psutil metadata only, no payload"),
            "dns_tls_metadata": cap(True, "allowlisted log sources only, no payload capture"),
            "windows_eventlog": cap(windows, "Windows Event Log channels" if windows else "not applicable"),
            "auth_log_ueba": cap(True, "Security event log" if windows else "auth log/journal text"),
            "fim": cap(True, "bounded incremental hashing; ACL/reparse-point semantics differ per OS"),
            "package_inventory": cap(True, "registry uninstall keys" if windows else "dpkg/rpm when present"),
            "os_patch_inventory": cap(windows, "Windows KB inventory" if windows else "no KB equivalent; package versions only"),
            "signer_verification": cap(windows, "Authenticode status reported when available" if windows else "no Authenticode; hash only"),
            "firewall_adapter": cap(True, "netsh" if windows else "nftables inet vant"),
            "screen_capture": cap(True, "per-session local consent callback required; headless sessions degrade honestly"),
            "service_checks": cap(True, "Windows services" if windows else "systemd-oriented"),
            "certificate_expiry": cap(True, "TLS probe of allowlisted endpoints"),
        },
    }
