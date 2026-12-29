"""Low-overhead, first-party host metrics collector (no process arguments or packet payloads)."""
from datetime import datetime, timezone
import platform
import time

import psutil

from vant.modules.collectors.base import CollectorBase


def _capabilities():
    try:
        from vant.modules.telemetry.budget import capability_report
        return capability_report()["capabilities"]
    except Exception:
        return {}


class InfrastructureMetricsCollector(CollectorBase):
    source_type = "infrastructure_metrics"

    def __init__(self, cfg=None, agent_cfg=None):
        super().__init__(cfg, agent_cfg)
        self._last_collected = None

    def collect(self):
        if not self.cfg.get("enabled", False):
            return []
        monotonic_now = time.monotonic()
        try:
            interval = min(max(int(self.cfg.get("interval", 60)), 15), 86400)
        except (TypeError, ValueError):
            interval = 60
        if self._last_collected is not None and monotonic_now - self._last_collected < interval:
            return []
        self._last_collected = monotonic_now
        now = datetime.now(timezone.utc).isoformat()
        host = self.agent_cfg.get("host_name", platform.node())
        try:
            cpu = psutil.cpu_percent(interval=0)
            memory = psutil.virtual_memory()
            partitions = psutil.disk_partitions() if platform.system() == "Windows" else []
            default_disk = partitions[0].mountpoint if partitions else "C:\\\\"
            disk_paths = self.cfg.get("disk_paths") or ["/" if platform.system() != "Windows" else default_disk]
            disks = {}
            for path in disk_paths[:8]:
                try:
                    usage = psutil.disk_usage(path)
                    disks[path] = {
                        "total_bytes": usage.total,
                        "used_bytes": usage.used,
                        "free_bytes": usage.free,
                        "percent": usage.percent,
                    }
                except (OSError, PermissionError):
                    disks[path] = {"status": "unavailable"}
            net = psutil.net_io_counters(pernic=True) or {}
            interfaces = {}
            for name, counters in list(sorted(net.items()))[:64]:
                interfaces[name] = {
                    "bytes_sent": counters.bytes_sent,
                    "bytes_received": counters.bytes_recv,
                    "packets_sent": counters.packets_sent,
                    "packets_received": counters.packets_recv,
                    "errors_in": counters.errin,
                    "errors_out": counters.errout,
                    "drops_in": counters.dropin,
                    "drops_out": counters.dropout,
                }
            payload = {
                "schema_version": 1,
                "collector_status": "collected",
                "observed_at": now,
                "platform": platform.platform(),
                "architecture": platform.machine(),
                "cpu_percent": cpu,
                "cpu_count": psutil.cpu_count(logical=True),
                "memory": {
                    "total_bytes": memory.total,
                    "available_bytes": memory.available,
                    "used_bytes": memory.used,
                    "percent": memory.percent,
                },
                "disks": disks,
                "network_interfaces": interfaces,
                "boot_time": datetime.fromtimestamp(psutil.boot_time(), timezone.utc).isoformat(),
                "capabilities": _capabilities(),
            }
            return [{
                "source_type": self.source_type,
                "source_name": "vant-infrastructure-metrics",
                "host_name": host,
                "event_time": now,
                "severity": "info",
                "event_category": "infrastructure.metrics",
                "message": "Host infrastructure metrics snapshot",
                "raw_payload": payload,
                "tags": ["infrastructure", "metrics", "v1"],
            }]
        except (psutil.Error, OSError, RuntimeError, ValueError) as exc:
            return [{
                "source_type": self.source_type,
                "source_name": "vant-infrastructure-metrics",
                "host_name": host,
                "event_time": now,
                "severity": "warning",
                "event_category": "infrastructure.collector_health",
                "message": "Infrastructure metrics collection degraded",
                "raw_payload": {
                    "schema_version": 1,
                    "collector_status": "degraded",
                    "error_type": type(exc).__name__,
                    "observed_at": now,
                },
                "tags": ["infrastructure", "collector-health"],
            }]
