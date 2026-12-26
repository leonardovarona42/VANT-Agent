"""Privacy-aware process and network telemetry for VANT-Agent.

The collector deliberately omits command lines unless an administrator opts in.
Process identity combines boot time, PID, and process creation time so PID reuse
does not merge unrelated process executions.
"""
from __future__ import annotations

import hashlib
import socket
from datetime import datetime, timezone
from typing import Any, Callable


def _iso_utc(value: float | None) -> str | None:
    if value is None:
        return None
    return datetime.fromtimestamp(value, tz=timezone.utc).isoformat()


def _address(value: Any) -> str | None:
    if not value:
        return None
    host = getattr(value, "ip", None)
    port = getattr(value, "port", None)
    if host is None and isinstance(value, (tuple, list)) and value:
        host = value[0]
        port = value[1] if len(value) > 1 else None
    if host is None:
        return None
    return f"{host}:{port}" if port is not None else str(host)


def _process_guid(boot_time: float, pid: int, create_time: float | None) -> str:
    identity = f"{boot_time:.6f}:{pid}:{create_time if create_time is not None else 'unknown'}"
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()


def collect_process_telemetry(
    *,
    include_command_line: bool = False,
    max_processes: int = 5000,
    max_connections: int = 10000,
    process_iter: Callable[..., Any] | None = None,
    net_connections: Callable[..., Any] | None = None,
    boot_time: float | None = None,
    observed_at: str | None = None,
) -> dict[str, Any]:
    """Collect bounded process lineage and process-associated inet connections.

    Iterators and clock values are injectable to keep tests deterministic.
    Permission and process-exit races are treated as partial collection, not fatal.
    """
    import psutil

    process_iter = process_iter or psutil.process_iter
    net_connections = net_connections or psutil.net_connections
    boot_time = float(boot_time if boot_time is not None else psutil.boot_time())
    observed_at = observed_at or datetime.now(timezone.utc).isoformat()
    max_processes = max(1, min(int(max_processes), 10000))
    max_connections = max(1, min(int(max_connections), 20000))

    processes: list[dict[str, Any]] = []
    process_by_pid: dict[int, dict[str, Any]] = {}

    try:
        attrs = ["pid", "ppid", "name", "username", "exe", "create_time"]
        if include_command_line:
            attrs.append("cmdline")
        iterator = process_iter(attrs=attrs)
        for proc in iterator:
            if len(processes) >= max_processes:
                break
            try:
                info = proc.info
                pid = info.get("pid")
                if pid is None:
                    continue
                create_time = info.get("create_time")
                process_guid = _process_guid(boot_time, int(pid), create_time)
                item: dict[str, Any] = {
                    "process_guid": process_guid,
                    "pid": int(pid),
                    "parent_pid": info.get("ppid"),
                    "name": info.get("name") or "",
                    "user": info.get("username") or "",
                    "executable": info.get("exe") or "",
                    "process_start_time": _iso_utc(create_time),
                    "observed_at": observed_at,
                }
                if include_command_line:
                    # Explicit opt-in only; cap to avoid unbounded event payloads.
                    command_line = info.get("cmdline") or []
                    item["command_line"] = " ".join(str(part) for part in command_line)[:2048]
                processes.append(item)
                process_by_pid[int(pid)] = item
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, KeyError, TypeError, ValueError):
                continue
    except (psutil.Error, OSError):
        # Some operating systems require elevated privileges for full process enumeration.
        pass

    connections: list[dict[str, Any]] = []
    try:
        iterator = net_connections(kind="inet")
        for conn in iterator:
            if len(connections) >= max_connections:
                break
            try:
                pid = getattr(conn, "pid", None)
                process = process_by_pid.get(int(pid)) if pid is not None else None
                socket_type = getattr(conn, "type", None)
                protocol = "TCP" if socket_type == socket.SOCK_STREAM else "UDP" if socket_type == socket.SOCK_DGRAM else "OTHER"
                connections.append({
                    "observed_at": observed_at,
                    "protocol": protocol,
                    "family": "IPv6" if getattr(conn, "family", None) == socket.AF_INET6 else "IPv4",
                    "local_addr": _address(getattr(conn, "laddr", None)),
                    "remote_addr": _address(getattr(conn, "raddr", None)),
                    "status": getattr(conn, "status", None) or "UNKNOWN",
                    "pid": int(pid) if pid is not None else None,
                    "process_guid": process.get("process_guid") if process else None,
                    "process_name": process.get("name", "") if process else "",
                })
            except (OSError, TypeError, ValueError):
                continue
    except (psutil.Error, OSError):
        # Return process telemetry even when socket enumeration is restricted.
        pass

    return {"schema_version": 1, "collector_status": "collected", "observed_at": observed_at, "processes": processes, "connections": connections}
