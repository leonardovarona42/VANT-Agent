"""Privacy-aware process/network EDR telemetry for VANT-Agent (#11).

Snapshot collection via psutil — identical code on Windows and Linux.
Genealogy: every process carries a stable ``process_guid`` (boot time +
PID + creation time, immune to PID reuse) and ``parent_guid`` resolved
within the snapshot; create/exit diffing lives in
:mod:`vant.modules.telemetry.edr`.

Privacy/minimization defaults: no command line (explicit opt-in, capped,
secret-looking arguments redacted even then), no environment, no cwd, no
packet payloads. Username can be omitted or hashed. Executable SHA-256
is opt-in and cached (see hashing.py).

Degradation is explicit: per-process races (exit/access-denied/zombie),
connection-enumeration failure and cap truncation set
``collector_status="degraded"`` with classified error counts — never a
silently empty "healthy" snapshot, and never exception text/paths.
"""
from __future__ import annotations

import hashlib
import re
import socket
from datetime import datetime, timezone
from typing import Any, Callable

from vant.modules.telemetry.hashing import (
    DEFAULT_MAX_HASH_BYTES,
    ExecutableHashCache,
    hash_executable,
    signer_status,
)

_SECRET_ARG = re.compile(
    r"(?i)(token|password|passwd|secret|api[_-]?key|auth|credential)"
)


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


def redact_command_line(parts) -> str:
    """Join argv (capped) redacting secret-looking values."""
    out = []
    redact_next = False
    for part in parts or []:
        text = str(part)
        if redact_next:
            out.append("[redacted]")
            redact_next = False
            continue
        if "=" in text:
            key, _, _ = text.partition("=")
            if _SECRET_ARG.search(key):
                out.append(f"{key}=[redacted]")
                continue
        if text.startswith("-") and _SECRET_ARG.search(text):
            out.append(text)
            redact_next = True
            continue
        out.append(text)
    return " ".join(out)[:2048]


def collect_process_telemetry(
    *,
    include_command_line: bool = False,
    include_user: bool = True,
    hash_user: bool = False,
    hash_executables: bool = False,
    exe_hash_cache: ExecutableHashCache | None = None,
    max_exe_hash_bytes: int = DEFAULT_MAX_HASH_BYTES,
    max_processes: int = 5000,
    max_connections: int = 10000,
    process_iter: Callable[..., Any] | None = None,
    net_connections: Callable[..., Any] | None = None,
    boot_time: float | None = None,
    observed_at: str | None = None,
) -> dict[str, Any]:
    """Collect bounded process lineage and process-associated connections.

    Iterators/clock injectable for deterministic tests. Permission and
    process-exit races degrade the snapshot, they do not fail it.
    """
    import psutil

    process_iter = process_iter or psutil.process_iter
    net_connections = net_connections or psutil.net_connections
    boot_time = float(boot_time if boot_time is not None else psutil.boot_time())
    observed_at = observed_at or datetime.now(timezone.utc).isoformat()
    max_processes = max(1, min(int(max_processes), 10000))
    max_connections = max(1, min(int(max_connections), 20000))
    if hash_executables and exe_hash_cache is None:
        exe_hash_cache = ExecutableHashCache()

    errors = {
        "process_access_denied": 0,
        "process_no_such": 0,
        "process_zombie": 0,
        "process_other": 0,
        "connections_unavailable": 0,
        "enumeration_failed": 0,
    }
    truncated = {"processes": False, "connections": False}
    processes: list[dict[str, Any]] = []
    process_by_pid: dict[int, dict[str, Any]] = {}

    try:
        attrs = ["pid", "ppid", "name", "exe", "create_time", "status"]
        if include_user:
            attrs.append("username")
        if include_command_line:
            attrs.append("cmdline")
        for proc in process_iter(attrs=attrs):
            if len(processes) >= max_processes:
                truncated["processes"] = True
                break
            try:
                info = proc.info
                pid = info.get("pid")
                if pid is None:
                    continue
                create_time = info.get("create_time")
                item: dict[str, Any] = {
                    "process_guid": _process_guid(boot_time, int(pid), create_time),
                    "pid": int(pid),
                    "parent_pid": info.get("ppid"),
                    "parent_guid": None,  # resolved below
                    "parent_observed": False,
                    "name": info.get("name") or "",
                    "executable": info.get("exe") or "",
                    "process_start_time": _iso_utc(create_time),
                    "status": info.get("status") or "",
                    "observed_at": observed_at,
                }
                if include_user:
                    user = info.get("username") or ""
                    item["user"] = (
                        hashlib.sha256(user.encode()).hexdigest()[:16]
                        if hash_user and user else user
                    )
                if include_command_line:
                    item["command_line"] = redact_command_line(
                        info.get("cmdline") or []
                    )
                if hash_executables:
                    result = hash_executable(
                        item["executable"], cache=exe_hash_cache,
                        max_bytes=max_exe_hash_bytes,
                    )
                    item["exe_sha256"] = result["sha256"]
                    item["exe_hash_status"] = result["status"]
                    item.update(signer_status(item["executable"]))
                processes.append(item)
                process_by_pid[int(pid)] = item
            except psutil.AccessDenied:
                errors["process_access_denied"] += 1
            except psutil.NoSuchProcess:
                errors["process_no_such"] += 1
            except psutil.ZombieProcess:
                errors["process_zombie"] += 1
            except (KeyError, TypeError, ValueError):
                errors["process_other"] += 1
    except (psutil.Error, OSError):
        errors["enumeration_failed"] += 1

    for item in processes:
        parent = process_by_pid.get(item["parent_pid"])
        if parent is not None and parent is not item:
            item["parent_guid"] = parent["process_guid"]
            item["parent_observed"] = True

    connections: list[dict[str, Any]] = []
    try:
        for conn in net_connections(kind="inet"):
            if len(connections) >= max_connections:
                truncated["connections"] = True
                break
            try:
                pid = getattr(conn, "pid", None)
                process = process_by_pid.get(int(pid)) if pid is not None else None
                socket_type = getattr(conn, "type", None)
                protocol = (
                    "TCP" if socket_type == socket.SOCK_STREAM
                    else "UDP" if socket_type == socket.SOCK_DGRAM
                    else "OTHER"
                )
                connections.append({
                    "observed_at": observed_at,
                    "protocol": protocol,
                    "family": "IPv6" if getattr(conn, "family", None) == socket.AF_INET6 else "IPv4",
                    "local_addr": _address(getattr(conn, "laddr", None)),
                    "remote_addr": _address(getattr(conn, "raddr", None)),
                    "status": getattr(conn, "status", None) or "UNKNOWN",
                    "pid": int(pid) if pid is not None else None,
                    "process_guid": process.get("process_guid") if process else None,
                    "parent_guid": process.get("parent_guid") if process else None,
                    "process_name": process.get("name", "") if process else "",
                })
            except (OSError, TypeError, ValueError):
                errors["process_other"] += 1
    except (psutil.Error, OSError):
        # Socket enumeration often needs elevation (Windows/Linux alike):
        # report degraded, keep process telemetry.
        errors["connections_unavailable"] += 1

    degraded = any(errors.values()) or any(truncated.values())
    return {
        "schema_version": 1,
        "collector_status": "degraded" if degraded else "collected",
        "observed_at": observed_at,
        "boot_time": _iso_utc(boot_time),
        "processes": processes,
        "connections": connections,
        "collection": {
            "errors": errors,
            "truncated": truncated,
            "process_count": len(processes),
            "connection_count": len(connections),
            "command_line_included": bool(include_command_line),
            "exe_hashing": bool(hash_executables),
            "exe_hash_cache": exe_hash_cache.stats() if exe_hash_cache else None,
        },
    }
