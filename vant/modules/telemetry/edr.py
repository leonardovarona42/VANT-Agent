"""EDR genealogy tracker + collection benchmark (#11, #3).

Polling diff model (psutil, Windows/Linux identical): each snapshot is
diffed against the previous one to emit ``process_created`` /
``process_exited`` and ``connection_opened`` / ``connection_closed``
events keyed by stable ``process_guid``. Short-lived processes that
start and exit entirely between two polls are *not* observed — that
needs ETW (Windows) / eBPF or audit (Linux) and is a documented gap,
not silently claimed.

Tracker state can persist to a JSON file (atomic replace, 0600) so an
agent restart still reports exits of processes seen before the restart
instead of re-baselining blindly. The first snapshot after a fresh
start is a baseline: existing processes are recorded, not flooded as
``process_created`` (flagged ``baseline=True`` on the observe result).
"""
from __future__ import annotations

import json
import os
import statistics
import time
from datetime import datetime, timezone
from pathlib import Path

from vant.modules.telemetry.hashing import ExecutableHashCache
from vant.modules.telemetry.process import collect_process_telemetry

_MAX_TRACKED = 20000


def _conn_key(conn):
    return (
        conn.get("process_guid") or f"pid:{conn.get('pid')}",
        conn.get("protocol"), conn.get("local_addr"),
        conn.get("remote_addr"), conn.get("status"),
    )


class ProcessTracker:
    def __init__(self, state_path=None):
        self.state_path = str(state_path) if state_path else None
        self._processes = {}   # guid -> record (last seen)
        self._connections = {}  # key tuple -> record
        self._baseline_done = False
        self._load()

    # -- persistence -------------------------------------------------------
    def _load(self):
        if not self.state_path or not os.path.exists(self.state_path):
            return
        try:
            data = json.loads(Path(self.state_path).read_text(encoding="utf-8"))
            self._processes = {
                p["process_guid"]: p for p in data.get("processes", [])
                if p.get("process_guid")
            }
            self._connections = {
                _conn_key(c): c for c in data.get("connections", [])
            }
            self._baseline_done = bool(data.get("baseline_done"))
        except Exception:
            # Corrupt state: start fresh but say so via baseline flag;
            # never crash collection because of tracker state.
            self._processes, self._connections = {}, {}
            self._baseline_done = False

    def _save(self):
        if not self.state_path:
            return
        path = Path(self.state_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "baseline_done": self._baseline_done,
            "processes": list(self._processes.values())[-_MAX_TRACKED:],
            "connections": list(self._connections.values())[-_MAX_TRACKED:],
        }
        tmp = path.with_name(f".{path.name}.tmp")
        tmp.write_text(json.dumps(payload), encoding="utf-8")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, path)

    # -- diff ----------------------------------------------------------------
    def observe(self, snapshot):
        """Diff one snapshot; returns genealogy/connection events."""
        observed_at = snapshot.get("observed_at") or datetime.now(
            timezone.utc).isoformat()
        current = {
            p["process_guid"]: p for p in snapshot.get("processes", [])
            if p.get("process_guid")
        }
        current_conns = {
            _conn_key(c): c for c in snapshot.get("connections", [])
        }
        events = []
        baseline = not self._baseline_done
        if not baseline:
            for guid, proc in current.items():
                if guid not in self._processes:
                    events.append({
                        "event_type": "process_created",
                        "observed_at": observed_at,
                        "process_guid": guid,
                        "pid": proc.get("pid"),
                        "parent_pid": proc.get("parent_pid"),
                        "parent_guid": proc.get("parent_guid"),
                        "parent_observed": proc.get("parent_observed", False),
                        "name": proc.get("name", ""),
                        "executable": proc.get("executable", ""),
                        "exe_sha256": proc.get("exe_sha256"),
                        "process_start_time": proc.get("process_start_time"),
                    })
            for guid, proc in self._processes.items():
                if guid not in current:
                    events.append({
                        "event_type": "process_exited",
                        "observed_at": observed_at,
                        "process_guid": guid,
                        "pid": proc.get("pid"),
                        "parent_pid": proc.get("parent_pid"),
                        "parent_guid": proc.get("parent_guid"),
                        "name": proc.get("name", ""),
                        "executable": proc.get("executable", ""),
                        "exe_sha256": proc.get("exe_sha256"),
                        "process_start_time": proc.get("process_start_time"),
                        # Polling cannot know the real exit time/code.
                        "exit_time": None,
                        "exit_code": None,
                    })
            for key, conn in current_conns.items():
                if key not in self._connections:
                    events.append({
                        "event_type": "connection_opened",
                        "observed_at": observed_at,
                        **{k: conn.get(k) for k in (
                            "protocol", "family", "local_addr", "remote_addr",
                            "status", "pid", "process_guid", "parent_guid",
                            "process_name")},
                    })
            for key, conn in self._connections.items():
                if key not in current_conns:
                    events.append({
                        "event_type": "connection_closed",
                        "observed_at": observed_at,
                        **{k: conn.get(k) for k in (
                            "protocol", "family", "local_addr", "remote_addr",
                            "status", "pid", "process_guid", "parent_guid",
                            "process_name")},
                    })
        # If the snapshot was degraded by truncation/enumeration failure,
        # absence is not proof of exit: keep previous state for processes
        # (avoid false exits) but still record creations. Connection
        # enumeration failure likewise preserves connection state.
        collection = snapshot.get("collection") or {}
        errors = collection.get("errors") or {}
        truncated = collection.get("truncated") or {}
        unreliable_processes = bool(
            truncated.get("processes") or errors.get("enumeration_failed")
        )
        if unreliable_processes and not baseline:
            events = [e for e in events if e["event_type"] != "process_exited"]
            merged = dict(self._processes)
            merged.update(current)
            self._processes = dict(list(merged.items())[-_MAX_TRACKED:])
        else:
            self._processes = current
        if errors.get("connections_unavailable") and not baseline:
            events = [
                e for e in events if e["event_type"] != "connection_closed"
            ]
        else:
            self._connections = current_conns
        self._baseline_done = True
        self._save()
        return {"baseline": baseline, "events": events,
                "tracked_processes": len(self._processes),
                "tracked_connections": len(self._connections)}


def collect_edr(config=None, tracker=None, hash_cache=None, **overrides):
    """One EDR collection: snapshot + genealogy events, config-driven."""
    cfg = dict(config or {})
    cfg.update(overrides)
    snapshot = collect_process_telemetry(
        include_command_line=bool(cfg.get("include_command_line", False)),
        include_user=bool(cfg.get("include_user", True)),
        hash_user=bool(cfg.get("hash_user", False)),
        hash_executables=bool(cfg.get("hash_executables", False)),
        exe_hash_cache=hash_cache,
        max_processes=cfg.get("max_processes", 5000),
        max_connections=cfg.get("max_connections", 10000),
    )
    result = dict(snapshot)
    if tracker is not None:
        diff = tracker.observe(snapshot)
        result["events"] = diff["events"]
        result["baseline"] = diff["baseline"]
    else:
        result["events"] = []
        result["baseline"] = True
    return result


def benchmark_collection(iterations=5, hash_executables=False, warmup=1):
    """Measure real collection cost on this host (#3 resource budget).

    Returns wall/CPU time per snapshot (median/p95), RSS delta of this
    process, and snapshot sizes. Hashing uses a shared cache across
    iterations, mirroring agent operation (first/warmup run pays the
    cold-hash cost, reported separately).
    """
    import psutil

    proc = psutil.Process()
    cache = ExecutableHashCache() if hash_executables else None
    rss_before = proc.memory_info().rss
    cold_ms = None
    wall, cpu = [], []
    counts = {}
    for i in range(warmup + iterations):
        t0, c0 = time.perf_counter(), time.process_time()
        snap = collect_process_telemetry(
            hash_executables=hash_executables, exe_hash_cache=cache
        )
        wall_ms = (time.perf_counter() - t0) * 1000
        cpu_ms = (time.process_time() - c0) * 1000
        counts = {
            "processes": len(snap["processes"]),
            "connections": len(snap["connections"]),
            "collector_status": snap["collector_status"],
        }
        if i < warmup:
            cold_ms = wall_ms
        else:
            wall.append(wall_ms)
            cpu.append(cpu_ms)
    rss_after = proc.memory_info().rss

    def _stats(values):
        if not values:
            return {"median_ms": None, "p95_ms": None, "max_ms": None}
        ordered = sorted(values)
        p95 = ordered[min(len(ordered) - 1, int(0.95 * len(ordered)))]
        return {
            "median_ms": round(statistics.median(values), 2),
            "p95_ms": round(p95, 2),
            "max_ms": round(max(values), 2),
        }

    return {
        "iterations": iterations,
        "hash_executables": bool(hash_executables),
        "cold_first_ms": round(cold_ms, 2) if cold_ms is not None else None,
        "wall": _stats(wall),
        "cpu": _stats(cpu),
        "rss_delta_bytes": rss_after - rss_before,
        "rss_bytes": rss_after,
        "snapshot": counts,
        "exe_hash_cache": cache.stats() if cache else None,
        "platform": os.name,
    }
