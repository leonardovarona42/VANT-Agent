"""Tamper detection, staged rollout and watchdog policy (#8).

Update manifests are Ed25519-verified in updates.py; this module adds
the servicing half: baseline hashes of executable/config/rules with
server-visible tamper events, deterministic staged-rollout cohorts,
and bounded service-recovery policy per OS.  No live update is applied
here; applying remains gated by signature + rollout + local policy.
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import time
from pathlib import Path


def _hash(path, max_bytes=64 * 1024 * 1024):
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            remaining = max_bytes
            while remaining > 0:
                chunk = fh.read(min(65536, remaining))
                if not chunk:
                    break
                digest.update(chunk)
                remaining -= len(chunk)
        return digest.hexdigest()
    except OSError:
        return ""


class TamperMonitor:
    def __init__(self, paths, state_path=None):
        self.paths = [str(p) for p in (paths or [])][:256]
        self.state_path = Path(state_path) if state_path else None
        self.baseline = self._load()

    def _load(self):
        if not self.state_path:
            return {}
        try:
            value = json.loads(self.state_path.read_text(encoding="utf-8"))
            return value if isinstance(value, dict) else {}
        except (OSError, ValueError):
            return {}

    def _save(self):
        if not self.state_path:
            return
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.baseline, sort_keys=True), encoding="utf-8")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, self.state_path)

    def establish_baseline(self):
        self.baseline = {p: _hash(p) for p in self.paths}
        self._save()
        return dict(self.baseline)

    def check(self):
        """Return tamper events (empty when intact or no baseline yet)."""
        if not self.baseline:
            self.establish_baseline()
            return []
        events = []
        for path in self.paths:
            current = _hash(path)
            expected = self.baseline.get(path, "")
            if current != expected:
                events.append({
                    "source_type": "agent_tamper", "source_name": "vant-tamper",
                    "event_time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    "severity": "critical",
                    "event_category": "agent.tamper_detected",
                    "message": f"tamper detected: {path}",
                    "raw_payload": {"schema_version": 1, "path": path,
                                    "expected_sha256": expected,
                                    "observed_sha256": current,
                                    "missing": current == ""},
                    "tags": ["tamper", "agent"],
                })
        return events


def rollout_bucket(agent_id, version):
    """Deterministic 0..99 cohort bucket for staged rollout."""
    digest = hashlib.sha256(f"{agent_id}\x00{version}".encode()).hexdigest()
    return int(digest[:8], 16) % 100


def rollout_allows(agent_id, version, percent):
    try:
        percent = max(0, min(int(percent), 100))
    except (TypeError, ValueError):
        return False
    if percent >= 100:
        return True
    if percent <= 0 or not agent_id:
        return False
    return rollout_bucket(agent_id, version) < percent


def watchdog_policy(system=None, max_restarts=5, window_seconds=3600):
    system = system or platform.system()
    return {
        "os": system,
        "service_manager": "windows-service" if system == "Windows" else "systemd",
        "restart": "on-failure",
        "max_restarts": max(1, min(int(max_restarts), 100)),
        "window_seconds": max(60, min(int(window_seconds), 86400)),
        "backoff_seconds": [5, 15, 30, 60, 300],
        "last_known_good_kept": True,
    }


class Watchdog:
    """Bounded restart decisions; never an unbounded restart loop."""

    def __init__(self, policy=None):
        self.policy = policy or watchdog_policy()
        self._restarts = []

    def record_failure(self, now=None):
        now = time.time() if now is None else now
        window = self.policy["window_seconds"]
        self._restarts = [t for t in self._restarts if now - t < window]
        if len(self._restarts) >= self.policy["max_restarts"]:
            return {"action": "give_up", "restarts_in_window": len(self._restarts),
                    "reason": "restart budget exhausted; last known-good kept"}
        self._restarts.append(now)
        backoff = self.policy["backoff_seconds"][
            min(len(self._restarts) - 1, len(self.policy["backoff_seconds"]) - 1)]
        return {"action": "restart", "backoff_seconds": backoff,
                "restarts_in_window": len(self._restarts)}
