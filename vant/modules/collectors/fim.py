"""Bounded, incremental file-integrity monitoring for configured paths."""
from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path
from typing import Any

from vant.modules.collectors.base import CollectorBase


class FIMCollector(CollectorBase):
    source_type = "fim"

    def __init__(self, cfg, agent_cfg):
        super().__init__(cfg, agent_cfg)
        configured = self.agent_cfg.get("state_dir")
        self.state_dir = Path(configured).expanduser() if configured else Path.home() / ".vant" / "state"
        self.state_file = self.state_dir / "fim_state.json"
        self.state = self._load_state()
        raw_interval = self.agent_cfg.get("fim_interval_seconds", 10)
        try:
            self.interval = max(0.0, min(float(raw_interval), 86400.0))
        except (TypeError, ValueError):
            self.interval = 10.0
        self.last_run = None

    def _load_state(self) -> dict[str, dict[str, Any]]:
        try:
            value = json.loads(self.state_file.read_text(encoding="utf-8"))
            return value if isinstance(value, dict) else {}
        except (OSError, ValueError, TypeError):
            return {}

    def _save_state(self) -> None:
        try:
            self.state_dir.mkdir(parents=True, exist_ok=True)
            tmp = self.state_file.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.state, sort_keys=True), encoding="utf-8")
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
            os.replace(tmp, self.state_file)
        except OSError:
            return

    @staticmethod
    def _hash_file(path: Path, max_bytes: int) -> str:
        digest = hashlib.sha256()
        try:
            with path.open("rb") as stream:
                remaining = max_bytes
                while remaining > 0:
                    chunk = stream.read(min(65536, remaining))
                    if not chunk:
                        break
                    digest.update(chunk)
                    remaining -= len(chunk)
                # A partial hash is never accepted as a full-file integrity hash.
                if stream.read(1):
                    return ""
            return digest.hexdigest()
        except OSError:
            return ""

    @staticmethod
    def _event(category: str, message: str, payload: dict[str, Any], severity: str, observed: str):
        return {
            "source_type": "fim", "source_name": "fim",
            "event_category": category, "message": message, "severity": severity,
            "event_time": observed, "host_name": "", "host_ip": "",
            "raw_payload": payload, "tags": ["fim", category.rsplit(".", 1)[-1]],
        }

    def _enumerate(self, roots, recursive, extensions, excludes, max_size, max_files):
        found: dict[str, Path] = {}
        active_roots: list[Path] = []
        for raw in roots:
            try:
                root = Path(raw).expanduser()
                if not root.exists():
                    continue
                root = root.resolve(strict=True)
                active_roots.append(root)
                if root.is_file():
                    candidates = [root]
                elif recursive:
                    candidates = []
                    for current, dirs, files in os.walk(root, followlinks=False):
                        dirs[:] = [d for d in dirs if not (Path(current) / d).is_symlink()
                                   and not any(x in str(Path(current) / d) for x in excludes)]
                        for name in files:
                            candidates.append(Path(current) / name)
                            if len(candidates) >= max_files:
                                break
                        if len(candidates) >= max_files:
                            break
                else:
                    candidates = list(root.iterdir())
                for path in candidates:
                    if len(found) >= max_files:
                        return found, active_roots
                    try:
                        if path.is_symlink() or not path.is_file():
                            continue
                        resolved = path.resolve(strict=True)
                        if root.is_dir() and not resolved.is_relative_to(root):
                            continue
                        if any(pattern in str(resolved) for pattern in excludes):
                            continue
                        if extensions and resolved.suffix.casefold() not in extensions:
                            continue
                        if resolved.stat().st_size > max_size:
                            continue
                        found[str(resolved)] = resolved
                    except (OSError, RuntimeError):
                        continue
            except (OSError, RuntimeError, ValueError):
                continue
        return found, active_roots

    def collect(self):
        cfg = self.cfg or {}
        policy = cfg.get("fim", cfg) or {}
        if not policy.get("enabled", False):
            return []
        now_mono = time.monotonic()
        if self.last_run is not None and now_mono - self.last_run < self.interval:
            return []
        self.last_run = now_mono

        roots = policy.get("paths", [])
        if isinstance(roots, str):
            roots = [roots]
        extensions = {str(x).casefold() if str(x).startswith(".") else "." + str(x).casefold()
                      for x in (policy.get("extensions") or [])}
        excludes = [str(x) for x in (policy.get("exclude") or []) if str(x)]
        max_size = max(1, int(float(policy.get("max_file_size_mb", 10)) * 1024 * 1024))
        max_files = max(1, min(int(policy.get("max_files_per_cycle", 2000)), 20000))
        max_events = max(1, min(int(policy.get("max_events_per_cycle", 500)), 5000))
        files, active_roots = self._enumerate(
            roots, bool(policy.get("recursive", True)), extensions, excludes,
            max_size, max_files,
        )
        observed = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        events = []
        seen = set()
        for key, path in files.items():
            if len(events) >= max_events:
                break
            try:
                stat = path.stat()
                previous_entry = self.state.get(key) or {}
                if (previous_entry.get("hash")
                        and previous_entry.get("size") == stat.st_size
                        and previous_entry.get("mtime_ns") == stat.st_mtime_ns):
                    # Incremental (#4): unchanged metadata -> no re-hash.
                    seen.add(key)
                    continue
                digest = self._hash_file(path, max_size)
                if not digest:
                    continue
                seen.add(key)
                previous = self.state.get(key)
                if previous is None:
                    if not policy.get("baseline_quiet", False):
                        events.append(self._event(
                            "fim.file.created", f"File added to integrity baseline: {key}",
                            {"file_path": key, "file_size": stat.st_size, "file_hash": digest,
                             "change_type": "created"}, "info", observed,
                        ))
                elif previous.get("hash") != digest:
                    events.append(self._event(
                        "fim.file.modified", f"File integrity changed: {key}",
                        {"file_path": key, "file_size": stat.st_size, "file_hash": digest,
                         "previous_hash": previous.get("hash"), "change_type": "modified"},
                        "high", observed,
                    ))
                self.state[key] = {"hash": digest, "size": stat.st_size, "mtime_ns": stat.st_mtime_ns, "last_checked": observed}
            except OSError:
                continue

        # Only report deletions beneath roots that were successfully enumerated.
        for key, previous in list(self.state.items()):
            path = Path(key)
            in_scope = any(path == root or (root.is_dir() and root in path.parents)
                           for root in active_roots)
            if in_scope and key not in seen and not path.exists() and len(events) < max_events:
                events.append(self._event(
                    "fim.file.deleted", f"Monitored file deleted: {key}",
                    {"file_path": key, "previous_hash": previous.get("hash"),
                     "change_type": "deleted"}, "high", observed,
                ))
                self.state.pop(key, None)
        self._save_state()
        return events
