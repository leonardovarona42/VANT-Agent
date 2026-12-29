"""Governed EDR response actions (#6): query, evidence, quarantine.

Destructive action (file quarantine) is dry-run by default and, even
when live is locally opted in, only moves files under administrator
allowlisted roots into a quarantine directory with a hash manifest so
release (rollback) restores the exact file.  No shell, no arbitrary
paths, no process kill: containment stays with the firewall adapter.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import time
from pathlib import Path


class EDRActionError(ValueError):
    pass


def _sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def query_process(pid, process_fn=None):
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        raise EDRActionError("pid must be a positive integer")
    if process_fn is not None:
        info = process_fn(pid)
        return {"status": "ok", "process": info}
    import psutil
    try:
        proc = psutil.Process(pid)
        with proc.oneshot():
            info = {"pid": pid, "ppid": proc.ppid(), "name": proc.name(),
                    "exe": proc.exe(), "create_time": proc.create_time(),
                    "status": proc.status()}
            try:
                info["connections"] = [
                    {"remote_ip": c.raddr.ip if c.raddr else "",
                     "remote_port": c.raddr.port if c.raddr else 0,
                     "state": c.status}
                    for c in proc.net_connections(kind="inet")][:64]
            except Exception:
                info["connections"] = []
                info["connections_status"] = "unavailable"
        return {"status": "ok", "process": info}
    except Exception as exc:
        return {"status": "not_found", "pid": pid,
                "error_type": type(exc).__name__}


def collect_evidence(paths, allow_roots, max_files=32, max_bytes=16 * 1024 * 1024):
    """Hash-only evidence manifest for allowlisted files (no content)."""
    roots = [Path(r).resolve() for r in (allow_roots or [])]
    if not roots:
        raise EDRActionError("evidence collection requires allowlisted roots")
    items, total = [], 0
    for raw in list(paths or [])[:max_files]:
        path = Path(str(raw)).resolve()
        if not any(path == r or r in path.parents for r in roots):
            items.append({"path": str(path), "status": "rejected_outside_allowlist"})
            continue
        try:
            size = path.stat().st_size
            if total + size > max_bytes:
                items.append({"path": str(path), "status": "skipped_budget"})
                continue
            total += size
            items.append({"path": str(path), "status": "hashed", "size": size,
                          "sha256": _sha256(path)})
        except OSError as exc:
            items.append({"path": str(path), "status": "unavailable",
                          "error_type": type(exc).__name__})
    return {"status": "ok", "evidence": items, "bytes_hashed": total}


class Quarantine:
    def __init__(self, quarantine_dir, allow_roots):
        self.dir = Path(quarantine_dir)
        self.roots = [Path(r).resolve() for r in (allow_roots or [])]
        self.manifest_path = self.dir / "manifest.json"

    def _manifest(self):
        try:
            value = json.loads(self.manifest_path.read_text(encoding="utf-8"))
            return value if isinstance(value, dict) else {}
        except (OSError, ValueError):
            return {}

    def _save(self, manifest):
        self.dir.mkdir(parents=True, exist_ok=True)
        tmp = self.manifest_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(manifest, sort_keys=True), encoding="utf-8")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, self.manifest_path)

    def quarantine(self, raw_path, *, dry_run=True, allow_real=False):
        path = Path(str(raw_path or "")).resolve()
        if not self.roots or not any(path == r or r in path.parents for r in self.roots):
            raise EDRActionError("path outside quarantine allowlist roots")
        if path.is_symlink() or not path.is_file():
            raise EDRActionError("only regular files can be quarantined")
        digest = _sha256(path)
        quarantine_id = digest[:24]
        plan = {"status": "simulated" if (dry_run or not allow_real) else "quarantined",
                "dry_run": bool(dry_run or not allow_real),
                "quarantine_id": quarantine_id, "path": str(path),
                "sha256": digest, "size": path.stat().st_size}
        if plan["dry_run"]:
            return plan
        self.dir.mkdir(parents=True, exist_ok=True)
        dest = self.dir / quarantine_id
        shutil.move(str(path), str(dest))
        manifest = self._manifest()
        manifest[quarantine_id] = {**plan, "quarantined_at": time.time(),
                                   "stored_as": str(dest)}
        self._save(manifest)
        return plan

    def release(self, quarantine_id, *, dry_run=True, allow_real=False):
        manifest = self._manifest()
        entry = manifest.get(str(quarantine_id or ""))
        if not entry:
            raise EDRActionError("unknown quarantine_id")
        plan = {"status": "simulated" if (dry_run or not allow_real) else "released",
                "dry_run": bool(dry_run or not allow_real),
                "quarantine_id": quarantine_id, "path": entry["path"],
                "sha256": entry["sha256"]}
        if plan["dry_run"]:
            return plan
        dest = Path(entry["path"])
        if dest.exists():
            raise EDRActionError("restore target already exists; refusing overwrite")
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(entry["stored_as"], str(dest))
        if _sha256(dest) != entry["sha256"]:
            raise EDRActionError("restored file hash mismatch")
        manifest.pop(str(quarantine_id), None)
        self._save(manifest)
        return plan
