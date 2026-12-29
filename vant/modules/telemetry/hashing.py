"""Executable integrity hashing for EDR telemetry (#11/#3).

Bounded, cached SHA-256 of executable files. The cache key is
``(path, size, mtime_ns)`` so a replaced binary is re-hashed; a file that
changes *during* the read is reported ``changed_during_read`` with no
hash, never a hash of mixed content. Errors are classified, not raised:
collection degrades per-process instead of failing the snapshot.
Identical code path on Windows and Linux (pathlib/os only).
"""
from __future__ import annotations

import hashlib
import os
import stat
import threading
from collections import OrderedDict

DEFAULT_MAX_HASH_BYTES = 256 * 1024 * 1024
_CHUNK = 1024 * 1024


class ExecutableHashCache:
    """Bounded LRU cache: (path, size, mtime_ns) -> sha256 hex."""

    def __init__(self, max_entries=4096):
        self.max_entries = max(1, int(max_entries))
        self._entries = OrderedDict()
        self._lock = threading.Lock()
        self.hits = 0
        self.misses = 0

    def get(self, key):
        with self._lock:
            value = self._entries.get(key)
            if value is not None:
                self._entries.move_to_end(key)
                self.hits += 1
            else:
                self.misses += 1
            return value

    def put(self, key, value):
        with self._lock:
            self._entries[key] = value
            self._entries.move_to_end(key)
            while len(self._entries) > self.max_entries:
                self._entries.popitem(last=False)

    def stats(self):
        with self._lock:
            return {"entries": len(self._entries), "hits": self.hits,
                    "misses": self.misses}


def hash_executable(path, cache=None, max_bytes=DEFAULT_MAX_HASH_BYTES):
    """Return ``{"sha256": str|None, "status": str, "size": int|None}``.

    Statuses: ``ok``, ``missing``, ``access_denied``, ``too_large``,
    ``not_regular_file``, ``changed_during_read``, ``error``,
    ``no_path``. Never raises for filesystem problems.
    """
    if not path:
        return {"sha256": None, "status": "no_path", "size": None}
    try:
        before = os.stat(path)
    except FileNotFoundError:
        return {"sha256": None, "status": "missing", "size": None}
    except PermissionError:
        return {"sha256": None, "status": "access_denied", "size": None}
    except OSError:
        return {"sha256": None, "status": "error", "size": None}
    if not stat.S_ISREG(before.st_mode):
        return {"sha256": None, "status": "not_regular_file",
                "size": before.st_size}
    if before.st_size > max_bytes:
        return {"sha256": None, "status": "too_large", "size": before.st_size}
    key = (os.path.abspath(path), before.st_size, before.st_mtime_ns)
    if cache is not None:
        cached = cache.get(key)
        if cached is not None:
            return {"sha256": cached, "status": "ok", "size": before.st_size,
                    "cached": True}
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as handle:
            while True:
                chunk = handle.read(_CHUNK)
                if not chunk:
                    break
                digest.update(chunk)
        after = os.stat(path)
    except PermissionError:
        return {"sha256": None, "status": "access_denied",
                "size": before.st_size}
    except FileNotFoundError:
        return {"sha256": None, "status": "missing", "size": None}
    except OSError:
        return {"sha256": None, "status": "error", "size": before.st_size}
    if (after.st_size, after.st_mtime_ns) != (before.st_size, before.st_mtime_ns):
        return {"sha256": None, "status": "changed_during_read",
                "size": after.st_size}
    value = digest.hexdigest()
    if cache is not None:
        cache.put(key, value)
    return {"sha256": value, "status": "ok", "size": before.st_size,
            "cached": False}


def signer_status(path):
    """Authenticode presence for PE files, parsed without a shell (#11).

    Returns ``signed_present`` only when the PE certificate table is
    non-empty; that proves a signature blob exists, NOT that the chain
    validates (chain validation needs the Windows trust APIs and is
    reported as such).  Non-PE files (typical Linux ELF) return
    ``not_pe``; nothing is inferred from the filename.
    """
    import struct
    if not path:
        return {"signer_status": "no_path", "signer": None}
    try:
        with open(path, "rb") as fh:
            head = fh.read(4096)
            if len(head) < 64 or head[:2] != b"MZ":
                return {"signer_status": "not_pe", "signer": None}
            pe_offset = struct.unpack_from("<I", head, 0x3C)[0]
            fh.seek(pe_offset)
            pe = fh.read(264)
            if len(pe) < 264 or pe[:4] != b"PE\x00\x00":
                return {"signer_status": "not_pe", "signer": None}
            magic = struct.unpack_from("<H", pe, 24)[0]
            # Data directories start at optional-header offset 96 (PE32)
            # or 112 (PE32+); certificate table is directory index 4.
            dir_base = 24 + (112 if magic == 0x20B else 96)
            cert_offset, cert_size = struct.unpack_from(
                "<II", pe, dir_base + 4 * 8)
            if cert_offset and cert_size:
                return {"signer_status": "signed_present", "signer": None,
                        "certificate_table_bytes": cert_size,
                        "chain_validated": False}
            return {"signer_status": "unsigned", "signer": None,
                    "chain_validated": False}
    except (OSError, struct.error):
        return {"signer_status": "unavailable", "signer": None}
