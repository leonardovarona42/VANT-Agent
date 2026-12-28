"""Persistent command state: deduplication / anti-replay across restarts.

The store is a single JSON document written atomically (tmp + os.replace).
A command_id is claimed *before* execution and its terminal outcome is
persisted *before* the result is reported, so:

* a redelivered command is never executed twice, even after a restart;
* if reporting the result fails, the stored outcome can be re-reported
  without re-executing;
* a command found in a non-terminal state after a crash is reported as
  interrupted instead of being re-executed (destructive actions must not
  run twice because the agent died halfway).

A corrupt state file fails closed: ``CommandStateError`` is raised and the
poller refuses to execute anything until an operator inspects the file.
Silently resetting dedup state would re-enable replay.
"""
import json
import os
import threading
import time
from pathlib import Path

TERMINAL_STATUSES = {"completed", "failed", "rejected", "expired", "cancelled"}
MAX_RECORDS = 2000
RETENTION_SECONDS = 30 * 24 * 3600


class CommandStateError(RuntimeError):
    pass


class CommandStateStore:
    def __init__(self, path, clock=None):
        self.path = Path(path)
        self._clock = clock or time.time
        self._lock = threading.Lock()
        self._data = self._load()

    # -- persistence ----------------------------------------------------
    def _load(self):
        if not self.path.exists():
            return {"version": 1, "commands": {}, "firewall_blocks": {}, "seen_nonces": {}}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise CommandStateError(
                f"command state file is corrupt, refusing to execute: {self.path}: {exc}"
            ) from exc
        if not isinstance(data, dict) or not isinstance(data.get("commands", {}), dict):
            raise CommandStateError(
                f"command state file has unexpected shape, refusing to execute: {self.path}"
            )
        data.setdefault("version", 1)
        data.setdefault("commands", {})
        data.setdefault("firewall_blocks", {})
        data.setdefault("seen_nonces", {})
        return data

    def _save_locked(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(f".{self.path.name}.tmp")
        tmp.write_text(json.dumps(self._data, indent=2, sort_keys=True), encoding="utf-8")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, self.path)

    def _prune_locked(self, now):
        commands = self._data["commands"]
        stale = [
            cid for cid, rec in commands.items()
            if rec.get("status") in TERMINAL_STATUSES
            and now - float(rec.get("updated_at", now)) > RETENTION_SECONDS
        ]
        for cid in stale:
            del commands[cid]
        if len(commands) > MAX_RECORDS:
            terminal = sorted(
                (rec.get("updated_at", 0), cid)
                for cid, rec in commands.items()
                if rec.get("status") in TERMINAL_STATUSES
            )
            for _, cid in terminal[: len(commands) - MAX_RECORDS]:
                commands.pop(cid, None)

    # -- command records --------------------------------------------------
    def get(self, command_id):
        with self._lock:
            rec = self._data["commands"].get(str(command_id))
            return dict(rec) if rec else None

    def claim(self, command_id, command_type):
        """Atomically record first sight of a command.

        Returns ``(True, record)`` if this caller owns execution, or
        ``(False, existing_record)`` if the command was already seen.
        """
        command_id = str(command_id)
        now = self._clock()
        with self._lock:
            existing = self._data["commands"].get(command_id)
            if existing is not None:
                return False, dict(existing)
            record = {
                "command_id": command_id,
                "command_type": str(command_type),
                "status": "running",
                "result": {},
                "error": None,
                "reported": False,
                "first_seen_at": now,
                "updated_at": now,
            }
            self._data["commands"][command_id] = record
            self._prune_locked(now)
            self._save_locked()
            return True, dict(record)

    def complete(self, command_id, status, result=None, error=None):
        command_id = str(command_id)
        now = self._clock()
        with self._lock:
            record = self._data["commands"].setdefault(
                command_id,
                {"command_id": command_id, "command_type": "", "first_seen_at": now},
            )
            record.update(
                status=status,
                result=result or {},
                error=error,
                reported=False,
                updated_at=now,
            )
            self._save_locked()
            return dict(record)

    def mark_reported(self, command_id):
        command_id = str(command_id)
        with self._lock:
            record = self._data["commands"].get(command_id)
            if record is not None:
                record["reported"] = True
                record["updated_at"] = self._clock()
                self._save_locked()

    def unreported_terminal(self):
        with self._lock:
            return [
                dict(rec)
                for rec in self._data["commands"].values()
                if rec.get("status") in TERMINAL_STATUSES and not rec.get("reported")
            ]

    # -- firewall blocks (TTL / rollback bookkeeping) ---------------------
    def record_block(self, rule_name, block):
        with self._lock:
            self._data["firewall_blocks"][str(rule_name)] = dict(block)
            self._save_locked()

    def remove_block(self, rule_name):
        with self._lock:
            if self._data["firewall_blocks"].pop(str(rule_name), None) is not None:
                self._save_locked()
                return True
            return False

    def get_block(self, rule_name):
        with self._lock:
            block = self._data["firewall_blocks"].get(str(rule_name))
            return dict(block) if block else None

    def list_blocks(self):
        with self._lock:
            return {k: dict(v) for k, v in self._data["firewall_blocks"].items()}

    def expired_blocks(self, now=None):
        now = self._clock() if now is None else now
        return {
            name: block
            for name, block in self.list_blocks().items()
            if float(block.get("expires_at", 0)) <= now
        }


    # -- signed-envelope nonces (anti-replay across restarts) -------------
    def claim_nonce(self, nonce, command_id, expires_at):
        """Atomically record first use of a signed envelope nonce.

        Returns True if this is the first use. Returns False if the
        nonce was already claimed (replay), regardless of command_id.
        Expired nonces are pruned: an envelope past its signed expiry
        is rejected on expiry grounds anyway, so retaining its nonce
        longer adds nothing.
        """
        nonce = str(nonce)
        now = self._clock()
        with self._lock:
            nonces = self._data.setdefault("seen_nonces", {})
            stale = [n for n, rec in nonces.items()
                     if float(rec.get("expires_at", 0)) <= now]
            for n in stale:
                del nonces[n]
            if nonce in nonces:
                if stale:
                    self._save_locked()
                return False
            nonces[nonce] = {
                "command_id": str(command_id),
                "expires_at": float(expires_at),
                "claimed_at": now,
            }
            self._save_locked()
            return True

    def nonce_seen(self, nonce):
        with self._lock:
            return str(nonce) in self._data.get("seen_nonces", {})
