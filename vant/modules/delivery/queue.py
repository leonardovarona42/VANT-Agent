"""Bounded persistent offline delivery queue (#7).

Write-ahead, at-least-once delivery with exactly-once *effect* when the
server honours the ``Idempotency-Key`` header (the queue's ``dedup_id``):

- SQLite in WAL mode with ``synchronous=FULL``: an ``enqueue`` that returned
  survives process crash / power loss (subject to the OS honouring fsync).
- Strict global FIFO by monotonic ``seq``. A head item that is leased or in
  retry backoff blocks later items (head-of-line backpressure) so ordering
  is never violated; poison items leave the FIFO only via the dead-letter
  state, which is visible in :meth:`OfflineQueue.metrics`, never silent.
- ``dedup_id`` is unique while queued and remembered in a tombstone table
  after ACK (default 7 days), so a producer that crashes after enqueue (or
  after delivery but before recording it) can safely re-enqueue the same
  deterministic id without duplicating delivery.
- Delivery uses leases: ``claim`` atomically marks a contiguous head batch
  ``inflight`` for one owner until ``lease_expires``. A crashed worker's
  items become claimable again after lease expiry (recovery of pending);
  ``ack``/``nack`` from a stale owner are rejected.
- Bounded: ``max_bytes`` / ``max_items`` / ``max_item_bytes``. Overflow
  raises :class:`QueueFull` to the producer (visible backpressure); the
  queue never silently drops or evicts queued telemetry.
- Retries: ``nack`` applies exponential backoff with jitter
  (``next_attempt_at``). Permanent failures (or exceeding ``max_retries``
  when configured > 0) move the item to ``dead`` for operator inspection
  and explicit :meth:`OfflineQueue.requeue_dead`.

Thread-safe (single connection + lock); multiple processes may share the
file thanks to WAL + ``busy_timeout`` and atomic claim transactions, but
the agent runs one delivery worker.
"""
from __future__ import annotations

import hashlib
import inspect
import json
import os
import random
import sqlite3
import threading
import time
import uuid

__all__ = [
    "OfflineQueue",
    "QueueFull",
    "ItemTooLarge",
    "LeaseLost",
    "PermanentDeliveryError",
    "TransientDeliveryError",
    "deterministic_dedup_id",
]


class QueueFull(Exception):
    """Quota exceeded; producer must apply backpressure (nothing dropped)."""


class ItemTooLarge(QueueFull):
    """Single payload exceeds ``max_item_bytes``; it will never fit."""


class LeaseLost(Exception):
    """ack/nack attempted by an owner that no longer holds the lease."""


class TransientDeliveryError(Exception):
    """Retryable delivery failure; optional server ``retry_after`` seconds."""

    def __init__(self, message="", retry_after=None):
        super().__init__(message)
        self.retry_after = retry_after


class PermanentDeliveryError(Exception):
    """Non-retryable delivery failure (e.g. HTTP 4xx): dead-letter at once."""


def deterministic_dedup_id(kind, payload):
    """Stable id for idempotent producers (command results, DLP batches)."""
    body = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(f"{kind}\x00{body}".encode("utf-8")).hexdigest()


_SCHEMA = """
CREATE TABLE IF NOT EXISTS q(
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    dedup TEXT UNIQUE NOT NULL,
    kind TEXT NOT NULL,
    payload TEXT NOT NULL,
    bytes INTEGER NOT NULL,
    created REAL NOT NULL,
    retries INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'pending',
    lease_owner TEXT,
    lease_expires REAL,
    next_attempt_at REAL NOT NULL DEFAULT 0,
    last_error TEXT
);
CREATE TABLE IF NOT EXISTS dedup_tombstones(
    dedup TEXT PRIMARY KEY,
    acked_at REAL NOT NULL
);
"""

_ADDED_COLUMNS = {
    "status": "TEXT NOT NULL DEFAULT 'pending'",
    "lease_owner": "TEXT",
    "lease_expires": "REAL",
    "next_attempt_at": "REAL NOT NULL DEFAULT 0",
    "last_error": "TEXT",
}


class OfflineQueue:
    def __init__(
        self,
        path,
        max_bytes=50 * 1024 * 1024,
        max_items=10000,
        max_item_bytes=5 * 1024 * 1024,
        max_retries=0,
        base_backoff_seconds=5.0,
        max_backoff_seconds=900.0,
        tombstone_ttl_seconds=7 * 24 * 3600,
        clock=None,
        rng=None,
    ):
        self.path = str(path)
        self.max_bytes = int(max_bytes)
        self.max_items = int(max_items)
        self.max_item_bytes = int(max_item_bytes)
        self.max_retries = int(max_retries)
        self.base_backoff_seconds = float(base_backoff_seconds)
        self.max_backoff_seconds = float(max_backoff_seconds)
        self.tombstone_ttl_seconds = float(tombstone_ttl_seconds)
        self._clock = clock or time.time
        self._rng = rng or random.Random()
        self._lock = threading.RLock()
        parent = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(parent, exist_ok=True)
        self.db = sqlite3.connect(
            self.path, check_same_thread=False, isolation_level=None,
            timeout=30.0,
        )
        with self._lock:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("PRAGMA busy_timeout=30000")
            self._migrate()
            self._prune_tombstones()
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass  # Windows: ACL hardening is installer responsibility

    def _migrate(self):
        existing = {
            row[1] for row in self.db.execute("PRAGMA table_info(q)").fetchall()
        }
        self.db.executescript(_SCHEMA)
        for column, ddl in _ADDED_COLUMNS.items():
            if existing and column not in existing:
                self.db.execute(f"ALTER TABLE q ADD COLUMN {column} {ddl}")
        self.db.execute(
            "CREATE INDEX IF NOT EXISTS q_status_seq ON q(status, seq)"
        )

    def _prune_tombstones(self):
        cutoff = self._clock() - self.tombstone_ttl_seconds
        self.db.execute("DELETE FROM dedup_tombstones WHERE acked_at < ?", (cutoff,))

    def close(self):
        with self._lock:
            self.db.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def enqueue(self, kind, payload, dedup_id=None):
        """Persist one item; returns its dedup_id (idempotent by id)."""
        return self.enqueue_many([(kind, payload, dedup_id)])[0]

    def enqueue_many(self, items):
        """Atomically enqueue ``[(kind, payload, dedup_id|None), ...]``."""
        prepared = []
        for kind, payload, dedup_id in items:
            if not kind or not isinstance(kind, str) or len(kind) > 128:
                raise ValueError(f"invalid queue kind: {kind!r}")
            body = json.dumps(payload, separators=(",", ":"), sort_keys=True)
            n = len(body.encode("utf-8"))
            if n > self.max_item_bytes:
                raise ItemTooLarge(
                    f"payload for {kind} is {n}B > max_item_bytes={self.max_item_bytes}"
                )
            prepared.append((kind, body, n, dedup_id or uuid.uuid4().hex))
        now = self._clock()
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                fresh = []
                for kind, body, n, dedup in prepared:
                    seen = self.db.execute(
                        "SELECT 1 FROM q WHERE dedup=? "
                        "UNION SELECT 1 FROM dedup_tombstones WHERE dedup=?",
                        (dedup, dedup),
                    ).fetchone()
                    if not seen:
                        fresh.append((kind, body, n, dedup))
                if fresh:
                    used_bytes, used_items = self.db.execute(
                        "SELECT COALESCE(SUM(bytes),0), COUNT(*) FROM q "
                        "WHERE status != 'dead'"
                    ).fetchone()
                    add_bytes = sum(n for _, _, n, _ in fresh)
                    if (
                        used_bytes + add_bytes > self.max_bytes
                        or used_items + len(fresh) > self.max_items
                    ):
                        raise QueueFull(
                            "offline queue quota exceeded "
                            f"({used_bytes}B/{used_items} items, "
                            f"adding {add_bytes}B/{len(fresh)})"
                        )
                    self.db.executemany(
                        "INSERT INTO q(dedup,kind,payload,bytes,created,"
                        "next_attempt_at) VALUES(?,?,?,?,?,?)",
                        [(d, k, b, n, now, now) for k, b, n, d in fresh],
                    )
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise
        return [dedup for _, _, _, dedup in prepared]

    @staticmethod
    def _row_to_item(row):
        seq, dedup, kind, payload, created, retries, status, next_attempt = row
        return {
            "seq": seq,
            "dedup_id": dedup,
            "kind": kind,
            "payload": json.loads(payload),
            "created": created,
            "retries": retries,
            "status": status,
            "next_attempt_at": next_attempt,
        }

    _COLS = "seq,dedup,kind,payload,created,retries,status,next_attempt_at"

    def peek(self, limit=100, include_dead=False):
        sql = f"SELECT {self._COLS} FROM q"
        if not include_dead:
            sql += " WHERE status != 'dead'"
        sql += " ORDER BY seq LIMIT ?"
        with self._lock:
            rows = self.db.execute(sql, (int(limit),)).fetchall()
        return [self._row_to_item(r) for r in rows]

    def dead_letters(self, limit=100):
        with self._lock:
            rows = self.db.execute(
                f"SELECT {self._COLS} FROM q WHERE status='dead' "
                "ORDER BY seq LIMIT ?",
                (int(limit),),
            ).fetchall()
        return [self._row_to_item(r) for r in rows]

    def metrics(self):
        now = self._clock()
        with self._lock:
            rows = self.db.execute(
                "SELECT status, COUNT(*), COALESCE(SUM(bytes),0), "
                "MIN(created), COALESCE(SUM(retries),0) FROM q GROUP BY status"
            ).fetchall()
            next_due = self.db.execute(
                "SELECT MIN(next_attempt_at) FROM q WHERE status='pending'"
            ).fetchone()[0]
        by_status = {r[0]: r for r in rows}
        live = [r for s, r in by_status.items() if s != "dead"]
        oldest = min((r[3] for r in live if r[3] is not None), default=None)
        return {
            "queued_items": sum(r[1] for r in live),
            "queued_bytes": sum(r[2] for r in live),
            "pending_items": by_status.get("pending", (0, 0))[1],
            "inflight_items": by_status.get("inflight", (0, 0))[1],
            "dead_items": by_status.get("dead", (0, 0))[1],
            "dead_bytes": by_status.get("dead", (0, 0, 0))[2],
            "total_retries": sum(r[4] for r in rows),
            "oldest_age_s": (now - oldest) if oldest is not None else 0,
            "next_attempt_in_s": (
                max(0.0, next_due - now) if next_due is not None else None
            ),
            "max_bytes": self.max_bytes,
            "max_items": self.max_items,
        }

    def claim(self, limit=50, lease_seconds=120.0, owner=None):
        """Lease a contiguous, due head batch in FIFO order.

        Stops at the first item leased (unexpired) or in backoff, so order
        is never violated. Expired leases are recovered transparently.
        Returns ``(owner, items)``.
        """
        owner = owner or uuid.uuid4().hex
        now = self._clock()
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                rows = self.db.execute(
                    f"SELECT {self._COLS},lease_expires FROM q "
                    "WHERE status != 'dead' ORDER BY seq LIMIT ?",
                    (int(limit),),
                ).fetchall()
                claimed = []
                for row in rows:
                    status, next_attempt, lease_expires = row[6], row[7], row[8]
                    claimable = (
                        status == "pending" and next_attempt <= now
                    ) or (
                        status == "inflight"
                        and lease_expires is not None
                        and lease_expires <= now
                    )
                    if not claimable:
                        break
                    claimed.append(row)
                for row in claimed:
                    self.db.execute(
                        "UPDATE q SET status='inflight', lease_owner=?, "
                        "lease_expires=? WHERE dedup=?",
                        (owner, now + float(lease_seconds), row[1]),
                    )
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise
        items = []
        for row in claimed:
            item = self._row_to_item(row[:8])
            item["status"] = "inflight"
            items.append(item)
        return owner, items

    def recover_expired_leases(self):
        now = self._clock()
        with self._lock:
            cur = self.db.execute(
                "UPDATE q SET status='pending', lease_owner=NULL, "
                "lease_expires=NULL, next_attempt_at=MIN(next_attempt_at, ?) "
                "WHERE status='inflight' AND lease_expires <= ?",
                (now, now),
            )
            return cur.rowcount

    def release(self, dedup_ids, owner):
        """Give back claimed-but-unsent items without counting a retry."""
        if not dedup_ids:
            return 0
        now = self._clock()
        with self._lock:
            cur = self.db.executemany(
                "UPDATE q SET status='pending', lease_owner=NULL, "
                "lease_expires=NULL, next_attempt_at=MIN(next_attempt_at, ?) "
                "WHERE dedup=? AND status='inflight' AND lease_owner=?",
                [(now, d, owner) for d in dedup_ids],
            )
            return cur.rowcount

    def ack(self, dedup_id, owner=None):
        """Delete a delivered item and tombstone its dedup id."""
        now = self._clock()
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                if owner is not None:
                    row = self.db.execute(
                        "SELECT status, lease_owner FROM q WHERE dedup=?",
                        (dedup_id,),
                    ).fetchone()
                    if row is not None and not (
                        row[0] == "inflight" and row[1] == owner
                    ):
                        raise LeaseLost(f"lease lost for {dedup_id}")
                self.db.execute("DELETE FROM q WHERE dedup=?", (dedup_id,))
                self.db.execute(
                    "INSERT OR REPLACE INTO dedup_tombstones(dedup, acked_at) "
                    "VALUES(?, ?)",
                    (dedup_id, now),
                )
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    def nack(self, dedup_id, owner=None, error=None, permanent=False,
             retry_after=None):
        """Record a failed attempt: backoff or dead-letter. Returns status."""
        now = self._clock()
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                row = self.db.execute(
                    "SELECT retries, status, lease_owner FROM q WHERE dedup=?",
                    (dedup_id,),
                ).fetchone()
                if row is None:
                    self.db.execute("COMMIT")
                    return "gone"
                retries, status, lease_owner = row
                if owner is not None and not (
                    status == "inflight" and lease_owner == owner
                ):
                    raise LeaseLost(f"lease lost for {dedup_id}")
                retries += 1
                dead = permanent or (
                    self.max_retries > 0 and retries > self.max_retries
                )
                if dead:
                    self.db.execute(
                        "UPDATE q SET status='dead', retries=?, "
                        "lease_owner=NULL, lease_expires=NULL, last_error=? "
                        "WHERE dedup=?",
                        (retries, str(error)[:512] if error else None, dedup_id),
                    )
                    new_status = "dead"
                else:
                    if retry_after is not None:
                        delay = min(float(retry_after), self.max_backoff_seconds)
                    else:
                        delay = min(
                            self.max_backoff_seconds,
                            self.base_backoff_seconds * (2 ** (retries - 1)),
                        )
                        delay += self._rng.uniform(0, delay * 0.1)
                    self.db.execute(
                        "UPDATE q SET status='pending', retries=?, "
                        "lease_owner=NULL, lease_expires=NULL, "
                        "next_attempt_at=?, last_error=? WHERE dedup=?",
                        (retries, now + delay,
                         str(error)[:512] if error else None, dedup_id),
                    )
                    new_status = "pending"
                self.db.execute("COMMIT")
                return new_status
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    def requeue_dead(self, dedup_id=None):
        """Operator action: return dead letters to pending (retries reset)."""
        now = self._clock()
        with self._lock:
            if dedup_id is None:
                cur = self.db.execute(
                    "UPDATE q SET status='pending', retries=0, "
                    "next_attempt_at=? WHERE status='dead'",
                    (now,),
                )
            else:
                cur = self.db.execute(
                    "UPDATE q SET status='pending', retries=0, "
                    "next_attempt_at=? WHERE status='dead' AND dedup=?",
                    (now, dedup_id),
                )
            return cur.rowcount

    def replay(self, sender, limit=100, lease_seconds=120.0, owner=None):
        """Claim and deliver in order; stop at first transient failure.

        ``sender(kind, payload, dedup_id)`` (2-arg form also accepted).
        :class:`PermanentDeliveryError` dead-letters and delivery
        continues; any other exception nacks with backoff, releases the
        rest of the batch untouched, and stops. Returns stats dict.
        """
        owner, items = self.claim(limit=limit, lease_seconds=lease_seconds,
                                  owner=owner)
        stats = {"sent": 0, "dead": 0, "failed": 0, "claimed": len(items)}
        try:
            arity = len(inspect.signature(sender).parameters)
        except (TypeError, ValueError):
            arity = 3
        for index, item in enumerate(items):
            try:
                if arity >= 3:
                    result = sender(item["kind"], item["payload"],
                                    item["dedup_id"])
                else:
                    result = sender(item["kind"], item["payload"])
                if result is False:
                    raise TransientDeliveryError("sender returned False")
            except PermanentDeliveryError as exc:
                self.nack(item["dedup_id"], owner=owner, error=exc,
                          permanent=True)
                stats["dead"] += 1
                continue
            except Exception as exc:
                retry_after = getattr(exc, "retry_after", None)
                status = self.nack(item["dedup_id"], owner=owner, error=exc,
                                   retry_after=retry_after)
                stats["dead" if status == "dead" else "failed"] += 1
                self.release([i["dedup_id"] for i in items[index + 1:]], owner)
                break
            self.ack(item["dedup_id"], owner=owner)
            stats["sent"] += 1
        return stats
