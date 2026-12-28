"""OfflineQueue v2 (#7): persistence, dedup/tombstones, FIFO, leases,
backoff, dead-letter, quotas/backpressure, migration, concurrency."""
import random
import sqlite3
import threading

import pytest

from vant.modules.delivery.queue import (
    ItemTooLarge,
    LeaseLost,
    OfflineQueue,
    PermanentDeliveryError,
    QueueFull,
    TransientDeliveryError,
)


class Clock:
    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        return self.t


def make(tmp_path, clock=None, **kw):
    kw.setdefault("base_backoff_seconds", 10.0)
    kw.setdefault("rng", random.Random(0))
    return OfflineQueue(str(tmp_path / "q.db"), clock=clock or Clock(), **kw)


def test_persistence_across_reopen_and_order(tmp_path):
    q = make(tmp_path)
    for i in range(5):
        q.enqueue("logs", {"n": i}, dedup_id=f"d{i}")
    q.close()
    q2 = make(tmp_path)  # simulated restart
    assert [i["payload"]["n"] for i in q2.peek()] == [0, 1, 2, 3, 4]
    sent = []
    stats = q2.replay(lambda k, p, d: sent.append((p["n"], d)))
    assert stats["sent"] == 5
    assert sent == [(i, f"d{i}") for i in range(5)]
    assert q2.metrics()["queued_items"] == 0


def test_dedup_while_queued_and_tombstone_after_ack(tmp_path):
    q = make(tmp_path)
    q.enqueue("command_result", {"x": 1}, dedup_id="cmd-1")
    q.enqueue("command_result", {"x": 1}, dedup_id="cmd-1")
    assert q.metrics()["queued_items"] == 1
    q.replay(lambda k, p, d: None)
    # Producer crashes after delivery, re-enqueues same deterministic id:
    # tombstone absorbs it, no duplicate delivery.
    q.enqueue("command_result", {"x": 1}, dedup_id="cmd-1")
    assert q.metrics()["queued_items"] == 0


def test_tombstone_expiry_allows_reuse(tmp_path):
    clock = Clock()
    q = make(tmp_path, clock=clock, tombstone_ttl_seconds=100)
    q.enqueue("logs", {"n": 1}, dedup_id="a")
    q.replay(lambda k, p, d: None)
    clock.t += 200
    q.close()
    q2 = make(tmp_path, clock=clock, tombstone_ttl_seconds=100)
    q2.enqueue("logs", {"n": 1}, dedup_id="a")
    assert q2.metrics()["queued_items"] == 1


def test_quota_backpressure_and_dedup_when_full(tmp_path):
    q = make(tmp_path, max_items=2)
    q.enqueue("logs", {"n": 1}, dedup_id="a")
    q.enqueue("logs", {"n": 2}, dedup_id="b")
    with pytest.raises(QueueFull):
        q.enqueue("logs", {"n": 3}, dedup_id="c")
    # Idempotent re-enqueue of existing id still succeeds when full.
    assert q.enqueue("logs", {"n": 1}, dedup_id="a") == "a"
    assert q.metrics()["queued_items"] == 2  # nothing dropped/evicted


def test_item_too_large_and_enqueue_many_atomic(tmp_path):
    q = make(tmp_path, max_item_bytes=20, max_items=10)
    with pytest.raises(ItemTooLarge):
        q.enqueue("logs", {"x": "y" * 50})
    q2 = make(tmp_path, max_items=1)
    with pytest.raises(QueueFull):
        q2.enqueue_many([("logs", {"n": 1}, "a"), ("logs", {"n": 2}, "b")])
    assert q2.metrics()["queued_items"] == 0  # all-or-nothing


def test_lease_blocks_second_worker_and_expired_lease_recovers(tmp_path):
    clock = Clock()
    q = make(tmp_path, clock=clock)
    q.enqueue("logs", {"n": 1}, dedup_id="a")
    q.enqueue("logs", {"n": 2}, dedup_id="b")
    owner1, items = q.claim(lease_seconds=60, owner="w1")
    assert [i["dedup_id"] for i in items] == ["a", "b"]
    # Second worker gets nothing while lease is valid (no double delivery).
    _, items2 = q.claim(lease_seconds=60, owner="w2")
    assert items2 == []
    # Worker 1 crashes; after lease expiry items are recovered.
    clock.t += 61
    assert q.recover_expired_leases() == 2
    owner2, items3 = q.claim(lease_seconds=60, owner="w2")
    assert [i["dedup_id"] for i in items3] == ["a", "b"]
    # Stale owner can no longer ack.
    with pytest.raises(LeaseLost):
        q.ack("a", owner="w1")
    q.ack("a", owner="w2")
    q.ack("b", owner="w2")
    assert q.metrics()["queued_items"] == 0


def test_backoff_head_of_line_preserves_order(tmp_path):
    clock = Clock()
    q = make(tmp_path, clock=clock)
    q.enqueue("logs", {"n": 1}, dedup_id="a")
    q.enqueue("logs", {"n": 2}, dedup_id="b")

    def fail(k, p, d):
        raise TransientDeliveryError("down")

    stats = q.replay(fail)
    assert stats["failed"] == 1
    item = q.peek()[0]
    assert item["retries"] == 1
    assert item["next_attempt_at"] > clock.t  # exponential backoff scheduled
    # b must not overtake a while a is in backoff.
    sent = []
    assert q.replay(lambda k, p, d: sent.append(p["n"]))["claimed"] == 0
    assert sent == []
    clock.t = item["next_attempt_at"] + 1
    assert q.replay(lambda k, p, d: sent.append(p["n"]))["sent"] == 2
    assert sent == [1, 2]


def test_retry_after_honoured_and_capped(tmp_path):
    clock = Clock()
    q = make(tmp_path, clock=clock, max_backoff_seconds=100)
    q.enqueue("logs", {"n": 1}, dedup_id="a")

    def fail(k, p, d):
        raise TransientDeliveryError("slow down", retry_after=9999)

    q.replay(fail)
    assert q.peek()[0]["next_attempt_at"] == clock.t + 100


def test_permanent_failure_dead_letters_and_continues(tmp_path):
    q = make(tmp_path)
    q.enqueue("logs", {"n": 1}, dedup_id="bad")
    q.enqueue("logs", {"n": 2}, dedup_id="good")
    sent = []

    def sender(k, p, d):
        if d == "bad":
            raise PermanentDeliveryError("HTTP 400")
        sent.append(p["n"])

    stats = q.replay(sender)
    assert stats == {"sent": 1, "dead": 1, "failed": 0, "claimed": 2}
    assert sent == [2]
    metrics = q.metrics()
    assert metrics["dead_items"] == 1 and metrics["queued_items"] == 0
    assert [i["dedup_id"] for i in q.dead_letters()] == ["bad"]
    # Operator requeue makes it deliverable again.
    assert q.requeue_dead("bad") == 1
    assert q.replay(lambda k, p, d: sent.append(p["n"]))["sent"] == 1
    assert sent == [2, 1]


def test_max_retries_dead_letters(tmp_path):
    clock = Clock()
    q = make(tmp_path, clock=clock, max_retries=2)
    q.enqueue("logs", {"n": 1}, dedup_id="a")

    def fail(k, p, d):
        raise ConnectionError("down")

    for _ in range(3):
        q.replay(fail)
        clock.t += 10000
    assert q.metrics()["dead_items"] == 1


def test_replay_releases_unsent_batch_without_retry_penalty(tmp_path):
    q = make(tmp_path)
    for i in range(3):
        q.enqueue("logs", {"n": i}, dedup_id=str(i))

    def fail(k, p, d):
        raise ConnectionError("down")

    q.replay(fail)
    items = q.peek()
    assert items[0]["retries"] == 1
    assert items[1]["retries"] == 0 and items[2]["retries"] == 0
    assert all(i["status"] == "pending" for i in items)


def test_migration_from_v1_schema(tmp_path):
    path = str(tmp_path / "q.db")
    db = sqlite3.connect(path)
    db.execute(
        "CREATE TABLE q(seq INTEGER PRIMARY KEY AUTOINCREMENT, "
        "dedup TEXT UNIQUE, kind TEXT, payload TEXT, bytes INTEGER, "
        "created REAL, retries INTEGER DEFAULT 0)"
    )
    db.execute(
        "INSERT INTO q(dedup,kind,payload,bytes,created) VALUES(?,?,?,?,?)",
        ("old", "logs", '{"n": 7}', 8, 1000.0),
    )
    db.commit()
    db.close()
    q = OfflineQueue(path, clock=Clock(2000.0))
    sent = []
    assert q.replay(lambda k, p, d: sent.append(p["n"]))["sent"] == 1
    assert sent == [7]


def test_concurrent_producers_no_loss(tmp_path):
    q = make(tmp_path, max_items=10000)

    def produce(start):
        for i in range(start, start + 100):
            q.enqueue("logs", {"n": i}, dedup_id=f"d{i}")

    threads = [threading.Thread(target=produce, args=(n * 100,))
               for n in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert q.metrics()["queued_items"] == 400
    seen = []
    while q.metrics()["queued_items"]:
        q.replay(lambda k, p, d: seen.append(d), limit=100)
    assert len(seen) == 400 and len(set(seen)) == 400
