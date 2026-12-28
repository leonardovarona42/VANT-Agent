"""Delivery worker: drains the OfflineQueue through a sender (#7).

The worker is the only component that talks to the network for queued
telemetry. Producers enqueue (durable, non-blocking) and return; the
worker claims leased FIFO batches, delivers, ACKs on server acceptance
and NACKs with backoff on failure. On shutdown it simply stops claiming:
inflight items are recovered after lease expiry on next start, so a
restart loses nothing and (with server Idempotency-Key handling)
duplicates nothing.
"""
from __future__ import annotations

import logging
import threading
import time
import uuid

logger = logging.getLogger("vant-agent.delivery")


class DeliveryWorker:
    def __init__(
        self,
        queue,
        sender,
        *,
        batch_size=50,
        lease_seconds=120.0,
        poll_interval_seconds=2.0,
        idle_interval_seconds=10.0,
        logger_=None,
    ):
        self.queue = queue
        self.sender = sender  # sender(kind, payload, dedup_id)
        self.batch_size = max(1, int(batch_size))
        self.lease_seconds = float(lease_seconds)
        self.poll_interval = float(poll_interval_seconds)
        self.idle_interval = float(idle_interval_seconds)
        self.logger = logger_ or logger
        self.owner = f"worker-{uuid.uuid4().hex[:12]}"
        self.stats = {"sent": 0, "dead": 0, "failed": 0, "cycles": 0}
        self._thread = None

    def flush_once(self, limit=None):
        """One claim/deliver cycle. Returns the queue replay stats."""
        recovered = self.queue.recover_expired_leases()
        if recovered:
            self.logger.info("delivery.recovered_leases count=%d", recovered)
        stats = self.queue.replay(
            self.sender,
            limit=limit or self.batch_size,
            lease_seconds=self.lease_seconds,
            owner=self.owner,
        )
        self.stats["cycles"] += 1
        for key in ("sent", "dead", "failed"):
            self.stats[key] += stats[key]
        if stats["dead"]:
            self.logger.error(
                "delivery.dead_lettered count=%d metrics=%s",
                stats["dead"], self.queue.metrics(),
            )
        elif stats["failed"]:
            self.logger.warning(
                "delivery.transient_failure metrics=%s", self.queue.metrics()
            )
        return stats

    def drain(self, max_cycles=1000):
        """Flush until empty, blocked by backoff, or max_cycles. For tests
        and graceful shutdown; returns aggregate stats."""
        total = {"sent": 0, "dead": 0, "failed": 0, "claimed": 0}
        for _ in range(max_cycles):
            stats = self.flush_once()
            for key in total:
                total[key] += stats[key]
            if stats["claimed"] == 0 or stats["failed"]:
                break
        return total

    def run(self, stop_event):
        self.logger.info(
            "delivery.worker started owner=%s metrics=%s",
            self.owner, self.queue.metrics(),
        )
        while not stop_event.is_set():
            try:
                stats = self.flush_once()
            except Exception:
                self.logger.exception("delivery.worker cycle failed")
                stats = {"claimed": 0, "failed": 1}
            if stats["claimed"] and not stats["failed"]:
                delay = self.poll_interval
            elif stats["failed"]:
                # Head item is in queue-managed backoff; poll at idle rate
                # so recovery is prompt without busy-looping the server.
                delay = self.idle_interval
            else:
                delay = self.idle_interval
            stop_event.wait(delay)
        self.logger.info("delivery.worker stopped stats=%s", self.stats)

    def start(self, stop_event):
        self._thread = threading.Thread(
            target=self.run, args=(stop_event,), daemon=True,
            name="delivery-worker",
        )
        self._thread.start()
        return self._thread
