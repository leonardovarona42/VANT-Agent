"""E2E reliable delivery (#7): real local HTTP server, disconnect/reconnect,
restart recovery, server-side idempotency, all emitters queue-first."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from vant.api import VantClient
from vant.modules.delivery.queue import OfflineQueue
from vant.modules.delivery.worker import DeliveryWorker


class Server:
    """Records deliveries; dedups by Idempotency-Key like the real server
    must. ``fail_next`` / ``status`` simulate outage and rejection."""

    def __init__(self):
        self.received = []       # (path, dedup_id, payload) first-seen only
        self.attempts = []       # every POST
        self.seen_keys = set()
        self.fail_next = 0
        self.status = 200
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", 0))
                body = self.rfile.read(length)
                payload = json.loads(body or b"{}")
                key = self.headers.get("Idempotency-Key")
                outer.attempts.append((self.path, key, payload))
                if outer.fail_next > 0:
                    outer.fail_next -= 1
                    self.send_response(503)
                    self.end_headers()
                    return
                if outer.status != 200:
                    self.send_response(outer.status)
                    if outer.status == 429:
                        self.send_header("Retry-After", "1")
                    self.end_headers()
                    return
                if key not in outer.seen_keys:
                    outer.seen_keys.add(key)
                    outer.received.append((self.path, key, payload))
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"ok": true}')

            def log_message(self, *args):
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever,
                                       daemon=True)

    @property
    def url(self):
        return f"http://127.0.0.1:{self.port}"

    def start(self):
        self.thread.start()
        return self

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture
def server():
    srv = Server().start()
    yield srv
    srv.stop()


def make_client(url, tmp_path, **queue_kw):
    queue_kw.setdefault("base_backoff_seconds", 0.05)
    queue_kw.setdefault("max_backoff_seconds", 0.2)
    queue = OfflineQueue(str(tmp_path / "q.db"), **queue_kw)
    client = VantClient({"server": {"url": url, "auth_token": "tok"}},
                        queue=queue)
    worker = DeliveryWorker(queue, client.deliver_queued)
    return client, queue, worker


def test_all_emitters_queue_first_then_deliver_in_order(server, tmp_path):
    client, queue, worker = make_client(server.url, tmp_path)
    assert client.ingest_logs([{"event": "a"}])["queued"] is True
    assert client.submit_inventory("agent-1", {"cpu": "x"}, []).status_code == 202
    assert client.upload_processes("agent-1", [{"pid": 1}], []).status_code == 202
    assert client.report_services("agent-1", [{"name": "ssh"}]).status_code == 202
    assert client.send_command_result("cmd-1", "completed", {"ok": 1}).status_code == 202
    assert client.upsert_source({"source_id": "s1", "source_type": "file_log"}).status_code == 202
    assert client.submit_dlp_threats(
        "tok", "agent-1",
        [{"fingerprint": "fp1", "file_content_base64": "SECRET"}],
    ).status_code == 202
    assert queue.metrics()["queued_items"] == 7
    assert server.received == []  # nothing sent before worker runs

    assert worker.drain()["sent"] == 7
    paths = [p for p, _, _ in server.received]
    assert paths == [
        "/logs/api/ingest/bulk/",
        "/inventory/api/inventory/submit/",
        "/inventory/api/processes/upload/",
        "/inventory/api/agents/agent-1/services/report/",
        "/inventory/api/command-result/",
        "/logs/api/sources/",
        "/aegis/api/agent/dlp/threats/",
    ]
    # DLP file contents are never persisted/delivered via the queue.
    dlp_payload = server.received[-1][2]
    assert "file_content_base64" not in dlp_payload["incidents"][0]
    assert queue.metrics()["queued_items"] == 0


def test_disconnect_then_reconnect_no_loss_no_duplicate(tmp_path):
    # Server down: enqueue against a dead port, worker fails, items stay.
    dead = Server()  # not started; grab a free port then close it
    dead.httpd.server_close()
    client, queue, worker = make_client(dead.url, tmp_path)
    for i in range(3):
        client.ingest_logs([{"n": i}])
    client.send_command_result("cmd-9", "completed", {"ok": True})
    stats = worker.flush_once()
    assert stats["failed"] == 1 and stats["sent"] == 0
    assert queue.metrics()["queued_items"] == 4

    # Reconnect (new server, same client repointed) after backoff.
    server = Server().start()
    try:
        client.base_url = server.url
        import time
        time.sleep(0.3)
        assert worker.drain()["sent"] == 4
        assert [p["events"][0]["n"] for _, _, p in server.received[:3]] == [0, 1, 2]
        assert server.received[3][2]["command_id"] == "cmd-9"
        assert len(server.received) == 4
    finally:
        server.stop()


def test_restart_recovers_pending_and_inflight(tmp_path):
    server = Server().start()
    try:
        client, queue, worker = make_client(server.url, tmp_path)
        client.ingest_logs([{"n": 1}])
        client.send_command_result("cmd-1", "completed", {})
        # Simulate crash mid-delivery: claim without ack, then "restart"
        # with a fresh queue/client/worker on the same file.
        owner, items = queue.claim(lease_seconds=0.01, owner="crashed")
        assert len(items) == 2
        queue.close()
        import time
        time.sleep(0.05)  # lease expires
        client2, queue2, worker2 = make_client(server.url, tmp_path)
        assert worker2.drain()["sent"] == 2
        assert len(server.received) == 2
        # Re-reporting the same command outcome after restart is absorbed.
        client2.send_command_result("cmd-1", "completed", {})
        assert queue2.metrics()["queued_items"] == 0
        assert worker2.drain()["sent"] == 0
        assert len(server.received) == 2
    finally:
        server.stop()


def test_lost_ack_redelivery_absorbed_by_idempotency_key(server, tmp_path):
    client, queue, worker = make_client(server.url, tmp_path)
    client.ingest_logs([{"n": 1}])
    # Deliver directly but "lose" the ACK (don't ack the queue item):
    item = queue.peek()[0]
    client.deliver_queued(item["kind"], item["payload"], item["dedup_id"])
    assert len(server.received) == 1
    # Worker redelivers with the same Idempotency-Key; server dedups.
    assert worker.drain()["sent"] == 1
    assert len(server.attempts) == 2
    assert len(server.received) == 1  # exactly-once effect


def test_server_5xx_backoff_then_success(server, tmp_path):
    client, queue, worker = make_client(server.url, tmp_path)
    client.ingest_logs([{"n": 1}])
    server.fail_next = 2
    import time
    for _ in range(2):
        assert worker.flush_once()["failed"] == 1
        time.sleep(0.3)
    assert worker.drain()["sent"] == 1
    assert len(server.received) == 1
    assert queue.metrics()["total_retries"] == 0  # acked item removed


def test_server_4xx_dead_letters_visibly(server, tmp_path):
    client, queue, worker = make_client(server.url, tmp_path)
    client.ingest_logs([{"n": 1}])
    client.ingest_logs([{"n": 2}])
    server.status = 400
    stats = worker.flush_once()
    assert stats["dead"] == 2  # poison items don't block the queue forever
    assert queue.metrics()["dead_items"] == 2
    server.status = 200
    assert queue.requeue_dead() == 2
    assert worker.drain()["sent"] == 2
    assert len(server.received) == 2


def test_unenrolled_delivery_waits_not_drops(server, tmp_path):
    queue = OfflineQueue(str(tmp_path / "q.db"), base_backoff_seconds=0.05)
    client = VantClient({"server": {"url": server.url}}, queue=queue)
    client.send_command_result("cmd-1", "completed", {})
    worker = DeliveryWorker(queue, client.deliver_queued)
    assert worker.flush_once()["failed"] == 1
    assert server.attempts == []  # never sent unauthenticated
    client.set_token("tok")
    import time
    time.sleep(0.2)
    assert worker.drain()["sent"] == 1
