"""Bounded persistent offline queue (#7): sequence, dedup, replay, quota."""
import json, os, sqlite3, time, uuid

class QueueFull(Exception): pass

class OfflineQueue:
    def __init__(self, path, max_bytes=50*1024*1024, max_items=10000):
        self.path, self.max_bytes, self.max_items = path, max_bytes, max_items
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self.db = sqlite3.connect(path)
        self.db.execute("""CREATE TABLE IF NOT EXISTS q(
            seq INTEGER PRIMARY KEY AUTOINCREMENT, dedup TEXT UNIQUE,
            kind TEXT, payload TEXT, bytes INTEGER, created REAL, retries INTEGER DEFAULT 0)""")
        self.db.commit()
        try: os.chmod(path, 0o600)
        except OSError: pass  # Windows: ACL hardening is installer responsibility

    def enqueue(self, kind, payload, dedup_id=None):
        body = json.dumps(payload, separators=(",", ":"))
        n = len(body.encode())
        cur = self.db.execute("SELECT COALESCE(SUM(bytes),0), COUNT(*) FROM q").fetchone()
        if cur[0] + n > self.max_bytes or cur[1] >= self.max_items:
            raise QueueFull(f"offline queue quota exceeded ({cur[0]}B/{cur[1]} items)")
        dedup = dedup_id or uuid.uuid4().hex
        try:
            self.db.execute("INSERT INTO q(dedup,kind,payload,bytes,created) VALUES(?,?,?,?,?)",
                            (dedup, kind, body, n, time.time())); self.db.commit()
        except sqlite3.IntegrityError:
            return dedup  # deduplicated, idempotent
        return dedup

    def peek(self, limit=100):
        rows = self.db.execute("SELECT seq,dedup,kind,payload,created,retries FROM q ORDER BY seq LIMIT ?",
                               (limit,)).fetchall()
        return [{"seq": r[0], "dedup_id": r[1], "kind": r[2],
                 "payload": json.loads(r[3]), "created": r[4], "retries": r[5]} for r in rows]

    def ack(self, dedup_id):
        self.db.execute("DELETE FROM q WHERE dedup=?", (dedup_id,)); self.db.commit()

    def nack(self, dedup_id):
        self.db.execute("UPDATE q SET retries=retries+1 WHERE dedup=?", (dedup_id,)); self.db.commit()

    def replay(self, sender, limit=100):
        """Ordered replay; stops at first failure (backpressure). Returns sent count."""
        sent = 0
        for item in self.peek(limit):
            try:
                sender(item["kind"], item["payload"])
            except Exception:
                self.nack(item["dedup_id"]); break
            self.ack(item["dedup_id"]); sent += 1
        return sent

    def metrics(self):
        b, c, oldest = self.db.execute(
            "SELECT COALESCE(SUM(bytes),0), COUNT(*), MIN(created) FROM q").fetchone()
        return {"queued_bytes": b, "queued_items": c,
                "oldest_age_s": (time.time()-oldest) if oldest else 0}
