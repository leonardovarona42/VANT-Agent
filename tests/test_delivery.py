import hashlib, hmac, json, pytest
from vant.modules.delivery.queue import OfflineQueue, QueueFull
from vant.modules.delivery.updates import verify_update_manifest, _canonical
from vant.api import VantClient

def test_queue_order_dedup_replay(tmp_path):
    q = OfflineQueue(str(tmp_path/"q.db"))
    q.enqueue("logs", {"n":1}, dedup_id="a"); q.enqueue("logs", {"n":1}, dedup_id="a")
    q.enqueue("logs", {"n":2}, dedup_id="b")
    assert q.metrics()["queued_items"] == 2
    sent=[]; assert q.replay(lambda k,p: sent.append(p["n"]))["sent"] == 2 and sent==[1,2]
    assert q.metrics()["queued_items"] == 0

def test_queue_quota_and_backpressure(tmp_path):
    q = OfflineQueue(str(tmp_path/"q.db"), max_bytes=50)
    q.enqueue("logs", {"x":"y"*30}, dedup_id="a")
    with pytest.raises(QueueFull): q.enqueue("logs", {"x":"y"*30}, dedup_id="b")
    def fail(k,p): raise ConnectionError()
    assert q.replay(fail)["failed"] == 1 and q.peek()[0]["retries"] == 1

def _manifest(version="2.0.0", key="k"):
    m={"version":version,"sha256":"ab"*32}
    m["signature"]=hmac.new(key.encode(),_canonical(m),hashlib.sha256).hexdigest()
    return m

def test_update_verify_and_rejections():
    # Legacy HMAC is forbidden (#8): Ed25519 only, fail-closed.
    with pytest.raises(ValueError, match="HMAC"):
        verify_update_manifest(_manifest(), current_version="1.1.0", hmac_key="k")
    with pytest.raises(ValueError): verify_update_manifest({"version":"2.0.0"}, current_version="1.0", hmac_key="k")
    bad=_manifest(); bad["sha256"]="cd"*32
    with pytest.raises(ValueError): verify_update_manifest(bad, current_version="1.0", hmac_key="k")
    with pytest.raises(ValueError): verify_update_manifest(_manifest("1.0.0"), current_version="1.1.0", hmac_key="k")
    with pytest.raises(ValueError): verify_update_manifest(_manifest(), current_version="1.0")  # no key fail-closed

def test_bootstrap_secret_only_enrollment_and_fail_closed():
    c=VantClient({"server":{"url":"https://x","service_secret":"s3cr3t"}})
    assert "X-Service-Secret" not in c._headers()
    assert c._headers(include_bootstrap=True)["X-Service-Secret"]=="s3cr3t"
    with pytest.raises(PermissionError): c.ingest_logs([{"a":1}])
    c.set_token("tok")
    assert c._headers()["Authorization"]=="Bearer tok"
    assert "X-Service-Secret" not in c._headers()
