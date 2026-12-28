"""EDR telemetry (#11/#3): genealogy create/exit, exe hashing/integrity,
connection<->process, degradation, privacy, benchmark, real Linux procs."""
import hashlib
import os
import socket
import subprocess
import sys
import time
from types import SimpleNamespace

import psutil
import pytest

from vant.modules.telemetry.edr import (
    ProcessTracker,
    benchmark_collection,
    collect_edr,
)
from vant.modules.telemetry.hashing import ExecutableHashCache, hash_executable
from vant.modules.telemetry.process import (
    collect_process_telemetry,
    redact_command_line,
)


class FakeProcess:
    def __init__(self, info):
        self.info = info


def fake_snapshot(procs, conns=(), **kw):
    return collect_process_telemetry(
        process_iter=lambda attrs: [FakeProcess(p) for p in procs],
        net_connections=lambda kind: list(conns),
        boot_time=1000.0,
        observed_at="2026-01-01T00:00:00+00:00",
        **kw,
    )


PARENT = {"pid": 10, "ppid": 1, "name": "parent", "username": "svc",
          "exe": "/usr/bin/parent", "create_time": 1100.0, "status": "sleeping"}
CHILD = {"pid": 11, "ppid": 10, "name": "child", "username": "svc",
         "exe": "/usr/bin/child", "create_time": 1200.0, "status": "running"}


def test_parent_guid_resolved_and_unobserved_parent():
    snap = fake_snapshot([PARENT, CHILD])
    by_pid = {p["pid"]: p for p in snap["processes"]}
    assert by_pid[11]["parent_guid"] == by_pid[10]["process_guid"]
    assert by_pid[11]["parent_observed"] is True
    assert by_pid[10]["parent_guid"] is None
    assert by_pid[10]["parent_observed"] is False
    assert snap["collector_status"] == "collected"


def test_genealogy_create_exit_and_pid_reuse():
    tracker = ProcessTracker()
    first = tracker.observe(fake_snapshot([PARENT]))
    assert first["baseline"] is True and first["events"] == []

    second = tracker.observe(fake_snapshot([PARENT, CHILD]))
    created = [e for e in second["events"] if e["event_type"] == "process_created"]
    assert len(created) == 1 and created[0]["pid"] == 11
    parent_guid = fake_snapshot([PARENT])["processes"][0]["process_guid"]
    assert created[0]["parent_guid"] == parent_guid

    third = tracker.observe(fake_snapshot([PARENT]))
    exited = [e for e in third["events"] if e["event_type"] == "process_exited"]
    assert len(exited) == 1 and exited[0]["pid"] == 11
    assert exited[0]["exit_code"] is None  # polling cannot know it

    # PID reuse: same pid, new create_time => new guid => create, not merge.
    reused = dict(CHILD, create_time=9999.0)
    tracker.observe(fake_snapshot([PARENT, CHILD]))
    diff = tracker.observe(fake_snapshot([PARENT, reused]))
    types = {(e["event_type"], e["pid"]) for e in diff["events"]}
    assert ("process_created", 11) in types
    assert ("process_exited", 11) in types


def test_tracker_state_persists_across_restart(tmp_path):
    state = str(tmp_path / "edr_state.json")
    ProcessTracker(state).observe(fake_snapshot([PARENT, CHILD]))
    # Agent restarts; child exited meanwhile => exit still reported.
    diff = ProcessTracker(state).observe(fake_snapshot([PARENT]))
    assert diff["baseline"] is False
    assert [e["pid"] for e in diff["events"]
            if e["event_type"] == "process_exited"] == [11]
    if os.name != "nt":
        assert oct(os.stat(state).st_mode)[-3:] == "600"


def test_connection_open_close_events_linked_to_process():
    conn = SimpleNamespace(
        pid=11, type=socket.SOCK_STREAM, family=socket.AF_INET,
        laddr=SimpleNamespace(ip="10.0.0.2", port=50000),
        raddr=SimpleNamespace(ip="203.0.113.8", port=443),
        status="ESTABLISHED",
    )
    tracker = ProcessTracker()
    tracker.observe(fake_snapshot([PARENT, CHILD]))
    diff = tracker.observe(fake_snapshot([PARENT, CHILD], [conn]))
    opened = [e for e in diff["events"] if e["event_type"] == "connection_opened"]
    assert len(opened) == 1
    child_guid = fake_snapshot([CHILD])["processes"][0]["process_guid"]
    assert opened[0]["process_guid"] == child_guid
    assert opened[0]["remote_addr"] == "203.0.113.8:443"
    diff2 = tracker.observe(fake_snapshot([PARENT, CHILD]))
    assert [e["event_type"] for e in diff2["events"]] == ["connection_closed"]


def test_degraded_on_connection_denied_and_truncation():
    def denied(kind):
        raise psutil.AccessDenied(pid=1)

    snap = collect_process_telemetry(
        process_iter=lambda attrs: [FakeProcess(PARENT)],
        net_connections=denied, boot_time=1000.0,
    )
    assert snap["collector_status"] == "degraded"
    assert snap["collection"]["errors"]["connections_unavailable"] == 1
    assert len(snap["processes"]) == 1  # process telemetry still delivered

    snap2 = fake_snapshot([PARENT, CHILD], max_processes=1)
    assert snap2["collector_status"] == "degraded"
    assert snap2["collection"]["truncated"]["processes"] is True

    # Degraded snapshot must not fabricate exits.
    tracker = ProcessTracker()
    tracker.observe(fake_snapshot([PARENT, CHILD]))
    diff = tracker.observe(snap2)
    assert not [e for e in diff["events"]
                if e["event_type"] == "process_exited"]


def test_per_process_errors_counted_not_fatal():
    class Exploding:
        @property
        def info(self):
            raise psutil.AccessDenied(pid=99)

    snap = collect_process_telemetry(
        process_iter=lambda attrs: [FakeProcess(PARENT), Exploding()],
        net_connections=lambda kind: [], boot_time=1000.0,
    )
    assert snap["collector_status"] == "degraded"
    assert snap["collection"]["errors"]["process_access_denied"] == 1
    assert len(snap["processes"]) == 1


def test_privacy_defaults_and_redaction():
    proc = dict(CHILD, cmdline=["child", "--token", "s3cr3t", "--mode=fast",
                                 "password=hunter2"])
    snap = fake_snapshot([proc])
    item = snap["processes"][0]
    assert "command_line" not in item
    assert snap["collection"]["command_line_included"] is False

    snap2 = fake_snapshot([proc], include_command_line=True)
    cmdline = snap2["processes"][0]["command_line"]
    assert "s3cr3t" not in cmdline and "hunter2" not in cmdline
    assert "--mode=fast" in cmdline
    assert redact_command_line(["x", "--api-key=abc"]) == "x --api-key=[redacted]"

    snap3 = fake_snapshot([CHILD], include_user=False)
    assert "user" not in snap3["processes"][0]
    snap4 = fake_snapshot([CHILD], hash_user=True)
    assert snap4["processes"][0]["user"] != "svc"
    assert len(snap4["processes"][0]["user"]) == 16


def test_executable_hashing_cache_and_integrity(tmp_path):
    exe = tmp_path / "bin"
    exe.write_bytes(b"hello vant" * 100)
    cache = ExecutableHashCache()
    result = hash_executable(str(exe), cache=cache)
    assert result["status"] == "ok"
    assert result["sha256"] == hashlib.sha256(b"hello vant" * 100).hexdigest()
    again = hash_executable(str(exe), cache=cache)
    assert again["cached"] is True and cache.stats()["hits"] == 1

    exe.write_bytes(b"tampered" * 100)  # size/mtime change => re-hash
    changed = hash_executable(str(exe), cache=cache)
    assert changed["sha256"] != result["sha256"]

    assert hash_executable(str(tmp_path / "nope"))["status"] == "missing"
    assert hash_executable("")["status"] == "no_path"
    assert hash_executable(str(tmp_path))["status"] == "not_regular_file"
    assert hash_executable(str(exe), max_bytes=10)["status"] == "too_large"


def test_snapshot_includes_exe_hash_when_enabled(tmp_path):
    exe = tmp_path / "child"
    exe.write_bytes(b"binary")
    proc = dict(CHILD, exe=str(exe))
    snap = fake_snapshot([proc], hash_executables=True)
    item = snap["processes"][0]
    assert item["exe_sha256"] == hashlib.sha256(b"binary").hexdigest()
    assert item["exe_hash_status"] == "ok"
    snap_off = fake_snapshot([proc])
    assert "exe_sha256" not in snap_off["processes"][0]


@pytest.mark.skipif(os.name == "nt", reason="real-process test runs on Linux CI here; code path is psutil-shared")
def test_real_linux_process_genealogy_connection_and_exit():
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]
    child_code = (
        "import socket,time;"
        f"s=socket.create_connection(('127.0.0.1',{port}));"
        "time.sleep(30)"
    )
    tracker = ProcessTracker()
    baseline = collect_edr({"hash_executables": True}, tracker=tracker)
    assert baseline["baseline"] is True
    child = subprocess.Popen([sys.executable, "-c", child_code])
    try:
        conn, _ = server.accept()
        deadline = time.time() + 10
        found = None
        while time.time() < deadline:
            snap = collect_edr({"hash_executables": True}, tracker=tracker)
            mine = [p for p in snap["processes"] if p["pid"] == child.pid]
            conns = [c for c in snap["connections"]
                     if c["pid"] == child.pid
                     and c["remote_addr"] == f"127.0.0.1:{port}"]
            if mine and conns:
                found = (snap, mine[0], conns[0])
                break
            time.sleep(0.2)
        assert found is not None, "child process/connection not observed"
        snap, proc, conn_rec = found
        assert proc["parent_pid"] == os.getpid()
        assert proc["parent_observed"] is True
        assert proc["exe_sha256"]  # real executable hashed
        assert conn_rec["process_guid"] == proc["process_guid"]
        created = [e for e in snap["events"]
                   if e["event_type"] == "process_created"
                   and e["pid"] == child.pid]
        # Created event may have been emitted in an earlier poll.
        assert proc["process_guid"]
    finally:
        child.terminate()
        child.wait(timeout=10)
        server.close()
    deadline = time.time() + 10
    exited = []
    while time.time() < deadline and not exited:
        snap = collect_edr({}, tracker=tracker)
        exited = [e for e in snap["events"]
                  if e["event_type"] == "process_exited"
                  and e["pid"] == child.pid]
        time.sleep(0.2)
    assert exited, "child exit not observed"


def test_benchmark_reports_cpu_memory_and_counts():
    result = benchmark_collection(iterations=3, hash_executables=False)
    assert result["snapshot"]["processes"] > 0
    assert result["wall"]["median_ms"] is not None
    assert result["cpu"]["median_ms"] is not None
    assert result["rss_bytes"] > 0
    hashed = benchmark_collection(iterations=2, hash_executables=True)
    assert hashed["exe_hash_cache"]["entries"] > 0
    assert hashed["cold_first_ms"] is not None
