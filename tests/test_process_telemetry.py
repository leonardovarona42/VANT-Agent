import socket
from types import SimpleNamespace

from vant.modules.telemetry.process import collect_process_telemetry


class FakeProcess:
    def __init__(self, info):
        self.info = info


def test_process_lineage_has_stable_identity_and_parent():
    process = FakeProcess({
        "pid": 42, "ppid": 7, "name": "worker", "username": "svc",
        "exe": "/usr/bin/worker", "create_time": 100.5,
        "cmdline": ["worker", "--token", "sensitive"],
    })
    requested_attrs = []
    result = collect_process_telemetry(
        process_iter=lambda attrs: (requested_attrs.extend(attrs) or [process]),
        net_connections=lambda kind: [],
        boot_time=10,
        observed_at="2026-01-01T00:00:00+00:00",
    )
    assert "cmdline" not in requested_attrs
    item = result["processes"][0]
    assert item["parent_pid"] == 7
    assert item["process_start_time"] == "1970-01-01T00:01:40.500000+00:00"
    assert len(item["process_guid"]) == 64
    assert "command_line" not in item


def test_command_line_requires_explicit_opt_in():
    process = FakeProcess({
        "pid": 1, "ppid": 0, "name": "app", "username": "user",
        "exe": "/app", "create_time": 5, "cmdline": ["app", "--safe"],
    })
    result = collect_process_telemetry(
        include_command_line=True,
        process_iter=lambda attrs: [process],
        net_connections=lambda kind: [],
        boot_time=1,
    )
    assert result["processes"][0]["command_line"] == "app --safe"


def test_connection_is_linked_to_process_identity():
    process = FakeProcess({
        "pid": 9, "ppid": 1, "name": "client", "username": "svc",
        "exe": "/client", "create_time": 12, "cmdline": [],
    })
    connection = SimpleNamespace(
        pid=9, type=socket.SOCK_STREAM, family=socket.AF_INET,
        laddr=SimpleNamespace(ip="10.0.0.2", port=50000),
        raddr=SimpleNamespace(ip="203.0.113.8", port=443),
        status="ESTABLISHED",
    )
    result = collect_process_telemetry(
        process_iter=lambda attrs: [process],
        net_connections=lambda kind: [connection],
        boot_time=1,
    )
    item = result["connections"][0]
    assert item["process_guid"] == result["processes"][0]["process_guid"]
    assert item["local_addr"] == "10.0.0.2:50000"
    assert item["remote_addr"] == "203.0.113.8:443"
    assert item["protocol"] == "TCP"


def test_collection_is_bounded():
    processes = [
        FakeProcess({"pid": pid, "ppid": 0, "name": "p", "username": "",
                     "exe": "", "create_time": pid, "cmdline": []})
        for pid in range(10)
    ]
    result = collect_process_telemetry(
        max_processes=3,
        process_iter=lambda attrs: processes,
        net_connections=lambda kind: [],
        boot_time=1,
    )
    assert len(result["processes"]) == 3


def test_process_telemetry_includes_versioned_envelope():
    result = collect_process_telemetry(
        process_iter=lambda attrs: [],
        net_connections=lambda kind: [],
        boot_time=1_700_000_000,
        observed_at="2026-01-01T00:00:00+00:00",
    )
    assert result["schema_version"] == 1
    assert result["collector_status"] == "collected"
    assert result["observed_at"] == "2026-01-01T00:00:00+00:00"
