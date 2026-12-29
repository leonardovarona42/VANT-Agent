import json
from datetime import datetime, timedelta, timezone

import pytest

from vant.modules.collectors.ndr import NDRCollector
from vant.modules.collectors.probes import ProbeCollector
from vant.modules.telemetry.budget import BudgetTracker, ResourceBudget, capability_report
from vant.modules.telemetry.schema import (
    export_events, normalize_batch, normalize_event, to_cef, to_ecs,
    to_ocsf, validate_event,
)

CONNS = [
    {"protocol": "tcp", "local_ip": "10.0.0.2", "local_port": 51000,
     "remote_ip": "8.8.8.8", "remote_port": 4444, "state": "ESTABLISHED", "pid": 42},
    {"protocol": "tcp", "local_ip": "10.0.0.2", "local_port": 51001,
     "remote_ip": "1.1.1.1", "remote_port": 443, "state": "ESTABLISHED", "pid": 43},
]


def ndr(tmp_path=None, **cfg):
    base = {"enabled": True, "budget": {"min_interval_seconds": 0,
                                        "max_events_per_cycle": 100}}
    base.update(cfg)
    return NDRCollector(base, {"host_name": "h1", "id": "agent-1"},
                        connections_fn=lambda: list(CONNS))


def test_ndr_flow_and_ueba_rare_port_no_payload():
    events = ndr().collect()
    cats = [e["event_category"] for e in events]
    assert cats.count("network.flow") == 2
    assert "ueba.rare_outbound_port" in cats
    assert all(e["raw_payload"]["payload_captured"] is False for e in events)
    assert all(e["schema_version"] == 1 and e["idempotency_key"] for e in events)
    assert all(validate_event(e) == [] for e in events)


def test_ndr_disabled_and_dedup():
    assert NDRCollector({"enabled": False}, {}).collect() == []
    c = ndr()
    first = c.collect()
    second = c.collect()  # same flows: deduped
    assert len(second) < len(first)


def test_ndr_dns_tls_allowlist_redaction_and_payload_strip(tmp_path):
    dns = tmp_path / "dns.jsonl"
    dns.write_text("\n".join(json.dumps(r) for r in [
        {"query": "evil.example.com", "qtype": "A", "payload": "SECRET"},
        {"query": "blocked.test", "qtype": "A"},
    ]), encoding="utf-8")
    tls = tmp_path / "tls.jsonl"
    tls.write_text(json.dumps({"sni": "api.example.com", "tls_version": "TLSv1.3",
                               "ja3": "abc", "body": "x"}), encoding="utf-8")
    c = ndr(dns_log_path=str(dns), tls_log_path=str(tls),
            deny_domains=["blocked.test"], domain_redaction="registrable",
            flow_enabled=False)
    events = c.collect()
    cats = [e["event_category"] for e in events]
    assert cats == ["dns.query", "tls.handshake"]
    assert events[0]["raw_payload"]["domain"] == "example.com"
    assert "SECRET" not in json.dumps(events)
    assert c.stats["payload_fields_stripped"] >= 2


def test_ndr_auth_failures_ueba(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text("\n".join(["Failed password for root"] * 12), encoding="utf-8")
    events = ndr(auth_log_path=str(log), flow_enabled=False).collect()
    assert events[0]["event_category"] == "authentication.failure"
    assert events[0]["severity"] == "high"
    assert events[0]["raw_payload"]["failures"] == 12


def test_ndr_backpressure_drops_low_severity_counted():
    tracker = BudgetTracker(ResourceBudget(max_events_per_cycle=10,
                                           min_interval_seconds=0))
    events = [{"severity": "info", "n": i} for i in range(5)] + \
             [{"severity": "high", "n": 99}]
    kept = tracker.apply(events, queue_pressure=0.95)
    assert kept == [{"severity": "high", "n": 99}]
    assert tracker.dropped_low_severity == 5


def test_schema_validation_unknown_fields_and_exports():
    event = {"source_type": "ndr", "source_name": "x", "event_time": "2026-12-28T00:00:00Z",
             "severity": "warning", "event_category": "dns.query",
             "message": "token=abc123 query", "future_field": {"a": 1}}
    out = normalize_event(event, agent_id="agent-1")
    assert out["severity"] == "medium"
    assert out["extensions"]["future_field"] == {"a": 1}
    assert "abc123" not in out["message"]
    assert out["idempotency_key"]
    valid, rejected = normalize_batch([event, {"source_type": "x"}])
    assert len(valid) == 1 and len(rejected) == 1
    assert to_ocsf(event)["class_uid"] == 4003
    assert to_ecs(event)["event"]["action"] == "dns.query"
    assert to_cef(event).startswith("CEF:0|VANT|")
    assert json.loads(export_events([event], "ecs"))[0]["agent"]["type"] == "vant-agent"
    with pytest.raises(ValueError):
        export_events([event], "nope")
    with pytest.raises(ValueError):
        normalize_event({"source_type": "x"})


def test_probes_dns_tcp_http_cert_and_allowlist():
    collector = ProbeCollector(
        {"enabled": True, "allow_hosts": ["example.com"],
         "budget": {"min_interval_seconds": 0},
         "targets": [
             {"type": "dns", "host": "example.com"},
             {"type": "tcp", "host": "example.com", "port": 443},
             {"type": "http", "url": "https://example.com/health"},
             {"type": "certificate", "host": "example.com"},
             {"type": "dns", "host": "not-allowed.test"},
         ]},
        {"host_name": "h1"},
        resolver=lambda host, port: [(2, 1, 6, "", ("93.184.216.34", 0))],
        connector=lambda addr, timeout: type("S", (), {"close": lambda self: None})(),
        http_fetcher=lambda url, timeout: 200,
        cert_fetcher=lambda host, port, timeout: datetime.now(timezone.utc) + timedelta(days=10),
    )
    events = collector.collect()
    statuses = [e["raw_payload"]["status"] for e in events]
    assert statuses == ["up", "up", "up", "expiring"]
    assert collector.stats["skipped_not_allowlisted"] == 1


def test_probes_disabled_distinct_and_down():
    disabled = ProbeCollector({"enabled": False, "report_disabled": True}, {})
    assert disabled.collect()[0]["raw_payload"]["collector_status"] == "disabled"
    down = ProbeCollector(
        {"enabled": True, "budget": {"min_interval_seconds": 0},
         "targets": [{"type": "tcp", "host": "h", "port": 1}]}, {},
        connector=lambda addr, timeout: (_ for _ in ()).throw(OSError("refused")))
    event = down.collect()[0]
    assert event["raw_payload"]["status"] == "down"


def test_capability_report_honest_per_os():
    win = capability_report("Windows")["capabilities"]
    lin = capability_report("Linux")["capabilities"]
    assert win["windows_eventlog"]["status"] == "supported"
    assert lin["windows_eventlog"]["status"] == "unsupported"
    assert lin["os_patch_inventory"]["status"] == "unsupported"
    assert win["signer_verification"]["status"] == "supported"
