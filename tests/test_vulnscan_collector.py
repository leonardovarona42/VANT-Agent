import os

from vant.modules.collectors.vulnscan import VulnscanCollector, _version_key


def test_version_comparison_uses_numeric_segments():
    assert _version_key("1.10.0") > _version_key("1.9.9")


def test_version_comparison_handles_release_suffixes():
    assert _version_key("2.0rc1") < _version_key("2.0")


def test_vulnscan_disabled_by_default(tmp_path):
    collector = VulnscanCollector({"vulnscan": {"enabled": False}}, {"state_dir": str(tmp_path)})
    assert collector.collect() == []


def test_vulnerability_event_has_normalized_envelope():
    event = VulnscanCollector._event(
        "vuln.vulnerable_software", "Vulnerable package",
        {"software_name": "demo"}, "2026-12-27T00:00:00Z",
    )
    assert event["source_type"] == "vulnscan"
    assert event["raw_payload"]["software_name"] == "demo"


def test_vulnscan_accepts_direct_collector_config(tmp_path, monkeypatch):
    collector = VulnscanCollector(
        {"enabled": True, "vulnerable_software": [{"name": "Demo", "max_version": "1.9"}]},
        {"state_dir": str(tmp_path), "interval_seconds": 60},
    )
    monkeypatch.setattr(collector, "_get_installed_software", lambda: [{"name": "Demo", "version": "1.8"}])
    events = collector.collect()
    assert len(events) == 1
    assert events[0]["event_category"] == "vuln.vulnerable_software"
