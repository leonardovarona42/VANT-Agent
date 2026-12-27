from types import SimpleNamespace

from vant.modules.collectors.infrastructure_metrics import InfrastructureMetricsCollector


def test_metrics_collector_emits_versioned_host_snapshot(mocker):
    mocker.patch("vant.modules.collectors.infrastructure_metrics.psutil.cpu_percent", return_value=12.5)
    mocker.patch("vant.modules.collectors.infrastructure_metrics.psutil.virtual_memory", return_value=SimpleNamespace(
        total=1000, available=600, used=400, percent=40.0
    ))
    mocker.patch("vant.modules.collectors.infrastructure_metrics.psutil.disk_usage", return_value=SimpleNamespace(
        total=2000, used=1000, free=1000, percent=50.0
    ))
    mocker.patch("vant.modules.collectors.infrastructure_metrics.psutil.net_io_counters", return_value={})
    mocker.patch("vant.modules.collectors.infrastructure_metrics.psutil.cpu_count", return_value=4)
    mocker.patch("vant.modules.collectors.infrastructure_metrics.psutil.boot_time", return_value=1_700_000_000)
    collector = InfrastructureMetricsCollector(
        {"enabled": True, "disk_paths": ["/"]}, {"host_name": "test-host"}
    )
    events = collector.collect()
    assert len(events) == 1
    payload = events[0]["raw_payload"]
    assert payload["schema_version"] == 1
    assert payload["collector_status"] == "collected"
    assert payload["cpu_percent"] == 12.5
    assert payload["memory"]["percent"] == 40.0
    assert payload["disks"]["/"]["percent"] == 50.0
    assert events[0]["host_name"] == "test-host"


def test_metrics_collector_disabled_is_inert():
    collector = InfrastructureMetricsCollector({"enabled": False}, {})
    assert collector.collect() == []


def test_metrics_collector_reports_degraded_without_leaking_error_text(mocker):
    mocker.patch("vant.modules.collectors.infrastructure_metrics.psutil.cpu_percent", side_effect=OSError("private path"))
    collector = InfrastructureMetricsCollector({"enabled": True}, {})
    event = collector.collect()[0]
    assert event["raw_payload"]["collector_status"] == "degraded"
    assert event["raw_payload"]["error_type"] == "OSError"
    assert "private path" not in str(event["raw_payload"])


def test_metrics_collector_respects_minimum_interval(mocker):
    mocker.patch("vant.modules.collectors.infrastructure_metrics.time.monotonic", side_effect=[10.0, 20.0])
    mocker.patch("vant.modules.collectors.infrastructure_metrics.psutil.cpu_percent", return_value=1.0)
    mocker.patch("vant.modules.collectors.infrastructure_metrics.psutil.virtual_memory", return_value=SimpleNamespace(
        total=1000, available=900, used=100, percent=10.0
    ))
    mocker.patch("vant.modules.collectors.infrastructure_metrics.psutil.disk_usage", return_value=SimpleNamespace(
        total=2000, used=1000, free=1000, percent=50.0
    ))
    mocker.patch("vant.modules.collectors.infrastructure_metrics.psutil.net_io_counters", return_value={})
    mocker.patch("vant.modules.collectors.infrastructure_metrics.psutil.cpu_count", return_value=2)
    mocker.patch("vant.modules.collectors.infrastructure_metrics.psutil.boot_time", return_value=1_700_000_000)
    collector = InfrastructureMetricsCollector({"enabled": True, "interval": 60, "disk_paths": ["/"]}, {})
    assert len(collector.collect()) == 1
    assert collector.collect() == []
