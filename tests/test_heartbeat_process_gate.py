from vant.modules.heartbeat.service import HeartbeatService


def test_process_collection_is_disabled_by_default():
    service = HeartbeatService({"monitoring": {"processes": {"enabled": False}}}, None)
    result = service._collect_processes()
    assert result == {"processes": [], "connections": [], "collector_status": "disabled"}


def test_process_collection_marks_enabled_result(monkeypatch):
    from vant.modules.telemetry import process

    monkeypatch.setattr(process, "collect_process_telemetry", lambda **kwargs: {
        "processes": [{"pid": 1}], "connections": []
    })
    service = HeartbeatService({"monitoring": {"processes": {"enabled": True}}}, None)
    result = service._collect_processes()
    assert result["collector_status"] == "collected"
    assert result["processes"] == [{"pid": 1}]
