from unittest.mock import Mock

from vant.modules.screen.service import ScreenCaptureService


def test_screen_sharing_fails_closed_without_local_ui():
    logger = Mock()
    service = ScreenCaptureService({}, Mock(), "agent-1", logger)
    assert service.start() is False
    assert service.is_active is False


def test_screen_sharing_requires_explicit_per_session_approval(monkeypatch):
    logger = Mock()
    indicator = Mock()
    service = ScreenCaptureService(
        {"screen_share": {"max_duration_seconds": 99999}},
        Mock(), "agent-1", logger,
        local_consent_callback=lambda context: False,
        indicator_callback=indicator,
    )
    assert service.max_duration == 1800
    assert service.start() is False
    indicator.assert_not_called()


def test_screen_sharing_reports_indicator_and_stops(monkeypatch):
    logger = Mock()
    states = []
    service = ScreenCaptureService(
        {}, Mock(), "agent-1", logger,
        local_consent_callback=lambda context: True,
        indicator_callback=lambda active, text: states.append((active, text)),
    )
    monkeypatch.setattr(service, "_capture_loop", lambda: None)
    assert service.start() is True
    assert service.indicator_active is True
    service.stop()
    assert service.indicator_active is False
    assert states[0][0] is True
    assert states[-1][0] is False
