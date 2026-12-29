"""Screen sharing with explicit per-session local consent and bounded capture.

A static configuration flag is not treated as human consent. The desktop/tray
integration must supply a local confirmation callback; absent that integration
screen sharing remains disabled. Remote commands cannot grant consent.
"""
import base64
import io
import threading
import time

from PIL import Image, ImageGrab


class ScreenCaptureService:
    def __init__(self, config, client, agent_id, logger, *,
                 local_consent_callback=None, indicator_callback=None):
        self.config = config or {}
        self.client = client
        self.agent_id = agent_id
        self.logger = logger
        self.local_consent_callback = local_consent_callback
        self.indicator_callback = indicator_callback
        self._running = False
        self._thread = None
        self._stop_event = threading.Event()
        self._auto_stop_timer = None
        self.started_at = None
        screen_cfg = self.config.get("screen", {}) or {}
        share_cfg = self.config.get("screen_share", {}) or {}
        self.interval = max(5, min(int(screen_cfg.get("capture_interval", 15)), 300))
        self.quality = max(30, min(int(screen_cfg.get("jpeg_quality", 50)), 90))
        self.max_dim = max(320, min(int(screen_cfg.get("max_dimension", 1280)), 1920))
        self.max_duration = max(60, min(int(share_cfg.get("max_duration_seconds", 900)), 1800))

    @property
    def consent_granted(self):
        # Config is an administrative policy gate, not proof of a local user action.
        return self.local_consent_callback is not None

    @property
    def indicator_active(self):
        return self._running

    @property
    def indicator_text(self):
        return "VANT screen sharing active" if self._running else ""

    @property
    def is_active(self):
        return self._running

    def _set_indicator(self, active):
        if self.indicator_callback is not None:
            try:
                self.indicator_callback(bool(active), self.indicator_text)
            except Exception:
                self.logger.exception("screen indicator callback failed")

    def start(self):
        if self._running:
            return True
        if self.local_consent_callback is None:
            self.logger.warning("screen.audit event=start_refused reason=local_consent_ui_unavailable")
            return False
        try:
            approved = self.local_consent_callback(
                {"agent_id": self.agent_id, "max_duration_seconds": self.max_duration}
            ) is True
        except Exception:
            approved = False
            self.logger.exception("screen local consent callback failed")
        if not approved:
            self.logger.warning("screen.audit event=start_refused reason=local_consent_denied")
            return False
        self._running = True
        self.started_at = time.time()
        self._stop_event.clear()
        self._set_indicator(True)
        self._thread = threading.Thread(target=self._capture_loop, name="vant-screen-share", daemon=True)
        self._thread.start()
        self._auto_stop_timer = threading.Timer(self.max_duration, self._auto_stop)
        self._auto_stop_timer.daemon = True
        self._auto_stop_timer.start()
        self.logger.info(
            "screen.audit event=started agent_id=%s indicator=active interval=%s max_duration=%s",
            self.agent_id, self.interval, self.max_duration,
        )
        return True

    def _auto_stop(self):
        self.logger.info("screen.audit event=auto_stop reason=max_duration")
        self.stop()

    def stop(self):
        if self._auto_stop_timer is not None:
            self._auto_stop_timer.cancel()
            self._auto_stop_timer = None
        if not self._running:
            return
        self._running = False
        self._stop_event.set()
        self._set_indicator(False)
        thread = self._thread
        if thread and thread is not threading.current_thread():
            thread.join(timeout=5)
        self._thread = None
        self.logger.info("screen.audit event=stopped agent_id=%s indicator=off", self.agent_id)

    def _capture_loop(self):
        while not self._stop_event.is_set():
            try:
                self._capture_and_upload()
            except Exception:
                self.logger.exception("screen.capture failed")
            self._stop_event.wait(self.interval)

    def _capture_and_upload(self):
        if self._stop_event.is_set():
            return
        try:
            img = ImageGrab.grab()
        except Exception:
            self.logger.exception("screen.grab unavailable on this platform/session")
            return
        width, height = img.size
        scale = min(1.0, self.max_dim / max(width, height))
        if scale < 1.0:
            img = img.resize((max(1, int(width * scale)), max(1, int(height * scale))), Image.LANCZOS)
        buffer = io.BytesIO()
        img.save(buffer, format="JPEG", quality=self.quality, optimize=True)
        encoded = base64.b64encode(buffer.getvalue()).decode("ascii")
        if self._stop_event.is_set():
            return
        try:
            response = self.client.upload_screenshot(self.agent_id, encoded)
            self.logger.info("screen.uploaded status=%s", getattr(response, "status_code", "unknown"))
        except Exception:
            self.logger.exception("screen.upload failed")
