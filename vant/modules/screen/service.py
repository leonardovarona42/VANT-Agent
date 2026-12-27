import base64
import io
import threading
import time

from PIL import Image, ImageGrab


class ScreenCaptureService:
    """Screen capture gated by explicit local consent (server #32).

    ``start()`` refuses unless config carries the literal boolean
    ``screen_share.consent_granted: true`` (or legacy ``screen.`` section).
    A remote command can never grant consent. While sharing,
    ``indicator_active``/``indicator_text`` expose the visible-indicator
    state for the tray/UI and every start/stop is audit-logged. Sharing
    auto-stops after ``screen_share.max_duration_seconds``.
    """

    def __init__(self, config, client, agent_id, logger):
        self.config = config
        self.client = client
        self.agent_id = agent_id
        self.logger = logger
        self._running = False
        self._thread = None
        self._stop_event = threading.Event()
        self._auto_stop_timer = None
        self.started_at = None
        screen_cfg = config.get("screen", {})
        share_cfg = config.get("screen_share", {}) or {}
        self.interval = int(screen_cfg.get("capture_interval", 1))
        self.quality = int(screen_cfg.get("jpeg_quality", 50))
        self.max_dim = int(screen_cfg.get("max_dimension", 1280))
        self.max_duration = min(int(share_cfg.get("max_duration_seconds", 900)), 3600)

    @property
    def consent_granted(self):
        for section in ("screen_share", "screen"):
            if (self.config.get(section, {}) or {}).get("consent_granted") is True:
                return True
        return False

    @property
    def indicator_active(self):
        return self._running

    @property
    def indicator_text(self):
        return "Screen sharing active" if self._running else ""

    def start(self):
        if self._running:
            return True
        if not self.consent_granted:
            self.logger.warning(
                "screen.audit event=start_refused reason=local_consent_missing"
            )
            return False
        self._running = True
        self.started_at = time.time()
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._capture_loop, daemon=True)
        self._thread.start()
        if self._auto_stop_timer is not None:
            self._auto_stop_timer.cancel()
        self._auto_stop_timer = threading.Timer(self.max_duration, self._auto_stop)
        self._auto_stop_timer.daemon = True
        self._auto_stop_timer.start()
        self.logger.info(
            "screen.audit event=started indicator=active interval=%s max_duration=%ss",
            self.interval, self.max_duration,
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
        if self._thread:
            self._thread.join(timeout=5)
        self.logger.info("screen.audit event=stopped indicator=off")

    @property
    def is_active(self):
        return self._running

    def _capture_loop(self):
        while not self._stop_event.is_set():
            try:
                self._capture_and_upload()
            except Exception as e:
                self.logger.error("screen.capture error=%s", e)
            for _ in range(self.interval):
                if self._stop_event.is_set():
                    return
                time.sleep(1)

    def _capture_and_upload(self):
        try:
            img = ImageGrab.grab()
        except Exception as e:
            self.logger.error("screen.grab failed: %s", e)
            return
        w, h = img.size
        if w > self.max_dim:
            ratio = self.max_dim / w
            img = img.resize((int(w * ratio), int(h * ratio)), Image.LANCZOS)
        buf = io.BytesIO()
        img.save(buf, format="JPEG", quality=self.quality, optimize=True)
        b64 = base64.b64encode(buf.getvalue()).decode("ascii")
        self.logger.info("screen.captured size=%dx%d jpeg=%dkb", img.size[0], img.size[1], len(b64) * 3 // 4 // 1024)
        try:
            resp = self.client.upload_screenshot(self.agent_id, b64)
            self.logger.info("screen.uploaded status=%s", resp.status_code)
        except Exception as e:
            self.logger.error("screen.upload failed: %s", e)
