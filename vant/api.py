"""
VANT-SIEM Agent — API Client v2.0
Microservices architecture: all requests go through NGINX gateway.
Auth: Register with AUTH service → get token → use for all endpoints.

Reliable delivery (#7): when an OfflineQueue is attached (the agent wires
one by default, see ``delivery`` config), every telemetry / command-result
emitter is queue-first: the payload is persisted locally (durable) and a
202 QueuedResponse returned; the DeliveryWorker delivers it in FIFO order
with ``Idempotency-Key: <dedup_id>`` and ACK/NACK/lease semantics.
Request/response calls that are not telemetry (enrollment, command pull,
heartbeat liveness+command channel, DLP config fetch, consented screen
frames) stay direct: queueing a stale heartbeat or screenshot would be
wrong, and their results (command results) are queued via
``send_command_result``. A bare ``VantClient`` without a queue keeps the
legacy direct behaviour (unit tests, tooling).
"""
import hashlib
import json
import logging
import os

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

logger = logging.getLogger("vant-agent.api")

# Queue kind -> (path, timeout seconds). Single source of truth for every
# queued emitter; deliver_queued() is the only network path for them.
QUEUED_ENDPOINTS = {
    "logs": ("/logs/api/ingest/bulk/", 30),
    "source_upsert": ("/logs/api/sources/", 30),
    "inventory": ("/inventory/api/inventory/submit/", 60),
    "processes": ("/inventory/api/processes/upload/", 30),
    "services": ("/inventory/api/agents/{agent_id}/services/report/", 30),
    "command_result": ("/inventory/api/command-result/", 30),
    "dlp_threats": ("/aegis/api/agent/dlp/threats/", 120),
}


class QueuedResponse:
    """202-style response: accepted durably, delivery pending/in progress."""

    status_code = 202

    def __init__(self, dedup_id, kind):
        self.dedup_id = dedup_id
        self.kind = kind
        self.text = json.dumps(
            {"queued": True, "kind": kind, "dedup_id": dedup_id}
        )

    def json(self):
        return {"queued": True, "kind": self.kind, "dedup_id": self.dedup_id}

    def raise_for_status(self):
        return None


def _content_dedup(kind, payload):
    body = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(f"{kind}\x00{body}".encode("utf-8")).hexdigest()


class VantClient:
    def __init__(self, cfg, queue=None):
        server = cfg.get("server", {})
        control = cfg.get("control", {})
        output = cfg.get("output", {})

        self.base_url = (
            control.get("server_url") or server.get("url") or "https://localhost"
        ).rstrip("/")

        self.timeout = int(
            output.get("timeout_seconds")
            or control.get("timeout")
            or server.get("timeout", 15)
        )

        tls = output.get("tls", server.get("tls", {})) or {}
        self.verify = tls.get("verify", True)
        ca = tls.get("ca_cert", "")
        if ca and os.path.isfile(ca):
            self.verify = ca

        self.cert = tls.get("client_cert", "")
        self.key = tls.get("client_key", "")
        if self.cert and os.path.isfile(self.cert):
            if self.key and os.path.isfile(self.key):
                self.cert_pair = (self.cert, self.key)
            else:
                self.cert_pair = self.cert
        else:
            self.cert_pair = None

        self.token = cfg.get("_auth_token", "") or server.get("auth_token", "")
        self.service_secret = server.get("service_secret", "")
        # Tenant identity is server-issued during enrollment, never client-declared.
        self.tenant_id = str(cfg.get("_tenant_id") or "")
        self.queue = queue

        self._session = requests.Session()
        # No transport-level retries for queued delivery: the queue owns
        # retry/backoff/ordering. Direct calls keep a small retry budget.
        retry = Retry(total=3, backoff_factor=0.5, status_forcelist=[502, 503, 504])
        adapter = HTTPAdapter(max_retries=retry, pool_connections=10, pool_maxsize=20)
        self._session.mount("https://", adapter)
        self._session.mount("http://", adapter)
        self._delivery_session = requests.Session()
        plain = HTTPAdapter(max_retries=Retry(total=0),
                            pool_connections=2, pool_maxsize=4)
        self._delivery_session.mount("https://", plain)
        self._delivery_session.mount("http://", plain)

    def attach_queue(self, queue):
        self.queue = queue

    def set_token(self, token):
        self.token = token

    def set_tenant_id(self, tenant_id):
        self.tenant_id = str(tenant_id or "")

    def _headers(self, include_bootstrap=False):
        """Bootstrap secret only for enrollment; telemetry uses agent token (#9/#17)."""
        h = {"Content-Type": "application/json"}
        if include_bootstrap and self.service_secret:
            h["X-Service-Secret"] = self.service_secret
        elif self.token:
            h["Authorization"] = f"Bearer {self.token}"
        # The server derives tenant scope from the enrolled agent credential.
        return h

    @property
    def enrolled(self):
        return bool(self.token)

    def _post(self, url, payload, timeout=None, include_bootstrap=False):
        try:
            return self._session.post(
                url, json=payload, headers=self._headers(include_bootstrap=include_bootstrap),
                timeout=timeout or self.timeout, verify=self.verify,
                cert=self.cert_pair,
            )
        except requests.exceptions.ConnectionError:
            logger.warning("connection_failed url=%s", url)
            raise
        except requests.exceptions.Timeout:
            logger.warning("timeout url=%s", url)
            raise

    def _get(self, url, timeout=None):
        try:
            return self._session.get(
                url, headers=self._headers(),
                timeout=timeout or self.timeout, verify=self.verify,
                cert=self.cert_pair,
            )
        except requests.exceptions.ConnectionError:
            logger.warning("connection_failed url=%s", url)
            raise
        except requests.exceptions.Timeout:
            logger.warning("timeout url=%s", url)
            raise

    # -- queued delivery ----------------------------------------------------
    def _emit(self, kind, payload, dedup_id=None, direct=None):
        """Queue-first emit; falls back to ``direct()`` without a queue.

        Raises QueueFull to the producer when the bounded queue is full:
        visible backpressure, never a silent drop.
        """
        if self.queue is None:
            return direct()
        dedup = self.queue.enqueue(kind, payload, dedup_id=dedup_id)
        return QueuedResponse(dedup, kind)

    def deliver_queued(self, kind, payload, dedup_id):
        """Sender for DeliveryWorker: one HTTP attempt, classified errors.

        2xx = ACK. 429/5xx/network = transient (Retry-After honoured).
        Other 4xx = permanent (dead-letter, visible). The dedup id travels
        as Idempotency-Key so a redelivery after a lost ACK is absorbed
        server-side.
        """
        from vant.modules.delivery.queue import (
            PermanentDeliveryError, TransientDeliveryError,
        )

        if kind not in QUEUED_ENDPOINTS:
            raise PermanentDeliveryError(f"unknown queued kind: {kind}")
        if not self.enrolled:
            # Identity may arrive after startup enqueue; wait, don't drop
            # and don't send unauthenticated (#9 fail-closed).
            raise TransientDeliveryError("agent not enrolled yet")
        path, timeout = QUEUED_ENDPOINTS[kind]
        if "{agent_id}" in path:
            path = path.format(agent_id=payload.get("agent_id", ""))
        headers = self._headers()
        headers["Idempotency-Key"] = dedup_id
        headers["X-VANT-Dedup-ID"] = dedup_id
        try:
            resp = self._delivery_session.post(
                f"{self.base_url}{path}", json=payload, headers=headers,
                timeout=timeout, verify=self.verify, cert=self.cert_pair,
            )
        except requests.exceptions.RequestException as exc:
            raise TransientDeliveryError(f"{type(exc).__name__}: {exc}") from exc
        if 200 <= resp.status_code < 300:
            return resp
        if resp.status_code == 429 or resp.status_code >= 500:
            retry_after = None
            raw = resp.headers.get("Retry-After") if resp.headers else None
            if raw:
                try:
                    retry_after = float(raw)
                except (TypeError, ValueError):
                    retry_after = None
            raise TransientDeliveryError(
                f"HTTP {resp.status_code} for {kind}", retry_after=retry_after
            )
        raise PermanentDeliveryError(
            f"HTTP {resp.status_code} for {kind}: {resp.text[:200]}"
        )

    # -- enrollment / request-response (direct by design) --------------------
    def register_with_auth(self, data):
        return self._post(f"{self.base_url}/auth/api/agent/register/", data, include_bootstrap=True)

    def register_agent(self, data):
        return self._post(f"{self.base_url}/inventory/api/register/", data, include_bootstrap=True)

    def send_heartbeat(self, agent_id, ip_address=None, config_version=0):
        # Liveness + command channel: a queued stale heartbeat is harmful.
        payload = {"agent_id": agent_id, "config_version": config_version}
        if ip_address:
            payload["ip_address"] = ip_address
        return self._post(f"{self.base_url}/inventory/api/heartbeat/", payload)

    def pull_commands(self, agent_id):
        if not self.enrolled:
            raise PermissionError("agent not enrolled: refusing command pull (fail-closed)")
        return self._post(
            f"{self.base_url}/inventory/api/commands/pull/",
            {"agent_id": agent_id},
        )

    def fetch_dlp_config(self, token, agent_id):
        return self._get(f"{self.base_url}/aegis/api/agent/dlp/config/", timeout=10)

    def upload_screenshot(self, agent_id, image_b64):
        # Consented live screen frames: never persisted to the offline
        # queue (privacy + staleness); a failed frame is simply dropped
        # by the capture loop, which is the documented behaviour.
        payload = {"agent_id": str(agent_id), "image": image_b64}
        return self._post(f"{self.base_url}/inventory/api/screen/upload/", payload, timeout=30)

    # -- queued emitters -------------------------------------------------------
    def submit_inventory(self, agent_id, hardware, software=None):
        payload = {
            "agent_id": agent_id,
            "hardware": hardware,
            "software": software or [],
        }
        return self._emit(
            "inventory", payload,
            direct=lambda: self._post(
                f"{self.base_url}/inventory/api/inventory/submit/",
                payload, timeout=60,
            ),
        )

    def send_command_result(self, command_id, status, result=None, error="",
                            lease_id=""):
        from vant.modules.commands.executor import map_server_status
        import json as _json

        result = dict(result or {})
        result.setdefault("internal_status", status)
        if isinstance(error, dict):
            result.setdefault("error_code", error.get("code"))
            error = _json.dumps(error, sort_keys=True)
        payload = {
            "command_id": command_id,
            "status": map_server_status(status),
            "result": result,
            "error": error or "",
            "lease_id": lease_id or "",
        }
        # Deterministic dedup: re-reporting the same outcome after a crash
        # (command state store) re-enqueues the same id and is absorbed by
        # the queue/tombstone instead of duplicating delivery. Distinct
        # status transitions (received -> completed) hash differently.
        return self._emit(
            "command_result", payload,
            dedup_id=_content_dedup("command_result", payload),
            direct=lambda: self._post(
                f"{self.base_url}/inventory/api/command-result/", payload
            ),
        )

    def upload_processes(self, agent_id, processes, connections,
                         events=None, collector=None):
        payload = {
            "agent_id": agent_id,
            "processes": processes,
            "connections": connections,
        }
        if events is not None:
            payload["events"] = events
        if collector is not None:
            payload["collector"] = collector
        return self._emit(
            "processes", payload,
            direct=lambda: self._post(
                f"{self.base_url}/inventory/api/processes/upload/",
                payload, timeout=30,
            ),
        )

    def ingest_logs(self, events):
        if not self.enrolled:
            raise PermissionError("agent not enrolled: refusing telemetry (fail-closed)")
        if not events:
            return {"ok": True, "inserted": 0}
        if self.queue is not None:
            dedup = self.queue.enqueue("logs", {"events": events})
            return {"ok": True, "queued": True, "dedup_id": dedup,
                    "events": len(events)}
        resp = self._post(f"{self.base_url}/logs/api/ingest/bulk/", {"events": events}, timeout=30)
        resp.raise_for_status()
        return resp.json()

    def upsert_source(self, source):
        return self._emit(
            "source_upsert", source,
            dedup_id=_content_dedup("source_upsert", source),
            direct=lambda: self._post(f"{self.base_url}/logs/api/agent/sources/", source),
        )

    def report_services(self, agent_id, services):
        payload = {"agent_id": agent_id, "services": services}
        return self._emit(
            "services", payload,
            direct=lambda: self._post(
                f"{self.base_url}/inventory/api/agents/{agent_id}/services/report/",
                payload, timeout=30,
            ),
        )

    def submit_dlp_threats(self, token, agent_id, incidents):
        # Minimization: never persist file contents in the offline queue.
        # The legacy direct path enriched incidents with file_content_base64;
        # queued incidents carry metadata/fingerprints only.
        clean = [
            {k: v for k, v in dict(inc).items() if k != "file_content_base64"}
            for inc in incidents or []
        ]
        payload = {"agent_id": agent_id, "incidents": clean}
        fingerprints = sorted(
            str(inc.get("fingerprint", "")) for inc in clean
        )
        dedup = (
            _content_dedup("dlp_threats", {"agent_id": agent_id,
                                           "fingerprints": fingerprints})
            if fingerprints and all(fingerprints) else None
        )
        return self._emit(
            "dlp_threats", payload, dedup_id=dedup,
            direct=lambda: self._post(
                f"{self.base_url}/aegis/api/agent/dlp/threats/",
                payload, timeout=120,
            ),
        )
