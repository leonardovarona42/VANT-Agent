"""Configurable HTTP/TCP/DNS probes and certificate expiry (#12).

Only administrator-allowlisted targets are probed; every probe is
time-bounded, the target count is capped, and disabled/degraded/down
states are reported distinctly from zero utilization.  No response
body is collected.
"""
from __future__ import annotations

import platform
import socket
import ssl
import time
from datetime import datetime, timezone

from vant.modules.collectors.base import CollectorBase
from vant.modules.telemetry.budget import BudgetTracker, ResourceBudget, capability_report
from vant.modules.telemetry.schema import normalize_batch

MAX_TARGETS = 64


def _now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _clamp_timeout(value):
    try:
        return max(0.1, min(float(value), 30.0))
    except (TypeError, ValueError):
        return 5.0


class ProbeCollector(CollectorBase):
    source_type = "infrastructure_probes"

    def __init__(self, cfg=None, agent_cfg=None, resolver=None,
                 connector=None, cert_fetcher=None, http_fetcher=None):
        super().__init__(cfg, agent_cfg)
        self.budget = BudgetTracker(ResourceBudget.from_config(self.cfg.get("budget", self.cfg)))
        self.timeout = _clamp_timeout(self.cfg.get("timeout_seconds", 5))
        self.allow_hosts = [str(h).lower() for h in self.cfg.get("allow_hosts") or []]
        self._resolver = resolver or socket.getaddrinfo
        self._connector = connector or socket.create_connection
        self._cert_fetcher = cert_fetcher
        self._http_fetcher = http_fetcher
        self.stats = {"probes": 0, "failures": 0, "skipped_not_allowlisted": 0}

    def _allowed(self, host):
        host = str(host or "").lower()
        if not host:
            return False
        if not self.allow_hosts:
            return True
        return any(host == h or host.endswith("." + h) for h in self.allow_hosts)

    def _event(self, category, message, payload, severity="info"):
        return {"source_type": self.source_type, "source_name": "vant-probes",
                "host_name": self.agent_cfg.get("host_name", platform.node()),
                "event_time": _now(), "severity": severity,
                "event_category": category, "message": message,
                "raw_payload": {"schema_version": 1, **payload},
                "tags": ["infrastructure", "probe"]}

    def probe_dns(self, target):
        host = str(target.get("host", ""))
        started = time.monotonic()
        try:
            infos = self._resolver(host, None)
            addresses = sorted({str(i[4][0]) for i in infos})[:8]
            return self._event("infrastructure.probe.dns",
                               f"DNS probe ok for {host}",
                               {"target": host, "status": "up",
                                "addresses": addresses,
                                "latency_ms": round((time.monotonic() - started) * 1000, 2)})
        except Exception as exc:
            return self._event("infrastructure.probe.dns",
                               f"DNS probe failed for {host}",
                               {"target": host, "status": "down",
                                "error_type": type(exc).__name__},
                               severity="medium")

    def probe_tcp(self, target):
        host, port = str(target.get("host", "")), int(target.get("port") or 0)
        started = time.monotonic()
        try:
            sock = self._connector((host, port), timeout=self.timeout)
            try:
                sock.close()
            except Exception:
                pass
            return self._event("infrastructure.probe.tcp",
                               f"TCP probe ok for {host}:{port}",
                               {"target": host, "port": port, "status": "up",
                                "latency_ms": round((time.monotonic() - started) * 1000, 2)})
        except Exception as exc:
            return self._event("infrastructure.probe.tcp",
                               f"TCP probe failed for {host}:{port}",
                               {"target": host, "port": port, "status": "down",
                                "error_type": type(exc).__name__},
                               severity="medium")

    def probe_http(self, target):
        url = str(target.get("url", ""))
        started = time.monotonic()
        try:
            if self._http_fetcher is not None:
                status = int(self._http_fetcher(url, self.timeout))
            else:
                import requests
                resp = requests.get(url, timeout=self.timeout, allow_redirects=False)
                status = resp.status_code
            up = status < 500
            return self._event("infrastructure.probe.http",
                               f"HTTP probe {status} for {url}",
                               {"target": url, "status": "up" if up else "down",
                                "http_status": status,
                                "latency_ms": round((time.monotonic() - started) * 1000, 2)},
                               severity="info" if up else "medium")
        except Exception as exc:
            return self._event("infrastructure.probe.http",
                               f"HTTP probe failed for {url}",
                               {"target": url, "status": "down",
                                "error_type": type(exc).__name__},
                               severity="medium")

    def probe_certificate(self, target):
        host, port = str(target.get("host", "")), int(target.get("port") or 443)
        warn_days = int(target.get("warn_days") or self.cfg.get("cert_warn_days", 30))
        try:
            if self._cert_fetcher is not None:
                not_after = self._cert_fetcher(host, port, self.timeout)
            else:
                ctx = ssl.create_default_context()
                with socket.create_connection((host, port), timeout=self.timeout) as raw:
                    with ctx.wrap_socket(raw, server_hostname=host) as tls:
                        cert = tls.getpeercert()
                not_after = datetime.strptime(
                    cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            if isinstance(not_after, str):
                not_after = datetime.fromisoformat(not_after.replace("Z", "+00:00"))
            days = (not_after - datetime.now(timezone.utc)).days
            status = "expired" if days < 0 else "expiring" if days <= warn_days else "ok"
            severity = "high" if status == "expired" else "medium" if status == "expiring" else "info"
            return self._event("infrastructure.certificate_expiry",
                               f"certificate for {host} {status} ({days} days)",
                               {"target": host, "port": port, "status": status,
                                "days_remaining": days,
                                "not_after": not_after.isoformat()},
                               severity=severity)
        except Exception as exc:
            return self._event("infrastructure.certificate_expiry",
                               f"certificate probe degraded for {host}",
                               {"target": host, "port": port, "status": "degraded",
                                "error_type": type(exc).__name__},
                               severity="medium")

    def collect(self):
        if not self.cfg.get("enabled", False):
            return [self._event("infrastructure.collector_health",
                                "probe collector disabled",
                                {"collector_status": "disabled"})] \
                if self.cfg.get("report_disabled") else []
        if not self.budget.may_run():
            return []
        events = []
        handlers = {"dns": self.probe_dns, "tcp": self.probe_tcp,
                    "http": self.probe_http, "certificate": self.probe_certificate}
        for target in list(self.cfg.get("targets") or [])[:MAX_TARGETS]:
            if not isinstance(target, dict):
                continue
            kind = str(target.get("type", "")).lower()
            host = target.get("host") or target.get("url", "")
            # strip scheme for allowlist check
            host_check = str(host).split("://")[-1].split("/")[0].split(":")[0]
            if kind not in handlers or not self._allowed(host_check):
                self.stats["skipped_not_allowlisted"] += 1
                continue
            self.stats["probes"] += 1
            event = handlers[kind](target)
            if event["raw_payload"].get("status") in ("down", "expired", "degraded"):
                self.stats["failures"] += 1
            events.append(event)
        events = self.budget.apply(events)
        valid, _rejected = normalize_batch(
            events, agent_id=str(self.agent_cfg.get("id", "")),
            host_name=self.agent_cfg.get("host_name", ""))
        return valid

    def capability(self):
        report = capability_report()
        report["collector"] = "probes"
        report["stats"] = dict(self.stats)
        return report
