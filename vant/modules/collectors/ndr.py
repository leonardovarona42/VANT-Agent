"""Endpoint NDR/XDR/UEBA collector: flow/DNS/TLS metadata + behaviour (#18).

Privacy by default: no packet payload is ever captured or forwarded.
DNS/TLS come only from administrator-allowlisted local log sources
(JSON lines) and are reduced to metadata fields; flow comes from the
OS connection table (psutil) as metadata.  Behaviour signals (UEBA)
are derived locally: authentication failures, beacon-like periodicity,
rare outbound ports and DNS volume anomalies.  Everything is bounded
by a ResourceBudget and validated against telemetry schema v1 before
it leaves the collector; invalid events are counted, never sent.
"""
from __future__ import annotations

import ipaddress
import json
import platform
import re
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from vant.modules.collectors.base import CollectorBase
from vant.modules.telemetry.budget import BudgetTracker, ResourceBudget, capability_report
from vant.modules.telemetry.schema import normalize_batch, redact_text

_PAYLOAD_FIELDS = {"payload", "data", "query_string", "body", "content",
                   "packet", "raw", "headers", "cookie", "authorization"}
_AUTH_FAIL = re.compile(
    r"(failed password|authentication failure|logon failure|"
    r"failed logon|invalid user|event[_ ]?id\D*4625)", re.I)
_COMMON_PORTS = {53, 80, 123, 443, 465, 587, 993, 995, 3389, 22, 25, 143, 110}


def _now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _domain_allowed(domain, allowlist, denylist):
    domain = str(domain or "").strip().lower().rstrip(".")
    if not domain or len(domain) > 253:
        return False
    if any(domain == d or domain.endswith("." + d) for d in denylist):
        return False
    if allowlist:
        return any(domain == d or domain.endswith("." + d) for d in allowlist)
    return True


def _redact_domain(domain, mode):
    domain = str(domain or "").lower()
    if mode == "registrable":
        parts = domain.split(".")
        return ".".join(parts[-2:]) if len(parts) > 2 else domain
    if mode == "hash":
        import hashlib
        return "sha256:" + hashlib.sha256(domain.encode()).hexdigest()[:16]
    return domain


class NDRCollector(CollectorBase):
    source_type = "ndr"

    def __init__(self, cfg=None, agent_cfg=None, connections_fn=None,
                 queue_pressure_fn=None):
        super().__init__(cfg, agent_cfg)
        cfg = self.cfg
        self.budget = BudgetTracker(ResourceBudget.from_config(cfg.get("budget", cfg)))
        self.max_events = self.budget.budget.max_events_per_cycle
        self.allow_domains = [str(d).lower() for d in cfg.get("allow_domains") or []]
        self.deny_domains = [str(d).lower() for d in cfg.get("deny_domains") or []]
        self.domain_redaction = str(cfg.get("domain_redaction", "none")).lower()
        self._connections_fn = connections_fn
        self._queue_pressure_fn = queue_pressure_fn
        self._seen_flows = set()
        self._flow_times = defaultdict(list)
        self._offsets = {}
        self.stats = {"invalid_dropped": 0, "payload_fields_stripped": 0,
                      "cycles": 0, "degraded": 0}

    # -- sources ---------------------------------------------------------
    def _connections(self):
        if self._connections_fn is not None:
            return list(self._connections_fn())
        import psutil
        out = []
        for conn in psutil.net_connections(kind="inet"):
            out.append({
                "protocol": "tcp" if conn.type.name == "SOCK_STREAM" else "udp",
                "local_ip": conn.laddr.ip if conn.laddr else "",
                "local_port": conn.laddr.port if conn.laddr else 0,
                "remote_ip": conn.raddr.ip if conn.raddr else "",
                "remote_port": conn.raddr.port if conn.raddr else 0,
                "state": conn.status or "", "pid": conn.pid,
            })
        return out

    def _read_json_lines(self, path, limit):
        """Bounded tail read with offset tracking; metadata only."""
        p = Path(path)
        try:
            size = p.stat().st_size
        except OSError:
            return []
        offset = self._offsets.get(str(p), 0)
        if offset > size:  # rotated
            offset = 0
        rows = []
        try:
            with p.open("rb") as fh:
                fh.seek(offset)
                data = fh.read(1024 * 1024)
                self._offsets[str(p)] = offset + len(data)
        except OSError:
            return []
        for line in data.decode("utf-8", "replace").splitlines():
            if len(rows) >= limit:
                break
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if isinstance(row, dict):
                stripped = _PAYLOAD_FIELDS & set(row)
                if stripped:
                    self.stats["payload_fields_stripped"] += len(stripped)
                    row = {k: v for k, v in row.items() if k not in _PAYLOAD_FIELDS}
                rows.append(row)
        return rows

    def _read_text_lines(self, path, limit):
        p = Path(path)
        try:
            lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return []
        return lines[-limit:]

    # -- event builders ----------------------------------------------------
    def _event(self, category, message, payload, severity="info", tags=None):
        return {"source_type": self.source_type, "source_name": "vant-ndr",
                "host_name": self.agent_cfg.get("host_name", platform.node()),
                "event_time": _now(), "severity": severity,
                "event_category": category, "message": redact_text(message),
                "raw_payload": {"schema_version": 1, **payload},
                "tags": ["ndr"] + (tags or [])}

    def flow_events(self, connections):
        events = []
        for conn in connections[: self.max_events * 2]:
            remote = str(conn.get("remote_ip") or "")
            if not remote:
                continue
            try:
                ip = ipaddress.ip_address(remote)
            except ValueError:
                continue
            key = (conn.get("protocol"), conn.get("local_ip"),
                   conn.get("local_port"), remote, conn.get("remote_port"),
                   conn.get("pid"))
            if key in self._seen_flows:
                continue
            self._seen_flows.add(key)
            if len(self._seen_flows) > 20000:
                self._seen_flows = set(list(self._seen_flows)[-10000:])
            direction = "outbound"
            try:
                if ip.is_private and ipaddress.ip_address(
                        str(conn.get("local_ip") or "0.0.0.0")).is_global:
                    direction = "inbound"
            except ValueError:
                pass
            payload = {"protocol": conn.get("protocol", ""),
                       "local_ip": conn.get("local_ip", ""),
                       "local_port": conn.get("local_port", 0),
                       "remote_ip": remote,
                       "remote_port": conn.get("remote_port", 0),
                       "state": conn.get("state", ""), "pid": conn.get("pid"),
                       "direction": direction, "payload_captured": False}
            events.append(self._event(
                "network.flow", f"{direction} flow to {remote}:{conn.get('remote_port')}",
                payload, tags=["flow"]))
            # UEBA: rare outbound port + beacon periodicity
            port = int(conn.get("remote_port") or 0)
            if direction == "outbound" and port and port not in _COMMON_PORTS \
                    and not ip.is_private:
                events.append(self._event(
                    "ueba.rare_outbound_port",
                    f"outbound connection to uncommon port {port}",
                    {**payload, "signal": "rare_outbound_port"},
                    severity="medium", tags=["ueba", "xdr"]))
            times = self._flow_times[(remote, port)]
            times.append(time.monotonic())
            del times[:-12]
            if len(times) >= 5:
                gaps = [b - a for a, b in zip(times, times[1:])]
                if gaps and max(gaps) - min(gaps) <= max(1.0, 0.1 * (sum(gaps) / len(gaps))):
                    events.append(self._event(
                        "ueba.beaconing_suspected",
                        f"periodic connections to {remote}:{port}",
                        {**payload, "signal": "beaconing",
                         "observations": len(times)},
                        severity="high", tags=["ueba", "xdr"]))
                    times.clear()
        return events

    def dns_events(self, rows):
        events, counts = [], Counter()
        for row in rows:
            domain = str(row.get("query") or row.get("domain") or row.get("qname") or "")
            if not _domain_allowed(domain, self.allow_domains, self.deny_domains):
                continue
            counts[domain.lower()] += 1
            events.append(self._event(
                "dns.query", f"DNS query {domain}",
                {"domain": _redact_domain(domain, self.domain_redaction),
                 "qtype": str(row.get("qtype") or row.get("type") or "")[:16],
                 "rcode": str(row.get("rcode") or "")[:16],
                 "answers": [str(a)[:64] for a in (row.get("answers") or [])][:8],
                 "payload_captured": False}, tags=["dns"]))
        threshold = int(self.cfg.get("dns_volume_threshold", 100))
        for domain, count in counts.items():
            if count >= threshold:
                events.append(self._event(
                    "ueba.dns_volume_anomaly",
                    f"DNS volume anomaly for {domain}: {count} queries",
                    {"domain": _redact_domain(domain, self.domain_redaction),
                     "queries": count, "signal": "dns_volume"},
                    severity="medium", tags=["ueba", "xdr"]))
        return events

    def tls_events(self, rows):
        events = []
        for row in rows:
            sni = str(row.get("sni") or row.get("server_name") or "")
            if sni and not _domain_allowed(sni, self.allow_domains, self.deny_domains):
                continue
            events.append(self._event(
                "tls.handshake", f"TLS handshake {sni or row.get('remote_ip','')}",
                {"sni": _redact_domain(sni, self.domain_redaction),
                 "tls_version": str(row.get("tls_version") or row.get("version") or "")[:16],
                 "ja3": str(row.get("ja3") or "")[:64],
                 "remote_ip": str(row.get("remote_ip") or "")[:64],
                 "remote_port": int(row.get("remote_port") or 443),
                 "payload_captured": False}, tags=["tls"]))
        return events

    def auth_events(self, lines):
        failures = [l for l in lines if _AUTH_FAIL.search(l)]
        if not failures:
            return []
        severity = "high" if len(failures) >= 10 else "medium"
        return [self._event(
            "authentication.failure",
            f"{len(failures)} local authentication failures observed",
            {"failures": len(failures), "signal": "auth_failures",
             "sample_redacted": redact_text(failures[-1], 256)},
            severity=severity, tags=["ueba", "auth"])]

    # -- collect -----------------------------------------------------------
    def collect(self):
        if not self.cfg.get("enabled", False):
            return []
        if not self.budget.may_run():
            return []
        self.stats["cycles"] += 1
        events = []
        try:
            if self.cfg.get("flow_enabled", True):
                events += self.flow_events(self._connections())
        except Exception as exc:  # degraded, honest, no exception text leak
            self.stats["degraded"] += 1
            events.append(self._event(
                "network.collector_health", "flow collection degraded",
                {"collector_status": "degraded", "error_type": type(exc).__name__},
                severity="medium", tags=["collector-health"]))
        if self.cfg.get("dns_log_path"):
            events += self.dns_events(
                self._read_json_lines(self.cfg["dns_log_path"], self.max_events))
        if self.cfg.get("tls_log_path"):
            events += self.tls_events(
                self._read_json_lines(self.cfg["tls_log_path"], self.max_events))
        if self.cfg.get("auth_log_path"):
            events += self.auth_events(
                self._read_text_lines(self.cfg["auth_log_path"], 2000))
        pressure = 0.0
        if self._queue_pressure_fn is not None:
            try:
                pressure = float(self._queue_pressure_fn())
            except Exception:
                pressure = 0.0
        events = self.budget.apply(events, queue_pressure=pressure)
        valid, rejected = normalize_batch(
            events, agent_id=str(self.agent_cfg.get("id", "")),
            host_name=self.agent_cfg.get("host_name", ""))
        self.stats["invalid_dropped"] += len(rejected)
        return valid

    def capability(self):
        report = capability_report()
        report["collector"] = "ndr"
        report["stats"] = dict(self.stats)
        report["budget"] = self.budget.metrics()
        return report
