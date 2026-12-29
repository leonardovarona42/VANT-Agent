"""Versioned telemetry schema, validation and export mappings (#5/#18).

Every native event is validated against schema v1 before it is sent.
Unknown fields never break delivery: they are preserved under
``extensions``.  Mappings to OCSF/ECS are documented translations, not a
claim of OCSF certification; CEF/JSON export is for gateway forwarding.
Tenant identity is never declared here: the server derives it from the
enrolled agent credential (#17).
"""
from __future__ import annotations

import hashlib
import json
import re
import threading
from datetime import datetime, timezone

SCHEMA_VERSION = 1
SEVERITIES = {"info", "low", "medium", "high", "critical", "warning", "error"}
REQUIRED = ("source_type", "source_name", "event_time", "severity",
            "event_category", "message")
KNOWN_FIELDS = set(REQUIRED) | {
    "host_name", "host_ip", "agent_id", "raw_payload", "tags",
    "schema_version", "sequence", "collected_at", "idempotency_key",
    "extensions",
}
_SECRET_RE = re.compile(
    r"(?i)(password|passwd|secret|token|api[_-]?key|authorization)\s*[:=]\s*\S+")
_counter_lock = threading.Lock()
_counter = 0


def next_sequence() -> int:
    global _counter
    with _counter_lock:
        _counter += 1
        return _counter


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def redact_text(value, limit=512):
    text = _SECRET_RE.sub(r"\1=[redacted]", str(value or ""))
    return text[:limit]


def validate_event(event) -> list:
    """Return schema errors; empty list means valid. Never raises."""
    errors = []
    if not isinstance(event, dict):
        return ["event must be an object"]
    for field in REQUIRED:
        if not str(event.get(field) or "").strip():
            errors.append(f"missing required field: {field}")
    if event.get("severity") and str(event["severity"]).lower() not in SEVERITIES:
        errors.append(f"unknown severity: {event['severity']}")
    if event.get("raw_payload") is not None and not isinstance(event["raw_payload"], dict):
        errors.append("raw_payload must be an object")
    if event.get("tags") is not None and not isinstance(event["tags"], list):
        errors.append("tags must be a list")
    version = event.get("schema_version", SCHEMA_VERSION)
    if version != SCHEMA_VERSION:
        errors.append(f"unsupported schema_version: {version}")
    return errors


def normalize_event(event, *, agent_id="", host_name="", sequence=None):
    """Return a schema-v1 copy; raise ValueError on invalid input.

    Idempotency key is mandatory (never null): derived deterministically
    from content when the producer did not supply one, so redelivery of
    the same event is absorbed instead of duplicated.
    """
    errors = validate_event(event)
    if errors:
        raise ValueError("; ".join(errors))
    out = {k: v for k, v in event.items() if k in KNOWN_FIELDS}
    unknown = {k: v for k, v in event.items() if k not in KNOWN_FIELDS}
    if unknown:
        ext = dict(out.get("extensions") or {})
        ext.update(unknown)
        out["extensions"] = ext
    out["severity"] = str(out["severity"]).lower()
    if out["severity"] == "warning":
        out["severity"] = "medium"
    if out["severity"] == "error":
        out["severity"] = "high"
    out["message"] = redact_text(out["message"])
    out["schema_version"] = SCHEMA_VERSION
    out["sequence"] = int(sequence) if sequence is not None else next_sequence()
    out.setdefault("collected_at", _now())
    if agent_id:
        out["agent_id"] = str(agent_id)
    if host_name and not out.get("host_name"):
        out["host_name"] = host_name
    out.setdefault("tags", [])
    out["tags"] = [str(t)[:64] for t in out["tags"][:32]]
    if not out.get("idempotency_key"):
        body = json.dumps(
            {k: out.get(k) for k in ("source_type", "event_category",
                                     "event_time", "message", "raw_payload")},
            sort_keys=True, separators=(",", ":"), default=str)
        out["idempotency_key"] = hashlib.sha256(body.encode()).hexdigest()
    return out


def normalize_batch(events, *, agent_id="", host_name="", max_events=10000):
    """Validate a batch; invalid events are reported, never silently sent."""
    valid, rejected = [], []
    for event in list(events or [])[:max_events]:
        try:
            valid.append(normalize_event(event, agent_id=agent_id,
                                         host_name=host_name))
        except ValueError as exc:
            rejected.append({"errors": str(exc),
                             "source_type": (event or {}).get("source_type", "")
                             if isinstance(event, dict) else ""})
    return valid, rejected


_OCSF_CLASS = {
    "network": (4001, "Network Activity"), "dns": (4003, "DNS Activity"),
    "tls": (4001, "Network Activity"), "process": (1007, "Process Activity"),
    "fim": (1001, "File System Activity"),
    "authentication": (3002, "Authentication"),
    "infrastructure": (5001, "Device Inventory Info"),
}
_SEVERITY_ID = {"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}


def to_ocsf(event):
    e = normalize_event(event)
    prefix = e["event_category"].split(".")[0]
    class_uid, class_name = _OCSF_CLASS.get(prefix, (0, "Base Event"))
    return {
        "class_uid": class_uid, "class_name": class_name,
        "category_uid": class_uid // 1000 if class_uid else 0,
        "activity_id": 0, "type_uid": class_uid * 100 if class_uid else 0,
        "time": e["event_time"], "severity_id": _SEVERITY_ID.get(e["severity"], 0),
        "message": e["message"],
        "metadata": {"version": "1.0.0", "product": {"name": "VANT-Agent"},
                     "uid": e["idempotency_key"]},
        "device": {"hostname": e.get("host_name", ""), "ip": e.get("host_ip", "")},
        "unmapped": {"vant": e},
    }


def to_ecs(event):
    e = normalize_event(event)
    return {
        "@timestamp": e["event_time"],
        "event": {"category": [e["event_category"].split(".")[0]],
                  "action": e["event_category"], "severity": _SEVERITY_ID.get(e["severity"], 0),
                  "id": e["idempotency_key"], "sequence": e["sequence"],
                  "dataset": e["source_type"]},
        "message": e["message"],
        "host": {"name": e.get("host_name", ""), "ip": e.get("host_ip", "")},
        "agent": {"id": e.get("agent_id", ""), "type": "vant-agent",
                  "version": str(e["schema_version"])},
        "vant": e,
    }


def _cef_escape(value):
    return str(value or "").replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ")


def to_cef(event):
    e = normalize_event(event)
    severity = {"info": 1, "low": 3, "medium": 5, "high": 8, "critical": 10}[e["severity"]]
    ext = (f"rt={_cef_escape(e['event_time'])} shost={_cef_escape(e.get('host_name',''))} "
           f"externalId={e['idempotency_key']} cat={_cef_escape(e['event_category'])}")
    return (f"CEF:0|VANT|VANT-Agent|1|{_cef_escape(e['event_category'])}|"
            f"{_cef_escape(e['message'])}|{severity}|{ext}")


def export_events(events, fmt="json"):
    fmt = str(fmt or "json").lower()
    if fmt == "cef":
        return "\n".join(to_cef(e) for e in events)
    mapper = {"json": normalize_event, "ocsf": to_ocsf, "ecs": to_ecs}.get(fmt)
    if mapper is None:
        raise ValueError(f"unsupported export format: {fmt}")
    return json.dumps([mapper(e) for e in events], sort_keys=True, default=str)
