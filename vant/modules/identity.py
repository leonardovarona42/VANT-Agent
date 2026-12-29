"""Agent credential lifecycle, client side (#9/#17).

The server owns revocation, bulk-enrollment policy and token issuance;
this module owns the endpoint half: secure local storage (0600, atomic),
expiry/rotation detection, re-enrollment that deprecates the old
identity, and fail-closed behaviour on revoked/expired credentials.
Secrets are never logged or returned in status reports.
"""
from __future__ import annotations

import base64
import json
import os
import time
from pathlib import Path


def _b64url_decode(segment):
    segment += "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment.encode())


def token_claims(token):
    """Best-effort JWT payload decode (no trust: server verifies)."""
    try:
        parts = str(token or "").split(".")
        if len(parts) != 3:
            return {}
        claims = json.loads(_b64url_decode(parts[1]))
        return claims if isinstance(claims, dict) else {}
    except Exception:
        return {}


def token_expiry(token):
    exp = token_claims(token).get("exp")
    try:
        return float(exp) if exp is not None else None
    except (TypeError, ValueError):
        return None


class CredentialLifecycle:
    def __init__(self, state_path, *, rotate_before_seconds=86400,
                 max_age_seconds=30 * 86400):
        self.state_path = Path(state_path)
        self.rotate_before = max(0, int(rotate_before_seconds))
        self.max_age = max(3600, int(max_age_seconds))
        self.state = self._load()

    def _load(self):
        try:
            value = json.loads(self.state_path.read_text(encoding="utf-8"))
            return value if isinstance(value, dict) else {}
        except (OSError, ValueError):
            return {}

    def _save(self):
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.state, sort_keys=True), encoding="utf-8")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, self.state_path)
        try:
            os.chmod(self.state_path, 0o600)
        except OSError:
            pass

    def enroll(self, *, agent_id, tenant_id, token, now=None):
        """Record a server-issued identity; re-enrollment deprecates old."""
        now = time.time() if now is None else now
        if not agent_id or not tenant_id or not token:
            raise ValueError("enrollment requires server-issued agent_id, tenant_id and token")
        previous = self.state.get("current") or {}
        history = list(self.state.get("deprecated") or [])
        if previous.get("agent_id") and previous["agent_id"] != agent_id:
            history.append({"agent_id": previous["agent_id"],
                            "deprecated_at": now, "reason": "re_enrollment"})
        self.state = {
            "current": {"agent_id": str(agent_id), "tenant_id": str(tenant_id),
                        "token": str(token), "enrolled_at": now,
                        "expires_at": token_expiry(token)},
            "deprecated": history[-16:],
            "revoked": False,
        }
        self._save()
        return self.status(now=now)

    def mark_revoked(self, reason="server_revoked"):
        self.state["revoked"] = True
        self.state["revoked_reason"] = str(reason)[:128]
        current = self.state.get("current") or {}
        current.pop("token", None)  # revoked credential is destroyed locally
        self.state["current"] = current
        self._save()

    def status(self, now=None):
        now = time.time() if now is None else now
        current = self.state.get("current") or {}
        expires = current.get("expires_at") or token_expiry(current.get("token", ""))
        enrolled_at = current.get("enrolled_at") or now
        expired = bool(expires and now >= expires)
        rotation_due = bool(
            current.get("token") and not self.state.get("revoked") and (
                expired
                or (expires and now >= expires - self.rotate_before)
                or now - enrolled_at >= self.max_age))
        return {
            "enrolled": bool(current.get("token")) and not self.state.get("revoked"),
            "agent_id": current.get("agent_id", ""),
            "tenant_id": current.get("tenant_id", ""),
            "revoked": bool(self.state.get("revoked")),
            "expired": expired,
            "rotation_due": rotation_due,
            "expires_at": expires,
            "deprecated_identities": len(self.state.get("deprecated") or []),
            # deliberately no token/secret material in status
        }

    def usable_token(self, now=None):
        """Fail-closed: revoked/expired credentials are never presented."""
        status = self.status(now=now)
        if not status["enrolled"] or status["expired"]:
            return ""
        return (self.state.get("current") or {}).get("token", "")


def validate_bulk_enrollment_policy(policy):
    """Validate a per-tenant bulk-enrollment policy before use (#9)."""
    policy = policy or {}
    errors = []
    if not policy.get("tenant_id"):
        errors.append("tenant_id required (server-issued)")
    max_agents = policy.get("max_agents")
    if not isinstance(max_agents, int) or not (1 <= max_agents <= 100000):
        errors.append("max_agents must be an int in 1..100000")
    ttl = policy.get("token_ttl_seconds")
    if not isinstance(ttl, int) or not (60 <= ttl <= 7 * 86400):
        errors.append("token_ttl_seconds must be an int in 60..604800")
    if policy.get("single_use") is not True:
        errors.append("bulk enrollment tokens must be single_use")
    return errors
