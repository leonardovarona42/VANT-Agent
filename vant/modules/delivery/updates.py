"""Fail-closed Ed25519 update manifest and package verification.

HMAC is deliberately not accepted: an endpoint-held shared secret would let
a compromised endpoint forge releases for the entire fleet.
"""
import hashlib
import hmac
import json
import re


def _canonical(manifest):
    return json.dumps(
        {key: manifest[key] for key in sorted(manifest) if key != "signature"},
        separators=(",", ":"), sort_keys=True, ensure_ascii=False,
    ).encode("utf-8")


def _ver(value):
    text = str(value).strip().lstrip("v")
    if not text or not re.fullmatch(r"\\d+(?:\\.\\d+)*", text):
        raise ValueError("invalid numeric release version")
    return tuple(int(part) for part in text.split("."))


def _version_cmp(left, right):
    a, b = _ver(left), _ver(right)
    size = max(len(a), len(b))
    return (a + (0,) * (size - len(a))) > (b + (0,) * (size - len(b)))


def verify_update_manifest(
    manifest, *, current_version, min_version="0",
    ed25519_public_key=None, hmac_key=None,
):
    if not isinstance(manifest, dict) or not manifest.get("signature"):
        raise ValueError("unsigned update manifest rejected")
    if hmac_key is not None:
        raise ValueError("legacy HMAC update signatures are forbidden; Ed25519 required")
    if ed25519_public_key is None:
        raise ValueError("Ed25519 public key is required")
    if not manifest.get("version") or not manifest.get("sha256"):
        raise ValueError("incomplete update manifest rejected")
    if not re.fullmatch(r"[0-9a-fA-F]{64}", str(manifest["sha256"])):
        raise ValueError("invalid package SHA-256")
    if not _version_cmp(manifest["version"], current_version):
        raise ValueError("downgrade/same-version update rejected (anti-rollback)")
    if _version_cmp(min_version, manifest["version"]):
        raise ValueError("update below minimum supported version rejected")
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        key_bytes = (
            ed25519_public_key
            if isinstance(ed25519_public_key, bytes)
            else bytes.fromhex(str(ed25519_public_key))
        )
        key = Ed25519PublicKey.from_public_bytes(key_bytes)
        signature = bytes.fromhex(str(manifest["signature"]))
        key.verify(signature, _canonical(manifest))
    except ImportError as exc:
        raise ValueError("Ed25519 verification dependency unavailable") from exc
    except (ValueError, TypeError) as exc:
        raise ValueError("invalid Ed25519 update signature") from exc
    return True


def verify_package(path, manifest):
    expected = str(manifest.get("sha256", "")).lower()
    if not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise ValueError("invalid package SHA-256")
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(65536), b""):
            digest.update(chunk)
    if not hmac.compare_digest(digest.hexdigest(), expected):
        raise ValueError("update package hash mismatch")
    return True
