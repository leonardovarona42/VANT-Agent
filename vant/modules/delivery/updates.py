"""Signed update manifest verification (#8).

Ed25519 when `cryptography` is available; otherwise HMAC-SHA256 with the
enrolled key. HMAC is a documented limitation: it proves origin only to
holders of the shared key, unlike a public-key signature. Unsigned,
modified, downgraded or below-minimum manifests are rejected fail-closed.
"""
import hashlib, hmac, json

def _canonical(manifest):
    return json.dumps({k: manifest[k] for k in sorted(manifest) if k != "signature"},
                      separators=(",", ":"), sort_keys=True).encode()

def _ver(v):
    return tuple(int(x) for x in str(v).split(".") if x.isdigit())

def verify_update_manifest(manifest, *, current_version, min_version="0",
                           ed25519_public_key=None, hmac_key=None):
    if not isinstance(manifest, dict) or not manifest.get("signature"):
        raise ValueError("unsigned update manifest rejected")
    if not manifest.get("version") or not manifest.get("sha256"):
        raise ValueError("incomplete update manifest rejected")
    if _ver(manifest["version"]) <= _ver(current_version):
        raise ValueError("downgrade/same-version update rejected (anti-rollback)")
    if _ver(manifest["version"]) < _ver(min_version):
        raise ValueError("update below minimum supported version rejected")
    data, sig = _canonical(manifest), manifest["signature"]
    if ed25519_public_key is not None:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        key = (ed25519_public_key if isinstance(ed25519_public_key, Ed25519PublicKey)
               else Ed25519PublicKey.from_public_bytes(bytes.fromhex(ed25519_public_key)))
        key.verify(bytes.fromhex(sig), data)  # raises on tamper
    elif hmac_key:
        expected = hmac.new(hmac_key.encode() if isinstance(hmac_key, str) else hmac_key,
                            data, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, sig):
            raise ValueError("update manifest signature mismatch")
    else:
        raise ValueError("no verification key configured (fail-closed)")
    return True

def verify_package(path, manifest):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""): h.update(chunk)
    if not hmac.compare_digest(h.hexdigest(), manifest["sha256"]):
        raise ValueError("update package hash mismatch")
    return True
