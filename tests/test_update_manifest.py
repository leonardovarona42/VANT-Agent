import hashlib
import json

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vant.modules.delivery.updates import _canonical, verify_package, verify_update_manifest


def signed_manifest(private_key, package, version="2.0.0"):
    manifest = {"version": version, "sha256": hashlib.sha256(package).hexdigest()}
    manifest["signature"] = private_key.sign(_canonical(manifest)).hex()
    return manifest


def public_hex(private_key):
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ).hex()


def test_ed25519_manifest_and_package_verification(tmp_path):
    private = Ed25519PrivateKey.generate()
    package = b"vant-agent release artifact"
    path = tmp_path / "agent.zip"
    path.write_bytes(package)
    manifest = signed_manifest(private, package)
    assert verify_update_manifest(
        manifest, current_version="1.9.0", min_version="1.5.0",
        ed25519_public_key=public_hex(private),
    )
    assert verify_package(path, manifest)


def test_update_manifest_rejects_hmac_even_if_key_supplied():
    with pytest.raises(ValueError, match="HMAC"):
        verify_update_manifest(
            {"version": "2.0", "sha256": "a" * 64, "signature": "00"},
            current_version="1.0", hmac_key="legacy-shared-secret",
        )


def test_update_manifest_rejects_tampering():
    private = Ed25519PrivateKey.generate()
    manifest = signed_manifest(private, b"release")
    manifest["version"] = "3.0"
    with pytest.raises(Exception):
        verify_update_manifest(
            manifest, current_version="1.0",
            ed25519_public_key=public_hex(private),
        )


def test_update_manifest_rejects_downgrade_and_malformed_versions():
    private = Ed25519PrivateKey.generate()
    manifest = signed_manifest(private, b"release", version="1.0")
    with pytest.raises(ValueError, match="downgrade"):
        verify_update_manifest(
            manifest, current_version="1.0",
            ed25519_public_key=public_hex(private),
        )
    with pytest.raises(ValueError, match="version"):
        verify_update_manifest(
            {**manifest, "version": "2.0rc1"}, current_version="1.0",
            ed25519_public_key=public_hex(private),
        )


def test_package_hash_mismatch_is_rejected(tmp_path):
    private = Ed25519PrivateKey.generate()
    manifest = signed_manifest(private, b"expected")
    path = tmp_path / "agent.zip"
    path.write_bytes(b"tampered")
    with pytest.raises(ValueError, match="hash mismatch"):
        verify_package(path, manifest)
