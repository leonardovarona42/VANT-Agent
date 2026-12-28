"""Ed25519 signed command envelopes (#13) + signed approval (#16).

Authentication (bearer token on the pull channel) is not authorization:
every command must carry a valid signature from a locally pinned key
over the canonical envelope, or it is rejected before any handler.
"""
import copy

import pytest

from tests.test_commands import NOW, TEST_SEED, cmd, executor, make_config, poller
from vant.modules.commands import CommandStateStore
from vant.modules.commands.signing import (
    CommandSignatureError,
    ed25519_sign,
    ed25519_verify,
    public_key_from_seed,
    sign_command,
    verify_command_signature,
)

OTHER_SEED = bytes(range(32, 64))


def signed(command_type="block_ip", payload=None, **kwargs):
    payload = payload if payload is not None else {"ip": "203.0.113.9"}
    return cmd(command_type, payload, **kwargs)


class TestEd25519Primitive:
    def test_rfc8032_test_vector_1(self):
        seed = bytes.fromhex(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        public_key, signature = ed25519_sign(seed, b"")
        assert public_key.hex() == (
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        assert signature.hex() == (
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
        assert ed25519_verify(public_key, b"", signature)

    def test_tampered_message_or_signature_rejected(self):
        public_key, signature = ed25519_sign(TEST_SEED, b"envelope")
        assert not ed25519_verify(public_key, b"envelope!", signature)
        bad = bytes([signature[0] ^ 1]) + signature[1:]
        assert not ed25519_verify(public_key, b"envelope", bad)

    def test_small_order_public_key_rejected(self):
        # Identity point encoding (y=1) must never validate a signature.
        identity = b"\x01" + b"\x00" * 31
        assert not ed25519_verify(identity, b"x", b"\x00" * 64)

    def test_wrong_lengths_rejected(self):
        public_key, signature = ed25519_sign(TEST_SEED, b"x")
        assert not ed25519_verify(public_key[:31], b"x", signature)
        assert not ed25519_verify(public_key, b"x", signature[:63])


class TestEnvelopeVerification:
    def test_valid_signed_destructive_command_executes_dry_run(self):
        outcome = executor().execute(signed())
        assert outcome.status == "completed"
        assert outcome.result["dry_run"] is True

    def test_unsigned_rejected_even_with_channel_auth(self, tmp_path):
        # Poller has a valid token/agent/tenant; that authenticates the
        # channel but does not authorize an unsigned command.
        from tests.test_commands import FakeClient
        client = FakeClient([cmd("block_ip", {"ip": "203.0.113.9"}, sign=False)])
        summary = poller(tmp_path, client).poll_once()
        assert summary["executed"] == 1
        result = [r for r in client.results if r[1] != "received"][0]
        assert result[1] == "rejected"
        assert result[2]["error_code"] == "unsigned_command"

    def test_no_pinned_key_fails_closed(self):
        cfg = make_config(commands={"signing": {"required": True,
                                                "public_keys": {}}})
        outcome = executor(cfg).execute(signed())
        assert outcome.status == "rejected"
        assert outcome.error["code"] == "signing_key_not_configured"

    def test_tampered_payload_rejected(self):
        command = signed()
        command["payload"] = {"ip": "198.51.100.7"}  # swap target post-signing
        outcome = executor().execute(command)
        assert outcome.error["code"] == "params_mismatch"

    def test_tampered_action_rejected(self):
        command = signed("list_services", {})
        command["command_type"] = "restart_agent"
        outcome = executor().execute(command)
        assert outcome.error["code"] == "action_mismatch"

    def test_signature_from_unpinned_key_rejected(self):
        command = cmd("list_services", {}, sign=False)
        command = sign_command(
            command, OTHER_SEED, key_id="server-1", device_id="agent-1",
            tenant_id="tenant-1", issued_at=int(NOW), expires_at=int(NOW) + 900,
            nonce="nonce-attacker-0001")
        outcome = executor().execute(command)
        assert outcome.error["code"] == "invalid_signature"

    def test_unknown_key_id_rejected(self):
        outcome = executor().execute(signed(key_id="server-99"))
        assert outcome.error["code"] == "unknown_signing_key"

    def test_key_rotation_second_pinned_key_accepted(self):
        cfg = make_config()
        cfg["commands"]["signing"]["public_keys"]["server-2"] = \
            public_key_from_seed(OTHER_SEED).hex()
        command = cmd("list_services", {}, sign=False)
        command = sign_command(
            command, OTHER_SEED, key_id="server-2", device_id="agent-1",
            tenant_id="tenant-1", issued_at=int(NOW),
            expires_at=int(NOW) + 900, nonce="nonce-rotation-0001")
        ex = executor(cfg, handlers={"list_services": lambda p: {"ok": True}})
        assert ex.execute(command).status == "completed"

    def test_other_device_rejected(self):
        outcome = executor().execute(signed(device_id="agent-2"))
        assert outcome.error["code"] == "device_mismatch"

    def test_other_tenant_rejected(self):
        outcome = executor().execute(signed(tenant_id="tenant-2"))
        assert outcome.error["code"] == "tenant_mismatch"

    def test_expired_envelope_rejected(self):
        outcome = executor().execute(signed(
            issued_at=int(NOW) - 1000, expires_at=int(NOW) - 100))
        assert outcome.status == "expired"
        assert outcome.error["code"] == "command_expired"

    def test_excessive_signed_lifetime_rejected(self):
        outcome = executor().execute(signed(
            issued_at=int(NOW), expires_at=int(NOW) + 86400))
        assert outcome.error["code"] == "envelope_lifetime_too_long"

    def test_future_envelope_rejected(self):
        outcome = executor().execute(signed(
            issued_at=int(NOW) + 3600, expires_at=int(NOW) + 4500))
        assert outcome.error["code"] == "envelope_not_yet_valid"

    def test_destructive_without_signed_approval_rejected(self):
        outcome = executor().execute(signed(approval_id=None, approver=None))
        assert outcome.error["code"] == "approval_required"

    def test_read_only_without_approval_accepted(self):
        ex = executor(handlers={"list_services": lambda p: {"ok": True}})
        outcome = ex.execute(cmd("list_services", {},
                                 approval_id=None, approver=None))
        assert outcome.status == "completed"

    def test_payload_approval_must_match_signed_approval(self):
        outcome = executor().execute(signed(
            payload={"ip": "203.0.113.9", "approval_id": "approval-other"}))
        assert outcome.error["code"] == "approval_mismatch"

    def test_shell_types_rejected_even_if_signed(self):
        outcome = executor().execute(cmd("run_script", {"script": "id"}))
        assert outcome.error["code"] == "forbidden_command_type"

    def test_extra_envelope_key_rejected(self):
        command = signed()
        command["envelope"]["admin"] = True
        outcome = executor().execute(command)
        assert outcome.error["code"] == "invalid_envelope"


class TestReplay:
    def test_nonce_replay_under_fresh_command_id_rejected(self, tmp_path):
        store = CommandStateStore(tmp_path / "s.json", clock=lambda: NOW)
        ex = executor(state_store=store)
        first = signed(command_id="cmd-a", nonce="nonce-replay-000001")
        assert ex.execute(first).status == "completed"
        replay = signed(command_id="cmd-b", nonce="nonce-replay-000001")
        outcome = ex.execute(replay)
        assert outcome.error["code"] == "nonce_replay"

    def test_nonce_replay_rejected_across_restart(self, tmp_path):
        path = tmp_path / "s.json"
        store = CommandStateStore(path, clock=lambda: NOW)
        assert executor(state_store=store).execute(
            signed(nonce="nonce-restart-00001")).status == "completed"
        # New process: fresh store + executor over the same state file.
        reopened = CommandStateStore(path, clock=lambda: NOW)
        outcome = executor(state_store=reopened).execute(
            signed(command_id="cmd-2", nonce="nonce-restart-00001"))
        assert outcome.error["code"] == "nonce_replay"

    def test_invalid_signature_does_not_burn_nonce(self, tmp_path):
        store = CommandStateStore(tmp_path / "s.json", clock=lambda: NOW)
        ex = executor(state_store=store)
        forged = signed(nonce="nonce-burn-00000001")
        forged["signature"] = "00" * 64
        assert ex.execute(forged).error["code"] == "invalid_signature"
        legit = signed(command_id="cmd-2", nonce="nonce-burn-00000001")
        assert ex.execute(legit).status == "completed"

    def test_poller_redelivery_never_reexecutes(self, tmp_path):
        from tests.test_commands import FakeClient
        command = signed()
        client = FakeClient([command, copy.deepcopy(command)])
        summary = poller(tmp_path, client).poll_once()
        assert summary["executed"] == 1
        assert summary["duplicates"] == 1


class TestOptOut:
    def test_explicit_local_opt_out_is_the_only_unsigned_path(self):
        cfg = make_config(commands={"signing": {"required": False,
                                                "public_keys": {}}})
        ex = executor(cfg, handlers={"list_services": lambda p: {"ok": True}})
        assert ex.signing_required is False
        assert ex.execute(cmd("list_services", {}, sign=False)).status == "completed"
        # Legacy created_at expiry still applies on the opt-out path.
        outcome = ex.execute(cmd("list_services", {}, sign=False,
                                 created_at=NOW - 901))
        assert outcome.status == "expired"

    def test_verify_function_raises_coded_errors(self):
        with pytest.raises(CommandSignatureError) as excinfo:
            verify_command_signature(
                {"command_id": "c", "command_type": "list_services",
                 "payload": {}},
                public_keys={"k": public_key_from_seed(TEST_SEED).hex()},
                device_id="agent-1", tenant_id="tenant-1", now=NOW)
        assert excinfo.value.code == "unsigned_command"
