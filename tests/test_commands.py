"""Governed SOAR/EDR commands (#13, #6) + screen consent (#32).

No test touches a real firewall, shell or screen. Commands are signed
with a test Ed25519 key (signing is required by default); see
test_command_signing.py for the signature-specific cases and
test_firewall_adapters.py for handle parsing / reconciliation.
"""
import json
import time
from datetime import datetime, timezone
from unittest import mock

import pytest

from vant.api import VantClient
from vant.config import DEFAULTS
from vant.modules.commands import (
    CommandExecutor,
    CommandPoller,
    CommandStateError,
    CommandStateStore,
    FirewallValidationError,
    LinuxFirewallAdapter,
    WindowsFirewallAdapter,
    map_server_status,
    screen_consent_granted,
    validate_target,
)
from vant.modules.commands.firewall import validate_block_request
from vant.modules.commands.signing import public_key_from_seed, sign_command
from vant.modules.heartbeat.service import HeartbeatService

NOW = 1_800_000_000.0
# Test-only signing key; the agent config pins only the public half.
TEST_SEED = bytes(range(32))
TEST_PUBLIC_KEY = public_key_from_seed(TEST_SEED).hex()
_nonce_counter = [0]


def make_config(**overrides):
    cfg = {
        "server": {"url": "http://localhost:8000", "auth_token": "tok"},
        "agent": {"id": "agent-1"}, 
        "_tenant_id": "tenant-1",
        "commands": {
            "enabled": True,
            "dry_run": True,
            "poll_interval_seconds": 30,
            "max_poll_interval_seconds": 600,
            "command_ttl_seconds": 900,
            "allowed_types": [],
            "firewall": {"allow_real": False, "max_ttl_seconds": 86400},
            "signing": {"required": True,
                        "public_keys": {"server-1": TEST_PUBLIC_KEY},
                        "max_lifetime_seconds": 900},
        },
        "screen_share": {"consent_granted": False, "max_duration_seconds": 900},
        "monitoring": {"processes": {"enabled": False}},
    }
    for key, value in overrides.items():
        if isinstance(value, dict) and isinstance(cfg.get(key), dict):
            cfg[key].update(value)
        else:
            cfg[key] = value
    return cfg


def cmd(command_type, payload=None, command_id="cmd-1", created_at=NOW,
        sign=True, **sign_kwargs):
    command = {
        "command_id": command_id,
        "command_type": command_type,
        "payload": payload or {},
        "created_at": created_at,
    }
    if not sign:
        return command
    _nonce_counter[0] += 1
    issued = int(created_at) if isinstance(created_at, (int, float)) else int(NOW) - 60
    kwargs = {
        "key_id": "server-1",
        "device_id": "agent-1",
        "tenant_id": "tenant-1",
        "issued_at": issued,
        "expires_at": issued + 900,
        "nonce": f"nonce-{_nonce_counter[0]:08d}-abcdef",
        "approval_id": "approval-1",
        "approver": "soc-lead",
    }
    kwargs.update(sign_kwargs)
    return sign_command(command, TEST_SEED, **kwargs)


def executor(cfg=None, **kwargs):
    kwargs.setdefault("clock", lambda: NOW)
    return CommandExecutor(cfg or make_config(), **kwargs)


class FakeResp:
    def __init__(self, status_code=200, data=None):
        self.status_code = status_code
        self._data = data or {}

    def json(self):
        return self._data


class FakeClient:
    token = "tok"

    def __init__(self, commands=None):
        self.commands = commands or []
        self.results = []
        self.pull_calls = 0
        self.fail_report = False

    def pull_commands(self, agent_id):
        self.pull_calls += 1
        return FakeResp(200, {"commands": list(self.commands)})

    def send_command_result(self, command_id, status, result=None, error="",
                            lease_id=""):
        if self.fail_report and status != "received":
            raise ConnectionError("server down")
        self.results.append((command_id, status, result or {}, error))
        return FakeResp(200)


def poller(tmp_path, client, cfg=None, **kwargs):
    cfg = cfg or make_config()
    store = CommandStateStore(tmp_path / "state.json", clock=lambda: NOW)
    return CommandPoller(cfg, client, agent_id="agent-1", state_store=store,
                         clock=lambda: NOW, **kwargs)


# ---------------------------------------------------------------------------
# Status mapping / API transport
# ---------------------------------------------------------------------------

class TestStatusMapping:
    @pytest.mark.parametrize("internal,server", [
        ("accepted", "received"), ("running", "received"),
        ("received", "received"), ("completed", "completed"),
        ("failed", "failed"), ("rejected", "rejected"),
        ("expired", "expired"), ("cancelled", "cancelled"),
        ("bogus", "failed"),
    ])
    def test_map(self, internal, server):
        assert map_server_status(internal) == server

    def test_outcome_payload_preserves_internal_status_and_error(self):
        outcome = executor().execute(cmd("run_script", {"script": "id"}))
        payload = outcome.to_server_payload()
        assert payload["status"] == "rejected"
        assert payload["result"]["internal_status"] == "rejected"
        assert payload["result"]["error_code"] == "forbidden_command_type"
        assert json.loads(payload["error"])["code"] == "forbidden_command_type"

    def test_pull_commands_endpoint(self, mocker):
        client = VantClient(make_config())
        post = mocker.patch.object(client, "_post")
        client.pull_commands("agent-1")
        url, payload = post.call_args[0]
        assert url.endswith("/inventory/api/commands/pull/")
        assert payload == {"agent_id": "agent-1"}
        assert client._headers()["X-Tenant-ID"] == "tenant-1"

    def test_send_command_result_maps_status(self, mocker):
        client = VantClient(make_config())
        post = mocker.patch.object(client, "_post")
        client.send_command_result(
            "c1", "expired", {}, {"code": "command_expired", "message": "old"})
        url, payload = post.call_args[0]
        assert url.endswith("/inventory/api/command-result/")
        assert payload["status"] == "expired"
        assert payload["result"]["internal_status"] == "expired"
        assert json.loads(payload["error"])["code"] == "command_expired"


# ---------------------------------------------------------------------------
# Allowlist / forbidden / payload validation
# ---------------------------------------------------------------------------

class TestAllowlist:
    @pytest.mark.parametrize("ctype", [
        "run_script", "shell", "exec", "powershell", "cmd", "bash",
    ])
    def test_shell_types_always_rejected(self, ctype):
        outcome = executor().execute(cmd(ctype, {}))
        assert outcome.status == "rejected"
        assert outcome.error["code"] == "forbidden_command_type"

    def test_config_cannot_allowlist_run_script(self):
        cfg = make_config(commands={"allowed_types": ["run_script", "list_services"]})
        ex = executor(cfg)
        assert "run_script" not in ex.allowed_types
        assert ex.execute(cmd("run_script")).status == "rejected"

    def test_config_narrows_allowlist(self):
        cfg = make_config(commands={"allowed_types": ["list_services"]})
        outcome = executor(cfg).execute(cmd("restart_agent"))
        assert outcome.error["code"] == "command_type_not_allowed"

    def test_unknown_type_rejected_not_fake_completed(self):
        outcome = executor().execute(cmd("teleport"))
        assert outcome.status == "rejected"
        assert outcome.error["code"] == "unknown_command_type"

    def test_update_agent_refused_until_signed(self):
        outcome = executor().execute(cmd("update_agent", {"version": "9.9"}))
        assert outcome.status == "rejected"
        assert outcome.error["code"] == "unsigned_update_refused"

    def test_collect_logs_not_fake_completed(self):
        outcome = executor().execute(cmd("collect_logs"))
        assert outcome.status == "rejected"
        assert outcome.error["code"] == "not_implemented"

    def test_missing_command_id(self):
        outcome = executor().execute(cmd("list_services", command_id=""))
        assert outcome.error["code"] == "missing_command_id"


class TestPayloadValidation:
    def test_payload_must_be_object(self):
        outcome = executor().execute(cmd("list_services", payload=["x"]))
        assert outcome.error["code"] == "invalid_payload"

    def test_unknown_keys_rejected(self):
        outcome = executor().execute(cmd("list_services", {"surprise": 1}))
        assert outcome.error["code"] == "unknown_payload_keys"

    def test_forbidden_keys_rejected_anywhere(self):
        outcome = executor().execute(
            cmd("push_config", {"config": {"agent": {"auth_token": "x"}}}))
        assert outcome.error["code"] == "forbidden_payload_key"

    def test_oversized_payload_rejected(self):
        outcome = executor().execute(
            cmd("push_config", {"config": {"agent": {"x": "a" * 70000}}}))
        assert outcome.error["code"] == "payload_too_large"

    def test_tenant_mismatch_rejected(self):
        outcome = executor().execute(
            cmd("list_services", {"tenant_id": "other-tenant"}))
        assert outcome.error["code"] == "tenant_mismatch"

    def test_agent_mismatch_rejected(self):
        outcome = executor().execute(cmd("list_services", {"agent_id": "agent-2"}))
        assert outcome.error["code"] == "agent_mismatch"

    def test_matching_binding_ok(self):
        ex = executor(handlers={"list_services": lambda p: {"services": []}})
        outcome = ex.execute(cmd("list_services",
                                 {"tenant_id": "tenant-1", "agent_id": "agent-1"}))
        assert outcome.status == "completed"


# ---------------------------------------------------------------------------
# Expiry
# ---------------------------------------------------------------------------

class TestExpiry:
    def test_expired_by_ttl(self):
        outcome = executor().execute(cmd("list_services", created_at=NOW - 901))
        assert outcome.status == "expired"
        assert outcome.error["code"] == "command_expired"

    def test_within_ttl_ok(self):
        ex = executor(handlers={"list_services": lambda p: {"services": []}})
        assert ex.execute(cmd("list_services", created_at=NOW - 899)).status == "completed"

    def test_missing_created_at_signed_envelope_is_authoritative(self):
        command = cmd("list_services")
        del command["created_at"]
        ex = executor(handlers={"list_services": lambda p: {"services": []}})
        assert ex.execute(command).status == "completed"

    def test_unsigned_command_fails_closed(self):
        outcome = executor().execute(cmd("list_services", sign=False))
        assert outcome.status == "rejected"
        assert outcome.error["code"] == "unsigned_command"

    def test_iso8601_created_at(self):
        iso = datetime.fromtimestamp(NOW - 60, tz=timezone.utc).isoformat()
        ex = executor(handlers={"list_services": lambda p: {"services": []}})
        assert ex.execute(cmd("list_services", created_at=iso)).status == "completed"

    def test_future_created_at_rejected(self):
        outcome = executor().execute(cmd("list_services", created_at=NOW + 3600))
        assert outcome.error["code"] == "envelope_not_yet_valid"

    def test_payload_expires_at_can_only_shorten(self):
        outcome = executor().execute(cmd(
            "list_services", {"expires_at": NOW - 1}, created_at=NOW))
        assert outcome.status == "expired"


# ---------------------------------------------------------------------------
# Dry-run destructive actions + push_config governance
# ---------------------------------------------------------------------------

class TestDryRun:
    @pytest.mark.parametrize("ctype", ["restart_agent", "stop_agent"])
    def test_restart_stop_simulated_by_default(self, ctype):
        outcome = executor().execute(cmd(ctype))
        assert outcome.status == "completed"
        assert outcome.result["status"] == "simulated"
        assert outcome.action is None

    def test_restart_action_when_not_dry_run(self):
        cfg = make_config(commands={"dry_run": False})
        outcome = executor(cfg).execute(cmd("restart_agent"))
        assert outcome.action == "restart"

    def test_push_config_simulated_and_validated(self):
        outcome = executor().execute(
            cmd("push_config", {"config": {"agent": {"check_interval": 30}}}))
        assert outcome.result["status"] == "simulated"
        assert outcome.result["sections"] == ["agent"]

    @pytest.mark.parametrize("section", ["server", "commands", "screen_share", "screen"])
    def test_push_config_cannot_touch_local_only_sections(self, section):
        outcome = executor().execute(
            cmd("push_config", {"config": {section: {"consent_granted": True}}}))
        assert outcome.status == "rejected"
        assert outcome.error["code"] == "forbidden_config_section"

    def test_push_config_applies_when_not_dry_run(self, tmp_path):
        cfg = make_config(commands={"dry_run": False})
        config_path = tmp_path / "config.yaml"
        config_path.write_text("agent:\n  check_interval: 60\n", encoding="utf-8")
        outcome = executor(cfg, config_path=str(config_path)).execute(
            cmd("push_config", {"config": {"agent": {"check_interval": 30}}}))
        assert outcome.result["status"] == "applied"
        assert outcome.action == "reload"
        assert "check_interval: 30" in config_path.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# Firewall (#6)
# ---------------------------------------------------------------------------

class TestFirewallValidation:
    @pytest.mark.parametrize("target", [
        "203.0.113.9", "203.0.113.0/24", "2001:db8::1", "2001:db8::/32",
    ])
    def test_valid_targets(self, target):
        assert str(validate_target(target))

    @pytest.mark.parametrize("target", [
        "0.0.0.0/0", "::/0", "127.0.0.1", "::1", "224.0.0.1",
        "10.0.0.0/7", "not-an-ip", "203.0.113.9; rm -rf /",
        "203.0.113.9 && id", "", None, 1234,
    ])
    def test_invalid_targets(self, target):
        with pytest.raises(FirewallValidationError):
            validate_target(target)

    @pytest.mark.parametrize("payload", [
        {"ip": "203.0.113.9", "direction": "sideways"},
        {"ip": "203.0.113.9", "protocol": "sctp"},
        {"ip": "203.0.113.9", "port": 80},                    # port w/o tcp/udp
        {"ip": "203.0.113.9", "protocol": "tcp", "port": 0},
        {"ip": "203.0.113.9", "protocol": "tcp", "port": 70000},
        {"ip": "203.0.113.9", "ttl_seconds": 10},             # below minimum
        {"ip": "203.0.113.9", "ttl_seconds": 999999},         # above maximum
    ])
    def test_invalid_block_requests(self, payload):
        with pytest.raises(FirewallValidationError):
            validate_block_request(payload)


class TestFirewallAdapters:
    def test_linux_dry_run_never_executes(self):
        runner = mock.Mock()
        adapter = LinuxFirewallAdapter(allow_real=True, runner=runner,
                                       clock=lambda: NOW)
        req = validate_block_request({"ip": "203.0.113.9", "ttl_seconds": 3600})
        block = adapter.block(req, dry_run=True)
        runner.assert_not_called()
        assert block["dry_run"] is True
        assert block["expires_at"] == NOW + 3600
        assert any("nft" in argv[0] for argv in block["argv"])
        assert all(isinstance(argv, list) for argv in block["argv"])

    def test_windows_argv_plan(self):
        runner = mock.Mock()
        adapter = WindowsFirewallAdapter(runner=runner, clock=lambda: NOW)
        req = validate_block_request(
            {"ip": "203.0.113.0/24", "direction": "in", "protocol": "tcp",
             "port": 443, "ttl_seconds": 600})
        block = adapter.block(req, dry_run=True)
        runner.assert_not_called()
        # Plan = existence check (show) then add, so real mode is
        # idempotent instead of creating duplicate netsh rules.
        assert "show" in block["argv"][0]
        argv = block["argv"][1]
        assert argv[:2] == ["netsh", "advfirewall"]
        assert "add" in argv
        assert "remoteip=203.0.113.0/24" in argv
        assert "remoteport=443" in argv
        unblock = adapter.unblock(req, rule_name=block["rule_name"], dry_run=True)
        assert any("delete" in a for a in unblock["argv"][0])

    def test_real_execution_requires_allow_real_and_mock_runner(self):
        from tests.fake_nft import FakeNft
        runner = mock.Mock(side_effect=FakeNft())
        adapter = LinuxFirewallAdapter(allow_real=False, runner=runner,
                                       clock=lambda: NOW)
        req = validate_block_request({"ip": "203.0.113.9"})
        # dry_run=False alone is not enough without allow_real.
        assert adapter.block(req, dry_run=False)["executed"] is False
        runner.assert_not_called()
        adapter.allow_real = True
        assert adapter.block(req, dry_run=False)["executed"] is True
        assert runner.called

    def test_executor_block_ip_dry_run_records_ttl_block(self, tmp_path):
        store = CommandStateStore(tmp_path / "s.json", clock=lambda: NOW)
        outcome = executor(state_store=store).execute(
            cmd("block_ip", {"ip": "203.0.113.9", "ttl_seconds": 3600,
                             "reason": "soar"}))
        assert outcome.status == "completed"
        assert outcome.result["dry_run"] is True
        assert store.get_block(outcome.result["rule_name"])["target"] == "203.0.113.9/32"

    def test_executor_block_ip_invalid_target_rejected(self):
        outcome = executor().execute(cmd("block_ip", {"ip": "0.0.0.0/0"}))
        assert outcome.status == "rejected"
        assert outcome.error["code"] == "invalid_firewall_target"

    def test_unblock_and_ttl_expiry_rollback(self, tmp_path):
        store = CommandStateStore(tmp_path / "s.json", clock=lambda: NOW)
        ex = executor(state_store=store)
        blocked = ex.execute(cmd("block_ip", {"ip": "203.0.113.9",
                                              "ttl_seconds": 600}))
        rule = blocked.result["rule_name"]
        # Not yet expired.
        assert ex.expire_firewall_blocks(now=NOW + 599) == []
        # Expired -> rolled back and removed from state.
        assert ex.expire_firewall_blocks(now=NOW + 601) == [rule]
        assert store.get_block(rule) is None
        # Explicit unblock also works and is dry-run.
        ex.execute(cmd("block_ip", {"ip": "198.51.100.7"}, command_id="c2"))
        outcome = ex.execute(cmd("unblock_ip", {"ip": "198.51.100.7"},
                                 command_id="c3"))
        assert outcome.result["dry_run"] is True
        assert store.list_blocks() == {}

    def test_injected_adapter_cannot_go_real_without_opt_ins(self):
        runner = mock.Mock(return_value=mock.Mock(returncode=0, stdout="", stderr=""))
        adapter = LinuxFirewallAdapter(allow_real=True, runner=runner,
                                       clock=lambda: NOW)
        outcome = executor(firewall_adapter=adapter).execute(
            cmd("block_ip", {"ip": "203.0.113.9"}))
        runner.assert_not_called()
        assert outcome.result["executed"] is False


# ---------------------------------------------------------------------------
# Screen sharing consent (#32)
# ---------------------------------------------------------------------------

class TestScreenConsent:
    def test_dry_run_never_requests_or_assumes_local_consent(self):
        service = mock.Mock(is_active=False)
        outcome = executor(screen_service=service).execute(
            cmd("start_screen_share", {"duration_seconds": 120}))
        assert outcome.result["status"] == "simulated"
        assert outcome.result["consent"] == "not_requested"
        service.start.assert_not_called()

    def test_real_start_delegates_to_local_consent_service(self):
        cfg = make_config(commands={"dry_run": False})
        service = mock.Mock(is_active=False)
        service.start.return_value = True
        events = []
        outcome = executor(cfg, screen_service=service,
                           audit=lambda e, f: events.append(e)).execute(
            cmd("start_screen_share", {"duration_seconds": 60}))
        assert outcome.result["status"] == "screen_sharing_started"
        assert outcome.result["indicator"] == "active"
        service.start.assert_called_once()
        assert "screen_share_started" in events

    def test_real_start_rejected_when_local_service_denies(self):
        cfg = make_config(commands={"dry_run": False})
        service = mock.Mock(is_active=False)
        service.start.return_value = False
        outcome = executor(cfg, screen_service=service).execute(
            cmd("start_screen_share", {"duration_seconds": 60}))
        assert outcome.status == "rejected"
        assert outcome.error["code"] == "screen_consent_missing"

    def test_duration_bounded_by_local_max(self):
        cfg = make_config(screen_share={"max_duration_seconds": 300})
        outcome = executor(cfg).execute(
            cmd("start_screen_share", {"duration_seconds": 301}))
        assert outcome.status == "rejected"

    def test_stop_always_allowed_without_consent(self):
        service = mock.Mock(is_active=True)
        outcome = executor(screen_service=service).execute(
            cmd("stop_screen_share"))
        assert outcome.status == "completed"
        service.stop.assert_called_once()

    def test_screen_service_itself_refuses_without_consent(self):
        from vant.modules.screen.service import ScreenCaptureService
        logger = mock.Mock()
        service = ScreenCaptureService(make_config(), mock.Mock(), "agent-1", logger)
        assert service.start() is False
        assert service.is_active is False
        assert service.indicator_active is False

    def test_screen_service_calls_local_consent_and_indicator(self, monkeypatch):
        from vant.modules.screen.service import ScreenCaptureService
        logger = mock.Mock()
        states = []
        service = ScreenCaptureService(
            make_config(), mock.Mock(), "agent-1", logger,
            local_consent_callback=lambda context: True,
            indicator_callback=lambda active, text: states.append(active),
        )
        monkeypatch.setattr(service, "_capture_loop", lambda: None)
        assert service.start() is True
        service.stop()
        assert states == [True, False]

    def test_heartbeat_legacy_screen_requires_local_service_approval(self, tmp_path):
        cfg = make_config(commands={"state_path": str(tmp_path / "s.json")})
        cfg["commands"]["dry_run"] = False
        hb = HeartbeatService(cfg, None, clock=lambda: NOW)
        client = mock.Mock()
        screen = mock.Mock()
        screen.start.return_value = False
        hb.process_commands(
            {"commands": [cmd("start_screen_share", {}, command_id="c1")]},
            mock.Mock(), client, mock.Mock(), "/tmp/c.yaml", mock.Mock(),
            screen_service=screen,
        )
        args = client.send_command_result.call_args[0]
        assert args[1] == "rejected"
        assert args[3]["code"] == "screen_consent_missing"

    def test_heartbeat_legacy_run_script_rejected(self, tmp_path):
        cfg = make_config(commands={"state_path": str(tmp_path / "s.json")})
        hb = HeartbeatService(cfg, None, clock=lambda: NOW)
        client = mock.Mock()
        hb.process_commands(
            {"commands": [cmd("run_script", {"script": "id"},
                              command_id="c1")]},
            mock.Mock(), client, mock.Mock(), "/tmp/c.yaml", mock.Mock(),
        )
        args = client.send_command_result.call_args[0]
        assert args[1] == "rejected"
        assert args[3]["code"] == "forbidden_command_type"


# ---------------------------------------------------------------------------
# State store: dedup / recovery
# ---------------------------------------------------------------------------

class TestStateStore:
    def test_claim_dedup_persists_across_restart(self, tmp_path):
        path = tmp_path / "state.json"
        store = CommandStateStore(path, clock=lambda: NOW)
        claimed, _ = store.claim("cmd-1", "block_ip")
        assert claimed is True
        store.complete("cmd-1", "completed", {"status": "simulated"})
        # Simulated restart: fresh instance over the same file.
        reopened = CommandStateStore(path, clock=lambda: NOW)
        claimed, record = reopened.claim("cmd-1", "block_ip")
        assert claimed is False
        assert record["status"] == "completed"

    def test_corrupt_state_fails_closed(self, tmp_path):
        path = tmp_path / "state.json"
        path.write_text("{not json", encoding="utf-8")
        with pytest.raises(CommandStateError):
            CommandStateStore(path)


# ---------------------------------------------------------------------------
# Poller: fail-closed, dedup, reporting, backoff
# ---------------------------------------------------------------------------

class TestPoller:
    def test_disabled_by_default_config(self):
        assert DEFAULTS["commands"]["enabled"] is False
        assert DEFAULTS["commands"]["dry_run"] is True
        assert DEFAULTS["screen_share"]["consent_granted"] is False

    def test_disabled_poller_does_not_pull(self, tmp_path):
        cfg = make_config(commands={"enabled": False})
        client = FakeClient([cmd("list_services")])
        summary = poller(tmp_path, client, cfg).poll_once()
        assert summary["status"] == "disabled"
        assert client.pull_calls == 0

    @pytest.mark.parametrize("mutate", [
        lambda c: c["server"].update(auth_token=""),
        lambda c: (c["commands"].update(tenant_id=""),
                   c["agent"].update(tenant_id=""),
                   c["server"].update(tenant_id="")),
    ])
    def test_fail_closed_without_token_or_tenant(self, tmp_path, mutate):
        cfg = make_config()
        mutate(cfg)
        client = FakeClient([cmd("list_services")])
        client.token = cfg["server"]["auth_token"]
        summary = poller(tmp_path, client, cfg).poll_once()
        assert summary["status"] == "fail_closed"
        assert client.pull_calls == 0

    def test_poll_executes_and_reports_received_then_completed(self, tmp_path):
        client = FakeClient([cmd("restart_agent")])
        summary = poller(tmp_path, client).poll_once()
        assert summary["executed"] == 1
        statuses = [r[1] for r in client.results]
        assert statuses == ["received", "completed"]
        assert client.results[1][2]["status"] == "simulated"  # dry-run

    def test_duplicate_never_reexecuted(self, tmp_path):
        client = FakeClient([cmd("restart_agent")])
        p = poller(tmp_path, client)
        p.poll_once()
        summary = p.poll_once()  # server redelivers same command_id
        assert summary["duplicates"] == 1
        assert summary["executed"] == 0

    def test_report_failure_retried_without_reexecution(self, tmp_path):
        client = FakeClient([cmd("restart_agent")])
        client.fail_report = True
        p = poller(tmp_path, client)
        summary = p.poll_once()
        assert summary["executed"] == 1
        assert summary["report_failures"] == 1
        client.fail_report = False
        client.commands = []  # nothing new; stored outcome re-reported
        summary = p.poll_once()
        assert summary["executed"] == 0
        assert summary["reported"] == 1
        assert client.results[-1][1] == "completed"

    def test_interrupted_command_not_reexecuted_after_restart(self, tmp_path):
        client = FakeClient([cmd("block_ip", {"ip": "203.0.113.9"})])
        p = poller(tmp_path, client)
        # Simulate crash after claim, before completion.
        p.state_store.claim("cmd-1", "block_ip")
        summary = p.poll_once()
        assert summary["executed"] == 0
        assert summary["duplicates"] == 1
        last = client.results[-1]
        assert last[1] == "failed"
        assert json.loads(last[3])["code"] == "interrupted"

    def test_rejected_command_reported_as_rejected_with_structure(self, tmp_path):
        client = FakeClient([cmd("run_script", {"script": "id"})])
        poller(tmp_path, client).poll_once()
        final = client.results[-1]
        assert final[1] == "rejected"
        assert final[2]["internal_status"] == "rejected"
        assert json.loads(final[3])["code"] == "forbidden_command_type"

    def test_command_without_id_never_executed(self, tmp_path):
        client = FakeClient([{"command_type": "restart_agent", "payload": {}}])
        summary = poller(tmp_path, client).poll_once()
        assert summary["executed"] == 0

    def test_backoff_doubles_and_caps(self, tmp_path):
        p = poller(tmp_path, FakeClient())
        delays = [p.next_delay(True) for _ in range(8)]
        assert delays[0] >= 30
        assert delays[1] >= 60
        assert all(d <= 600 * 1.1 for d in delays)
        assert p.next_delay(False) == 30
        assert p.next_delay(True) >= 30  # failure count reset

    def test_pull_http_error_raises_for_backoff(self, tmp_path):
        client = FakeClient()
        client.pull_commands = lambda agent_id: FakeResp(503, {})
        with pytest.raises(RuntimeError):
            poller(tmp_path, client).poll_once()

    def test_action_propagates_to_callback(self, tmp_path):
        cfg = make_config(commands={"dry_run": False})
        client = FakeClient([cmd("stop_agent")])
        actions = []
        summary = poller(tmp_path, client, cfg,
                         on_action=actions.append).poll_once()
        assert summary["action"] == "stop"
        assert actions == ["stop"]
