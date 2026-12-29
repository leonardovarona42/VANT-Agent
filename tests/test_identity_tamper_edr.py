import base64
import json
import os
import stat
import struct
import time

import pytest

from vant.modules.commands.edr_actions import (
    EDRActionError, Quarantine, collect_evidence, query_process,
)
from vant.modules.delivery.tamper import (
    TamperMonitor, Watchdog, rollout_allows, rollout_bucket, watchdog_policy,
)
from vant.modules.identity import (
    CredentialLifecycle, validate_bulk_enrollment_policy,
)
from vant.modules.telemetry.hashing import signer_status


def jwt(exp):
    def enc(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")
    return f"{enc({'alg': 'EdDSA'})}.{enc({'exp': exp, 'sub': 'agent-1'})}.sig"


def test_credential_lifecycle_rotation_revocation_reenroll(tmp_path):
    path = tmp_path / "identity.json"
    life = CredentialLifecycle(path, rotate_before_seconds=3600)
    now = time.time()
    status = life.enroll(agent_id="agent-1", tenant_id="tenant-1",
                         token=jwt(now + 7200), now=now)
    assert status["enrolled"] and not status["rotation_due"]
    assert "token" not in json.dumps(status)
    if os.name != "nt":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert life.status(now=now + 4000)["rotation_due"]
    assert life.usable_token(now=now + 8000) == ""  # expired fail-closed
    life.enroll(agent_id="agent-2", tenant_id="tenant-1",
                token=jwt(now + 99999), now=now)
    assert life.status(now=now)["deprecated_identities"] == 1
    life.mark_revoked()
    assert not life.status(now=now)["enrolled"]
    assert life.usable_token(now=now) == ""
    with pytest.raises(ValueError):
        life.enroll(agent_id="", tenant_id="t", token="x")


def test_bulk_enrollment_policy_validation():
    assert validate_bulk_enrollment_policy(
        {"tenant_id": "t", "max_agents": 10, "token_ttl_seconds": 3600,
         "single_use": True}) == []
    errors = validate_bulk_enrollment_policy({"max_agents": 0})
    assert len(errors) >= 3


def test_tamper_monitor_detects_change(tmp_path):
    target = tmp_path / "agent.bin"
    target.write_bytes(b"v1")
    monitor = TamperMonitor([str(target)], tmp_path / "baseline.json")
    assert monitor.check() == []  # establishes baseline
    assert monitor.check() == []
    target.write_bytes(b"v2-tampered")
    events = monitor.check()
    assert events[0]["event_category"] == "agent.tamper_detected"
    assert events[0]["severity"] == "critical"
    target.unlink()
    assert monitor.check()[0]["raw_payload"]["missing"] is True


def test_rollout_cohorts_and_watchdog_budget():
    assert rollout_allows("agent-1", "2.0.0", 100)
    assert not rollout_allows("agent-1", "2.0.0", 0)
    assert 0 <= rollout_bucket("agent-1", "2.0.0") < 100
    allowed = sum(rollout_allows(f"agent-{i}", "2.0.0", 10) for i in range(1000))
    assert 50 < allowed < 160  # ~10% cohort
    dog = Watchdog(watchdog_policy("Linux", max_restarts=2, window_seconds=3600))
    assert dog.record_failure(now=1000)["action"] == "restart"
    assert dog.record_failure(now=1001)["action"] == "restart"
    assert dog.record_failure(now=1002)["action"] == "give_up"
    assert watchdog_policy("Windows")["service_manager"] == "windows-service"


def test_quarantine_dry_run_default_and_rollback(tmp_path):
    root = tmp_path / "monitored"; root.mkdir()
    target = root / "evil.bin"; target.write_bytes(b"payload")
    q = Quarantine(tmp_path / "quarantine", [str(root)])
    plan = q.quarantine(str(target))  # dry-run default
    assert plan["dry_run"] and target.exists()
    done = q.quarantine(str(target), dry_run=False, allow_real=True)
    assert done["status"] == "quarantined" and not target.exists()
    released = q.release(done["quarantine_id"], dry_run=False, allow_real=True)
    assert released["status"] == "released"
    assert target.read_bytes() == b"payload"
    with pytest.raises(EDRActionError):
        q.quarantine(str(tmp_path / "outside.bin"), dry_run=False, allow_real=True)


def test_evidence_and_query_process(tmp_path):
    root = tmp_path / "r"; root.mkdir()
    f = root / "a.txt"; f.write_text("hello")
    result = collect_evidence([str(f), str(tmp_path / "outside")], [str(root)])
    assert result["evidence"][0]["status"] == "hashed"
    assert result["evidence"][1]["status"] == "rejected_outside_allowlist"
    assert query_process(123, process_fn=lambda pid: {"pid": pid})["status"] == "ok"
    with pytest.raises(EDRActionError):
        query_process(-1)


def _pe_file(path, signed):
    data = bytearray(1024)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 128)
    data[128:132] = b"PE\x00\x00"
    struct.pack_into("<H", data, 128 + 24, 0x20B)  # PE32+
    if signed:
        struct.pack_into("<II", data, 128 + 24 + 112 + 32, 900, 64)
    path.write_bytes(bytes(data))


def test_signer_status_pe_and_elf(tmp_path):
    signed = tmp_path / "signed.exe"; _pe_file(signed, True)
    unsigned = tmp_path / "unsigned.exe"; _pe_file(unsigned, False)
    elf = tmp_path / "agent"; elf.write_bytes(b"\x7fELF" + b"\x00" * 100)
    assert signer_status(str(signed))["signer_status"] == "signed_present"
    assert signer_status(str(signed))["chain_validated"] is False
    assert signer_status(str(unsigned))["signer_status"] == "unsigned"
    assert signer_status(str(elf))["signer_status"] == "not_pe"


def test_executor_edr_actions_governed_dry_run(tmp_path):
    import time as _time
    from vant.modules.commands.executor import CommandExecutor
    root = tmp_path / "monitored"; root.mkdir()
    target = root / "evil.bin"; target.write_bytes(b"x")
    cfg = {"_tenant_id": "tenant-1", "agent": {"id": "agent-1"},
           "commands": {"enabled": True, "dry_run": True,
                        "signing": {"required": False},
                        "edr": {"allow_roots": [str(root)],
                                "quarantine_dir": str(tmp_path / "q"),
                                "allow_real_quarantine": False}}}
    ex = CommandExecutor(cfg)
    def cmd(ctype, payload):
        return {"command_id": f"c-{ctype}", "command_type": ctype,
                "payload": payload, "created_at": _time.time()}
    outcome = ex.execute(cmd("quarantine_file", {"path": str(target)}))
    assert outcome.status == "completed"
    assert outcome.result["dry_run"] is True and target.exists()
    outcome = ex.execute(cmd("collect_evidence", {"paths": [str(target)]}))
    assert outcome.result["evidence"][0]["status"] == "hashed"
    outcome = ex.execute(cmd("query_process", {"pid": 1}))
    assert outcome.status == "completed"
    outcome = ex.execute(cmd("quarantine_file",
                             {"path": str(tmp_path / "outside.bin")}))
    assert outcome.status == "rejected"
