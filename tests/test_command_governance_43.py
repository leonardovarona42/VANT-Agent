"""SIEM #43 delta: rejected/expired states, lease, signed dry_run params.

The server now leases deliveries, has first-class rejected/expired
states, and puts governance metadata (dry_run, requested_by) inside the
signed params. These tests pin the agent side of that contract.
"""
from tests.test_commands import FakeClient, cmd, executor, make_config, poller


def block(payload_extra=None, **kwargs):
    payload = {"target": "203.0.113.9", "ttl_seconds": 3600}
    payload.update(payload_extra or {})
    return cmd("block_ip", payload, **kwargs)


class TestSignedDryRunParams:
    def test_params_dry_run_simulates_even_when_local_live(self):
        cfg = make_config(commands={
            "dry_run": False,
            "firewall": {"allow_real": True, "max_ttl_seconds": 86400},
        })
        outcome = executor(cfg).execute(block({"dry_run": True}))
        assert outcome.status == "completed"
        assert outcome.result["status"] == "simulated"
        assert outcome.result["dry_run"] is True

    def test_local_dry_run_wins_over_params_live(self):
        outcome = executor().execute(block({"dry_run": False}))
        assert outcome.result["status"] == "simulated"


class TestTwoPersonApproval:
    def test_requester_equals_approver_rejected(self):
        # cmd() signs approver="soc-lead"; requester claiming the same
        # identity inside the signed params is self-approval.
        outcome = executor().execute(block({"requested_by": "soc-lead"}))
        assert outcome.status == "rejected"
        assert outcome.error["code"] == "self_approval"

    def test_distinct_requester_and_approver_ok(self):
        outcome = executor().execute(block(
            {"requested_by": "alice", "approval_id": "approval-1",
             "dry_run": True}))
        assert outcome.status == "completed"


class TestLeaseAndStates:
    def test_lease_id_carried_into_result_payload(self):
        command = block({"dry_run": True})
        command["lease_id"] = "lease-123"
        outcome = executor().execute(command)
        assert outcome.to_server_payload()["lease_id"] == "lease-123"

    def test_poller_reports_rejected_and_lease(self, tmp_path):
        command = cmd("run_script", {"script": "id"})
        command["lease_id"] = "lease-9"
        client = FakeClient([command])
        poller(tmp_path, client).poll_once()
        final = client.results[-1]
        assert final[1] == "rejected"
