"""Firewall adapters (#6): nftables handles, idempotency, exact
reversal, TTL/restart reconciliation, Windows netsh equivalent.

Real-kernel note: this sandbox blocks netlink (``nft`` fails with
"Unable to initialize Netlink socket: Operation not permitted", also
under ``unshare -rn``), so real-mode paths run against
``tests.fake_nft.FakeNft`` — a stateful double emitting realistic
``nft -j -a`` JSON with real handle allocation — plus parser fixtures
in the exact shapes nft prints. That is not a privileged-host proof;
see docs/COMMANDS.md for the required smoke test before enabling
``allow_real`` anywhere.
"""
import json
from unittest import mock

import pytest

from tests.fake_nft import FakeNetsh, FakeNft
from tests.test_commands import NOW, cmd, executor, make_config
from vant.modules.commands import CommandStateStore
from vant.modules.commands.firewall import (
    FirewallExecutionError,
    FirewallValidationError,
    LinuxFirewallAdapter,
    WindowsFirewallAdapter,
    parse_nft_json_ruleset,
    parse_nft_text_ruleset,
    rule_name_for,
    validate_block_request,
)

# Realistic `nft -j -a list table inet vant` output (nft 1.0.x shape).
NFT_JSON_FIXTURE = json.dumps({"nftables": [
    {"metainfo": {"version": "1.0.9", "release_name": "Old Doc Yak",
                  "json_schema_version": 1}},
    {"table": {"family": "inet", "name": "vant", "handle": 1}},
    {"chain": {"family": "inet", "table": "vant", "name": "vant_input",
               "handle": 2, "type": "filter", "hook": "input",
               "prio": -10, "policy": "accept"}},
    {"chain": {"family": "inet", "table": "vant", "name": "vant_output",
               "handle": 3, "type": "filter", "hook": "output",
               "prio": -10, "policy": "accept"}},
    {"rule": {"family": "inet", "table": "vant", "chain": "vant_input",
              "handle": 4,
              "expr": [
                  {"match": {"op": "==",
                             "left": {"payload": {"protocol": "ip",
                                                  "field": "saddr"}},
                             "right": {"prefix": {"addr": "203.0.113.0",
                                                  "len": 24}}}},
                  {"drop": None}],
              "comment": "vant-block-0123456789abcdef"}},
    {"rule": {"family": "inet", "table": "vant", "chain": "vant_input",
              "handle": 5,
              "expr": [
                  {"match": {"op": "==",
                             "left": {"payload": {"protocol": "ip",
                                                  "field": "saddr"}},
                             "right": "198.51.100.1"}},
                  {"accept": None}]}},
    {"rule": {"family": "inet", "table": "vant", "chain": "vant_output",
              "handle": 6,
              "expr": [
                  {"match": {"op": "==",
                             "left": {"payload": {"protocol": "ip",
                                                  "field": "daddr"}},
                             "right": "203.0.113.9"}},
                  {"drop": None}],
              "comment": "vant-block-0123456789abcdef"}},
]})

NFT_TEXT_FIXTURE = """\
table inet vant {
\tchain vant_input {
\t\ttype filter hook input priority -10; policy accept;
\t\tip saddr 203.0.113.0/24 drop comment "vant-block-0123456789abcdef" # handle 4
\t\tip saddr 198.51.100.1 accept # handle 5
\t}

\tchain vant_output {
\t\ttype filter hook output priority -10; policy accept;
\t\tip daddr 203.0.113.9 tcp dport 443 drop comment "vant-block-fedcba9876543210" # handle 6
\t}
}
"""


def req(payload=None):
    return validate_block_request(payload or {"ip": "203.0.113.9",
                                              "ttl_seconds": 600})


def linux(fake=None, allow_real=True):
    fake = fake or FakeNft()
    return LinuxFirewallAdapter(allow_real=allow_real, runner=fake,
                                clock=lambda: NOW), fake


class TestNftParsing:
    def test_parse_json_handles_and_comments(self):
        parsed = parse_nft_json_ruleset(NFT_JSON_FIXTURE)
        assert parsed["table"] is True
        assert parsed["chains"]["vant_input"]["hook"] == "input"
        assert parsed["chains"]["vant_output"]["hook"] == "output"
        ours = [r for r in parsed["rules"]
                if r["comment"] == "vant-block-0123456789abcdef"]
        assert {(r["chain"], r["handle"]) for r in ours} == {
            ("vant_input", 4), ("vant_output", 6)}
        foreign = [r for r in parsed["rules"] if r["comment"] is None]
        assert foreign[0]["handle"] == 5

    def test_parse_text_handles_and_comments(self):
        parsed = parse_nft_text_ruleset(NFT_TEXT_FIXTURE)
        assert parsed["table"] is True
        assert parsed["chains"]["vant_input"]["hook"] == "input"
        assert parsed["chains"]["vant_output"]["hook"] == "output"
        by_handle = {r["handle"]: r for r in parsed["rules"]}
        assert by_handle[4]["comment"] == "vant-block-0123456789abcdef"
        assert by_handle[4]["chain"] == "vant_input"
        assert by_handle[5]["comment"] is None
        assert by_handle[6]["chain"] == "vant_output"

    def test_parse_json_garbage_fails_closed(self):
        with pytest.raises(FirewallExecutionError):
            parse_nft_json_ruleset("not json")
        with pytest.raises(FirewallExecutionError):
            parse_nft_json_ruleset('{"unexpected": true}')


class TestLinuxRealMode:
    def test_block_both_directions_separate_chains_real_handles(self):
        adapter, fake = linux()
        block = adapter.block(req(), dry_run=False)
        assert block["executed"] is True and block["dry_run"] is False
        assert fake.chains["vant_input"]["hook"] == "input"
        assert fake.chains["vant_output"]["hook"] == "output"
        assert set(block["handles"]) == {"vant_input", "vant_output"}
        assert len(set(block["handles"].values())) == 2
        assert all(r["comment"] == block["rule_name"] for r in fake.rules)
        # Input matches saddr, output matches daddr.
        by_chain = {r["chain"]: r["match_text"] for r in fake.rules}
        assert by_chain["vant_input"].startswith("ip saddr 203.0.113.9/32")
        assert by_chain["vant_output"].startswith("ip daddr 203.0.113.9/32")

    def test_block_is_idempotent_no_duplicates(self):
        adapter, fake = linux()
        first = adapter.block(req(), dry_run=False)
        second = adapter.block(req(), dry_run=False)
        assert second["already_present"] is True
        assert second["handles"] == first["handles"]
        assert len(fake.rules) == 2

    def test_direction_in_only_touches_input_chain(self):
        adapter, fake = linux()
        block = adapter.block(req({"ip": "203.0.113.9", "direction": "in"}),
                              dry_run=False)
        assert set(block["handles"]) == {"vant_input"}
        assert "vant_output" not in fake.chains

    def test_unblock_removes_exactly_our_rules_by_handle(self):
        adapter, fake = linux()
        block = adapter.block(req(), dry_run=False)
        other = adapter.block(req({"ip": "198.51.100.7"}), dry_run=False)
        foreign = fake.add_foreign_rule("vant_input", None)
        also_foreign = fake.add_foreign_rule(
            "vant_input", "someone-elses-rule")
        result = adapter.unblock(req(), rule_name=block["rule_name"],
                                 dry_run=False)
        assert {r["handle"] for r in result["removed"]} == \
            set(block["handles"].values())
        remaining = {r["handle"] for r in fake.rules}
        assert remaining == {foreign["handle"], also_foreign["handle"]} | \
            set(other["handles"].values())

    def test_unblock_absent_is_idempotent_success(self):
        adapter, fake = linux()
        result = adapter.unblock(req(), dry_run=False)
        assert result["already_absent"] is True
        assert result["removed"] == []

    def test_unblock_refuses_non_vant_rule_name(self):
        adapter, _fake = linux()
        with pytest.raises(FirewallValidationError):
            adapter.unblock(req(), rule_name="my-own-rule", dry_run=False)

    def test_dry_run_never_executes_even_with_allow_real(self):
        adapter, fake = linux()
        plan = adapter.block(req(), dry_run=True)
        assert plan["executed"] is False
        assert fake.calls == []
        argv_text = [" ".join(a) for a in plan["argv"]]
        assert any("add chain inet vant vant_input" in a
                   and "hook input" in a for a in argv_text)
        assert any("add chain inet vant vant_output" in a
                   and "hook output" in a for a in argv_text)

    def test_allow_real_false_never_executes(self):
        adapter, fake = linux(allow_real=False)
        plan = adapter.block(req(), dry_run=False)
        assert plan["executed"] is False and plan["dry_run"] is True
        assert fake.calls == []

    def test_foreign_chain_hook_refused(self):
        fake = FakeNft()
        fake.table = True
        fake.chains["vant_input"] = {"hook": "forward", "handle": 9}
        adapter, _ = linux(fake)
        with pytest.raises(FirewallExecutionError, match="foreign chain"):
            adapter.block(req(), dry_run=False)

    def test_comment_reuse_with_other_target_refused(self):
        adapter, fake = linux()
        name = rule_name_for("203.0.113.9/32", "both", "any", None)
        fake.table = True
        fake.chains["vant_input"] = {"hook": "input", "handle": 2}
        fake.chains["vant_output"] = {"hook": "output", "handle": 3}
        fake.add_foreign_rule("vant_input", name,
                              match_text="ip saddr 192.0.2.1 drop")
        with pytest.raises(FirewallExecutionError, match="does not match"):
            adapter.block(req(), dry_run=False)


class TestReconcile:
    def _persisted(self, adapter, payload=None, expires_at=NOW + 600):
        block = adapter.block(req(payload), dry_run=False)
        block["expires_at"] = expires_at
        return {block["rule_name"]: block}

    def test_expired_real_block_removed(self):
        adapter, fake = linux()
        blocks = self._persisted(adapter, expires_at=NOW - 1)
        result = adapter.reconcile(blocks, dry_run=False, now=NOW)
        assert result["expired"] == list(blocks)
        assert fake.rules == []

    def test_active_block_reapplied_after_restart(self):
        adapter, _fake = linux()
        blocks = self._persisted(adapter)
        # Restart: kernel ruleset empty, state file survived.
        adapter2, fake2 = linux()
        result = adapter2.reconcile(blocks, dry_run=False, now=NOW)
        assert result["reapplied"] == list(blocks)
        assert len(fake2.rules) == 2

    def test_active_block_present_is_kept_without_duplicates(self):
        adapter, fake = linux()
        blocks = self._persisted(adapter)
        result = adapter.reconcile(blocks, dry_run=False, now=NOW)
        assert result["kept"] == list(blocks)
        assert len(fake.rules) == 2

    def test_orphan_vant_rule_removed_foreign_kept(self):
        adapter, fake = linux()
        adapter.block(req(), dry_run=False)  # not persisted -> orphan
        fake.add_foreign_rule("vant_input", None)
        fake.add_foreign_rule("vant_input", "admin-rule")
        result = adapter.reconcile({}, dry_run=False, now=NOW)
        assert len(result["orphans_removed"]) == 1
        assert {r["comment"] for r in fake.rules} == {None, "admin-rule"}

    def test_simulated_block_never_promoted_to_real(self):
        adapter, fake = linux()
        simulated = adapter.block(req(), dry_run=True)
        blocks = {simulated["rule_name"]: simulated}
        result = adapter.reconcile(blocks, dry_run=False, now=NOW)
        assert result["kept"] == list(blocks)
        assert fake.rules == []

    def test_dry_run_reconcile_touches_nothing_and_keeps_real_state(self):
        adapter, fake = linux()
        blocks = self._persisted(adapter, expires_at=NOW - 1)
        calls_before = len(fake.calls)
        result = adapter.reconcile(blocks, dry_run=True, now=NOW)
        assert result["expired"] == []
        assert result["kept"] == list(blocks)
        assert len(fake.calls) == calls_before
        assert len(fake.rules) == 2


class TestExecutorFirewallIntegration:
    def _real_executor(self, tmp_path, fake):
        cfg = make_config(commands={
            "dry_run": False,
            "firewall": {"allow_real": True, "max_ttl_seconds": 86400},
        })
        store = CommandStateStore(tmp_path / "s.json", clock=lambda: NOW)
        adapter = LinuxFirewallAdapter(allow_real=True, runner=fake,
                                       clock=lambda: NOW)
        return executor(cfg, state_store=store, firewall_adapter=adapter), store

    def test_block_persists_handles_and_survives_restart(self, tmp_path):
        fake = FakeNft()
        ex, store = self._real_executor(tmp_path, fake)
        outcome = ex.execute(cmd("block_ip", {"ip": "203.0.113.9",
                                              "ttl_seconds": 600}))
        assert outcome.result["status"] == "blocked"
        rule = outcome.result["rule_name"]
        persisted = store.get_block(rule)
        assert persisted["handles"] == outcome.result["handles"]
        assert persisted["dry_run"] is False

        # Agent + host restart: state file and config survive, kernel
        # ruleset does not. Reconcile re-applies the still-valid block.
        fake2 = FakeNft()
        ex2, store2 = self._real_executor(tmp_path, fake2)
        result = ex2.reconcile_firewall(now=NOW + 60)
        assert result["reapplied"] == [rule]
        assert len(fake2.rules) == 2
        # TTL expiry then removes exactly those rules and the record.
        assert ex2.expire_firewall_blocks(now=NOW + 601) == [rule]
        assert fake2.rules == []
        assert store2.get_block(rule) is None

    def test_dry_run_unblock_keeps_real_block_state(self, tmp_path):
        fake = FakeNft()
        ex, store = self._real_executor(tmp_path, fake)
        rule = ex.execute(cmd("block_ip", {"ip": "203.0.113.9"})).result["rule_name"]
        # Operator flips back to dry-run: unblock is only simulated and
        # the persisted record of the real rule must not be dropped.
        cfg = make_config()
        adapter = LinuxFirewallAdapter(allow_real=False, runner=fake,
                                       clock=lambda: NOW)
        dry_ex = executor(cfg, state_store=store, firewall_adapter=adapter)
        outcome = dry_ex.execute(cmd("unblock_ip", {"ip": "203.0.113.9"},
                                     command_id="cmd-2"))
        assert outcome.result["dry_run"] is True
        assert outcome.result["state_kept"] is True
        assert store.get_block(rule) is not None
        assert len(fake.rules) == 2


class TestWindowsNetsh:
    def _adapter(self, fake=None, allow_real=True):
        fake = fake or FakeNetsh()
        return WindowsFirewallAdapter(allow_real=allow_real, runner=fake,
                                      clock=lambda: NOW), fake

    def test_block_both_directions_and_idempotent(self):
        adapter, fake = self._adapter()
        block = adapter.block(req(), dry_run=False)
        names = {f"{block['rule_name']}-in", f"{block['rule_name']}-out"}
        assert set(fake.rules) == names
        again = adapter.block(req(), dry_run=False)
        assert again["already_present"] is True
        assert all(len(v) == 1 for v in fake.rules.values())  # no dup adds

    def test_unblock_exact_names_and_absent_ok(self):
        adapter, fake = self._adapter()
        block = adapter.block(req(), dry_run=False)
        fake.rules["admin-rule"] = [["netsh"]]
        result = adapter.unblock(req(), rule_name=block["rule_name"],
                                 dry_run=False)
        assert len(result["removed"]) == 2
        assert set(fake.rules) == {"admin-rule"}
        again = adapter.unblock(req(), rule_name=block["rule_name"],
                                dry_run=False)
        assert again["already_absent"] is True

    def test_dry_run_never_executes(self):
        adapter, fake = self._adapter()
        plan = adapter.block(req(), dry_run=True)
        assert plan["executed"] is False
        assert fake.calls == []
        add_argv = [a for a in plan["argv"] if "add" in a]
        assert all(any(x.startswith("remoteip=203.0.113.9") for x in a)
                   for a in add_argv)

    def test_list_vant_rules_parses_show_all(self):
        adapter, fake = self._adapter()
        block = adapter.block(req(), dry_run=False)
        fake.rules["vant-not-a-block"] = [["netsh"]]
        listed = adapter.list_vant_rules()
        assert {r["rule_name"] for r in listed} == {block["rule_name"]}
        assert {r["chain"] for r in listed} == {"in", "out"}

    def test_reconcile_reapplies_missing_windows_block(self):
        adapter, _fake = self._adapter()
        block = adapter.block(req(), dry_run=False)
        adapter2, fake2 = self._adapter()
        result = adapter2.reconcile({block["rule_name"]: block},
                                    dry_run=False, now=NOW)
        assert result["reapplied"] == [block["rule_name"]]
        assert len(fake2.rules) == 2
