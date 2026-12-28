"""Command poller: pull -> claim (dedup) -> execute -> report.

Fail-closed: polling does nothing unless ``commands.enabled`` is true and
the agent has an id, a tenant id and an auth token. There is no anonymous
or default-tenant fallback.

Backoff: consecutive pull/report failures double the delay from
``poll_interval_seconds`` up to ``max_poll_interval_seconds`` with jitter;
a successful cycle resets it.

Signed authorization: the executor verifies an Ed25519-signed envelope
(device/tenant/action/params/expiry/nonce/approval) before executing;
the bearer token only authenticates the pull channel. Nonces are
claimed in the persistent state store, so replay is rejected across
restarts. Each cycle also reconciles persisted firewall blocks with
the kernel (TTL expiry, re-apply after restart, orphan cleanup).

Contract gaps this works around (see docs/COMMANDS.md): the server has no
dedup and expiry are still enforced agent-side; the server now leases
deliveries and has first-class rejected/expired states (SIEM #43), and
results carry the lease_id back.
"""
import logging
import random
import time
from pathlib import Path

from vant.modules.commands.executor import CommandExecutor, CommandOutcome
from vant.modules.commands.state import TERMINAL_STATUSES, CommandStateStore

logger = logging.getLogger("vant-agent.commands")

MAX_BATCH = 20


def default_state_path(config):
    cmd_cfg = config.get("commands", {}) or {}
    if cmd_cfg.get("state_path"):
        return cmd_cfg["state_path"]
    config_path = config.get("_config_path") or "."
    return str(Path(config_path).parent / ".vant_state" / "commands_state.json")


class CommandPoller:
    def __init__(
        self,
        config,
        client,
        agent_id=None,
        executor=None,
        state_store=None,
        logger_=None,
        clock=None,
        rng=None,
        on_action=None,
        token_provider=None,
        **executor_kwargs,
    ):
        self.config = config or {}
        self.client = client
        self.logger = logger_ or logger
        self._clock = clock or time.time
        self._rng = rng or random.Random()
        self.on_action = on_action
        self._token_provider = token_provider

        cmd_cfg = self.config.get("commands", {}) or {}
        self.enabled = cmd_cfg.get("enabled") is True
        self.poll_interval = max(5, int(cmd_cfg.get("poll_interval_seconds", 30)))
        self.max_poll_interval = max(
            self.poll_interval, int(cmd_cfg.get("max_poll_interval_seconds", 600))
        )
        self._failures = 0

        self.agent_id = str(
            agent_id
            or self.config.get("agent", {}).get("id")
            or self.config.get("_agent_id")
            or ""
        )
        self.state_store = state_store or CommandStateStore(
            default_state_path(self.config), clock=self._clock
        )
        executor_kwargs.setdefault("client", client)
        self.executor = executor or CommandExecutor(
            self.config,
            logger_=self.logger,
            state_store=self.state_store,
            clock=self._clock,
            **executor_kwargs,
        )

    # -- identity / fail-closed -------------------------------------------
    @property
    def tenant_id(self):
        return self.executor.tenant_id

    @property
    def token(self):
        if self._token_provider is not None:
            return self._token_provider() or ""
        return (
            getattr(self.client, "token", "")
            or self.config.get("_auth_token", "")
            or self.config.get("server", {}).get("auth_token", "")
            or ""
        )

    def _identity_ok(self):
        missing = [
            name for name, value in (
                ("agent_id", self.agent_id),
                ("tenant_id", self.tenant_id),
                ("auth_token", self.token),
            ) if not value
        ]
        if missing:
            self.logger.warning(
                "commands.fail_closed missing=%s; not polling", ",".join(missing)
            )
            return False
        return True

    # -- reporting ----------------------------------------------------------
    def _report(self, outcome):
        payload = outcome.to_server_payload()
        resp = self.client.send_command_result(
            payload["command_id"], payload["status"],
            payload["result"], payload["error"],
            lease_id=payload.get("lease_id", ""),
        )
        status_code = getattr(resp, "status_code", 200)
        if status_code is not None and not (200 <= int(status_code) < 300):
            raise RuntimeError(f"command-result rejected: HTTP {status_code}")
        self.state_store.mark_reported(outcome.command_id)
        return True

    def _report_safely(self, outcome, summary):
        try:
            self._report(outcome)
            summary["reported"] += 1
            return True
        except Exception as exc:
            # Outcome is already persisted; a later cycle re-reports it
            # without re-executing (see _retry_unreported).
            self.logger.warning("commands.report_failed id=%s error=%s",
                                outcome.command_id, exc)
            summary["report_failures"] += 1
            return False

    def _retry_unreported(self, summary):
        for record in self.state_store.unreported_terminal():
            outcome = CommandOutcome(
                record["command_id"], record.get("command_type", ""),
                record["status"], record.get("result") or {}, record.get("error"),
            )
            self._report_safely(outcome, summary)

    # -- one cycle ------------------------------------------------------------
    def poll_once(self):
        summary = {
            "status": "ok", "pulled": 0, "executed": 0, "duplicates": 0,
            "reported": 0, "report_failures": 0, "action": None,
        }
        if not self.enabled:
            summary["status"] = "disabled"
            return summary
        if not self._identity_ok():
            summary["status"] = "fail_closed"
            return summary

        try:
            reconciled = self.executor.reconcile_firewall()
            summary["firewall"] = reconciled
        except Exception as exc:
            self.logger.warning("commands.firewall_reconcile_failed error=%s", exc)

        self._retry_unreported(summary)

        resp = self.client.pull_commands(self.agent_id)
        status_code = getattr(resp, "status_code", 200)
        if status_code is not None and not (200 <= int(status_code) < 300):
            raise RuntimeError(f"commands/pull rejected: HTTP {status_code}")
        data = resp.json() if hasattr(resp, "json") else resp
        if not isinstance(data, dict) or not isinstance(data.get("commands", []), list):
            raise RuntimeError("commands/pull returned malformed payload")
        commands = data.get("commands", [])[:MAX_BATCH]
        summary["pulled"] = len(commands)

        for command in commands:
            if not isinstance(command, dict) or not command.get("command_id"):
                # Cannot dedup or report without an id; never execute.
                self.logger.warning("commands.invalid_command_no_id skipped")
                continue
            command_id = str(command["command_id"])
            command_type = str(command.get("command_type") or "")
            claimed, record = self.state_store.claim(command_id, command_type)
            if not claimed:
                summary["duplicates"] += 1
                self._handle_duplicate(record, summary)
                continue

            # accepted/running -> server "received" (best effort).
            try:
                self.client.send_command_result(
                    command_id, "received",
                    {"internal_status": "accepted"}, "",
                    lease_id=str(command.get("lease_id") or ""),
                )
            except Exception as exc:
                self.logger.warning("commands.accepted_report_failed id=%s error=%s",
                                    command_id, exc)

            outcome = self.executor.execute(command)
            summary["executed"] += 1
            self.state_store.complete(
                command_id, outcome.status, outcome.result, outcome.error
            )
            self._report_safely(outcome, summary)
            if outcome.action:
                summary["action"] = outcome.action
                if self.on_action:
                    self.on_action(outcome.action)
        return summary

    def _handle_duplicate(self, record, summary):
        command_id = record["command_id"]
        if record.get("status") in TERMINAL_STATUSES:
            if not record.get("reported"):
                outcome = CommandOutcome(
                    command_id, record.get("command_type", ""),
                    record["status"], record.get("result") or {},
                    record.get("error"),
                )
                self._report_safely(outcome, summary)
            else:
                self.logger.info("commands.duplicate_ignored id=%s", command_id)
            return
        # Claimed but never completed: a previous process died mid-command.
        # Never re-execute; report interrupted so the server can reissue a
        # fresh command_id if still wanted.
        outcome = CommandOutcome(
            command_id, record.get("command_type", ""), "failed", {},
            {"code": "interrupted",
             "message": "agent restarted during execution; not re-executed",
             "retryable": True},
        )
        self.state_store.complete(
            command_id, outcome.status, outcome.result, outcome.error
        )
        self._report_safely(outcome, summary)

    # -- loop with backoff ------------------------------------------------------
    def next_delay(self, failed):
        if not failed:
            self._failures = 0
            return self.poll_interval
        self._failures += 1
        delay = min(
            self.max_poll_interval,
            self.poll_interval * (2 ** (self._failures - 1)),
        )
        return delay + self._rng.uniform(0, delay * 0.1)

    def run(self, stop_event):
        if not self.enabled:
            self.logger.info("commands.poller disabled by config")
            return
        self.logger.info(
            "commands.poller started interval=%ss dry_run=%s",
            self.poll_interval, self.executor.dry_run,
        )
        while not stop_event.is_set():
            failed = False
            try:
                summary = self.poll_once()
                failed = summary["status"] == "fail_closed" or bool(
                    summary["report_failures"]
                )
                if summary["action"] in ("restart", "stop"):
                    return
            except Exception as exc:
                failed = True
                self.logger.warning("commands.poll_failed error=%s", exc)
            delay = self.next_delay(failed)
            wait = getattr(stop_event, "wait", None)
            if wait is not None:
                if wait(delay):
                    break
            else:  # pragma: no cover - simple stop doubles in tests
                time.sleep(min(delay, 1))
        self.logger.info("commands.poller stopped")
