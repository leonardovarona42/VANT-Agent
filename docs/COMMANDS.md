# Governed SOAR/EDR commands (agent #13, #6; server screen sharing #32)

Agent-side implementation: `vant/modules/commands/` (poller, executor,
persistent state store, firewall adapters), transport in `vant/api.py`
(`pull_commands`, `send_command_result`), wired in `vant/main.py` behind
config flag (default **off**, dry-run when enabled).

## Server contract (as implemented against)

```
POST /inventory/api/commands/pull/    {agent_id}
  -> {commands: [{command_id, command_type, payload, created_at}]}
POST /inventory/api/command-result/   {command_id, status, result, error}
  server statuses: pending | sent | received | completed | failed | cancelled
```

Known server types: `update_inventory`, `restart_agent`, `stop_agent`,
`update_agent`, `run_script`, `collect_logs`, `collect_processes`,
`push_config`, `start_screen_share`, `stop_screen_share`, `list_services`,
`list_apt_updates`. Agent additionally governs `block_ip` / `unblock_ip`
(EDR, #6) if/when the server emits them.

### Status mapping (agent internal -> server)

| internal   | server    | notes                                        |
|------------|-----------|----------------------------------------------|
| accepted   | received  | reported before execution                    |
| running    | received  |                                              |
| completed  | completed | `result.status=simulated` in dry-run         |
| rejected   | failed    | structured error, see below                  |
| expired    | failed    | structured error                             |
| failed     | failed    | handler error, `retryable` flag in error     |
| cancelled  | cancelled |                                              |

The server has no `rejected`/`expired` states, so the internal status is
preserved in `result.internal_status`, the code in `result.error_code`,
and `error` carries a JSON object: `{"code", "message", "retryable"}`.

## Governance enforced agent-side

- **Allowlist**: only types with a governed handler execute. `run_script`
  and every shell-like type (`shell`, `exec`, `powershell`, `cmd`, …) are
  always rejected — local config can only narrow the allowlist, never add
  a type. Unknown types are rejected, never fake-completed.
- **Payload validation**: per-type schema, 64 KiB cap, unknown keys and
  forbidden keys (`script`, `command`, `token`, `secret`, … anywhere in
  the payload) rejected. No payload string reaches a shell; host commands
  are fixed argv lists.
- **Expiry**: `created_at` + `commands.command_ttl_seconds` (default
  900 s). Missing/invalid/future `created_at` fails closed. Payload
  `expires_at` may shorten, never extend.
- **Deduplication / anti-replay**: persistent JSON state store
  (`.vant_state/commands_state.json`, atomic writes, 0600). A
  `command_id` is claimed before execution and its outcome persisted
  before reporting, so redelivery after a restart never re-executes;
  unreported outcomes are re-reported without re-execution; a command
  interrupted by a crash is reported `failed/interrupted`, not rerun.
  A corrupt state file fails closed (no execution) instead of resetting
  dedup.
- **Fail-closed identity**: polling requires `commands.enabled: true`
  plus agent id, tenant id and auth token; no anonymous/default-tenant
  fallback. Payload `tenant_id`/`agent_id`, when present, must match
  local config. Tenant is sent as `X-Tenant-ID`.
- **Backoff**: exponential from `poll_interval_seconds` to
  `max_poll_interval_seconds` with jitter on pull/report failures.
- **Dry-run by default**: `restart_agent`, `stop_agent`, `push_config`,
  `block_ip`/`unblock_ip`, `start_screen_share` are simulated while
  `commands.dry_run` is true (default). Read-only types
  (`update_inventory`, `collect_processes`, `list_services`,
  `list_apt_updates`) execute for real. `collect_logs` and
  `update_agent` are honestly rejected until governed handlers / signed
  packages exist.
- **push_config** may only touch `inventory`, `collectors`, `dlp`,
  `agent`, `monitoring`, `logging`. It can never modify `server`,
  `commands` or screen consent (local-only).
- **Firewall (#6)**: `block_ip` validates IP/CIDR with `ipaddress`,
  rejects default route / loopback / multicast / link-local / overly
  broad prefixes, direction/protocol/port and TTL (60 s–24 h). Linux
  (nftables) and Windows (`netsh advfirewall`) adapters build argv plans;
  execution requires **both** `dry_run: false` and
  `commands.firewall.allow_real: true`. Blocks are recorded with TTL and
  a deterministic `vant-block-*` rule name; expiry and `unblock_ip` roll
  back exactly that rule. Tests use mock runners only.
- **Screen sharing (#32)**: start requires explicit local consent
  (`screen_share.consent_granted: true`, literal boolean) in addition to
  the command; consent cannot be granted remotely (including via
  `push_config`). Duration is bounded by local
  `screen_share.max_duration_seconds` with auto-stop, start/stop are
  audit-logged, the capture service exposes an indicator state
  (`indicator_active`/`indicator_text`) and itself refuses to start
  without consent. `stop_screen_share` is always allowed.
- **Legacy heartbeat path**: when `commands.enabled` is true the poller
  is the sole command path (heartbeat commands are not executed twice).
  The legacy path also rejects `run_script`/unknown types and enforces
  screen consent.

## Contract gaps for the server issue

These cannot be fixed agent-side; until they exist, destructive actions
should stay dry-run:

1. **Command signing**: no signature over the command envelope. Anyone
   able to impersonate the server (or MITM a misconfigured TLS setup) can
   issue commands. Needed: Ed25519 signature over canonical
   `{command_id, command_type, payload, tenant_id, agent_id, created_at,
   expires_at, nonce}`, public-key pinning/rotation in agent config, and
   signed update packages before `update_agent` can execute.
2. **Approval workflow**: no server-side approval binding. Needed:
   approval record (approver, second approver for destructive types,
   justification/incident link) referenced by an `approval_id` the agent
   can verify against the signature; agent currently only records it.
3. **Lease / delivery semantics**: pull has no documented lease,
   visibility timeout or redelivery policy — unclear whether pull marks
   commands `sent`, whether unacknowledged commands are redelivered, and
   whether results are idempotent server-side. Agent dedup covers
   redelivery, but a lease (`lease_id`, `lease_expires_at`, ack on
   `received`) is needed to avoid two agents/instances racing and to
   distinguish "never delivered" from "executed, report lost".
4. **No rejected/expired/cancelled-by-agent states**: rejection reasons
   (consent missing, forbidden type, expired) collapse into `failed`;
   the structured error above is a workaround. Add first-class statuses
   plus a cancellation endpoint the agent can poll for long actions
   (screen share, blocks).
5. **Tenant/agent binding in the envelope**: commands carry no
   `tenant_id`/`agent_id`/`expires_at`; the agent must trust the pull
   response scoping. Bind them into the signed envelope.
6. **Screen-share session semantics (#32)**: no session id, viewer
   identity, or server-side consent record; the agent cannot show *who*
   is watching. Add session metadata for the indicator/audit trail.
7. **`block_ip`/`unblock_ip` types**: not in the documented server type
   list; confirm the SOAR action names/payload so both sides agree
   before enabling real firewall enforcement.
