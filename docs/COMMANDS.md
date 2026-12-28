# Governed SOAR/EDR commands (agent #13, #6; server screen sharing #32)

Agent-side implementation: `vant/modules/commands/` (poller, executor,
persistent state store, firewall adapters, Ed25519 signed-envelope
verification in `signing.py`), transport in `vant/api.py`
(`pull_commands`, `send_command_result`), wired in `vant/main.py` behind
config flag (default **off**, dry-run when enabled). The legacy
heartbeat command channel routes through the same executor; it is not
an unsigned bypass.

## Server contract (as implemented against)

```
POST /inventory/api/commands/pull/    {agent_id}
  -> {commands: [{command_id, command_type, payload, created_at,
                  envelope, signature}]}
POST /inventory/api/command-result/   {command_id, status, result, error}
  server statuses: pending | sent | received | completed | failed | cancelled
```

### Signed envelope (required by default)

Authentication is not authorization: the bearer token only proves the
agent may fetch commands. Each command must carry an Ed25519 signature
(hex) over the domain-separated canonical JSON
(`vant-command-envelope-v1\n` + sorted-keys, compact separators) of
exactly:

```json
{"v": 1, "key_id": "server-1", "command_id": "...", "device_id": "...",
 "tenant_id": "...", "action": "block_ip", "params": { "...": "..." },
 "issued_at": 0, "expires_at": 0, "nonce": "...",
 "approval_id": "...", "approver": "..."}
```

The agent pins server public keys locally
(`commands.signing.public_keys: {key_id: hex}`, several entries allow
rotation) and rejects, before any handler: unsigned commands, unknown
key, bad signature, envelope for another device/tenant, `action` !=
`command_type`, `params` != delivered `payload`, expired envelope,
signed lifetime over `commands.signing.max_lifetime_seconds` (default
900 s), future `issued_at`, and nonce replay (nonces are claimed in
the persistent state store, so replay is rejected across restarts and
under a fresh `command_id`; a forged envelope cannot burn a nonce).
Destructive types (`push_config`, `restart_agent`, `stop_agent`,
`block_ip`, `unblock_ip`, `start_screen_share`, `update_agent`)
additionally require a non-empty `approval_id` *inside* the signed
envelope, so the approval reference is verifiable and cannot be
attached after signing. `commands.signing.required: false` is an
explicit, insecure local migration opt-out — never the default; with
signing required and no pinned key, every command is rejected
(fail-closed). Verification is pure-Python RFC 8032 (the agent ships
without `cryptography`); only public keys exist on the endpoint.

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
- **Expiry**: the signed `expires_at` is authoritative (lifetime
  capped, see above); `created_at`, when present, must equal signed
  `issued_at`. Payload `expires_at` may shorten, never extend. On the
  insecure signing opt-out path, legacy `created_at` +
  `commands.command_ttl_seconds` applies and fails closed.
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
  broad prefixes, direction/protocol/port and TTL (60 s–24 h).
  Execution requires **both** `dry_run: false` and
  `commands.firewall.allow_real: true`; dry-run (the default) only
  returns the argv plan and executes nothing. Linux uses a dedicated
  nftables table `inet vant` with separate base chains `vant_input`
  (hook input, saddr) and `vant_output` (hook output, daddr), policy
  accept; VANT never writes elsewhere and never flushes. Each rule
  carries comment `vant-block-<hash>`; reversal lists the table
  (`nft -j -a`), parses the real kernel handles of rules with that
  exact comment, and deletes only those handles — foreign rules and
  other VANT blocks are untouched. Blocking is idempotent (existing
  rule found by comment, no duplicates; a foreign chain with the
  wrong hook or a comment reused for another target is refused, not
  adopted). Windows mirrors this with `netsh advfirewall` rule names
  `vant-block-<hash>-in|out`, existence checked before adding (netsh
  otherwise duplicates), deletion by exact name, already-absent is a
  successful no-op. Blocks with handles/TTL persist in the state
  store; each poll cycle reconciles: expired real blocks are removed,
  still-valid blocks missing from the kernel (restart/ruleset reload)
  are re-applied, orphan `vant-block-*` rules with no state record
  (no known TTL) are removed, simulated blocks are never promoted to
  real, and in dry-run the kernel is untouched and real blocks keep
  their state record.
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
  When it is off, heartbeat-delivered commands still go through the
  same governed executor (allowlist, dry-run, consent, signed
  envelope, persistent dedup/nonce store) — there is no unsigned
  legacy bypass.

## Contract gaps for the server issue

Agent-side signing/approval verification now exists; the server must
produce what the agent verifies. Remaining gaps:

1. **Server signing**: the server must hold the Ed25519 private key,
   sign the envelope above per command (device/tenant/action/params/
   expiry/nonce/approval bound), and publish/rotate public keys for
   pinning in agent config. Until it does, commands are rejected
   `unsigned_command` unless an operator explicitly sets the insecure
   `commands.signing.required: false` opt-out. Signed update packages
   are still needed before `update_agent` can execute.
2. **Approval workflow**: the agent verifies `approval_id`/`approver`
   are inside the signature; the server must run the actual approval
   record (approver, second approver for destructive types,
   justification/incident link) and only sign after approval.
3. **Lease / delivery semantics**: pull has no documented lease,
   visibility timeout or redelivery policy — unclear whether pull marks
   commands `sent`, whether unacknowledged commands are redelivered, and
   whether results are idempotent server-side. Agent dedup covers
   redelivery, but a lease (`lease_id`, `lease_expires_at`, ack on
   `received`) is needed to avoid two agents/instances racing and to
   distinguish "never delivered" from "executed, report lost".
4. **No rejected/expired/cancelled-by-agent states**: rejection reasons
   (unsigned, replay, consent missing, forbidden type, expired)
   collapse into `failed`; the structured error above is a workaround.
   Add first-class statuses plus a cancellation endpoint the agent can
   poll for long actions (screen share, blocks).
5. **Screen-share session semantics (#32)**: no session id, viewer
   identity, or server-side consent record; the agent cannot show *who*
   is watching. Add session metadata for the indicator/audit trail.
6. **`block_ip`/`unblock_ip` types**: not in the documented server type
   list; confirm the SOAR action names/payload so both sides agree
   before enabling real firewall enforcement.

## Verification limits (firewall)

The dev/CI sandbox blocks netlink (`nft list ruleset` and even
`nft -c` fail with "Unable to initialize Netlink socket: Operation not
permitted", also under `unshare -rn`), so real-mode nftables paths are
tested against a stateful double emitting realistic `nft -j -a` JSON
with handle allocation (`tests/fake_nft.py`) plus JSON/text parser
fixtures in the exact shapes nft prints. That proves the adapter
logic, not the kernel interaction. Before enabling
`commands.firewall.allow_real` on any host, run a privileged smoke
test there: block a test IP (both directions), confirm
`nft -a list table inet vant` shows `vant_input`/`vant_output` rules
with the expected comment/handles and traffic is dropped, unblock and
confirm only those handles disappear, reboot/reload and confirm
reconciliation re-applies within TTL and removes after expiry. The
Windows netsh path likewise needs a real Windows host check (rule
names, localized `show` output, duplicate behavior).
