# Offline delivery queue + EDR telemetry (lote C+D)

Base: `main` 6b9ba68. Local implementation; not published.

## C — Reliable offline delivery (#7, supports #6/#9)

`vant/modules/delivery/queue.py` (`OfflineQueue`), `worker.py`
(`DeliveryWorker`), wired in `vant/main.py` (config `delivery:`,
enabled by default) and `vant/api.py` (queue-first emitters).

### Semantics

- **Write-ahead persistence**: SQLite WAL + `synchronous=FULL`, file
  0600 (POSIX). An `enqueue` that returned survives crash/restart.
  Schema migrates in place from the first-cut queue.
- **At-least-once + dedup**: every item has a `dedup_id`, sent as
  `Idempotency-Key` / `X-VANT-Dedup-ID`. Exactly-once *effect* requires
  the server to honour that key (contract requirement, see below);
  agent-side, re-enqueue of a queued or recently-ACKed id (7-day
  tombstone) is absorbed, so producer crash/retry cannot duplicate.
  Command results and DLP batches use deterministic dedup ids.
- **Strict FIFO order**: monotonic `seq`; a leased or backoff head item
  blocks later items (head-of-line backpressure) instead of reordering.
- **Leases / pending recovery**: the worker claims a contiguous head
  batch under a lease (default 120 s). Crash → lease expiry → items are
  claimable again. Stale-owner ACK/NACK raises `LeaseLost`.
- **Retries**: exponential backoff + jitter (`base_backoff_seconds`,
  `max_backoff_seconds`), server `Retry-After` honoured (capped).
  429/5xx/network = transient; other 4xx = permanent → dead-letter.
  `max_retries: 0` (default) retries transient failures indefinitely.
- **Limits / backpressure**: `max_bytes` (50 MiB), `max_items` (10000),
  `max_item_bytes` (5 MiB). Overflow raises `QueueFull` to the producer;
  nothing is silently dropped or evicted. Dead letters are excluded
  from quota, counted in `metrics()`, listed via `dead_letters()` and
  returned with `requeue_dead()` (operator action; order for that item
  is then explicitly broken, never silently).
- **Metrics**: `queued/pending/inflight/dead` items+bytes,
  `total_retries`, `oldest_age_s`, `next_attempt_in_s`.

### Emitters covered (queue-first, 202 QueuedResponse)

`ingest_logs` (all collectors, rules alerts, compliance),
`submit_inventory`, `upload_processes` (EDR), `report_services`,
`send_command_result` (governed poller + legacy heartbeat commands),
`upsert_source`, `submit_dlp_threats` (main DLP thread now submits via
the shared client; file contents are stripped — never persisted).

Direct by design (not telemetry): enrollment, command pull, heartbeat
(liveness + command channel; a stale queued heartbeat is harmful), DLP
config fetch, consented screen frames (privacy + staleness; failed
frames drop, documented in `upload_screenshot`). If queue init fails,
the agent logs an error and falls back to direct delivery (visible
degradation). A bare `VantClient` without a queue keeps legacy direct
behaviour. Delivery waits (transient) while unenrolled instead of
sending unauthenticated or dropping (#9).

### Server contract requirement

Ingestion endpoints must dedup on `Idempotency-Key` (per agent/tenant)
for at least the tombstone window, otherwise a lost ACK can duplicate
one delivery. This cannot be fixed agent-side.

## D — EDR telemetry (#11 in roadmap; mapped below)

`vant/modules/telemetry/process.py` (snapshot),
`edr.py` (`ProcessTracker`, `collect_edr`, `benchmark_collection`),
`hashing.py` (executable SHA-256). psutil only — identical code path
Windows/Linux. Wired into heartbeat `collect_processes`, governed
command `collect_processes` (executor reuses one HeartbeatService so
tracker state persists), and periodic collection in `main`
(`monitoring.processes.interval_seconds`, default 300 s, only when
`monitoring.processes.enabled`). Uploads go through the offline queue
with `events` + `collector` metadata.

- **Genealogy**: stable `process_guid` (boot+PID+create_time, PID-reuse
  safe), `parent_guid`/`parent_observed` resolved in-snapshot.
  Tracker diff emits `process_created`/`process_exited` and
  `connection_opened`/`connection_closed`. First snapshot is a baseline
  (no create flood). Tracker state persists (`.vant_state/edr_state.json`,
  0600) so exits during agent downtime are still reported.
- **Executable integrity**: opt-in `hash_executables`; SHA-256 with
  bounded LRU cache keyed by (path,size,mtime_ns), size cap, classified
  statuses (`ok/missing/access_denied/too_large/not_regular_file/
  changed_during_read/no_path`). No signer verification yet.
- **Connection↔process**: protocol/family/local/remote/status + PID,
  `process_guid`, `parent_guid`, process name. No payloads.
- **Degradation**: per-process access-denied/no-such/zombie counts,
  connection-enumeration failure, cap truncation →
  `collector_status: degraded` with classified counts (no exception
  text/paths). Degraded snapshots never fabricate exits/closes.
- **Privacy/minimization**: no cmdline by default (opt-in, 2048 cap,
  secret-looking args redacted), no environ/cwd, username omittable or
  hashed (`include_user`/`hash_user`), bounded counts.
- **Benchmark**: `tools/benchmark_edr.py [--hash]` prints JSON
  wall/CPU median+p95, cold first run, RSS delta, snapshot sizes,
  cache stats. Measured on this Linux VM (~20 processes):
  ~6.5 ms median snapshot; cold hashing run ~133 ms, then cache hits
  keep hashed snapshots at ~6.5 ms. Re-measure on target hardware.

### Known EDR limits

Polling diff misses processes that start+exit between polls and cannot
know exit time/code (`null`). Real-time capture needs ETW (Windows) /
eBPF-audit (Linux). No signer/Authenticode, no module/DLL, file or
registry telemetry in this lote. Windows behaviour is code-identical
(psutil) but was not executed on Windows here.

## Issue mapping

- **#2 CI/packaging**: new tests join the existing suite (Win/Linux CI
  matrix unchanged); benchmark tool is cross-platform. No CI run here.
- **#3 resource limits/OS compat**: bounded queue + collection caps,
  hash cache, benchmark tool + measurements; psutil parity code.
- **#4 DLP/FIM efficiency**: DLP incidents drain into the bounded queue
  (dedup by fingerprint, no file contents at rest); pending-buffer
  overflow now counted/logged instead of silent. FIM untouched.
- **#6 governed EDR actions**: command results are durably queued with
  deterministic dedup (no lost/duplicated outcome reports); EDR
  telemetry feeds `collect_processes`. Firewall governance unchanged.
- **#7 offline buffering**: core of lote C (above).
- **#8 signed updates/tamper**: exe SHA-256 integrity telemetry only;
  update signing unchanged from previous lote. Queue/state files 0600.
- **#9 enrollment/credentials**: delivery fail-closed while unenrolled;
  bootstrap secret still enrollment-only; queue never stores tokens.

## Tests

`tests/test_offline_queue.py`, `tests/test_delivery_e2e.py` (real local
HTTP server: disconnect/reconnect, restart + inflight lease recovery,
lost-ACK idempotency, 5xx backoff, 4xx dead-letter, unenrolled wait,
all emitters in order), `tests/test_edr.py` (genealogy, PID reuse,
tracker persistence, degradation, privacy/redaction, hashing/cache,
real Linux child process + real socket + exit, benchmark).
