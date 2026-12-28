# VANT-Agent telemetry contract (v1)

## Common envelope

Every emitted event should preserve these fields where the source supports them:

| Field | Meaning |
|---|---|
| `source_type` | Stable collector identifier |
| `source_name` | Collector/source instance |
| `host_name` | Endpoint identity label |
| `event_time` | UTC source observation time |
| `severity` | Normalized severity |
| `event_category` | Stable event family |
| `message` | Human-readable summary, bounded and non-secret |
| `raw_payload` | Structured source data; schema version required for native VANT telemetry |
| `tags` | Bounded classification labels |

## Infrastructure metrics v1

The `infrastructure.metrics` event uses `raw_payload.schema_version = 1` and includes:

- `collector_status`: `collected` or `degraded`.
- `observed_at`: UTC collection timestamp.
- `platform`, `architecture`, `boot_time`.
- `cpu_percent`, `cpu_count`.
- `memory`: total, available, used bytes and utilization percentage.
- `disks`: bounded mount-point map with total/used/free bytes and utilization, or an explicit unavailable state.
- `network_interfaces`: bounded per-interface byte/packet/error/drop counters.

A degraded event includes only a safe error type, not exception text or local paths. A disabled collector emits no metrics; its disabled state is currently represented by configuration rather than a server-side collector-health event.

## Process and network telemetry v1

The process/connection collector returns a versioned result envelope with `schema_version = 1`, `collector_status`, and `observed_at`. Process records include stable `process_guid` derived from boot time, PID and process creation time, plus parent PID, executable, user and process start time. Connection records include protocol, address family, local/remote endpoints, state, PID and the associated process GUID when the process was observed.

Command-line collection remains explicit opt-in, capped to 2,048 characters per process, with secret-looking arguments redacted. Process and connection counts are independently bounded. A connection that cannot be associated with a process retains a null process GUID; consumers must not infer a process identity from PID alone. Records also carry `parent_guid`/`parent_observed`, optional executable `exe_sha256`/`exe_hash_status`, and the envelope carries `collection` degradation counters; genealogy `events` (process_created/exited, connection_opened/closed) and offline-delivery semantics are documented in `docs/OFFLINE_DELIVERY_EDR.md`.

## Privacy and limits

- No packet payloads are collected.
- Process command lines are opt-in and are not part of infrastructure metrics.
- Metrics collection is disabled by default.
- Disk paths are capped at eight; interfaces at 64; interval is clamped to 15 seconds–24 hours.
- The generic event transport is used; sequence/acknowledgement guarantees depend on the delivery subsystem and must not be inferred from this schema alone.

## Compatibility

Consumers must ignore unknown optional fields and branch on `schema_version`. Breaking changes require a new schema version and compatibility tests before rollout.

## Known gaps

Tenant context, signed schema registry, formal JSON Schema publication, collector-level sequence numbers and end-to-end replay verification are not yet complete. Track these in the enterprise issues; do not treat this document as an OCSF certification.
