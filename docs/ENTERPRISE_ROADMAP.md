# VANT-Agent Enterprise Sovereign Roadmap

> Status: baseline roadmap, 2026-12-25  
> Working branch: `feature/enterprise-ci-release-assurance`  
> Product boundary: VANT-Agent is the first-party endpoint and infrastructure telemetry/response component of VANT. It does not require an external SIEM, EDR, or monitoring agent.

## Principles

- VANT-owned event schemas, identity, delivery, policy, update, and response contracts.
- Windows/Linux capabilities are explicit; unsupported features never silently appear healthy.
- Least privilege, data minimization, configurable collection, redaction, and measurable resource budgets.
- Offline-first bounded delivery with acknowledgements, replay, ordering, deduplication, and visible loss.
- Signed commands and packages; revocation and rollback are mandatory for enterprise operation.
- No packet payload capture or sensitive command-line collection by default.

## Delivery roadmap

### Phase 0 — CI and release baseline
Issue #2.

- CI on pull requests and feature branch pushes.
- Dependency installation, Python compilation, unit-test discovery, and secret scanning.
- Inventory current tests and package/install behavior.
- Later gates: OS matrix, signed installers, SBOM, checksums, provenance, installer upgrade/rollback tests.

**Exit:** CI is green and reproducible; test commands and supported interpreter are documented.

### Phase 1 — Identity and trustworthy delivery
Issues #9, #7, #5.

- Short-lived enrollment credentials, revocation and rotation.
- Versioned event envelope: tenant, agent, host, source, schema, timestamps, sequence, deduplication key.
- Bounded encrypted local queue, ACK/retry, replay, backpressure and explicit overflow.
- Contract tests against VANT-SIEM ingestion and tenant mismatch.

**Exit:** server outage does not silently lose events within configured retention; replay is idempotent; revoked identities cannot submit.

### Phase 2 — Endpoint protection and servicing
Issues #8, #6, #4.

- Signed updates/manifests, anti-rollback, staged rollout, health verification and rollback.
- Tamper events and protected service recovery.
- Governed remote actions with expiry, target binding, policy authorization and audit.
- Low-impact event-driven DLP/FIM with policy provenance and resource budgets.

**Exit:** invalid packages/commands rejected; destructive actions approval-gated; DLP/FIM overhead measured.

### Phase 3 — EDR behavioral telemetry
Issue #11.

- Stable process identity across PID reuse and reboot/session boundaries.
- Process start/stop, parent lineage, executable hash and signer where available.
- Process-associated network connection metadata.
- Privacy controls, redaction, OS capability reporting and performance benchmarks.

**Exit:** process graph is reconstructable and test-covered on supported Windows/Linux versions.

### Phase 4 — Native infrastructure telemetry
Issue #12.

- CPU, memory, disk, filesystem, interface, service state and lightweight synthetic checks.
- Configurable cadence, allowlists, redaction, quotas and collector health.
- Same authenticated reliable delivery envelope as security telemetry.

**Exit:** zero, missing, disabled and degraded measurements are distinct; resource budgets pass.

### Phase 5 — Enterprise hardening
Issues #3 and #2.

- Supported OS/architecture matrix and automated platform tests.
- Resource stress, reboot/recovery, upgrade/uninstall and network-loss tests.
- Signed reproducible artifacts, SBOM, checksums, provenance and vulnerability handling.

**Exit:** support matrix and release evidence published; rollback and recovery verified.

## Issue map

- #1 FIM and vulnerability assessment.
- #2 CI, packaging and endpoint test matrix.
- #3 resource limits and OS compatibility.
- #4 DLP/FIM efficiency.
- #5 telemetry schema and export formats.
- #6 governed remote EDR actions.
- #7 offline buffering and reliable delivery.
- #8 signed updates and tamper resistance.
- #9 enrollment and credential lifecycle.
- #11 process lineage and network telemetry.
- #12 native infrastructure metrics and service telemetry.

## Working rules

- All implementation commits target `feature/enterprise-ci-release-assurance`.
- Link code changes to the corresponding issue and keep scope narrow.
- Close an issue only after acceptance criteria and CI/platform tests pass.
- If platform hardware/OS validation is unavailable, leave the issue open and state the missing evidence.
