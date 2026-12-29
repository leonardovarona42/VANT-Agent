# Platform support and validation matrix

This matrix separates code paths from verified release support. A platform is not production-certified merely because its collector imports successfully.

| Area | Linux | Windows | Current evidence / limitation |
|---|---|---|---|
| Core agent and Python unit tests | CI on Ubuntu | Not yet a native Windows CI runner | Python test suite runs in GitHub Actions; Windows service/installer lifecycle still requires native runner evidence |
| Hardware/software inventory | Supported code path | Supported code path | Validate representative distributions and Windows versions before rollout |
| File logs | Supported | Supported where configured paths are readable | Permissions, rotation and encoding vary by source |
| Windows Event Log | Not applicable | Supported code path | Requires Windows Event Log APIs and appropriate channel permissions |
| Process/network metadata | psutil-backed implementation | psutil-backed implementation | Process exit races, PID reuse and high-connection stress require OS-native E2E validation |
| Infrastructure metrics | psutil-backed implementation | psutil-backed implementation | CPU/memory/disk/network snapshots; platform benchmarks and long-run sampling still pending |
| Service checks | systemd-oriented path | Windows service path | Service-manager behavior and privileges differ by OS |
| DLP / FIM / vulnerability collection | Supported code paths | Supported code paths | Filesystem ACLs, reparse points, package managers and exclusions require platform-specific testing |

## Minimum release evidence

Before a production rollout, record:

1. OS edition/version, architecture and Python runtime.
2. Clean install, upgrade, service start/stop and reboot recovery.
3. Collector permissions and unsupported-field reporting.
4. Idle and peak CPU, memory, disk I/O and network overhead.
5. Offline operation, queue pressure, replay and duplicate handling.
6. Uninstall behavior and removal of secrets/state according to policy.

## Resource policy

Infrastructure metrics collection is opt-in. Its interval is clamped to 15 seconds–24 hours; disk paths are capped at eight and network interfaces at 64. Process command lines and packet payloads are not collected by this metrics collector. Do not enable continuous process telemetry without an explicit privacy and resource policy.

This matrix is intentionally conservative. Update it only with reproducible CI or endpoint test evidence.

## Capability matrix in code (#3)

`vant.modules.telemetry.budget.capability_report()` is the machine-
readable matrix (Windows vs Linux per capability, unsupported reported
explicitly) and is embedded in infrastructure-metrics payloads.
Resource budgets (`ResourceBudget`: events/bytes/cycle-seconds/interval/
CPU/memory) are enforced cooperatively by the NDR and probe collectors;
queue pressure above 80% throttles low-severity collection with counted
drops. CI runs the full suite on ubuntu+windows x Python 3.10-3.12;
that is runner evidence, not a substitute for real endpoint validation
(service lifecycle, reboot/sleep, installer, kernel firewall).
