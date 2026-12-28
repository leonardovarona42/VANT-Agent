# VANT-Agent packaging (Windows / Linux parity)

Single version source: `setup.py` (1.1.0). The old `packaging/DEBIAN/control`
said 2.0.0 while the Inno script and `setup.py` said 1.1.0 — fixed to 1.1.0;
CI rewrites the control version from `setup.py` at build time.

| Concern | Windows | Linux |
|---|---|---|
| Artifact | Inno Setup `VANT-Agent-Setup-<v>.exe` (x64, admin) | `vant-agent_<v>_amd64.deb` (reproducible) |
| Install dir | `C:\Program Files\VANT-Agent` | `/opt/vant-agent` (`current` → staged version) |
| Config | `%ProgramData%\VANT-Agent\config.yaml`, ACL admins/SYSTEM, preserved on upgrade | `/etc/vant-agent/config.yaml` 0600 root:vant-agent, conffile, preserved |
| State/logs | `%ProgramData%\VANT-Agent\{state,logs}` | `/var/lib/vant-agent`, `/var/log/vant-agent` |
| Service | `VANT-Agent`, delayed-auto, LocalSystem, recovery restart 30s/60s/5min | `vant-agent.service`, dedicated user, hardened unit, `Restart=on-failure` |
| Silent install | `/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /LOG=… /CONFIGSOURCE=…` | `apt install ./vant-agent_<v>_amd64.deb` (non-interactive postinst) |
| Upgrade | Same AppId, service stopped first, config kept | dpkg upgrade, `try-restart`, config kept |
| Downgrade | Rejected in `InitializeSetup` (`/ALLOWDOWNGRADE=1` = audited rollback only) | Signed-update path rejects; manual dpkg downgrade is an operator decision |
| Uninstall | Service stopped/deleted, legacy task removed, data kept unless `/PURGE=1` | `apt remove` keeps config/state; `apt purge` deletes them (user kept) |
| Updates | Ed25519-signed manifest + package hash (tools/release.py) | Same manifest format, same verifier |
| Integrity | SHA256SUMS + SBOM; Authenticode when a cert exists | SHA256SUMS + SBOM; apt-repo GPG signing when a repo exists |

Known gaps (do not claim otherwise):
- The Windows service entry point `VANT-Agent.exe --service` must exist in
  the PyInstaller build; the installer registers it but cannot invent it.
- No Authenticode certificate and no apt repository exist yet: artifacts are
  unsigned until docs/RELEASE_SIGNING.md is executed with real key material.
- Linux payload is the Python tree; a frozen binary can replace
  `/opt/vant-agent/current/vant-agent` without changing the unit.
- Collectors needing root-level reach use a systemd drop-in with explicit
  capabilities, or a documented Windows service account change — not a
  silent "run everything as root/LocalSystem forever" default on Linux.
