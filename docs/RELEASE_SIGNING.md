# Release signing & signed updates

Three independent layers; none substitutes another:

1. **Update manifest (implemented, `tools/release.py`)** — Ed25519 signature
   over canonical JSON binding product, version, monotonic `sequence`,
   `min_version`, platform/arch, package filename + SHA-256 + size, issue and
   expiry. The agent pins the public key (`packaging/update-public-key.txt`,
   shipped in both installers) and rejects: unpinned key, bad signature,
   expired manifest, platform mismatch, hash mismatch, downgrade, replayed
   sequence, version below minimum. Failed health check after staging rolls
   back to the last known-good version; the sequence high-water mark is kept
   so a rolled-back host cannot replay the bad manifest.
   Key ceremony: `python tools/release.py keygen --seed-out … --public-out …`
   on an offline/HSM-backed host; seed (0600) goes to the release secret
   store, only the public key is committed/shipped. Rotate by shipping a new
   public key in a signed update, then retiring the old seed.
2. **Windows Authenticode (documented, no cert yet)** — sign the exe before
   Inno, sign the installer + uninstaller via `ISCC /DSIGN /Svant=…`
   (see header of `installer/vant_agent.iss`), RFC 3161 timestamp, verify
   with `signtool verify /pa /v`. Until an OV/EV cert exists every Windows
   artifact must be labelled UNSIGNED; SmartScreen reputation cannot be
   claimed.
3. **Linux apt repository (documented, no repo yet)** — publish the .deb in a
   GPG-signed apt repo (`Release`/`InRelease` signed, key distributed out of
   band); `dpkg-sig` alone is not a substitute for repo signing. Until then
   distribution is file + SHA256SUMS + signed manifest only.

SBOM: `tools/release.py sbom` emits CycloneDX 1.5 JSON (deterministic serial,
`SOURCE_DATE_EPOCH` timestamp, purls; unpinned requirements get no invented
version). Checksums: sorted `SHA256SUMS`, verified in CI. The .deb builder is
deterministic (sorted entries, uid/gid 0, fixed mtime): same payload + same
`SOURCE_DATE_EPOCH` ⇒ identical SHA-256, proven in tests.
