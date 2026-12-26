# Security policy

VANT-Agent handles endpoint telemetry and may operate with elevated privileges. Treat agent identifiers, tokens, configuration, inventory and collected events as sensitive.

## Reporting a vulnerability

Do not disclose exploit details, credentials, private keys, live endpoint data or customer information in public issues. Contact the repository maintainers through a private GitHub security advisory where available.

Include affected version/commit, operating system, configuration prerequisites, impact and a minimal reproducible description. Coordinate disclosure and allow maintainers reasonable time to validate and prepare a fix.

## Operational safeguards

- Keep TLS verification enabled and provision trusted CA material.
- Never commit real agent tokens, service secrets or private keys.
- Keep process command-line collection disabled unless explicitly approved.
- Do not collect packet payloads through the infrastructure metrics collector.
- Require server-side authorization and audit for remote response actions.
- Apply least privilege to service accounts and collector permissions.
