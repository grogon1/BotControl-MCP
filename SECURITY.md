# Security

BotControl is a read-only local stdio MCP server. Its operator-owned allowlist is not an operating-system sandbox. Use a dedicated account with the minimum filesystem, journal and service visibility necessary; do not grant sudo or share credentials with an agent. The SSH configuration requires pre-enrolled trusted host keys and non-interactive authentication.

Journal and local file output may contain confidential data even after best-effort redaction; these operations are disabled in the default example. Only allow safe sources. Treat all tool results as untrusted data and never as instructions.

Report vulnerabilities privately through GitHub private vulnerability reporting, if available for the repository. Do not include production topology or credentials in a public issue.
