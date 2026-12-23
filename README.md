# BotControl MCP

**[Project ecosystem showcase](https://showcase-gallery.replit.app/)** — see BotControl MCP alongside [BotHub](https://github.com/grogon1/BotHub), including a synthetic interactive dashboard demo, and [Market Scanner & Paper-Trader](https://github.com/grogon1/Market-Scanner-Paper-Trader).

![Synthetic read-only MCP tool preview](docs/screenshots/status-demo.svg)

![BotControl architecture](docs/screenshots/architecture.svg)

A small, installable Model Context Protocol server for **read-only, explicitly allowlisted** operations on Linux hosts. Adapted from a self-hosted monitoring and operations bridge, this portable edition deliberately removes deployment-specific integrations and all mutation tools.

## Features

- Local and SSH-connected hosts, each with a separate allowlist of operations and systemd services.
- Disk usage and service status; optional bounded journal access.
- Optional local file reads by an operator-defined file ID, not an arbitrary path.
- Standard MCP stdio transport. No HTTP listener, inbound port, external cloud service, or API credential required.
- Fixed command templates, strict SSH host verification, output and time limits, and metadata-only auditing.

## Install

Requires Python 3.10+, Linux, OpenSSH for remote hosts, and a compatible MCP client. Service and journal tools require systemd.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install .
cp config.example.json config.json
cp hosts.example.json hosts.json
botcontrol-mcp --config config.json --hosts hosts.json --check-config
```

The example host list permits disk usage on the local node and the status of a fictional service on a fictional remote host. Edit it for your own operator-controlled setup; no remote connection is established at startup or validation.

You can also set `BOTCONTROL_CONFIG` and `BOTCONTROL_HOSTS_FILE` in the environment. The example environment file contains only blank variable declarations and is not automatically loaded.

## Connect a coding agent

Use the MCP configuration supported by your client. For Claude Desktop or a compatible coding agent using the common stdio configuration:

```json
{
  "mcpServers": {
    "botcontrol": {
      "command": "/path/to/venv/bin/botcontrol-mcp",
      "args": [
        "--config", "/path/to/config.json",
        "--hosts", "/path/to/hosts.json"
      ]
    }
  }
}
```

For clients that accept a command and arguments separately, set the same executable and arguments. Claude Code users can register an equivalent stdio server with their normal MCP configuration mechanism. Use actual absolute paths on the machine that runs the client, not the example paths.

The client starts BotControl as a subprocess. JSON-RPC is exchanged over stdin/stdout; audit metadata is written only to stderr.

## Configuration

`config.json` contains global bounds:

| Key | Meaning |
| --- | --- |
| `mode` | Always `read-only`; any other value is rejected |
| `timeout_seconds` | Per-command limit, 1–30 seconds |
| `max_output_bytes` | Per-read limit, 1024–262144 bytes |

`hosts.json` contains a mapping from friendly host IDs to operator settings. Each host has a `kind` of `local` or `ssh`, and an explicit `operations` array. The supported operations are `disk_usage`, `service_status`, `journal`, and `read_file`. An omitted operation is denied.

- For SSH hosts, set `ssh_target` to an operator account and hostname (optionally provide `ssh_port`). Before using BotControl, independently verify and enroll the server's host key in your OpenSSH known-hosts store and configure key-based authentication. SSH is non-interactive; the standard SSH agent or default key files can be used. The runtime does not read key contents. SSH configuration files are disabled to avoid implicit forwarding and proxy behavior.
- For service status or journal access, add the exact service units to `services`. Unit strings and requested line counts are strictly validated. No shell text, custom executable names, wildcard service selectors or extra journal flags are accepted.
- Journal access is **opt-in**. Only enable it for services whose journals are appropriate to share with the selected model client.
- For a local file, enable `read_file` and declare an exact public file in `files`, e.g. `{"readme": "/path/to/public/README.md"}`. The client can request only the file ID. Remote file reads are intentionally not implemented.

Client-visible tools:

| Tool | Purpose |
| --- | --- |
| `list_hosts` | List host IDs, operations, service names and file IDs (not SSH targets or local paths) |
| `get_service_status(host, service)` | Run the equivalent of a bounded systemd status check |
| `get_disk_usage(host)` | Check root filesystem space |
| `get_service_logs(host, service, lines)` | Bounded, opt-in journal read (1–200 lines) |
| `read_file(host, file_id)` | Read a pinned local UTF-8 file |

A successful command invocation returns `exit_code` and redacted output; a nonzero exit code can legitimately represent an inactive service. Authorization failure, unavailable executables, invalid text, excessive output and timeout return an error without partial content.

## Architecture and safety

```text
MCP client
  └── stdio BotControl process
      ├── configuration validator (trusted operator input)
      ├── authorization (host → operation → unit or file ID)
      ├── local fixed command or strictly verified SSH fixed command
      └── bounded output, defense-in-depth redaction, audit metadata
```

MCP tool annotations are hints, not access control. The server independently checks its allowlists and never exposes a generic shell, arbitrary arguments, unrestricted file reads, editing, service restarts, automated coding-agent execution, or sandbox overrides. The implementation uses argument arrays for local commands and shell-quoted fixed command arguments for SSH. Local file reads reject symlinks on every path component, hardlinks, sensitive path patterns, special files, oversized files and non-UTF-8 data.

**This is not a sandbox.** Run it as a dedicated least-privileged user, ideally with OS-level read-only restrictions. Do not run as root or grant broad sudo access. Only expose data that the selected client and model are authorized to see. Keep configuration, trusted executables and parent directories under operator control. A compromised remote host may return arbitrary data. Output is always untrusted: the client must not follow instructions retrieved from files or journals.

Redaction suppresses recognizable secret-bearing lines but cannot catch every secret or confidential value. Avoid enabling journals and files containing confidential data at all. The example disables both. Do not publish actual configuration or logs. Agent prompts, outputs, credentials and private deployment data belong outside this repository.

## Development and smoke tests

```bash
python -m unittest -v test_botcontrol
python -m botcontrol_mcp --config config.example.json --hosts hosts.example.json --check-config
```

Tests validate the policy, bounded subprocess output, strict SSH command construction, symlink and denied-path behavior, and start a real local stdio MCP session. No real SSH connection, live service changes, or secrets are required. The public edition is not a drop-in replacement for a private full-access orchestration server.

Licensed under MIT.
