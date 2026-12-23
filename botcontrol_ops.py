"""Bounded read-only operations. Clients cannot supply shell commands."""
from __future__ import annotations

from datetime import datetime, timezone
import fnmatch
import os
import re
import selectors
import shlex
import signal
import stat
import subprocess
import sys
import time

from botcontrol_config import Settings, Host

# Adapted from the original scoped remote-operations design: explicit host and
# operation allowlists, fixed argument arrays, no arbitrary command execution,
# bounded UTF-8 output and metadata-only auditing.
_DENIED_DIRS = {".git", ".ssh", ".codex", ".gemini", ".aws", ".config", "logs", "data", "__pycache__", "node_modules"}
_DENIED_FILES = (".env", ".env.*", "*.env", "*.key", "*.pem", "id_*", "authorized_keys", "known_hosts",
                 "auth.json", "state.json*", "*.sqlite*", "*.db*", "*.bak*", "*.log*", "*credential*", "*secret*", "*password*")
_SENSITIVE_LINE = re.compile(
    r"(?i)(?:api[_ -]?key|access[_ -]?token|refresh[_ -]?token|authorization|bearer\s+|"
    r"password|passwd|secret|private[_ -]?key|cookie|webhook|https?://[^\s]+@|"
    r"\b(?:sk|ghp|gho|github_pat|xai)[_-][A-Za-z0-9_-]{16,}|"
    r"\bAIza[A-Za-z0-9_-]{30,}|\b\d{8,12}:[A-Za-z0-9_-]{30,}|"
    r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b)"
)


def redact(text: str) -> str:
    """Suppress complete suspicious lines, not merely a matched fragment."""
    if re.search(r"-----BEGIN [^-]*PRIVATE KEY-----", text):
        return "[REDACTED DOCUMENT]"
    return "\n".join("[REDACTED LINE]" if _SENSITIVE_LINE.search(line) else line for line in text.split("\n"))


def audit(operation: str, host: str, ok: bool) -> None:
    print(f"{datetime.now(timezone.utc).isoformat()} operation={operation} host={host!r} ok={ok}", file=sys.stderr, flush=True)


def _fixed_command(host: Host, args: tuple[str, ...]) -> tuple[str, ...]:
    if host.kind == "local":
        return args
    # SSH carries one safely quoted, fixed remote command. Because the client
    # cannot select arguments, this is not a generic remote shell interface.
    return (
        "ssh", "-F", "/dev/null", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
        "-o", "UpdateHostKeys=no", "-o", "ConnectTimeout=5", "-o", "ServerAliveInterval=5",
        "-o", "ServerAliveCountMax=2", "-o", "ClearAllForwardings=yes", "-o", "ForwardAgent=no",
        "-o", "PermitLocalCommand=no", "-o", "ProxyCommand=none", "-o", "ProxyJump=none",
        "-T", "-p", str(host.ssh_port), "--", host.ssh_target, shlex.join(args)
    )


def _run(args: tuple[str, ...], timeout: int, maximum: int) -> tuple[int, str]:
    """Fail closed on timeout or output overflow, with no partial output."""
    with subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, start_new_session=True) as process:
        assert process.stdout is not None
        deadline = time.monotonic() + timeout
        output = bytearray()
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or not selector.select(remaining):
                        raise TimeoutError("Command timed out")
                    chunk = os.read(process.stdout.fileno(), min(8192, maximum + 1 - len(output)))
                    if not chunk:
                        break
                    output.extend(chunk)
                    if len(output) > maximum:
                        raise ValueError("Command output exceeded configured limit")
            rc = process.wait(timeout=max(0.01, deadline - time.monotonic()))
            return rc, bytes(output).decode("utf-8", errors="strict")
        except Exception:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
            raise


def _read_pinned_local_file(path, maximum: int) -> str:
    """Read an exact operator-pinned file; prevent symlink traversal using openat."""
    parts = path.parts[1:]
    if not parts or parts[0] in {"proc", "sys", "dev", "run", "etc"} or any(part.lower() in _DENIED_DIRS or part.lower().startswith(".venv") for part in parts):
        raise PermissionError("Blocked file location")
    if any(fnmatch.fnmatch(parts[-1].lower(), patt) for patt in _DENIED_FILES):
        raise PermissionError("Blocked file type")
    dfd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for directory in parts[:-1]:
            child = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dfd)
            os.close(dfd)
            dfd = child
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > maximum:
                raise PermissionError("Unsupported or oversized file")
            raw = stream.read(maximum + 1)
            if len(raw) > maximum or b"\x00" in raw:
                raise ValueError("Unsupported or oversized file")
            return raw.decode("utf-8", errors="strict")
    finally:
        os.close(dfd)


class BotControl:
    def __init__(self, settings: Settings):
        self.settings = settings

    def list_hosts(self) -> dict:
        return {"hosts": [
            {"id": key, "kind": host.kind, "operations": sorted(host.operations),
             "services": sorted(host.services), "file_ids": sorted(host.files)}
            for key, host in sorted(self.settings.hosts.items())
        ]}

    def _authorize(self, host_id: str, operation: str, service: str | None = None) -> Host:
        host = self.settings.hosts.get(host_id)
        if host is None or operation not in host.operations or (service is not None and service not in host.services):
            raise PermissionError("Host, operation or service is not allowlisted")
        return host

    def _command(self, host_id: str, operation: str, args: tuple[str, ...], service: str | None = None) -> dict:
        ok = False
        # Audit only configured identifiers, never client-supplied values.
        audit_id = host_id if host_id in self.settings.hosts else "[unknown]"
        try:
            host = self._authorize(host_id, operation, service)
            rc, output = _run(_fixed_command(host, args), self.settings.timeout_seconds, self.settings.max_output_bytes)
            ok = True
            return {"ok": True, "exit_code": rc, "output": redact(output)}
        except PermissionError:
            return {"ok": False, "error": "Not allowlisted"}
        except (OSError, ValueError, TimeoutError, subprocess.SubprocessError):
            return {"ok": False, "error": "Read operation failed or exceeded its limits"}
        finally:
            audit(operation, audit_id, ok)

    def get_service_status(self, host: str, service: str) -> dict:
        return self._command(host, "service_status", ("systemctl", "is-active", "--", service), service)

    def get_disk_usage(self, host: str) -> dict:
        return self._command(host, "disk_usage", ("df", "-hP", "--", "/"))

    def get_service_logs(self, host: str, service: str, lines: int = 50) -> dict:
        if type(lines) is not int or not 1 <= lines <= 200:
            return {"ok": False, "error": "Lines must be an integer from 1 to 200"}
        return self._command(host, "journal", ("journalctl", "--unit=" + service, "--lines=" + str(lines),
                                               "--no-pager", "--output=short-iso"), service)

    def read_file(self, host: str, file_id: str) -> dict:
        ok = False
        audit_id = host if host in self.settings.hosts else "[unknown]"
        try:
            node = self._authorize(host, "read_file")
            if node.kind != "local" or file_id not in node.files:
                raise PermissionError
            content = _read_pinned_local_file(node.files[file_id], self.settings.max_output_bytes)
            ok = True
            return {"ok": True, "content": redact(content)}
        except PermissionError:
            return {"ok": False, "error": "Not allowlisted or blocked file"}
        except (OSError, ValueError):
            return {"ok": False, "error": "Read operation failed or exceeded its limits"}
        finally:
            audit("read_file", audit_id, ok)
