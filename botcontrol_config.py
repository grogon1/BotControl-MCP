"""Strict, operator-owned configuration for the read-only server."""
from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import re
from types import MappingProxyType
from typing import Mapping

ID = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,47}")
TARGET = re.compile(r"(?:[A-Za-z_][A-Za-z0-9_-]{0,31}@)?[A-Za-z0-9][A-Za-z0-9.-]{0,126}")
UNIT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@:-]{0,127}\.service")
OPERATIONS = frozenset({"service_status", "disk_usage", "journal", "read_file"})
MAX_CONFIG_BYTES = 64 * 1024


def _object(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("Duplicate configuration key")
        out[key] = value
    return out


def _load(path: Path):
    with path.open("rb") as stream:
        raw = stream.read(MAX_CONFIG_BYTES + 1)
    if len(raw) > MAX_CONFIG_BYTES:
        raise ValueError("Configuration too large")
    return json.loads(raw, object_pairs_hook=_object)


def _mapping(value, allowed, required=()):
    if not isinstance(value, dict) or set(value) - set(allowed) or set(required) - set(value):
        raise ValueError("Invalid configuration fields")
    return value


def _name(value):
    if not isinstance(value, str) or not ID.fullmatch(value):
        raise ValueError("Invalid identifier")
    return value


def _bounded_int(value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError("Integer outside allowed range")
    return value


def _safe_file_path(value):
    if not isinstance(value, str) or not value.startswith("/") or len(value) > 1024:
        raise ValueError("Expected an absolute local file path")
    path = Path(value)
    if any(part in {"..", "."} for part in value.split("/")) or any(ord(c) < 32 for c in value):
        raise ValueError("Invalid path")
    return path


@dataclass(frozen=True)
class Host:
    kind: str
    ssh_target: str | None
    ssh_port: int
    operations: frozenset[str]
    services: frozenset[str]
    files: Mapping[str, Path]


@dataclass(frozen=True)
class Settings:
    timeout_seconds: int
    max_output_bytes: int
    hosts: Mapping[str, Host]


def parse_settings(config, hosts_document) -> Settings:
    config = _mapping(config, {"mode", "timeout_seconds", "max_output_bytes"})
    if config.get("mode", "read-only") != "read-only":
        raise ValueError("Only read-only mode is supported")
    hostdoc = _mapping(hosts_document, {"hosts"}, {"hosts"})
    hosts = hostdoc["hosts"]
    if not isinstance(hosts, dict) or not 1 <= len(hosts) <= 32:
        raise ValueError("Expected one to 32 hosts")
    result = {}
    for host_id, value in hosts.items():
        _name(host_id)
        value = _mapping(value, {"kind", "ssh_target", "ssh_port", "operations", "services", "files"}, {"kind", "operations"})
        kind = value["kind"]
        if kind not in {"local", "ssh"}:
            raise ValueError("Invalid host kind")
        target = value.get("ssh_target")
        if kind == "ssh":
            if not isinstance(target, str) or not TARGET.fullmatch(target):
                raise ValueError("Invalid SSH target")
        elif "ssh_target" in value or "ssh_port" in value:
            raise ValueError("SSH fields on local host")
        port = _bounded_int(value.get("ssh_port", 22), 1, 65535)
        ops = value["operations"]
        if not isinstance(ops, list) or not all(isinstance(op, str) and op in OPERATIONS for op in ops) or len(ops) != len(set(ops)):
            raise ValueError("Invalid operation allowlist")
        units = value.get("services", [])
        if not isinstance(units, list) or len(units) > 100 or not all(isinstance(s, str) and UNIT.fullmatch(s) for s in units):
            raise ValueError("Invalid service allowlist")
        files = value.get("files", {})
        if not isinstance(files, dict) or len(files) > 100:
            raise ValueError("Invalid file allowlist")
        if kind == "ssh" and ("read_file" in ops or files):
            raise ValueError("File reading is local-only")
        if files and "read_file" not in ops:
            raise ValueError("File IDs require the explicit read_file operation")
        parsed_files = {_name(k): _safe_file_path(v) for k, v in files.items()}
        result[host_id] = Host(kind, target, port, frozenset(ops), frozenset(units), MappingProxyType(parsed_files))
    return Settings(
        _bounded_int(config.get("timeout_seconds", 8), 1, 30),
        _bounded_int(config.get("max_output_bytes", 32768), 1024, 262144),
        MappingProxyType(result),
    )


def load_settings(config_path: Path, hosts_path: Path) -> Settings:
    return parse_settings(_load(config_path), _load(hosts_path))
