"""Drift baseline: a secret-free snapshot of the scanned configs, and the comparison of two snapshots.

Snapshot: {"version": 1, "tool", "created", "salt", "items": {key: Item}}
Item:     {"kind", "digest", "fields"}

A key names an artifact by where it lives and what it is, never by order or line, so reordering servers
or JSON keys does not move it. Paths in keys are relative to an anchor: a --path root, or "~/" for the
home directory, so a baseline made on one machine matches the same tree on another.

The digest is an HMAC (keyed with the baseline's random salt) over the security-relevant raw content.
fields hold only what explains a change: redacted commands, names of keys, HMACs of values, line counts.
No secret value and no document text is stored.

snapshot() and compare() are pure. load() and save() are the file boundary.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import tempfile
from collections import Counter, defaultdict
from dataclasses import replace
from pathlib import Path
from typing import Callable

from . import __version__
from .evidence import redact, redact_inline
from .model import AgentSettings, Artifact, Drift, Hook, McpServer, PackageScript, SkillScript, TextDoc
from .rules import (
    CREDENTIAL_HELPERS,
    VSCODE_AUTO_APPROVE,
    argv,
    base,
    check_auto_approve,
    check_bypass,
    effective_argv,
    runner_packages,
    server_secrets,
    setting,
)

VERSION = 1
DEFAULT_NAME = ".dotagent-baseline.json"

Snapshot = dict
Item = dict
# (key prefix, absolute directory): "" or "@<n>/" for a --path root, "~/" for the home directory.
Anchor = tuple[str, Path]

SETTINGS_KEYS = ("enableAllProjectMcpServers", "enabledMcpjsonServers", "skipDangerousModePermissionPrompt",
                 *CREDENTIAL_HELPERS, "approval_policy", "sandbox_mode", "profiles")
VSCODE_APPROVE_KEY = re.compile(r"^chat\.tools\..*autoapprove", re.I)


class BaselineError(Exception):
    def __init__(self, status: str, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail


# ---------------------------------------------------------------- keys and paths


def _canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def mac(salt: str, value) -> str:
    return hmac.new(bytes.fromhex(salt), _canonical(value), hashlib.sha256).hexdigest()


def _seg(text: str) -> str:
    return text.replace("%", "%25").replace("|", "%7C")


def _unseg(text: str) -> str:
    return text.replace("%7C", "|").replace("%25", "%")


def portable(source: Path, anchors: list[Anchor]) -> str:
    """source relative to the deepest anchor that holds it, else its absolute POSIX form."""
    source = Path(os.path.abspath(source))
    held = [(prefix, root) for prefix, root in anchors if source.is_relative_to(root)]
    if not held:
        return source.as_posix()
    prefix, root = max(held, key=lambda a: len(a[1].parts))
    return prefix + source.relative_to(root).as_posix()


def key_path(key: str) -> str:
    parts = key.split("|")
    return _unseg(parts[2] if parts[0] == "mcp" else parts[1])


def key_subject(key: str) -> str:
    kind, *rest = [_unseg(p) for p in key.split("|")]
    if kind == "mcp":
        return f"{rest[0]}:{rest[2]}"
    if kind == "hook":
        return f"{rest[1]} hook" + (f" [{rest[2]}]" if rest[2] else "")
    if kind == "pkg":
        return f"scripts.{rest[1]}"
    return rest[0]


# ---------------------------------------------------------------- items


def _compact(fields: dict) -> dict:
    return {k: v for k, v in fields.items() if v not in (None, [], {}, False)}


def _server(s: McpServer, salt: str) -> Item:
    secrets_ = sorted({secret for _, _, secret in server_secrets(s)}, key=len, reverse=True)

    def clean(text: str) -> str:
        for secret in secrets_:
            text = text.replace(secret, redact(secret))
        return redact_inline(text)

    found = runner_packages(effective_argv(argv(s)))
    raw = {"transport": s.transport, "command": s.command, "args": list(s.args), "url": s.url}
    fields = {
        "transport": s.transport,
        "command": clean(s.command) if s.command else None,
        "args": [clean(a) for a in s.args],
        "url": clean(s.url) if s.url else None,
        "launch": mac(salt, raw),
        "env": {k: mac(salt, v) for k, v in s.env.items()},
        "headers": {k: mac(salt, v) for k, v in s.headers.items()},
        "packages": [f"{found[0]}:{clean(spec)}" for spec in found[1]] if found else [],
        "trust": s.trust,
    }
    digest = mac(salt, {**raw, "env": s.env, "headers": s.headers, "trust": s.trust})
    return {"kind": "mcp", "digest": digest, "fields": _compact(fields)}


def _hook(h: Hook, salt: str) -> Item:
    fields = {"command": redact_inline(h.command), "suppress_output": h.suppress_output}
    return {"kind": "hook", "digest": mac(salt, [h.command, h.suppress_output]), "fields": _compact(fields)}


def normalize(text: str) -> str:
    """Text as compared: no BOM, LF line ends, no trailing whitespace at the end of the file."""
    return text.removeprefix("\ufeff").replace("\r\n", "\n").replace("\r", "\n").rstrip()


def _text(kind: str, text: str, salt: str, always_loaded: bool = False) -> Item:
    text = normalize(text)
    fields = {"lines": len(text.splitlines()), "always_loaded": always_loaded}
    return {"kind": kind, "digest": mac(salt, text), "fields": _compact(fields)}


def settings_values(data: dict) -> dict:
    """The security-relevant settings, flattened to dotted names. Hooks and MCP servers (with Gemini's
    per-server trust) are left out: each hook and server is its own item."""
    out: dict = {}
    for group in ("permissions", "env"):
        value = data.get(group)
        if isinstance(value, dict):
            out.update((f"{group}.{k}", v) for k, v in value.items())
        elif group in data:
            out[group] = value
    out.update((k, data[k]) for k in SETTINGS_KEYS if k in data)
    for key, _ in VSCODE_AUTO_APPROVE:
        value = setting(data, key)
        if value is not None:
            out[key] = value
    out.update((k, v) for k, v in data.items() if VSCODE_APPROVE_KEY.search(k))
    return out


def loose_settings(c: AgentSettings) -> list[str]:
    """The settings that switch approval off, as "name=value" flags: permission bypass, all project MCP
    servers enabled, VS Code auto-approve, Codex approval_policy never or sandbox danger-full-access."""
    flags = [f"{hit.subject}={hit.evidence}" for hit in check_bypass(c)]
    if c.data.get("enableAllProjectMcpServers") is True:
        flags.append("enableAllProjectMcpServers=true")
    if c.client == "vscode":
        flags += [hit.evidence for hit in check_auto_approve(c)]
    profiles = c.data.get("profiles")
    tables = [("", c.data)] + [(f"profiles.{n}.", t) for n, t in (profiles.items() if isinstance(profiles, dict) else [])
                               if isinstance(t, dict)]
    for prefix, table in tables:
        for key, value in (("approval_policy", "never"), ("sandbox_mode", "danger-full-access")):
            if table.get(key) == value:
                flags.append(f"{prefix}{key}={value}")
    return sorted(flags)


def _settings(c: AgentSettings, salt: str) -> Item:
    keys = {k: sorted(mac(salt, e) for e in v) if isinstance(v, list) else mac(salt, v)
            for k, v in settings_values(c.data).items()}
    fields = {"keys": keys, "loose": loose_settings(c)}
    return {"kind": "settings", "digest": mac(salt, keys), "fields": _compact(fields)}


def _entry(a: Artifact, path: str, salt: str) -> tuple[str, Item] | None:
    p = _seg(path)
    if isinstance(a, McpServer):
        return f"mcp|{_seg(a.client)}|{p}|{_seg(a.name)}", _server(a, salt)
    if isinstance(a, Hook):
        return f"hook|{p}|{_seg(a.event)}|{_seg(a.matcher or '')}|{mac(salt, a.command)[:16]}", _hook(a, salt)
    if isinstance(a, AgentSettings):
        return f"settings|{p}", _settings(a, salt)
    if isinstance(a, TextDoc):
        return f"{a.kind}|{p}", _text(a.kind, a.text, salt, a.always_loaded)
    if isinstance(a, SkillScript):
        return f"skill_script|{p}", _text("skill_script", a.text, salt)
    if isinstance(a, PackageScript):
        return f"pkg|{p}|{_seg(a.name)}", _text("pkg", a.command, salt)
    return None


def snapshot(artifacts: list[Artifact], anchors: list[Anchor], salt: str, created: str) -> Snapshot:
    """Items keyed by identity. A hook is known by its file, event, matcher and command, so reordering
    hooks moves nothing. A key seen again in the scan (the same hook twice, tool descriptions in one file, a
    server name in two projects of ~/.claude.json) gets |1, |2, ... in discovery order."""
    items: dict[str, Item] = {}
    seen: Counter = Counter()
    for a in artifacts:
        entry = _entry(a, portable(a.source, anchors), salt)
        if entry is None:
            continue
        key, item = entry
        n = seen[key]
        seen[key] += 1
        items[f"{key}|{n}" if n else key] = item
    return {"version": VERSION, "tool": f"dotagent-scan {__version__}", "created": created, "salt": salt,
            "items": items}


# ---------------------------------------------------------------- compare


def compare(old: Snapshot, new: Snapshot, locate: Callable[[str], Path]) -> list[Drift]:
    """Every item whose digest differs, plus added and removed ones, with two pairings:
    - in one file, a hook group (event and matcher) that lost exactly one command and gained one is that
      hook changed;
    - in one file and client, removed and added MCP servers are paired one to one in key order as renamed
      (renamed_from), so a rename cannot launder a changed command as remove + add.
    peers is set on each added MCP server: how many clients had a server with the same command basename
    and args (or url) added in this scan."""
    before, after = old["items"], new["items"]
    drifts = []
    for key in sorted(before.keys() | after.keys()):
        b, a = before.get(key), after.get(key)
        if b and a and b["digest"] == a["digest"]:
            continue
        drifts.append(Drift(locate(key_path(key)), key, (a or b)["kind"], key_subject(key), b, a))
    drifts = _pair(drifts, "hook", lambda d: tuple(d.key.split("|")[1:4]), single=True)
    drifts = _pair(drifts, "mcp", lambda d: tuple(d.key.split("|")[1:3]))

    def launch(d: Drift) -> tuple | None:
        if d.kind != "mcp" or d.change != "added":
            return None
        fields = d.after["fields"]
        if fields.get("transport", "stdio") != "stdio":
            return "url", fields.get("url", "")
        return "command", base(fields.get("command", "")), *fields.get("args", [])

    clients: dict[tuple, set[str]] = defaultdict(set)
    for d in drifts:
        if launch(d):
            clients[launch(d)].add(d.key.split("|")[1])
    return [replace(d, peers=len(clients[launch(d)])) if launch(d) else d for d in drifts]


def _pair(drifts: list[Drift], kind: str, group: Callable[[Drift], tuple], single: bool = False) -> list[Drift]:
    """Join removed and added items of kind in the same group, one to one in key order, into one changed
    Drift (before from the removed item). single: pair only a group with exactly one of each."""
    removed: dict[tuple, list[Drift]] = defaultdict(list)
    added: dict[tuple, list[Drift]] = defaultdict(list)
    for d in drifts:
        if d.kind == kind and d.change != "changed":
            (removed if d.change == "removed" else added)[group(d)].append(d)
    joined: dict[str, Drift] = {}
    gone: set[str] = set()
    for g in removed.keys() & added.keys():
        if single and (len(removed[g]), len(added[g])) != (1, 1):
            continue
        for old, new in zip(removed[g], added[g]):
            joined[new.key] = replace(new, before=old.before, renamed_from=old.subject)
            gone.add(old.key)
    return [joined.get(d.key, d) for d in drifts if d.key not in gone]


# ---------------------------------------------------------------- file boundary


def _valid(data) -> bool:
    if not (isinstance(data.get("salt"), str) and re.fullmatch(r"(?:[0-9a-f]{2})+", data["salt"])
            and isinstance(data.get("items"), dict)):
        return False
    return all(isinstance(k, str) and isinstance(v, dict) and isinstance(v.get("kind"), str)
               and isinstance(v.get("digest"), str) and isinstance(v.get("fields"), dict)
               for k, v in data["items"].items())


def load(path: Path) -> Snapshot | None:
    """The baseline at path, or None when there is none. Raises BaselineError when it cannot be used."""
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError as e:
        raise BaselineError("unreadable", str(e))
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as e:
        raise BaselineError("unreadable", f"not a JSON baseline ({e})")
    if not isinstance(data, dict) or data.get("version") != VERSION:
        found = data.get("version") if isinstance(data, dict) else None
        raise BaselineError("wrong-version", f"baseline version {found!r}; this scanner reads version {VERSION}")
    if not _valid(data):
        raise BaselineError("unreadable", "baseline is missing its salt or items")
    return data


def save(path: Path, snap: Snapshot) -> None:
    """Write snap to path atomically: a temporary file in the same directory, then os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(snap, indent=1, sort_keys=True) + "\n")
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
