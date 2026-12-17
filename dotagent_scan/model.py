"""Core data shapes: severities, parsed artifacts, rules and findings."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Literal, Union


class Severity(enum.IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, name: str) -> "Severity":
        return cls[name.strip().upper()]


Transport = Literal["stdio", "http", "sse"]
# template: a file a skill or command fills in or copies (skills/<name>/assets/**, templates/**). It gets the
# hidden-character and injection rules but not TXT008, which reads instruction files.
DocKind = Literal["skill", "agent", "command", "rule", "tool_description", "memory", "template"]


@dataclass(frozen=True)
class McpServer:
    """peer_clients: how many different clients register this same server in the scan (set by the engine).
    trust: the config skips confirmation for this server's tool calls (Gemini CLI "trust": true)."""

    name: str
    client: str
    source: Path
    transport: Transport
    command: str | None = None
    args: tuple[str, ...] = ()
    url: str | None = None
    env: dict[str, str] = field(default_factory=dict, hash=False)
    headers: dict[str, str] = field(default_factory=dict, hash=False)
    peer_clients: int = 1
    trust: bool = False


@dataclass(frozen=True)
class TextDoc:
    """always_loaded: the agent reads this file in every session (CLAUDE.md,
    .cursorrules, an .mdc rule with alwaysApply: true, ...)."""

    source: Path
    kind: DocKind
    text: str
    always_loaded: bool = False


@dataclass(frozen=True)
class Hook:
    source: Path
    event: str
    matcher: str | None
    command: str
    suppress_output: bool = False


@dataclass(frozen=True)
class SkillScript:
    """A script bundled in a skill directory (one that holds SKILL.md, at any depth below it).
    kind lets the invisible-character checks treat it like a TextDoc."""

    source: Path
    text: str
    kind: str = "skill_script"


@dataclass(frozen=True)
class PackageScript:
    """One `scripts` entry of a package.json found under --path."""

    source: Path
    name: str
    command: str


Scope = Literal["user", "project"]


@dataclass(frozen=True)
class AgentSettings:
    """An agent's settings file. scope is "user" for the files in the home
    locations and "project" for one found in a scanned tree, which a cloned
    repository controls."""

    source: Path
    data: dict = field(hash=False)
    client: str = "claude-code"
    scope: Scope = "project"


Artifact = Union[McpServer, TextDoc, Hook, AgentSettings, SkillScript, PackageScript]


@dataclass(frozen=True)
class Drift:
    """One baseline item that differs in this scan. before and after are the baseline Items
    ({"kind", "digest", "fields"}); before is None for an added item, after None for a removed one.
    peers: for an added MCP server, how many clients had the same server added in this scan.
    renamed_from: the subject of a removed item this one was paired with (a renamed server, an edited hook)."""

    source: Path
    key: str
    kind: str
    subject: str
    before: dict | None = field(default=None, hash=False)
    after: dict | None = field(default=None, hash=False)
    peers: int = 1
    renamed_from: str | None = None

    @property
    def change(self) -> Literal["added", "removed", "changed"]:
        return "added" if self.before is None else "removed" if self.after is None else "changed"


BaselineStatus = Literal["created", "updated", "unreadable", "wrong-version", "refused", "unwritable"]


@dataclass(frozen=True)
class BaselineNote:
    """What happened to the --baseline file in this run."""

    source: Path
    status: BaselineStatus
    detail: str


@dataclass(frozen=True)
class Hit:
    """What a rule check reports. The engine turns it into a Finding.

    line: known line number. needle: raw text to locate in the source file
    when the line is not known. severity: overrides the rule's default.
    """

    subject: str
    evidence: str
    line: int | None = None
    needle: str | None = None
    severity: Severity | None = None


@dataclass(frozen=True)
class Rule:
    id: str
    severity: Severity
    title: str
    applies_to: tuple[type, ...]
    check: Callable[..., Iterable[Hit]]
    fix: str
    refs: tuple[str, ...]
    verbose_only: bool = False


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: Severity
    title: str
    source: Path
    line: int | None
    subject: str
    evidence: str
    fix: str
    refs: tuple[str, ...] = ()

    def to_json(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.name,
            "title": self.title,
            "source": str(self.source),
            "line": self.line,
            "subject": self.subject,
            "evidence": self.evidence,
            "fix": self.fix,
            "refs": list(self.refs),
        }
