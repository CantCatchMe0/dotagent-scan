"""Scan entry point: discovery, then the rule table, then Findings."""

from __future__ import annotations

import json
import os
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

from .discover import MAX_BYTES, discover
from .evidence import escape_invisible, sanitize
from .model import Finding, Hit, McpServer, Rule, TextDoc
from .rules import RULES, count_peer_clients

RULES_BY_TYPE: dict[type, list[Rule]] = defaultdict(list)
for _rule in RULES:
    for _type in _rule.applies_to:
        RULES_BY_TYPE[_type].append(_rule)


@dataclass(frozen=True)
class ScanResult:
    findings: list[Finding]
    files: int
    servers: int


class _Locator:
    """Finds the line of a raw string in a source file (read once, cached)."""

    def __init__(self) -> None:
        self._lines: dict[Path, list[str]] = {}

    def line(self, source: Path, needle: str | None) -> int | None:
        if not needle:
            return None
        if source not in self._lines:
            try:
                raw = source.read_bytes()[:MAX_BYTES]
                self._lines[source] = raw.decode("utf-8-sig", errors="replace").splitlines()
            except OSError:
                self._lines[source] = []
        forms = {needle, json.dumps(needle)[1:-1], json.dumps(needle, ensure_ascii=False)[1:-1]}
        for number, text in enumerate(self._lines[source], start=1):
            if any(f[:60] in text for f in forms):
                return number
        return None


def _finding(rule: Rule, artifact, hit: Hit, locator: _Locator) -> Finding:
    if isinstance(artifact, TextDoc) and artifact.kind == "tool_description":
        line = locator.line(artifact.source, artifact.text[:40])
    else:
        line = hit.line if hit.line is not None else locator.line(artifact.source, hit.needle)
    return Finding(
        rule_id=rule.id,
        severity=rule.severity if hit.severity is None else hit.severity,
        title=rule.title,
        source=artifact.source,
        line=line,
        subject=escape_invisible(hit.subject)[:120],
        evidence=sanitize(hit.evidence),
        fix=rule.fix,
        refs=rule.refs,
    )


def scan(
    paths: list[Path] | None = None,
    include_home: bool = False,
    verbose: bool = False,
    home: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> ScanResult:
    found = discover(list(paths or []), include_home, home or Path.home(), os.environ if env is None else env)
    locator = _Locator()
    findings = list(found.findings)
    for artifact in count_peer_clients(found.artifacts):
        for rule in RULES_BY_TYPE[type(artifact)]:
            if rule.verbose_only and not verbose:
                continue
            findings.extend(_finding(rule, artifact, hit, locator) for hit in rule.check(artifact))
    findings.sort(key=lambda f: (-f.severity, str(f.source), f.line or 0, f.rule_id))
    servers = sum(isinstance(a, McpServer) for a in found.artifacts)
    return ScanResult(findings, found.files, servers)
