"""Scan entry point: discovery, then the rule table, then Findings."""

from __future__ import annotations

import json
import os
import secrets
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Mapping

from . import baseline as bl
from .discover import MAX_BYTES, discover
from .evidence import escape_invisible, sanitize
from .model import Artifact, BaselineNote, Finding, Hit, McpServer, Rule, TextDoc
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


def _anchors(paths: list[Path], home: Path) -> list[bl.Anchor]:
    """Each --path root (as given and resolved) and the home directory, as baseline key anchors."""
    out: list[bl.Anchor] = []
    for i, root in enumerate(paths, start=1):
        prefix = "" if len(paths) == 1 else f"@{i}/"
        out += [(prefix, Path(os.path.abspath(root))), (prefix, root.resolve())]
    return out + [("~/", Path(os.path.abspath(home))), ("~/", home.resolve())]


def _locator(anchors: list[bl.Anchor]) -> Callable[[str], Path]:
    def locate(path: str) -> Path:
        for prefix, root in anchors:
            if prefix and path.startswith(prefix):
                return root / path[len(prefix):]
        bare = next((root for prefix, root in anchors if not prefix), None)
        return bare / path if bare and not Path(path).is_absolute() else Path(path)

    return locate


def _drift(path: Path, update: bool, artifacts: list[Artifact], paths: list[Path], home: Path) -> list:
    """Drift items against the baseline at path, plus a BaselineNote when the file was created, rewritten
    or could not be used. Only a missing baseline or --update-baseline writes the file."""
    anchors = _anchors(paths, home)
    try:
        old, problem = bl.load(path), None
    except bl.BaselineError as e:
        old, problem = None, e
    current = bl.snapshot(artifacts, anchors, old["salt"] if old else secrets.token_hex(16),
                          datetime.now(timezone.utc).isoformat(timespec="seconds"))
    out: list = bl.compare(old, current, _locator(anchors)) if old else []
    if problem and not update:
        out.append(BaselineNote(path, problem.status, f"{problem.detail}; drift checks skipped. "
                                                      "Fix the file or replace it with --update-baseline."))
    if not (update or (old is None and problem is None)):
        return out
    target = Path(os.path.abspath(path))
    if path.name != bl.DEFAULT_NAME and any(target.is_relative_to(os.path.abspath(r)) for r in paths):
        return out + [BaselineNote(path, "refused", f"not written: inside a scanned --path; name it {bl.DEFAULT_NAME} "
                                                    "or keep it outside the scanned tree")]
    try:
        bl.save(path, current)
    except OSError as e:
        return out + [BaselineNote(path, "unwritable", str(e))]
    status = "created" if old is None and problem is None else "updated"
    verb = "created with" if status == "created" else "rewritten with"
    return out + [BaselineNote(path, status, f"{verb} {len(current['items'])} items; later runs report changes against it")]


def scan(
    paths: list[Path] | None = None,
    include_home: bool = False,
    verbose: bool = False,
    home: Path | None = None,
    env: Mapping[str, str] | None = None,
    baseline: Path | None = None,
    update_baseline: bool = False,
) -> ScanResult:
    """baseline: compare against this snapshot file (DRF rules) and create it when missing.
    update_baseline: rewrite it with the current state."""
    paths, home = list(paths or []), home or Path.home()
    found = discover(paths, include_home, home, os.environ if env is None else env)
    locator = _Locator()
    findings = list(found.findings)
    artifacts = count_peer_clients(found.artifacts)
    if baseline is not None:
        artifacts += _drift(baseline, update_baseline, found.artifacts, paths, home)
    for artifact in artifacts:
        for rule in RULES_BY_TYPE[type(artifact)]:
            if rule.verbose_only and not verbose:
                continue
            findings.extend(_finding(rule, artifact, hit, locator) for hit in rule.check(artifact))
    findings.sort(key=lambda f: (-f.severity, str(f.source), f.line or 0, f.rule_id))
    servers = sum(isinstance(a, McpServer) for a in found.artifacts)
    return ScanResult(findings, found.files, servers)
