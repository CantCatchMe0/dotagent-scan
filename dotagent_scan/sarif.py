"""SARIF 2.1.0 log for GitHub Code Scanning and other SARIF viewers.

`build_sarif` is a pure function from findings and the rule table to a dict.
Evidence is the already-redacted Finding.evidence, so no raw secret reaches
the log. Paths under `base` become relative URIs against %SRCROOT%; GitHub
reads relative URIs from the repository root, so in CI `base` is the checkout.
"""

from __future__ import annotations

import hashlib
import re
from collections import Counter
from pathlib import Path
from typing import Iterable
from urllib.parse import quote

from .model import Finding, Rule, Severity

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFO_URI = "https://github.com/CantCatchMe0/dotagent-scan"
FINGERPRINT_KEY = "dotagentScan/v1"

LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.0",
    Severity.LOW: "2.0",
    Severity.INFO: "0.0",
}


def _descriptor(rule_id: str, severity: Severity, title: str, fix: str, refs: tuple[str, ...]) -> dict:
    return {
        "id": rule_id,
        "name": "".join(w[:1].upper() + w[1:] for w in re.findall(r"[A-Za-z0-9]+", title)),
        "shortDescription": {"text": title},
        "help": {"text": fix},
        "defaultConfiguration": {"level": LEVEL[severity]},
        "properties": {"tags": ["security", *refs], "security-severity": SECURITY_SEVERITY[severity]},
    }


def _location(source: Path, base: Path) -> tuple[dict, str]:
    """The artifactLocation for `source` and the path string used in fingerprints."""
    try:
        rel = source.resolve().relative_to(base.resolve()).as_posix()
    except ValueError:
        uri = source.resolve().as_uri()
        return {"uri": uri}, uri
    return {"uri": quote(rel), "uriBaseId": "%SRCROOT%"}, rel


def build_sarif(findings: Iterable[Finding], rules: Iterable[Rule], base: Path, version: str) -> dict:
    descriptors = [_descriptor(r.id, r.severity, r.title, r.fix, tuple(getattr(r, "refs", ()))) for r in rules]
    index = {d["id"]: i for i, d in enumerate(descriptors)}
    results = []
    seen: Counter[str] = Counter()
    for f in findings:
        if f.rule_id not in index:  # discovery findings such as SCAN001 have no table row
            index[f.rule_id] = len(descriptors)
            descriptors.append(_descriptor(f.rule_id, f.severity, f.title, f.fix, ()))
        artifact, path = _location(f.source, base)
        physical: dict = {"artifactLocation": artifact}
        if f.line:
            physical["region"] = {"startLine": f.line}
        key = f"{f.rule_id}|{path}|{f.subject}"
        seen[key] += 1
        if seen[key] > 1:  # same rule, file and subject again: keep each result distinct
            key += f"#{seen[key]}"
        results.append({
            "ruleId": f.rule_id,
            "ruleIndex": index[f.rule_id],
            "level": LEVEL[f.severity],
            "message": {"text": f"{f.title}: {f.subject}. Evidence: {f.evidence}"},
            "locations": [{"physicalLocation": physical}],
            "partialFingerprints": {FINGERPRINT_KEY: hashlib.sha256(key.encode("utf-8")).hexdigest()},
            "properties": {"severity": f.severity.name.lower(), "security-severity": SECURITY_SEVERITY[f.severity]},
        })
    return {
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "dotagent-scan",
                "version": version,
                "semanticVersion": version,
                "informationUri": INFO_URI,
                "rules": descriptors,
            }},
            "originalUriBaseIds": {"%SRCROOT%": {"uri": base.resolve().as_uri().rstrip("/") + "/"}},
            "results": results,
        }],
    }
