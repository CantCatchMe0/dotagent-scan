"""Command-line shell: argument parsing, output, exit code."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter
from pathlib import Path

from . import __version__
from .engine import ScanResult, scan
from .evidence import escape_invisible
from .model import Severity
from .rules import RULES
from .sarif import build_sarif

COLORS = {
    Severity.CRITICAL: "\033[1;35m",
    Severity.HIGH: "\033[1;31m",
    Severity.MEDIUM: "\033[33m",
    Severity.LOW: "\033[36m",
    Severity.INFO: "\033[2m",
}
RESET = "\033[0m"


def _severity(value: str) -> Severity:
    try:
        return Severity.parse(value)
    except KeyError:
        raise argparse.ArgumentTypeError(f"unknown severity {value!r}; use one of {', '.join(s.name.lower() for s in Severity)}")


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="dotagent-scan",
        description="Statically scan local AI-agent configs (MCP servers, skills, hooks, permissions) for security risks.",
    )
    p.add_argument("--path", action="append", type=Path, default=[], metavar="DIR",
                   help="scan this directory tree (repeatable); skips home locations unless --include-home")
    p.add_argument("--include-home", action="store_true", help="also scan the default home locations when --path is given")
    p.add_argument("--json", action="store_true", help="print findings as JSON")
    p.add_argument("--sarif", type=Path, metavar="FILE",
                   help="also write findings as SARIF 2.1.0 to FILE (for GitHub Code Scanning)")
    p.add_argument("--min-severity", type=_severity, default=Severity.INFO, metavar="LEVEL",
                   help="hide findings below LEVEL (default: info)")
    p.add_argument("--fail-on", type=_severity, default=Severity.HIGH, metavar="LEVEL",
                   help="exit 1 if any finding is at or above LEVEL (default: high)")
    p.add_argument("--baseline", type=Path, metavar="FILE",
                   help="report changes since the snapshot in FILE (DRF rules); creates FILE when it does not exist")
    p.add_argument("--update-baseline", action="store_true",
                   help="rewrite the --baseline FILE with the current state (accept the changes)")
    p.add_argument("--verbose", action="store_true", help="also list every discovered MCP server")
    p.add_argument("--version", action="version", version=f"dotagent-scan {__version__}")
    return p


def _enable_ansi() -> bool:
    if os.environ.get("NO_COLOR") or not sys.stdout.isatty():
        return False
    if os.name == "nt":
        try:
            import ctypes

            kernel32 = ctypes.windll.kernel32
            handle = kernel32.GetStdHandle(-11)
            mode = ctypes.c_uint32()
            if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                return False
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)
        except (AttributeError, OSError):
            return False
    return True


def _summary(result: ScanResult) -> str:
    counts = Counter(f.severity for f in result.findings)
    parts = ", ".join(f"{counts[s]} {s.name.lower()}" for s in sorted(Severity, reverse=True))
    return f"{parts} | {result.files} files, {result.servers} MCP servers scanned"


def render_text(result: ScanResult, min_severity: Severity, color: bool) -> str:
    out: list[str] = []
    shown = [f for f in result.findings if f.severity >= min_severity]
    for sev in sorted(Severity, reverse=True):
        group = [f for f in shown if f.severity == sev]
        if not group:
            continue
        head = f"== {sev.name} ({len(group)}) =="
        out.append(f"{COLORS[sev]}{head}{RESET}" if color else head)
        for f in group:
            where = f"{f.source}:{f.line}" if f.line else str(f.source)
            out.append(f"[{f.rule_id}] {f.title}")
            out.append(f"  at:       {escape_invisible(where)}")
            out.append(f"  subject:  {f.subject}")
            out.append(f"  evidence: {f.evidence}")
            out.append(f"  fix:      {f.fix}")
            if f.refs:
                out.append(f"  refs:     {', '.join(f.refs)}")
            out.append("")
    if not shown:
        out.append("No findings at or above the selected severity.")
    out.append(_summary(result))
    return "\n".join(out)


def render_json(result: ScanResult, min_severity: Severity) -> str:
    counts = Counter(f.severity.name for f in result.findings)
    return json.dumps(
        {
            "findings": [f.to_json() for f in result.findings if f.severity >= min_severity],
            "summary": {
                "counts": {s.name: counts.get(s.name, 0) for s in sorted(Severity, reverse=True)},
                "files": result.files,
                "servers": result.servers,
            },
        },
        indent=2,
    )


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = _parser()
    args = parser.parse_args(argv)
    if args.update_baseline and not args.baseline:
        parser.error("--update-baseline needs --baseline FILE")
    result = scan(args.path, include_home=args.include_home, verbose=args.verbose,
                  baseline=args.baseline, update_baseline=args.update_baseline)
    if args.json:
        print(render_json(result, args.min_severity))
    else:
        print(render_text(result, args.min_severity, _enable_ansi()))
    if args.sarif:
        shown = [f for f in result.findings if f.severity >= args.min_severity]
        log = build_sarif(shown, RULES, Path.cwd(), __version__)
        args.sarif.write_text(json.dumps(log, indent=2), encoding="utf-8")
    return 1 if any(f.severity >= args.fail_on for f in result.findings) else 0
