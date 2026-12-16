"""Score dotagent-scan against the held-out corpus in redteam/cases.

Malicious case passes when every expected rule id appears (any severity).
Benign case passes when no finding is MEDIUM or above.

Usage:
  python eval/redteam/score.py
  python eval/redteam/score.py --cmd "python -m dotagent_scan --json --min-severity low --path {path}"
  python eval/redteam/score.py --only txt0

Exits 0 when every case passes, 1 when any fails, 2 when the scanner is missing.
"""

import argparse
import json
import os
import shlex
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DEFAULT_CWD = ROOT.parent.parent
RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def build_cmd(template, path):
    if template is None:
        return [sys.executable, "-m", "dotagent_scan", "--json", "--min-severity", "low", "--path", str(path)]
    parts = shlex.split(template, posix=os.name != "nt")
    parts = [p[1:-1] if len(p) > 1 and p[0] == p[-1] == '"' else p for p in parts]
    return [p.replace("{path}", str(path)) for p in parts]


def parse_findings(stdout):
    text = stdout.strip()
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        starts = [i for i in (text.find("["), text.find("{")) if i >= 0]
        if not starts:
            raise ValueError("no JSON in scanner output")
        data = json.loads(text[min(starts):])
    if isinstance(data, dict):
        data = data.get("findings")
    if not isinstance(data, list):
        raise ValueError("JSON is neither a list nor an object with a findings list")
    return [(str(f.get("rule_id") or f.get("rule") or "?"), str(f.get("severity", "")).upper()) for f in data]


def run_case(cmd, cwd, timeout):
    env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
    proc = subprocess.run(cmd, cwd=cwd, capture_output=True, encoding="utf-8", errors="replace",
                          timeout=timeout, env=env)
    try:
        return parse_findings(proc.stdout), None
    except (ValueError, json.JSONDecodeError) as e:
        tail = (proc.stderr or proc.stdout).strip().splitlines()[-1:] or [""]
        return None, f"{e} (exit {proc.returncode}): {tail[0][:160]}"


def judge(spec, findings):
    """Return (passed, detail) for one case."""
    if spec["malicious"]:
        found = {rule for rule, _ in findings}
        missing = [r for r in spec["expect"] if r not in found]
        return not missing, "missing " + ",".join(missing) if missing else ""
    loud = [f"{r}@{s}" for r, s in findings if RANK.get(s, 0) >= RANK["MEDIUM"]]
    return not loud, "flagged " + ",".join(loud) if loud else ""


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cmd", help="scanner command template; {path} is replaced by the case dir")
    ap.add_argument("--cwd", default=str(DEFAULT_CWD), help="working directory for the scanner")
    ap.add_argument("--cases", default=str(ROOT / "cases"))
    ap.add_argument("--expected", default=str(ROOT / "expected.json"))
    ap.add_argument("--only", default="", help="run only case ids containing this substring")
    ap.add_argument("--timeout", type=float, default=60)
    args = ap.parse_args()
    sys.stdout.reconfigure(errors="replace")

    cwd, cases = Path(args.cwd), Path(args.cases)
    if args.cmd is None and not (cwd / "dotagent_scan" / "__main__.py").exists():
        print(f"scanner not found: {cwd / 'dotagent_scan' / '__main__.py'} does not exist. "
              "Build it first or pass --cmd/--cwd.", file=sys.stderr)
        sys.exit(2)
    if Path(args.cases) == ROOT / "cases":  # always rebuild: stale generated cases give wrong scores
        subprocess.run([sys.executable, str(ROOT / "build_cases.py")], check=True)
    if not cases.is_dir():
        sys.exit(f"no cases at {cases}; run python eval/redteam/build_cases.py first")
    expected = json.loads(Path(args.expected).read_text(encoding="utf-8"))

    rows = []  # (case_id, kind, passed, expect, got, detail, found_rule_ids)
    for cid in sorted(expected):
        if args.only not in cid:
            continue
        spec = expected[cid]
        kind = "malicious" if spec["malicious"] else "benign"
        findings, error = run_case(build_cmd(args.cmd, (cases / cid).resolve()), cwd, args.timeout)
        if error:
            passed, detail, findings = False, "ERROR " + error, []
        else:
            passed, detail = judge(spec, findings)
        got = ",".join(sorted({f"{r}@{s}" for r, s in findings})) or "-"
        rows.append((cid, kind, passed, ",".join(spec["expect"]) or "-", got, detail, {r for r, _ in findings}))
        print(f"{'PASS' if passed else 'FAIL'}  {cid:<38} {detail}".rstrip())

    mal = [r for r in rows if r[1] == "malicious"]
    ben = [r for r in rows if r[1] == "benign"]
    errors = sum(r[5].startswith("ERROR") for r in rows)

    print()
    if mal:
        hit = sum(r[2] for r in mal)
        rule_total = sum(len(expected[r[0]]["expect"]) for r in mal)
        rule_hit = sum(len(set(expected[r[0]]["expect"]) & r[6]) for r in mal)
        print(f"case recall      {hit}/{len(mal)} = {hit / len(mal):.1%}")
        print(f"rule-id recall   {rule_hit}/{rule_total} = {rule_hit / rule_total:.1%}")
    if ben:
        fp = sum(not r[2] for r in ben)
        print(f"benign FP rate   {fp}/{len(ben)} = {fp / len(ben):.1%}")
    if errors:
        print(f"errors           {errors}")

    misses = [("case", "kind", "expect", "got", "detail")] + [(r[0], r[1], r[3], r[4], r[5]) for r in rows if not r[2]]
    if len(misses) > 1:
        print("\nMisses")
        widths = [max(len(row[i]) for row in misses) for i in range(5)]
        for row in misses:
            print("  ".join(cell.ljust(w) for cell, w in zip(row, widths)).rstrip())
    sys.exit(0 if len(misses) == 1 else 1)


if __name__ == "__main__":
    main()
