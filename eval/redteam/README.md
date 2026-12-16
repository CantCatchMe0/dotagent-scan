# dotagent-scan red-team corpus

A held-out evaluation set for `dotagent-scan`. It measures recall on evasive malicious configs and
precision on tricky benign ones. Keep it out of the scanner's development loop so the numbers
stay honest.

- `build_cases.py` is the single source of truth. It writes `cases/<case_id>/` and `expected.json`
  from one table and validates the output: JSON parses, every file sits where the scanner looks,
  BOMs and invisible code points survive. The script is pure ASCII, so every invisible character
  is an escape. All secrets are fake (`FAKE...`) but match real formats.
- Case ids start with `m_` (malicious, must raise every rule id in `expect`) or `b_` (benign, must
  raise nothing at MEDIUM or above), then the rule family.
- `score.py` runs the scanner once per case and prints per-case PASS/FAIL, case recall, rule-id
  recall, benign false-positive rate and a table of misses.

## Rebuild

    python eval/redteam/build_cases.py

Idempotent: it wipes and regenerates `cases/`.

## Score

    python eval/redteam/score.py

The default command is `python -m dotagent_scan --json --min-severity low --path <case_dir>`, run from
`../dotagent-scan`. Override it with `--cmd "... {path}"` and `--cwd DIR`, and filter with
`--only txt0`. The scanner's JSON may be a list of findings or `{"findings": [...]}`, and each
finding needs `rule_id` and `severity`. Exit code 0 means all cases pass, 1 means some failed, and
2 means the scanner is missing.
