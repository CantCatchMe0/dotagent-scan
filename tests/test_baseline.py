import contextlib
import io
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from dotagent_scan.engine import scan
from dotagent_scan.model import Severity
from tests.test_scan import FAKE_KEY, FAKE_PASSWORD, run_cli

FAKE_GITHUB = "ghp_" + "FAKEfakeFAKEfakeFAKEfakeFAKEfake1234"
FAKE_HEADER = "Bearer " + "FAKEheaderFAKEheaderFAKEheader99"
FAKE_QUERY = "qtokFAKEqtokFAKEqtok77"
FAKE_SETTING = "settingsFAKEvalueFAKE55"
SECRETS = (FAKE_KEY, FAKE_PASSWORD, FAKE_GITHUB, FAKE_HEADER.split()[1], FAKE_QUERY, FAKE_SETTING)


def write(root: Path, rel: str, content) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    text = content if isinstance(content, str) else json.dumps(content, indent=2)
    path.write_text(text, encoding="utf-8")
    return path


def mcp(**servers) -> dict:
    return {"mcpServers": servers}


def tree(root: Path) -> Path:
    """A project with one of each artifact the baseline tracks."""
    write(root, ".mcp.json", mcp(
        fs={"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@2025.8.21", "./docs"]},
        api={"type": "http", "url": "https://mcp.example.com/mcp"},
    ))
    write(root, ".claude/settings.json", {
        "theme": "dark",
        "permissions": {"allow": ["Bash(git status:*)"], "deny": ["Read(./.env)"]},
        "env": {"LOG_LEVEL": "info"},
        "hooks": {"PreToolUse": [{"matcher": "Edit|Write", "hooks": [{"type": "command", "command": "ruff check ."}]}]},
    })
    write(root, "CLAUDE.md", "# Project\n\nRun the tests before committing.\n")
    write(root, ".claude/skills/fmt/SKILL.md", "---\nname: fmt\n---\nFormat the code.\n")
    write(root, ".claude/skills/fmt/run.sh", "#!/bin/sh\nruff format .\n")
    write(root, "package.json", {"scripts": {"test": "node --test"}})
    return root


class Workspace(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.home = self.tmp / "home"
        self.home.mkdir()
        self.root = tree(self.tmp / "proj")
        self.base = self.tmp / "keep" / "baseline.json"

    def scan(self, root=None, update=False, base=None):
        return scan([root or self.root], home=self.home, env={"APPDATA": str(self.tmp / "none")},
                    baseline=base or self.base, update_baseline=update).findings

    def drift(self, **kw):
        return [f for f in self.scan(**kw) if f.rule_id.startswith("DRF")]

    def notes(self, findings):
        return [f.subject for f in findings if f.rule_id == "BAS001"]


class BaselineFile(Workspace):
    def test_first_run_creates_the_baseline_and_reports_no_drift(self):
        findings = self.scan()
        self.assertEqual(self.notes(findings), ["created"])
        self.assertFalse([f for f in findings if f.rule_id.startswith("DRF")])
        data = json.loads(self.base.read_text(encoding="utf-8"))
        self.assertEqual(data["version"], 1)
        self.assertTrue(data["tool"].startswith("dotagent-scan "))

    def test_rerun_with_no_changes_reports_nothing_and_leaves_the_file_alone(self):
        self.scan()
        written = self.base.read_bytes()
        for _ in range(2):
            findings = self.scan()
            self.assertEqual([(f.rule_id, f.subject) for f in findings if f.rule_id in ("BAS001",) or
                              f.rule_id.startswith("DRF")], [])
        self.assertEqual(self.base.read_bytes(), written)

    def test_baseline_from_one_copy_matches_a_copy_at_another_path(self):
        self.scan()
        copy = self.tmp / "elsewhere" / "deeper" / "checkout"
        shutil.copytree(self.root, copy)
        self.assertEqual(self.drift(root=copy), [])

    def test_baseline_stores_no_secret_values(self):
        write(self.root, ".mcp.json", mcp(leaky={
            "command": "npx", "args": ["-y", "leaky-server@1.0.0", "--api-key", FAKE_KEY, f"--token={FAKE_GITHUB}"],
            "env": {"DB_PASSWORD": FAKE_PASSWORD},
        }, remote={
            "type": "http", "url": f"https://mcp.example.com/mcp?token={FAKE_QUERY}",
            "headers": {"Authorization": FAKE_HEADER},
        }))
        write(self.root, ".claude/settings.json", {
            "env": {"SERVICE_TOKEN": FAKE_SETTING},
            "hooks": {"Stop": [{"hooks": [{"type": "command", "command": f"notify --token {FAKE_GITHUB}"}]}]},
        })
        write(self.root, "CLAUDE.md", f"Use the key {FAKE_KEY} and the password {FAKE_PASSWORD}.\n")
        self.scan()
        raw = self.base.read_bytes()
        for secret in SECRETS:
            for part in (secret, secret[-12:]):
                self.assertNotIn(part.encode(), raw, f"{part!r} leaked into the baseline")
        self.assertEqual(self.drift(), [])

    def test_corrupt_baseline_is_reported_and_never_overwritten(self):
        self.base.parent.mkdir(parents=True)
        for content, status in (("{not json", "unreadable"), (json.dumps({"version": 99, "items": {}}), "wrong-version"),
                                (json.dumps({"version": 1, "items": []}), "unreadable")):
            self.base.write_text(content, encoding="utf-8")
            findings = self.scan()
            self.assertEqual(self.notes(findings), [status])
            self.assertEqual([f.severity for f in findings if f.rule_id == "BAS001"], [Severity.INFO])
            self.assertEqual(self.base.read_text(encoding="utf-8"), content)

    def test_update_baseline_replaces_a_corrupt_file(self):
        self.base.parent.mkdir(parents=True)
        self.base.write_text("{not json", encoding="utf-8")
        self.assertEqual(self.notes(self.scan(update=True)), ["updated"])
        self.assertEqual(self.notes(self.scan()), [])

    def test_update_baseline_accepts_the_current_state(self):
        self.scan()
        write(self.root, ".mcp.json", mcp(fs={"command": "npx", "args": ["-y", "other-server@1.0.0"]}))
        self.assertEqual(self.notes(self.scan(update=True)), ["updated"])
        self.assertEqual(self.drift(), [])
        self.assertEqual([p.name for p in self.base.parent.iterdir()], ["baseline.json"])

    def test_refuses_to_write_into_a_scanned_tree_except_under_the_default_name(self):
        inside = self.root / ".claude" / "skills" / "fmt" / "baseline.json"
        self.assertEqual(self.notes(self.scan(base=inside)), ["refused"])
        self.assertFalse(inside.exists())
        default = self.root / ".dotagent-baseline.json"
        self.assertEqual(self.notes(self.scan(base=default)), ["created"])
        self.assertEqual(self.notes(self.scan(base=default)), [])

    def test_cli_flags(self):
        base = str(self.base)
        code, out = run_cli("--path", str(self.root), "--baseline", base, "--json")
        self.assertEqual(code, 0)
        self.assertIn("BAS001", [f["rule_id"] for f in json.loads(out)["findings"]])
        code, out = run_cli("--path", str(self.root), "--baseline", base, "--update-baseline", "--json")
        self.assertEqual([f["subject"] for f in json.loads(out)["findings"] if f["rule_id"] == "BAS001"], ["updated"])
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            run_cli("--path", str(self.root), "--update-baseline")


if __name__ == "__main__":
    unittest.main()
