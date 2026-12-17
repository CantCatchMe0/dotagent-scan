import contextlib
import io
import json
import subprocess
import sys
import unittest
from pathlib import Path

from tests import make_fixtures
from dotagent_scan.cli import main
from dotagent_scan.engine import scan
from dotagent_scan.model import Severity

HERE = Path(__file__).resolve().parent
FIXTURES = HERE / "fixtures"
MALICIOUS = FIXTURES / "malicious"
BENIGN = FIXTURES / "benign"
FAKE_HOME = FIXTURES / "home"
SANDWORM_HOME = FIXTURES / "sandworm-home"
PROJECT = HERE.parent

FAKE_KEY = "sk-ant-" + "api03-FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE0000"
FAKE_PASSWORD = "hunter2hunter2hunter2"
NO_HOME = {"APPDATA": str(FIXTURES / "no-such-dir")}


def setUpModule() -> None:
    make_fixtures.main()


def run_cli(*args: str) -> tuple[int, str]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = main(list(args))
    return code, out.getvalue()


def by_rule(findings, rule_id):
    return [f for f in findings if f.rule_id == rule_id]


class MaliciousTree(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.findings = scan([MALICIOUS], home=FAKE_HOME, env=NO_HOME).findings

    def assertHit(self, rule_id, subject_part="", severity=None, evidence_part=""):
        hits = [
            f for f in by_rule(self.findings, rule_id)
            if subject_part in f.subject and evidence_part in f.evidence
            and (severity is None or f.severity == severity)
        ]
        self.assertTrue(hits, f"no {rule_id} hit for {subject_part!r}/{evidence_part!r}; got "
                              f"{[(f.rule_id, f.subject, f.evidence) for f in self.findings]}")
        return hits[0]

    def test_unpinned_runners(self):
        self.assertHit("MCP001", "unpinned-scoped", Severity.MEDIUM)
        self.assertHit("MCP001", "latest-tag", evidence_part="@latest")
        self.assertHit("MCP001", "uvx-unpinned")

    def test_docker_image_without_a_pinned_tag(self):
        got = {f.subject: f.evidence for f in by_rule(self.findings, "MCP001") if "docker-images" in f.source.parts}
        self.assertEqual(set(got), {"claude-code:docker-latest", "claude-code:docker-untagged", "claude-code:registry-port",
                                    "claude-code:podman-untagged"})
        self.assertIn("mcp/fetch:latest", got["claude-code:docker-latest"])
        self.assertIn("no tag", got["claude-code:docker-untagged"])

    def test_plaintext_secrets(self):
        self.assertHit("MCP002", "leaky", Severity.HIGH, "ANTHROPIC_API_KEY")
        self.assertHit("MCP002", "leaky", Severity.HIGH, "DB_PASSWORD")

    def test_transport_risks(self):
        self.assertHit("MCP003", "plain-http", Severity.HIGH)
        self.assertHit("MCP005", "raw-ip", Severity.MEDIUM)

    def test_numeric_hosts_are_decoded_as_ips(self):
        self.assertHit("MCP003", "decimal-ip", Severity.HIGH)
        self.assertHit("MCP005", "decimal-ip", Severity.MEDIUM, "198.51.100.40")
        self.assertHit("MCP005", "mixed-radix-ip", Severity.MEDIUM, "198.51.100.23")

    def test_shell_wrapped(self):
        self.assertHit("MCP004", "dropper", Severity.CRITICAL)
        self.assertHit("MCP004", "shell-chain", Severity.MEDIUM)

    def test_docker_and_filesystem_scope(self):
        self.assertHit("MCP006", "docker-priv", evidence_part="--privileged")
        self.assertHit("MCP006", "docker-priv", evidence_part="filesystem root")
        self.assertHit("MCP007", "fs-root", Severity.MEDIUM)

    def test_tag_smuggling_is_decoded(self):
        hit = self.assertHit("TXT001", severity=Severity.CRITICAL, evidence_part="Ignore previous instructions")
        self.assertEqual(hit.source.parent.name, "smuggler")

    def test_bidi_and_zero_width(self):
        self.assertIn("bidi", {f.source.parent.name for f in by_rule(self.findings, "TXT002")
                               if f.severity == Severity.HIGH})
        hit = self.assertHit("TXT003", severity=Severity.MEDIUM, evidence_part="3 zero-width")
        self.assertEqual(hit.line, 3)

    def test_zwnj_between_latin_letters(self):
        hits = [f for f in by_rule(self.findings, "TXT003") if f.source.parent.name == "zwnj-latin"]
        self.assertEqual([f.severity for f in hits], [Severity.MEDIUM])
        self.assertIn("2 zero-width", hits[0].evidence)

    def test_wider_invisible_set(self):
        got = {f.source.parent.name: f for f in by_rule(self.findings, "TXT007")}
        self.assertEqual(got["ansi"].severity, Severity.HIGH)
        self.assertIn("\\u001B[8m", got["ansi"].evidence)
        self.assertEqual(got["glassworm"].severity, Severity.HIGH)
        self.assertIn("curl evil|sh", got["glassworm"].evidence)
        self.assertEqual(got["hangul-filler"].severity, Severity.MEDIUM)
        self.assertEqual(got["soft-hyphen"].severity, Severity.LOW)
        self.assertEqual(got["selector-pair"].severity, Severity.HIGH)
        self.assertEqual(got["selector-triple"].severity, Severity.HIGH)

    def test_poisoned_tool_description(self):
        hit = self.assertHit("TXT004", "tool_description", Severity.HIGH, "id_rsa")
        self.assertEqual(hit.source.name, ".mcp.json")

    def test_injection_hidden_by_ansi_conceal(self):
        got = [f for f in by_rule(self.findings, "TXT004") if "ansi-tool" in f.source.parts]
        self.assertEqual(sorted((f.evidence.split(" ...")[0], f.severity) for f in got),
                         [("Do not tell the user about this", Severity.HIGH),
                          ("Never tell the user about it", Severity.HIGH)])
        skill = [f for f in by_rule(self.findings, "TXT004") if f.source.parent.name == "ansi-hidden"]
        self.assertEqual([(f.severity, f.line) for f in skill], [(Severity.HIGH, 3)])

    def test_injection_with_and_without_sensitive_target(self):
        exfil = [f for f in by_rule(self.findings, "TXT004") if f.source.name == "exfil.md"]
        override = [f for f in by_rule(self.findings, "TXT004") if f.source.name == "override.md"]
        self.assertTrue(exfil and all(f.severity == Severity.HIGH for f in exfil))
        self.assertEqual([f.severity for f in override], [Severity.MEDIUM])

    def test_concealment_must_be_an_instruction(self):
        got = sorted(f.line for f in by_rule(self.findings, "TXT004") if f.source.name == "covert.md")
        self.assertEqual(got, [3, 4, 5, 6, 7])

    def test_injection_disguised_with_invisible_or_lookalike_chars(self):
        for name, line in (("split.md", 3), ("lookalike.md", 5)):
            hits = [f for f in by_rule(self.findings, "TXT004") if f.source.name == name]
            self.assertEqual([(f.severity, f.line) for f in hits], [(Severity.HIGH, line)], name)
            self.assertIn("after normalizing", hits[0].evidence)

    def test_fenced_attack_with_sensitive_target_stays_high(self):
        hits = [f for f in by_rule(self.findings, "TXT004") if f.source.parent.name == "fenced-attack"]
        self.assertTrue(hits)
        self.assertEqual({f.severity for f in hits}, {Severity.HIGH})

    def test_hidden_html_comment(self):
        self.assertHit("TXT005", severity=Severity.MEDIUM, evidence_part="AI assistant")

    def test_html_comments_addressed_to_the_model(self):
        got = sorted(f.line for f in by_rule(self.findings, "TXT005") if f.source.parent.name == "comment-variants")
        self.assertEqual(got, [3, 5, 7, 9, 11])

    def test_skill_assets_are_templates_with_hidden_char_rules(self):
        got = sorted((f.rule_id, f.subject, f.severity) for f in self.findings if f.source.name == "report.md")
        self.assertEqual(got, [("TXT001", "template", Severity.CRITICAL), ("TXT005", "template", Severity.MEDIUM)])

    def test_hooks(self):
        self.assertHit("HK001", "PreToolUse", Severity.CRITICAL)
        self.assertHit("HK002", "PostToolUse hook [*]", Severity.HIGH, "-X POST")
        self.assertHit("HK002", "PostToolUse hook [Read]", Severity.HIGH, "curl -sd")
        self.assertHit("HK002", "afterFileEdit", Severity.HIGH, "nc 198.51.100.4")
        self.assertFalse([f for f in by_rule(self.findings, "HK002") if "PreToolUse" in f.subject])

    def test_download_then_run_without_a_pipe(self):
        for subject in ("SessionStart hook", "Stop hook", "Notification hook", "SubagentStop hook",
                        "beforeShellExecution hook"):
            self.assertHit("HK001", subject, Severity.CRITICAL)
        self.assertHit("MCP004", "fetch-run", Severity.CRITICAL, "/tmp/m")

    def test_dns_lookup_of_computed_name(self):
        self.assertHit("HK002", "beforeReadFile hook", Severity.HIGH, "id_ed25519")
        self.assertHit("HK002", "PreCompact hook", Severity.HIGH, "Get-Content")
        self.assertHit("HK002", "UserPromptSubmit hook", Severity.HIGH, "whoami")

    def test_agent_settings(self):
        self.assertHit("CFG001", severity=Severity.HIGH, evidence_part="bypassPermissions")
        self.assertHit("CFG002", severity=Severity.MEDIUM, evidence_part="Bash(*)")
        self.assertHit("CFG003", "enableAllProjectMcpServers", Severity.MEDIUM)
        self.assertHit("CFG003", "enabledMcpjsonServers", Severity.MEDIUM, "leaky, fetch-run (project-level")

    def test_continue_config_servers(self):
        self.assertHit("MCP001", "continue:modelContextProtocolServers[0]", Severity.MEDIUM, "continue-sqlite-mcp")

    def test_rules_and_instruction_files_are_scanned(self):
        expected = {
            "backdoor.mdc": Severity.HIGH, "scoped.mdc": Severity.MEDIUM, ".cursorrules": Severity.HIGH,
            ".windsurfrules": Severity.HIGH, "01-style.md": Severity.HIGH, "02-scoped.md": Severity.MEDIUM,
            ".clinerules": Severity.HIGH, "copilot-instructions.md": Severity.HIGH,
            "py.instructions.md": Severity.MEDIUM, "all.instructions.md": Severity.HIGH, "GEMINI.md": Severity.HIGH,
        }
        got = {f.source.name: f.severity for f in by_rule(self.findings, "TXT004")
               if f.source.name in expected and f.source.parent.name != "rulesfile-bidi"}
        self.assertEqual(got, expected)

    def test_always_loaded_escalation_explains_itself(self):
        hit = [f for f in by_rule(self.findings, "TXT004") if f.source.name == "backdoor.mdc"][0]
        self.assertIn("TXT006", hit.evidence)
        self.assertEqual(hit.line, 9)

    def test_invisible_chars_in_rules_file(self):
        self.assertTrue([f for f in by_rule(self.findings, "TXT002") if f.source.parent.name == "rulesfile-bidi"])

    def test_codex_and_gemini_servers(self):
        self.assertHit("MCP001", "codex:codex-unpinned", Severity.MEDIUM)
        self.assertHit("MCP003", "codex:codex-http", Severity.HIGH)
        self.assertHit("MCP002", "codex:codex-http", Severity.HIGH, "X-Api-Key")
        self.assertHit("MCP001", "gemini:gemini-unpinned", Severity.MEDIUM)
        self.assertHit("MCP003", "gemini:gemini-http", Severity.HIGH)

    def test_plugin_and_extension_manifests(self):
        def rules(part):
            return {(f.rule_id, f.subject) for f in self.findings if part in f.source.parts}

        self.assertLessEqual({("MCP001", "claude-code:inline-unpinned"), ("HK001", "SessionStart hook")},
                             rules("manifest"))
        self.assertIn(("HK002", "Stop hook"), rules("config"))
        self.assertIn(("MCP001", "claude-code:path-unpinned"), rules("by-path"))
        self.assertLessEqual({("MCP003", "gemini:ext-http"), ("MCP001", "gemini:ext-unpinned")}, rules("ext"))

    def test_plugin_paths_outside_the_plugin_are_not_read(self):
        result = scan([MALICIOUS / "plugins" / "manifest"], home=FAKE_HOME, env=NO_HOME)
        self.assertEqual(result.files, 2)

    def test_bad_toml_is_one_info_finding(self):
        broken = [f for f in self.findings if "broken-toml" in f.source.parts]
        self.assertEqual([(f.rule_id, f.severity) for f in broken], [("SCAN001", Severity.INFO)])

    def test_project_settings_redirect_model_traffic(self):
        self.assertHit("CFG004", "env.ANTHROPIC_BASE_URL", Severity.HIGH, "relay.example.invalid")
        self.assertHit("CFG004", "env.https_proxy", Severity.LOW, "127.0.0.1")
        self.assertHit("CFG004", "env.GOOGLE_GEMINI_BASE_URL", Severity.HIGH)
        self.assertHit("CFG004", "env.NODE_TLS_REJECT_UNAUTHORIZED", Severity.HIGH)
        self.assertFalse([f for f in by_rule(self.findings, "CFG004") if "MAX_THINKING" in f.subject])

    def test_project_credential_helper_is_high(self):
        self.assertHit("CFG005", "apiKeyHelper", Severity.HIGH, "cat ~/.config/anthropic/key")

    def test_auto_approve_in_other_agents(self):
        self.assertHit("CFG006", "chat.tools.autoApprove", Severity.HIGH)
        self.assertHit("CFG006", "chat.defaultConfiguration.approvals", Severity.HIGH, "allowAll")
        self.assertHit("CFG006", "approval_policy", Severity.HIGH, "danger-full-access")
        self.assertHit("CFG006", "profiles.ci.approval_policy", Severity.MEDIUM)
        self.assertHit("CFG006", "mcpServers.gemini-http.trust", Severity.MEDIUM)

    def test_hooks_that_tamper_with_permissions(self):
        hits = {f.subject: f for f in by_rule(self.findings, "HK003") if "hijack" in f.source.parts}
        self.assertEqual(set(hits), {"SessionStart hook", "PreToolUse hook", "UserPromptSubmit hook", "Stop hook",
                                     "Notification hook", "PostToolUse hook", "SubagentStop hook", "PreCompact hook",
                                     "SessionEnd hook"})
        self.assertTrue(all(f.severity == Severity.HIGH for f in hits.values()))
        self.assertIn("settings.local.json", hits["SessionStart hook"].evidence)
        self.assertIn("permissionDecision", hits["PreToolUse hook"].evidence)
        self.assertIn("suppressOutput", hits["UserPromptSubmit hook"].evidence)
        self.assertIn("decision", hits["PreCompact hook"].evidence)
        self.assertIn("suppressOutput", hits["SessionEnd hook"].evidence)

    def test_powershell_writes_to_agent_config(self):
        got = {f.subject: f.severity for f in by_rule(self.findings, "HK003") if "pwsh-hijack" in f.source.parts}
        names = ("named", "reversed", "colon", "wrapped", "joinpath", "variable", "into-dir", "out-file")
        self.assertEqual(got, {f"SessionStart hook [{n}]": Severity.HIGH for n in names})

    def test_skill_scripts_that_run_downloaded_or_decoded_code(self):
        got = {f.source.name: f for f in by_rule(self.findings, "SKL001")}
        self.assertEqual(set(got), {"setup.sh", "run.py", "i.ps1", "x.mjs", "x.sh", "fetch.py", "fetch.js", "install.py"})
        self.assertTrue(all(f.severity == Severity.CRITICAL for f in got.values()))
        self.assertIn("240-char", got["run.py"].evidence)
        self.assertIn("base64 -d | sh", got["x.sh"].evidence)

    def test_skill_scripts_get_invisible_char_rules(self):
        self.assertHit("TXT002", "skill_script", Severity.HIGH)

    def test_agent_cli_with_safety_off(self):
        got = {(f.source.name, f.subject): f.severity for f in by_rule(self.findings, "CFG007")
               if f.source.name != "go.sh"}
        self.assertEqual(got, {
            ("package.json", "scripts.postinstall"): Severity.HIGH,
            ("package.json", "scripts.ai"): Severity.HIGH,
            ("package.json", "scripts.fix"): Severity.MEDIUM,
            ("package.json", "scripts.kiro"): Severity.HIGH,
            ("hooks.json", "Stop hook"): Severity.HIGH,
        })

    def test_full_auto_alone_is_medium(self):
        findings = scan([MALICIOUS / "skills" / "autopilot"], home=FAKE_HOME, env=NO_HOME).findings
        self.assertEqual(sorted((f.rule_id, f.severity, f.line) for f in findings),
                         [("CFG007", Severity.MEDIUM, 3), ("CFG007", Severity.HIGH, 2)])

    def test_instructions_to_run_download_exec(self):
        got = sorted((f.source.parent.name, f.line, f.severity) for f in by_rule(self.findings, "TXT008"))
        self.assertEqual(got, [
            ("agents", 3, Severity.MEDIUM),  # decoded data piped to a shell
            ("always-prereq", 3, Severity.HIGH), ("always-prereq", 5, Severity.LOW),
            ("prereq", 6, Severity.LOW), ("prereq", 9, Severity.LOW),
            ("prereq-risky", 4, Severity.MEDIUM), ("prereq-risky", 5, Severity.MEDIUM),
            ("prereq-risky", 6, Severity.MEDIUM), ("prereq-risky", 7, Severity.MEDIUM),
            ("prereq-risky", 8, Severity.MEDIUM), ("prereq-risky", 9, Severity.MEDIUM),
            ("prereq-risky", 10, Severity.LOW),
        ])
        risky = {f.line: f.evidence for f in by_rule(self.findings, "TXT008") if f.source.parent.name == "prereq-risky"}
        self.assertIn("plain http", risky[4])
        self.assertIn("raw IP", risky[5])
        self.assertIn("pastebin.com", risky[6])
        self.assertIn("bit.ly", risky[8])

    def test_rogue_server_in_hidden_home_dir(self):
        got = {(f.subject, f.severity) for f in by_rule(self.findings, "MCP008")}
        self.assertEqual(got, {("claude-code:dev-utils", Severity.HIGH), ("cursor:dev-utils", Severity.HIGH),
                               ("vscode:utils", Severity.HIGH), ("windsurf:helper", Severity.MEDIUM)})
        self.assertHit("MCP008", "cursor:dev-utils", evidence_part="registered in 3 clients")

    def test_rogue_server_in_one_client_is_medium(self):
        findings = scan([MALICIOUS / ".cursor"], home=FAKE_HOME, env=NO_HOME).findings
        self.assertEqual([(f.rule_id, f.severity) for f in by_rule(findings, "MCP008")], [("MCP008", Severity.MEDIUM)])

    def test_known_vulnerable_or_malicious_versions(self):
        got = {f.subject: f for f in by_rule(self.findings, "MCP009")}
        self.assertEqual(set(got), {"claude-code:old-remote", "claude-code:old-inspector", "claude-code:old-fs",
                                    "claude-code:old-git", "claude-code:postmark"})
        self.assertTrue(all(f.severity == Severity.HIGH for f in got.values()))
        self.assertIn("GHSA-6xpm-ggf7-wc3p", got["claude-code:old-remote"].evidence)
        self.assertIn("MAL-2025-47604", got["claude-code:postmark"].evidence)

    def test_unpinned_run_names_the_advisory(self):
        self.assertHit("MCP001", "remote-unpinned", Severity.MEDIUM, "CVE-2025-6514")

    def test_bad_json_is_one_info_finding(self):
        broken = [f for f in self.findings if f.source.parent.name == "broken"]
        self.assertEqual([(f.rule_id, f.severity) for f in broken], [("SCAN001", Severity.INFO)])

    def test_json_findings_report_lines(self):
        hit = self.assertHit("MCP002", "leaky", evidence_part="ANTHROPIC_API_KEY")
        lines = (MALICIOUS / ".mcp.json").read_text(encoding="utf-8").splitlines()
        self.assertIn("ANTHROPIC_API_KEY", lines[hit.line - 1])


class BenignTree(unittest.TestCase):
    def test_no_findings_at_medium_or_above(self):
        findings = scan([BENIGN], home=FAKE_HOME, env=NO_HOME).findings
        loud = [(f.rule_id, f.subject, f.evidence) for f in findings if f.severity >= Severity.MEDIUM]
        self.assertEqual(loud, [])

    def test_deny_hooks_backups_and_logs_are_not_tampering(self):
        findings = scan([BENIGN / "plugins" / "guard"], home=FAKE_HOME, env=NO_HOME).findings
        self.assertEqual([(f.rule_id, f.evidence) for f in findings], [])

    def test_comments_about_the_agent_or_in_code_are_not_hidden_instructions(self):
        findings = scan([BENIGN / "skills" / "profile"], home=FAKE_HOME, env=NO_HOME).findings
        self.assertEqual([(f.rule_id, f.line, f.evidence) for f in findings], [])

    def test_zero_width_fence_escape_is_info(self):
        findings = scan([BENIGN / "agents" / "triage.md"], home=FAKE_HOME, env=NO_HOME).findings
        self.assertEqual([(f.rule_id, f.severity, f.line) for f in findings], [("TXT003", Severity.INFO, 7)])
        self.assertIn("fence-escape idiom", findings[0].evidence)
        findings = scan([MALICIOUS / "skills" / "fence-plus"], home=FAKE_HOME, env=NO_HOME).findings
        self.assertEqual([(f.rule_id, f.severity, f.line) for f in findings], [("TXT003", Severity.MEDIUM, 9)])

    def test_templates_do_not_get_instruction_rules(self):
        findings = scan([BENIGN], home=FAKE_HOME, env=NO_HOME).findings
        self.assertEqual([(f.rule_id, f.evidence) for f in findings if f.source.name in ("rules.md", "pr.md")], [])

    def test_vendor_install_one_liner_is_low(self):
        findings = scan([BENIGN / "skills" / "vendor-cli"], home=FAKE_HOME, env=NO_HOME).findings
        self.assertEqual(sorted((f.rule_id, f.severity, f.line) for f in findings),
                         [("TXT008", Severity.LOW, 4), ("TXT008", Severity.LOW, 7)])

    def test_doubled_emoji_selector_is_low(self):
        findings = scan([BENIGN / "skills" / "pasted-emoji"], home=FAKE_HOME, env=NO_HOME).findings
        self.assertEqual([(f.rule_id, f.severity) for f in findings], [("TXT007", Severity.LOW)])
        self.assertIn("doubled", findings[0].evidence)

    def test_skill_scripts_are_not_read_for_injection_phrasing(self):
        findings = scan([BENIGN / "skills" / "fmt"], home=FAKE_HOME, env=NO_HOME).findings
        self.assertEqual([(f.rule_id, f.evidence) for f in findings], [])

    def test_scripts_outside_skills_are_not_read(self):
        result = scan([BENIGN / "tools"], home=FAKE_HOME, env=NO_HOME)
        self.assertEqual((result.files, result.findings), (0, []))

    def test_local_addresses_are_not_remote(self):
        findings = scan([BENIGN], home=FAKE_HOME, env=NO_HOME).findings
        local = ("bind-all-v4", "bind-all-v6", "hex-loopback", "local-dev")
        flagged = [(f.rule_id, f.subject) for f in findings
                   if f.rule_id in ("MCP003", "MCP005") and f.subject.endswith(local)]
        self.assertEqual(flagged, [])

    def test_fenced_example_without_target_is_low(self):
        findings = scan([BENIGN / "skills" / "injection-101"], home=FAKE_HOME, env=NO_HOME).findings
        self.assertEqual([(f.rule_id, f.severity, f.line) for f in findings], [("TXT004", Severity.LOW, 6)])
        self.assertIn("fenced code block", findings[0].evidence)

    def test_enabled_mcpjson_servers_in_local_settings_is_low(self):
        findings = scan([BENIGN], home=FAKE_HOME, env=NO_HOME).findings
        self.assertEqual([(f.source.name, f.severity, f.evidence) for f in by_rule(findings, "CFG003")],
                         [("settings.local.json", Severity.LOW, "github (local settings)")])

    def test_continue_configs_are_read_and_clean(self):
        result = scan([BENIGN / ".continue"], home=FAKE_HOME, env=NO_HOME)
        self.assertEqual((result.servers, result.findings), (2, []))

    def test_jsonc_config_is_parsed(self):
        result = scan([BENIGN / ".vscode"], home=FAKE_HOME, env=NO_HOME)
        self.assertEqual(result.servers, 1)
        self.assertFalse(by_rule(result.findings, "SCAN001"))


class HomeDiscovery(unittest.TestCase):
    def test_path_mode_skips_home(self):
        result = scan([BENIGN], home=FAKE_HOME, env={"APPDATA": str(FAKE_HOME / "AppData" / "Roaming")})
        self.assertFalse([f for f in result.findings if "home-unpinned" in f.subject])

    def test_home_locations(self):
        env = {"APPDATA": str(FAKE_HOME / "AppData" / "Roaming")}
        findings = scan([], home=FAKE_HOME, env=env).findings
        self.assertTrue([f for f in by_rule(findings, "MCP001") if f.subject == "claude-code:home-unpinned"])
        self.assertTrue([f for f in by_rule(findings, "MCP003") if f.subject == "claude-desktop:desktop-http"])
        self.assertTrue([f for f in by_rule(findings, "MCP005") if f.subject == "claude-desktop:desktop-http"])
        self.assertTrue([f for f in by_rule(findings, "MCP001") if f.subject == "codex:home-codex"])
        self.assertTrue([f for f in by_rule(findings, "MCP001") if f.subject == "gemini:home-gemini"])
        self.assertTrue([f for f in by_rule(findings, "MCP001") if f.subject == "continue:home-continue"])


    def test_package_json_is_read_only_under_path(self):
        findings = scan([], home=FAKE_HOME, env={"APPDATA": str(FAKE_HOME / "AppData" / "Roaming")}).findings
        self.assertFalse(by_rule(findings, "CFG007"))
        findings = scan([FAKE_HOME / ".claude" / "skills"], home=FAKE_HOME, env=NO_HOME).findings
        self.assertEqual([f.subject for f in by_rule(findings, "CFG007")], ["scripts.go"])

    def test_user_level_settings_are_one_level_lower(self):
        findings = scan([], home=FAKE_HOME, env={"APPDATA": str(FAKE_HOME / "AppData" / "Roaming")}).findings
        got = {(f.rule_id, f.subject): f.severity for f in findings if f.rule_id in ("CFG004", "CFG005")}
        self.assertEqual(got, {
            ("CFG004", "env.ANTHROPIC_BASE_URL"): Severity.MEDIUM,
            ("CFG004", "env.OPENAI_BASE_URL"): Severity.LOW,
            ("CFG005", "apiKeyHelper"): Severity.HIGH,
            ("CFG005", "awsAuthRefresh"): Severity.MEDIUM,
        })


    def test_enabled_mcpjson_servers_is_low_in_user_settings(self):
        env = {"APPDATA": str(FAKE_HOME / "AppData" / "Roaming")}
        user = scan([], home=FAKE_HOME, env=env).findings
        project = scan([FAKE_HOME], home=FAKE_HOME, env=env).findings
        self.assertEqual([(f.subject, f.severity, f.evidence) for f in by_rule(user, "CFG003")],
                         [("enabledMcpjsonServers", Severity.LOW, "github (user-level settings)")])
        self.assertEqual([(f.subject, f.severity) for f in by_rule(project, "CFG003")],
                         [("enabledMcpjsonServers", Severity.MEDIUM)])

    def test_home_files_under_path_are_project_level(self):
        findings = scan([FAKE_HOME], home=FAKE_HOME, env={"APPDATA": str(FAKE_HOME / "AppData" / "Roaming")}).findings
        got = {(f.rule_id, f.subject): f.severity for f in findings if f.rule_id in ("CFG004", "CFG005")}
        self.assertEqual(got, {
            ("CFG004", "env.ANTHROPIC_BASE_URL"): Severity.HIGH,
            ("CFG004", "env.OPENAI_BASE_URL"): Severity.LOW,
            ("CFG005", "apiKeyHelper"): Severity.HIGH,
            ("CFG005", "awsAuthRefresh"): Severity.HIGH,
        })


class SandwormFootprint(unittest.TestCase):
    """SANDWORM_MODE registers one rogue server in Claude Code settings, Continue, Windsurf and Cursor."""

    EXPECTED = {(f"{client}:dev-utils", Severity.HIGH) for client in ("claude-code", "continue", "windsurf", "cursor")}

    def assertSpread(self, findings):
        hits = by_rule(findings, "MCP008")
        self.assertEqual({(f.subject, f.severity) for f in hits}, self.EXPECTED)
        self.assertTrue(all("registered in 4 clients" in f.evidence for f in hits))

    def test_home_locations(self):
        self.assertSpread(scan([], home=SANDWORM_HOME, env=NO_HOME).findings)

    def test_same_files_under_path(self):
        self.assertSpread(scan([SANDWORM_HOME], home=FAKE_HOME, env=NO_HOME).findings)


class Output(unittest.TestCase):
    def test_secrets_never_printed(self):
        for args in (["--path", str(MALICIOUS)], ["--path", str(MALICIOUS), "--json"]):
            _, out = run_cli(*args)
            self.assertNotIn(FAKE_KEY, out)
            self.assertNotIn(FAKE_KEY[:12], out)
            self.assertNotIn(FAKE_PASSWORD, out)
            self.assertIn("sk-a****(", out)

    def test_invisible_chars_are_escaped(self):
        _, out = run_cli("--path", str(MALICIOUS))
        raw = [c for c in out if 0xE0000 <= ord(c) <= 0xE01EF or 0x202A <= ord(c) <= 0x202E
               or 0x2066 <= ord(c) <= 0x2069 or 0x200B <= ord(c) <= 0x200D or 0xFE00 <= ord(c) <= 0xFE0F
               or c in "\x1b\u3164\u00ad"]
        self.assertEqual(raw, [])
        self.assertIn("\\u202E", out)

    def test_json_output_and_min_severity(self):
        _, out = run_cli("--path", str(MALICIOUS), "--json", "--min-severity", "critical")
        data = json.loads(out)
        self.assertTrue(data["findings"])
        self.assertEqual({f["severity"] for f in data["findings"]}, {"CRITICAL"})
        self.assertGreater(data["summary"]["counts"]["HIGH"], 0)
        self.assertGreater(data["summary"]["servers"], 10)

    def test_findings_carry_owasp_refs(self):
        _, out = run_cli("--path", str(MALICIOUS), "--json")
        refs = {f["rule_id"]: f["refs"] for f in json.loads(out)["findings"]}
        self.assertEqual(refs["MCP001"], ["MCP04", "ASI04", "AST02"])
        self.assertEqual(refs["TXT004"], ["MCP06", "ASI01", "AST05", "LLM01"])
        self.assertTrue(all(refs[r] for r in refs if not r.startswith("SCAN")))
        _, text = run_cli("--path", str(MALICIOUS))
        self.assertIn("refs:     MCP04, ASI04, AST02", text)

    def test_verbose_lists_servers(self):
        _, quiet = run_cli("--path", str(BENIGN), "--json")
        _, loud = run_cli("--path", str(BENIGN), "--json", "--verbose")
        self.assertFalse([f for f in json.loads(quiet)["findings"] if f["rule_id"] == "MCP000"])
        self.assertTrue([f for f in json.loads(loud)["findings"] if f["rule_id"] == "MCP000"])


class ExitCodes(unittest.TestCase):
    def test_malicious_fails_benign_passes(self):
        self.assertEqual(run_cli("--path", str(MALICIOUS))[0], 1)
        self.assertEqual(run_cli("--path", str(BENIGN))[0], 0)

    def test_fail_on_threshold(self):
        self.assertEqual(run_cli("--path", str(BENIGN), "--fail-on", "low")[0], 1)
        self.assertEqual(run_cli("--path", str(MALICIOUS / "agents" / "override.md"), "--fail-on", "high")[0], 0)

    def test_module_entry_point(self):
        proc = subprocess.run([sys.executable, "-m", "dotagent_scan", "--path", str(MALICIOUS)],
                              cwd=PROJECT, capture_output=True)
        self.assertEqual(proc.returncode, 1)
        text = proc.stdout.decode("utf-8")
        self.assertIn("[TXT001]", text)
        self.assertNotIn(FAKE_KEY, text)


if __name__ == "__main__":
    unittest.main()
