import json
import os
import re
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from dotagent_scan.model import Finding, Severity
from dotagent_scan.sarif import build_sarif
from tests.test_scan import BENIGN, FAKE_KEY, FAKE_PASSWORD, MALICIOUS, PROJECT, run_cli, setUpModule  # noqa: F401

SCHEMA = json.loads((Path(__file__).parent / "resources" / "sarif-2.1.0.json").read_text(encoding="utf-8"))
LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note"}
SCORE = {"CRITICAL": "9.5", "HIGH": "8.0", "MEDIUM": "5.0", "LOW": "2.0", "INFO": "0.0"}
TYPES = {"object": dict, "array": list, "string": str, "boolean": bool, "null": type(None)}


def schema_errors(value, schema=SCHEMA, at="$"):
    """Validate against the subset of draft-07 the SARIF schema uses (format is not checked)."""
    if isinstance(schema, bool):
        return [] if schema else [f"{at}: not allowed"]
    if "$ref" in schema:
        name = schema["$ref"].rsplit("/", 1)[-1]
        return schema_errors(value, SCHEMA["definitions"][name], at)
    errors = []
    if "type" in schema:
        kinds = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        def is_kind(k):
            if k == "integer":
                return isinstance(value, int) and not isinstance(value, bool)
            if k == "number":
                return isinstance(value, (int, float)) and not isinstance(value, bool)
            return isinstance(value, TYPES[k])
        if not any(is_kind(k) for k in kinds):
            return [f"{at}: expected {kinds}, got {type(value).__name__}"]
    if "const" in schema and value != schema["const"]:
        errors.append(f"{at}: expected {schema['const']!r}")
    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{at}: {value!r} not in {schema['enum']}")
    if "pattern" in schema and isinstance(value, str) and not re.search(schema["pattern"], value):
        errors.append(f"{at}: {value!r} does not match {schema['pattern']}")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            errors.append(f"{at}: {value} < {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            errors.append(f"{at}: {value} > {schema['maximum']}")
    if isinstance(value, dict):
        errors += [f"{at}: missing {k}" for k in schema.get("required", []) if k not in value]
        props = schema.get("properties", {})
        extra = schema.get("additionalProperties", True)
        for k, v in value.items():
            if k in props:
                errors += schema_errors(v, props[k], f"{at}.{k}")
            elif extra is False:
                errors.append(f"{at}: unexpected property {k}")
            elif isinstance(extra, dict):
                errors += schema_errors(v, extra, f"{at}.{k}")
    if isinstance(value, list):
        if len(value) < schema.get("minItems", 0):
            errors.append(f"{at}: fewer than {schema['minItems']} items")
        if schema.get("uniqueItems") and len({json.dumps(v, sort_keys=True) for v in value}) != len(value):
            errors.append(f"{at}: items not unique")
        if "items" in schema:
            for i, v in enumerate(value):
                errors += schema_errors(v, schema["items"], f"{at}[{i}]")
    for key, need in (("anyOf", lambda n: n >= 1), ("oneOf", lambda n: n == 1)):
        if key in schema:
            passing = sum(not schema_errors(value, s, at) for s in schema[key])
            if not need(passing):
                errors.append(f"{at}: {key} matched {passing} branches")
    return errors


def scan_sarif(*args, cwd=PROJECT):
    """Run the CLI with --sarif and --json; return (exit code, SARIF text, SARIF log, JSON findings)."""
    old = os.getcwd()
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "out.sarif"
        os.chdir(cwd)
        try:
            code, stdout = run_cli(*args, "--json", "--sarif", str(out))
        finally:
            os.chdir(old)
        text = out.read_text(encoding="utf-8")
    return code, text, json.loads(text), json.loads(stdout)["findings"]


class SarifOutput(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.code, cls.text, cls.log, cls.findings = scan_sarif("--path", str(MALICIOUS))
        cls.run_ = cls.log["runs"][0]
        cls.results = cls.run_["results"]
        cls.rules = {r["id"]: r for r in cls.run_["tool"]["driver"]["rules"]}

    def test_valid_against_sarif_schema(self):
        self.assertEqual(schema_errors(self.log), [])
        self.assertEqual(schema_errors(scan_sarif("--path", str(BENIGN))[2]), [])

    def test_schema_check_rejects_a_bad_log(self):
        bad = json.loads(self.text)
        bad["runs"][0]["results"][0]["level"] = "fatal"
        del bad["version"]
        self.assertEqual(len(schema_errors(bad)), 2)

    def test_one_result_per_finding_with_mapped_level_and_score(self):
        self.assertEqual(len(self.results), len(self.findings))
        for result, finding in zip(self.results, self.findings):
            self.assertEqual(result["ruleId"], finding["rule_id"])
            self.assertEqual(result["level"], LEVEL[finding["severity"]])
            self.assertEqual(result["properties"]["security-severity"], SCORE[finding["severity"]])
            self.assertEqual(self.run_["tool"]["driver"]["rules"][result["ruleIndex"]]["id"], finding["rule_id"])
        self.assertEqual({r["level"] for r in self.results}, {"error", "warning", "note"})

    def test_rule_metadata_for_code_scanning(self):
        rule = self.rules["MCP002"]
        self.assertEqual(rule["name"], "PlaintextSecretInMCPConfig")
        self.assertEqual(rule["shortDescription"]["text"], "Plaintext secret in MCP config")
        self.assertTrue(rule["help"]["text"].startswith("Rotate the secret"))
        self.assertEqual(rule["properties"]["security-severity"], "8.0")
        self.assertIn("security", rule["properties"]["tags"])
        self.assertEqual(self.rules["TXT001"]["properties"]["security-severity"], "9.5")
        self.assertEqual(self.rules["SCAN001"]["defaultConfiguration"]["level"], "note")

    def test_secrets_are_redacted(self):
        self.assertNotIn(FAKE_KEY, self.text)
        self.assertNotIn(FAKE_KEY[:12], self.text)
        self.assertNotIn(FAKE_PASSWORD, self.text)
        self.assertIn("sk-a****(", self.text)

    def test_uris_are_relative_to_the_working_directory(self):
        for result in self.results:
            loc = result["locations"][0]["physicalLocation"]["artifactLocation"]
            self.assertEqual(loc["uriBaseId"], "%SRCROOT%")
            self.assertTrue(loc["uri"].startswith("tests/fixtures/malicious/"), loc["uri"])
        self.assertEqual(self.run_["originalUriBaseIds"]["%SRCROOT%"]["uri"], PROJECT.as_uri() + "/")
        leaky = next(r for r in self.results if r["ruleId"] == "MCP002")
        self.assertEqual(leaky["locations"][0]["physicalLocation"]["region"]["startLine"],
                         next(f["line"] for f in self.findings if f["rule_id"] == "MCP002"))

    def test_paths_outside_the_working_directory_stay_absolute(self):
        _, _, log, _ = scan_sarif("--path", str(MALICIOUS / ".mcp.json"), cwd=BENIGN)
        uris = {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in log["runs"][0]["results"]}
        self.assertEqual(uris, {(MALICIOUS / ".mcp.json").as_uri()})

    def test_fingerprints_are_stable_and_distinct(self):
        prints = [r["partialFingerprints"] for r in self.results]
        again = [r["partialFingerprints"] for r in scan_sarif("--path", str(MALICIOUS))[2]["runs"][0]["results"]]
        self.assertEqual(prints, again)
        self.assertEqual(len({json.dumps(p) for p in prints}), len(prints))

    def test_benign_tree_has_only_notes(self):
        code, _, log, _ = scan_sarif("--path", str(BENIGN))
        self.assertEqual(code, 0)
        self.assertEqual({r["level"] for r in log["runs"][0]["results"]}, {"note"})

    def test_min_severity_and_exit_code_apply(self):
        self.assertEqual(self.code, 1)
        _, _, log, _ = scan_sarif("--path", str(MALICIOUS), "--min-severity", "critical")
        self.assertEqual({r["level"] for r in log["runs"][0]["results"]}, {"error"})
        self.assertEqual({r["properties"]["security-severity"] for r in log["runs"][0]["results"]}, {"9.5"})


class RuleRefs(unittest.TestCase):
    def test_refs_become_tags_when_rules_carry_them(self):
        rule = SimpleNamespace(id="X001", severity=Severity.HIGH, title="Example", fix="Do this.",
                               refs=("ASI01", "LLM01"))
        finding = Finding("X001", Severity.HIGH, "Example", PROJECT / "a.md", 3, "subj", "ev", "Do this.")
        log = build_sarif([finding], [rule], PROJECT, "0.0.0")
        self.assertEqual(log["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["tags"],
                         ["security", "ASI01", "LLM01"])
        self.assertEqual(schema_errors(log), [])


if __name__ == "__main__":
    unittest.main()
