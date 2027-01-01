#!/usr/bin/env python3
"""Local unit tests for normalize/gate (no sandbox or network required)."""
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "security" / "scripts"
SECURITY = ROOT / "security"

TOOLS = ["gitleaks", "opengrep", "checkstyle", "pmd", "spotbugs", "osv", "sbom", "retire", "advisories"]


def run(script, *args, cwd=ROOT):
    return subprocess.run([sys.executable, str(SCRIPTS / script), *args],
                          capture_output=True, text=True, cwd=cwd)


class GatePolicyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.out = self.tmp / "out"
        self.out.mkdir()
        self.sec = self.tmp / "security"
        shutil.copytree(SECURITY, self.sec)
        # keep the policy files only; no need for rules in policy tests
        (self.sec / "gate.json").write_text(json.dumps({
            "schema": "security-gate/policy/v1", "policy": "strict",
            "block_on_any": True, "allow_waivers": False, "fail_closed": True,
            "required_tools": TOOLS,
        }))
        (self.out / "scope.json").write_text(json.dumps({
            "mode": "pr", "pr_number": "1", "base_sha": "a" * 40,
            "head_sha": "b" * 40, "fetch": {"head": "ok", "base": "ok"}}))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write_findings(self, findings):
        (self.out / "findings.json").write_text(json.dumps({
            "schema": "security-gate/findings/v1", "mode": "pr",
            "base_sha": "a" * 40, "head_sha": "b" * 40,
            "fetch": {"head": "ok", "base": "ok"}, "findings": findings}))

    def write_tools(self, bad=None):
        tools = [{"tool": t, "status": "error" if t == bad else "ok", "findings": 0}
                 for t in TOOLS]
        (self.out / "tool_status.json").write_text(json.dumps({"tools": tools}))

    def verdict(self):
        r = run("gate.py", "--out", str(self.out), "--security", str(self.sec))
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads((self.out / "verdict.json").read_text())

    def test_pass_when_no_findings_and_tools_ok(self):
        self.write_findings([])
        self.write_tools()
        v = self.verdict()
        self.assertEqual(v["result"], "pass")
        self.assertTrue(v["passed"])
        self.assertEqual(v["findings_total"], 0)

    def test_strict_blocks_any_finding_even_low_style(self):
        self.write_findings([{
            "tool": "checkstyle", "rule_id": "Indentation", "category": "style",
            "severity": "low", "file": "src/Foo.java", "start_line": 2,
            "message": "bad indentation", "incremental": True, "fingerprint": "sha256:x",
        }])
        self.write_tools()
        v = self.verdict()
        self.assertEqual(v["result"], "fail")
        self.assertEqual(v["blocking_total"], 1)
        self.assertEqual(v["incremental_findings"], 1)

    def test_fail_closed_when_tool_errors(self):
        self.write_findings([])
        self.write_tools(bad="osv")
        v = self.verdict()
        self.assertEqual(v["result"], "fail")
        self.assertEqual([t["tool"] for t in v["tool_failures"]], ["osv"])

    def test_strict_does_not_honor_waivers(self):
        (self.sec / "waivers.json").write_text(json.dumps({"waivers": [{
            "fingerprint": "sha256:x", "owner": "dev", "reason": "test",
            "expires": "2099-01-01"}]}))
        self.write_findings([{
            "tool": "gitleaks", "rule_id": "generic-api-key", "category": "secret",
            "severity": "high", "file": "src/Foo.java", "start_line": 2,
            "message": "secret", "incremental": True, "fingerprint": "sha256:x",
        }])
        self.write_tools()
        v = self.verdict()
        self.assertEqual(v["result"], "fail")
        self.assertEqual(v["waived"], [])


class NormalizeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.out = self.tmp / "out"
        (self.out / "raw").mkdir(parents=True)
        self.sec = self.tmp / "security"
        shutil.copytree(SECURITY, self.sec)
        self.head = self.tmp / "head"
        self.base = self.tmp / "base"
        for d in (self.head, self.base):
            (d / "src").mkdir(parents=True)
            (d / "WebContent" / "WEB-INF" / "lib").mkdir(parents=True)
            (d / "WebContent" / "js").mkdir(parents=True)
        (self.base / "src" / "Foo.java").write_text(
            "class Foo {\n  int a;\n  int b;\n}\n", encoding="utf-8")
        (self.head / "src" / "Foo.java").write_text(
            "class Foo {\n  int a = 1;\n  String s = request.getParameter(\"x\");\n"
            "  int b;\n}\n", encoding="utf-8")
        (self.head / "WebContent" / "WEB-INF" / "lib" / "log4j-1.2.17.jar").write_bytes(b"PK\x03\x04")
        (self.head / "WebContent" / "js" / "jquery-1.11.1.js").write_text("// jquery\n", encoding="utf-8")
        (self.out / "scope.json").write_text(json.dumps({
            "mode": "pr", "pr_number": "1", "base_sha": "a" * 40,
            "head_sha": "b" * 40, "fetch": {"head": "ok", "base": "ok"}}))
        raw = self.out / "raw"
        (raw / "gitleaks.json").write_text(json.dumps([{
            "RuleID": "generic-api-key", "Description": "Detected a Generic API Key",
            "StartLine": 2, "EndLine": 2, "File": "src/Foo.java",
            "Secret": "REDACTED", "Fingerprint": "src/Foo.java:generic-api-key:2"}]))
        (raw / "opengrep.json").write_text(json.dumps({
            "results": [{"check_id": "java.lang.security.audit.sqli", "path": "src/Foo.java",
                         "start": {"line": 3}, "end": {"line": 3},
                         "extra": {"message": "SQL injection", "severity": "ERROR",
                                   "metadata": {"cwe": ["CWE-89"]}}}],
            "errors": []}))
        (raw / "checkstyle.xml").write_text(
            '<checkstyle version="14.6.0"><file name="src/Foo.java">'
            '<error line="2" column="1" severity="error" message="bad indent" '
            'source="com.puppycrawl.tools.checkstyle.checks.IndentationCheck"/>'
            '</file></checkstyle>')
        (raw / "pmd.xml").write_text(
            '<pmd xmlns="http://pmd.sourceforge.net/report/2.0.0" version="7.31.0">'
            '<file name="src/Foo.java"><violation beginline="3" endline="3" '
            'begincolumn="1" endcolumn="5" rule="UnusedImports" priority="3">'
            'Unused import</violation></file></pmd>')
        (raw / "spotbugs.xml").write_text(
            '<BugCollection version="4.10.5"><BugInstance type="SQL_NONCONSTANT_STRING_PASSED_TO_EXECUTE" '
            'priority="1" category="SECURITY"><LongMessage>SQL injection</LongMessage>'
            '<Class classname="Foo"><SourceLine classname="Foo" start="4" end="4" '
            'sourcepath="src/Foo.java"/></Class></BugInstance></BugCollection>')
        (raw / "osv.json").write_text(json.dumps({
            "results": [{"packages": [{
                "package": {"name": "log4j:log4j", "version": "1.2.17",
                            "ecosystem": "Maven", "purl": "pkg:maven/log4j/log4j@1.2.17"},
                "groups": [{"ids": ["GHSA-jfh8-c2jp-5v3q"],
                            "aliases": ["CVE-2021-4104", "GHSA-jfh8-c2jp-5v3q"],
                            "max_severity": "9.8"}],
                "vulnerabilities": [{"id": "GHSA-jfh8-c2jp-5v3q", "aliases": ["CVE-2021-4104"],
                                     "summary": "JMSAppender deserialization",
                                     "affected": [{"ranges": [{"events": [
                                         {"introduced": "0"}, {"fixed": "2.15.0"}]}]}]}],
            }]}]}))
        (self.out / "sbom_unresolved.json").write_text(json.dumps({
            "schema": "security-gate/sbom-unresolved/v1", "jars_total": 2,
            "components": 1, "unresolved": [{
                "jarPath": "WebContent/WEB-INF/lib/aopalliance.jar",
                "artifact": "aopalliance", "version": "", "group": "aopalliance",
                "reason": "missing version"}]}))
        (raw / "retire.json").write_text(json.dumps({
            "version": "6.1.3", "data": [{
                "file": "/work/head/WebContent/js/jquery-1.11.1.js",
                "results": [{"version": "1.11.1", "component": "jquery",
                             "detection": "filecontent",
                             "vulnerabilities": [{"severity": "medium",
                                                  "info": ["XSS"], "cwe": ["CWE-79"],
                                                  "identifiers": {"CVE": ["CVE-2015-9251"]}}]}]}],
            "errors": []}))
        (self.out / "compile.json").write_text(json.dumps({"status": "ok", "exit_code": 0}))
        (self.out / "sbom.cdx.json").write_text(json.dumps({
            "bomFormat": "CycloneDX", "specVersion": "1.6",
            "components": [
                {"name": "spring-core", "group": "org.springframework",
                 "version": "3.2.4.RELEASE",
                 "purl": "pkg:maven/org.springframework/spring-core@3.2.4.RELEASE",
                 "properties": [{"name": "security-gate:jarPaths",
                                 "value": "WebContent/WEB-INF/lib/spring-core-3.2.4.RELEASE.jar"}]},
                {"name": "log4j", "group": "log4j", "version": "1.2.17",
                 "purl": "pkg:maven/log4j/log4j@1.2.17",
                 "properties": [{"name": "security-gate:jarPaths",
                                 "value": "WebContent/WEB-INF/lib/log4j-1.2.17.jar"}]}]}))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_normalize_and_gate(self):
        r = run("normalize.py", "--out", str(self.out), "--security", str(self.sec),
                "--repo-dir", str(self.head), "--base-dir", str(self.base))
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        data = json.loads((self.out / "findings.json").read_text())
        findings = data["findings"]
        tools = {t["tool"]: t for t in json.loads((self.out / "tool_status.json").read_text())["tools"]}
        self.assertEqual(set(tools), set(TOOLS))
        for t in TOOLS:
            self.assertEqual(tools[t]["status"], "ok", t)

        by = {}
        for f in findings:
            by.setdefault(f["tool"], []).append(f)
        self.assertTrue(by["gitleaks"][0]["incremental"])       # added line 2
        self.assertTrue(by["opengrep"][0]["incremental"])       # added line 3
        self.assertTrue(by["checkstyle"][0]["incremental"])     # added line 2
        self.assertTrue(by["pmd"][0]["incremental"])            # added line 3
        self.assertFalse(by["spotbugs"][0]["incremental"])      # unchanged line 4
        self.assertTrue(by["osv"][0]["incremental"])            # new jar
        self.assertEqual(by["osv"][0]["cve"], "CVE-2021-4104")
        self.assertTrue(by["sbom"][0]["file"].endswith("aopalliance.jar"))
        self.assertTrue(by["retire"][0]["incremental"])         # new js file
        self.assertEqual(by["gitleaks"][0]["fingerprint"][:7], "sha256:")
        self.assertGreaterEqual(len(by["advisories"]), 2)       # spring EOL + log4j EOL

        sarif = json.loads((self.out / "merged.sarif").read_text())
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertTrue(sarif["runs"][0]["results"])
        levels = {r["level"] for r in sarif["runs"][0]["results"]}
        self.assertIn("error", levels)

        r = run("gate.py", "--out", str(self.out), "--security", str(self.sec))
        self.assertEqual(r.returncode, 0, r.stderr)
        v = json.loads((self.out / "verdict.json").read_text())
        self.assertEqual(v["result"], "fail")
        self.assertGreaterEqual(v["findings_total"], 10)
        self.assertTrue((self.out / "summary.md").is_file())

    def test_clean_tree_passes_without_findings(self):
        empty_out = self.tmp / "empty"
        (empty_out / "raw").mkdir(parents=True)
        (empty_out / "scope.json").write_text(json.dumps({
            "mode": "pr", "pr_number": "1", "base_sha": "a" * 40,
            "head_sha": "b" * 40, "fetch": {"head": "ok", "base": "ok"}}))
        for name, content in {
            "gitleaks.json": "[]",
            "opengrep.json": json.dumps({"results": [], "errors": []}),
            "checkstyle.xml": '<checkstyle version="14.6.0"></checkstyle>',
            "pmd.xml": '<pmd xmlns="http://pmd.sourceforge.net/report/2.0.0" version="7.31.0"></pmd>',
            "spotbugs.xml": '<BugCollection version="4.10.5"></BugCollection>',
            "osv.json": json.dumps({"results": []}),
            "retire.json": json.dumps({"version": "6.1.3", "data": [], "errors": []}),
        }.items():
            (empty_out / "raw" / name).write_text(content)
        (empty_out / "compile.json").write_text(json.dumps({"status": "ok", "exit_code": 0}))
        (empty_out / "sbom.cdx.json").write_text(json.dumps({
            "bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}))
        (empty_out / "sbom_unresolved.json").write_text(json.dumps({
            "schema": "security-gate/sbom-unresolved/v1", "jars_total": 0,
            "components": 0, "unresolved": []}))
        r = run("normalize.py", "--out", str(empty_out), "--security", str(self.sec),
                "--repo-dir", str(self.head), "--base-dir", str(self.head))
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        r = run("gate.py", "--out", str(empty_out), "--security", str(self.sec))
        self.assertEqual(r.returncode, 0, r.stderr)
        v = json.loads((empty_out / "verdict.json").read_text())
        self.assertEqual(v["result"], "pass")
        self.assertEqual(v["findings_total"], 0)
        self.assertEqual(v["tool_failures"], [])


if __name__ == "__main__":
    unittest.main(verbosity=2)