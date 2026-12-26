import base64
import contextlib
import io
import json
import shutil
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

import agency
import extras


class ExtraTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)

    def write(self, name, text):
        path = self.tmp / name
        path.write_text(text)
        return str(path)

    def run_tool(self, *argv, code=0):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            result = agency.main(list(argv))
        self.assertEqual(result, code, err.getvalue())
        return json.loads(out.getvalue()) if code == 0 else err.getvalue()

    def test_new_engagement(self):
        folder = self.tmp / "job"
        self.run_tool("init", str(folder), "--client", "Lab", "--id", "E-1")
        scope_path = folder / "scope.json"
        self.assertFalse(self.run_tool("doctor", str(scope_path))["ready"])
        self.run_tool("ports", "127.0.0.1", "--scope", str(scope_path), code=2)  # blank scope blocks tools
        scope = json.loads(scope_path.read_text())
        scope.update(authorization_ref="SOW", approved_by="Owner", in_scope=["127.0.0.1"],
                     allowed_actions=["port-scan"],
                     starts=(datetime.now(timezone.utc) - timedelta(days=1)).isoformat())
        scope_path.write_text(json.dumps(scope))
        report = self.run_tool("doctor", str(scope_path))
        self.assertEqual(report["allowed_right_now"], {"127.0.0.1": ["port-scan"]})
        self.run_tool("ports", "127.0.0.1", "--ports", "9", "--scope", str(scope_path))
        self.assertTrue((folder / "audit.jsonl").exists())
        findings = folder / "findings.json"
        flags = [x for k in ("title", "affected", "description", "impact", "evidence", "fix", "verify")
                 for x in (f"--{k}", "text")]
        self.run_tool("finding", str(findings), "--severity", "Low", "--status", "confirmed", *flags)
        self.run_tool("report", str(findings), str(folder / "r.md"), code=2)  # summary still empty
        self.run_tool("init", str(folder), "--client", "Lab", "--id", "E-1", code=2)

    def test_redact(self):
        secrets = ["AKIA" + "ABCDEFGHIJKLMNOP", "hunter2pass", "bob@corp.test", "abc.def",
                   "s3cr3t", "4111 1111 1111 1111", "dbpassw0rd"]
        text = (f"key {secrets[0]}\npassword={secrets[1]}\n{secrets[2]}\nAuthorization: Bearer {secrets[3]}\n"
                f'{{"token": "{secrets[4]}"}}\ncard {secrets[5]}\nDB_PASSWORD={secrets[6]}\n')
        out = self.tmp / "clean.txt"
        self.run_tool("redact", self.write("raw.txt", text), str(out))
        for value in secrets:
            self.assertNotIn(value, out.read_text())

    def test_redact_leaves_no_tail_and_search_finds_formats(self):
        lines = ['password = "correct horse battery"', '{"password":"a,b;c&dZZ"}',
                 "AWS_SECRET_ACCESS_KEY=" + "wJalrXUtnFEMI/K7MDENG", "key sk-" + "proj-abc123def456ghi789jkl",
                 "AIza" + "SyA1234567890abcdefghijklmnopqrstuv"]
        source = self.write("in.env", "\n".join(lines) + "\n")
        out = self.tmp / "out"
        self.run_tool("redact", source, str(out))
        cleaned = out.read_text()
        for leftover in ("horse", "battery", "dZZ", "K7MDENG", "abc123def", "1234567890abc"):
            self.assertNotIn(leftover, cleaned)
        found = {f["line"] for f in self.run_tool("secrets", source)["findings"]}
        self.assertEqual(found, {1, 2, 3, 4, 5})

    def test_mapped_ipv6_and_z_suffix(self):
        scope = {"client": "c", "engagement_id": "e", "authorization_ref": "r", "approved_by": "a",
                 "starts": "2020-01-01T00:00:00Z", "ends": "2099-01-01T00:00:00Z",
                 "in_scope": ["10.0.0.0/8", "::/0"], "out_of_scope": ["10.0.0.5"],
                 "allowed_actions": ["port-scan"]}
        self.assertFalse(extras.check(scope, "::ffff:10.0.0.5", "port-scan")[0])
        self.assertTrue(extras.check(scope, "::ffff:10.0.0.6", "port-scan")[0])

    def test_jwt_subnet_hash(self):
        def part(data):
            return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")
        token = f"{part({'alg': 'none'})}.{part({'sub': 'private-value'})}."
        result = self.run_tool("jwt", self.write("t", token))
        self.assertEqual(len(result["notes"]), 2)
        self.assertNotIn("private-value", json.dumps(result))
        self.assertEqual(self.run_tool("subnet", "192.0.2.77/24")["addresses"], 256)
        self.assertTrue(self.run_tool("hash", self.write("h", "abc"))["sha256"].startswith("ba7816bf"))

    def test_weblog(self):
        line = '203.0.113.5 - - [x] "GET {} HTTP/1.1" {} 1\n'
        log = (line.format("/?q=1%20UNION%20SELECT%201", 200)
               + line.format("/%2e%2e%2fetc/passwd", 404) + "junk\n")
        result = self.run_tool("weblog", self.write("a.log", log))
        self.assertEqual((result["lines"], result["lines_understood"], result["answered_2xx_total"]), (3, 2, 1))

    def test_config_code_deps(self):
        result = self.run_tool("config", "sshd", self.write("s", "#PermitRootLogin yes\nPermitRootLogin yes\n"))
        self.assertEqual([f["line"] for f in result["findings"]], [2])
        docker = self.run_tool("config", "dockerfile", self.write("D", "FROM python:3.12-slim\nUSER app\n"))
        self.assertEqual(docker["findings"], [])
        self.write("x.py", "import yaml\nyaml.load(d)\nmodel.evaluate()\n")
        self.assertEqual(len(self.run_tool("code", str(self.tmp))["findings"]), 1)
        deps = self.run_tool("deps", self.write("requirements.txt", "a==1.0\nb>=2\n# c\n"))
        self.assertEqual(deps["unpinned"], ["b"])

    def test_timeline(self):
        a = self.write("a", "2027-01-01T12:00:00+04:00 second\nno time\n")
        b = self.write("b", "2027-01-01T07:00:00+00:00 first\n")
        result = self.run_tool("timeline", a, b)
        self.assertEqual([e["event"] for e in result["events"]], ["first", "second"])
        self.assertEqual(result["lines_skipped_without_zoned_time"], 1)


if __name__ == "__main__":
    unittest.main()
