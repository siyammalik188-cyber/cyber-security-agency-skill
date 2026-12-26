import contextlib
import http.server
import io
import json
import shutil
import subprocess
import ssl
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

import agency

NOW = datetime.now(timezone.utc)
SCOPE = {"client": "Lab", "engagement_id": "T-1", "authorization_ref": "SOW", "approved_by": "Owner",
         "starts": (NOW - timedelta(days=1)).isoformat(), "ends": (NOW + timedelta(days=1)).isoformat(),
         "in_scope": ["127.0.0.1", "localhost", "::1"], "out_of_scope": [],
         "allowed_actions": ["port-scan", "web-test", "tls-check"]}


class Quiet(http.server.BaseHTTPRequestHandler):
    def do_HEAD(self):
        self.send_response(302)
        self.send_header("Location", "http://elsewhere.invalid/")
        self.send_header("Set-Cookie", "sid=1")
        self.end_headers()

    def log_message(self, *args):
        pass


class AgencyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.scope = self.write("scope.json", json.dumps(SCOPE))
        self.log = str(self.tmp / "audit.jsonl")

    def write(self, name, text):
        path = self.tmp / name
        path.parent.mkdir(exist_ok=True)
        path.write_text(text)
        return str(path)

    def run_tool(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = agency.main(list(argv))
        return code, json.loads(out.getvalue()) if code == 0 else err.getvalue()

    def serve(self, context=None):
        server = http.server.HTTPServer(("127.0.0.1", 0), Quiet)
        if context:
            server.socket = context.wrap_socket(server.socket, server_side=True)
            server.handle_error = lambda *a: None
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return str(server.server_port)

    def test_network_tools_and_audit(self):
        port = self.serve()
        common = ("--scope", self.scope, "--log", self.log)
        code, ports = self.run_tool("ports", "127.0.0.1", "--ports", port, *common)
        self.assertEqual(ports["ports"][port], "open")
        code, head = self.run_tool("headers", "127.0.0.1", "--http", "--port", port, *common)
        self.assertEqual(head["status"], 302)
        self.assertEqual(head["cookies_missing_secure_or_httponly"], ["sid"])
        self.assertEqual(self.run_tool("ports", "192.0.2.1", *common)[0], 1)
        self.assertEqual(self.run_tool("audit", self.log)[0], 0)
        text = Path(self.log).read_text().replace("192.0.2.1", "192.0.2.2")
        Path(self.log).write_text(text)
        self.assertEqual(self.run_tool("audit", self.log)[0], 2)

    def test_resolved_address_must_be_in_scope(self):
        scope = self.write("n.json", json.dumps({**SCOPE, "in_scope": ["localhost"]}))
        code, error = self.run_tool("ports", "localhost", "--scope", scope, "--log", self.log)
        self.assertEqual(code, 1)
        self.assertIn("resolved address", error)

    @unittest.skipUnless(shutil.which("openssl"), "openssl not installed")
    def test_untrusted_certificate(self):
        cert, key = str(self.tmp / "c.pem"), str(self.tmp / "k.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=localhost", "-keyout", key, "-out", cert],
                       check=True, capture_output=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        port = self.serve(context)
        code, result = self.run_tool("tls", "127.0.0.1", "--port", port, "--scope", self.scope,
                                     "--log", self.log)
        self.assertFalse(result["certificate_valid"])

    def test_secrets_are_redacted(self):
        fake = "AKIA" + "ABCDEFGHIJKLMNOP"
        self.write("src/a.py", f'key = "{fake}"\n')
        code, result = self.run_tool("secrets", str(self.tmp / "src"))
        self.assertEqual(result["findings"][0]["ends_with"], "MNOP")
        self.assertNotIn(fake, json.dumps(result))
        self.assertEqual(self.run_tool("secrets", str(self.tmp / "nope"))[0], 2)

    def test_iocs_email_logins(self):
        code, result = self.run_tool("iocs", self.write("i.txt", "hxxp://bad[.]test/x 203.0.113.9. 999.1.1.1"))
        self.assertEqual(result["ipv4"], ["203[.]0[.]113[.]9"])
        self.assertEqual(result["urls"], ["hxxp://bad[.]test/x"])
        mail = "From: a@good.test\nReply-To: b@bad.test\nAuthentication-Results: mx; spf=fail\n\nhi\n"
        code, result = self.run_tool("email", self.write("m.eml", mail))
        self.assertEqual(result["mismatched_domains"], {"Reply-To": "bad.test"})
        self.assertEqual(result["claimed_auth_results"]["spf"], ["fail"])
        line = "Jan 1 h sshd[1]: {} password for root from 203.0.113.9 port 22 ssh2\n"
        code, result = self.run_tool("logins", self.write("auth.log", line.format("Failed") * 3
                                     + line.format("Accepted")), "--threshold", "3")
        self.assertEqual(result["accepted_from_those_sources"], ["root from 203.0.113.9"])

    def test_evidence_and_report(self):
        self.write("ev/a.txt", "one")
        manifest = str(self.tmp / "m.json")
        folder = str(self.tmp / "ev")
        self.assertEqual(self.run_tool("evidence", "create", folder, manifest)[0], 0)
        self.write("ev/a.txt", "two")
        self.assertEqual(self.run_tool("evidence", "verify", folder, manifest)[1]["changed"], ["a.txt"])
        example = Path(__file__).parent.parent / "assets/findings.example.json"
        out = str(self.tmp / "r.md")
        self.assertEqual(self.run_tool("report", str(example), out)[0], 0)
        self.assertIn("DRAFT", Path(out).read_text())
        self.assertEqual(self.run_tool("report", str(example), out)[0], 2)  # never overwrites


if __name__ == "__main__":
    unittest.main()
