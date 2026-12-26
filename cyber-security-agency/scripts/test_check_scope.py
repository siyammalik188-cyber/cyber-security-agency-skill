import json
import unittest
from datetime import datetime, timezone
from pathlib import Path

from check_scope import check

EXAMPLE = json.loads((Path(__file__).parent.parent / "assets/scope.example.json").read_text())
SCOPE = {**EXAMPLE, "authorization_ref": "SOW-1", "approved_by": "A. Person, CTO"}
SCOPE["approvals"] = [{**EXAMPLE["approvals"][0], "approved_by": "A. Person", "reference": "T-9"}]
NOW = datetime(2027, 1, 15, 10, tzinfo=timezone.utc)


class ScopeTests(unittest.TestCase):
    def allowed(self, target, action="web-test", now=NOW):
        return check(SCOPE, target, action, now)[0]

    def test_allowed(self):
        for target in ("app.example.com", "APP.Example.com.", "https://app.example.com:8443/x",
                       "a.staging.example.com", "192.0.2.5", "192.0.2.128/25"):
            self.assertTrue(self.allowed(target), target)

    def test_denied(self):
        for target in ("example.com", "staging.example.com", "evilstaging.example.com",
                       "app.example.com.evil.net", "payments.staging.example.com", "192.0.2.10",
                       "192.0.2.0/24", "198.51.100.1", "2001:db8::1"):
            self.assertFalse(self.allowed(target), target)

    def test_time_and_action(self):
        self.assertFalse(self.allowed("app.example.com", now=datetime(2027, 2, 1, tzinfo=timezone.utc)))
        self.assertFalse(self.allowed("app.example.com", "password-audit"))
        self.assertFalse(self.allowed("app.example.com", "dos"))

    def test_tiers(self):
        self.assertTrue(self.allowed("app.example.com", "auth-test"))
        self.assertFalse(self.allowed("a.staging.example.com", "auth-test"))  # approval names another host
        self.assertFalse(self.allowed("app.example.com", "phishing-simulation"))  # no approval
        greedy = {**SCOPE, "allowed_actions": ["denial-of-service"]}
        self.assertFalse(check(greedy, "app.example.com", "denial-of-service", NOW)[0])

    def test_testing_hours(self):
        night = datetime(2027, 1, 15, 22, tzinfo=timezone.utc)
        self.assertFalse(self.allowed("app.example.com", now=night))
        self.assertTrue(self.allowed("app.example.com", "code-review", now=night))

    def test_ambiguous_input_raises(self):
        for target in ("https://app.example.com@evil.net", "app.example.com/path", "3232235777",
                       "0x7f.0.0.1", "192.0.2.5/24", "*.example.com", " app.example.com", ""):
            with self.assertRaises(ValueError, msg=target):
                self.allowed(target)

    def test_unfilled_template_raises(self):
        with self.assertRaises(ValueError):
            check(EXAMPLE, "app.example.com", "web-test", NOW)


if __name__ == "__main__":
    unittest.main()
