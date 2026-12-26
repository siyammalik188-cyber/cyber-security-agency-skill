#!/usr/bin/env python3
"""Fail-closed scope check: check_scope.py scope.json TARGET ACTION. Exit 0 allowed, 1 denied, 2 bad input."""
import ipaddress
import json
import re
import sys
from datetime import datetime, time as clock, timezone
from urllib.parse import urlsplit

# standard: allowed when listed. elevated: also needs a dated approval naming the targets.
# human-only: approval needed; the agent plans and records, a person performs it. never: always denied.
STANDARD = {"passive-recon", "dns-enum", "port-scan", "service-enum", "vuln-scan", "web-test",
            "api-test", "mobile-test", "wireless-review", "tls-check", "config-review",
            "cloud-review", "code-review", "log-review", "forensics", "threat-hunt"}
ELEVATED = {"auth-test", "credential-validation", "password-audit", "exploit-validation",
            "privilege-escalation-check", "containment"}
HUMAN_ONLY = {"lateral-movement", "phishing-simulation", "social-engineering", "physical-test",
              "red-team-exercise"}
NEVER = {"denial-of-service", "destructive-action", "persistence", "data-exfiltration",
         "detection-evasion"}
ACTIONS = STANDARD | ELEVATED | HUMAN_ONLY
# Testing hours do not limit work on material already collected, or urgent containment.
ANY_TIME = {"config-review", "code-review", "log-review", "forensics", "threat-hunt", "containment"}
HOST = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z]([a-z0-9-]{0,61}[a-z0-9])?$")


def parse(value, wildcard=False):
    """Return ('net', network), ('host', name) or ('wild', suffix); raise ValueError."""
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError(f"bad target: {value!r}")
    text = value
    if "://" in text:
        url = urlsplit(text)
        if url.username or url.password or "\\" in text or not url.hostname:
            raise ValueError(f"ambiguous URL: {value!r}")
        url.port  # raises on a bad port
        text = url.hostname
    try:
        network = ipaddress.ip_network(text, strict=True)
    except ValueError:
        pass
    else:
        mapped = getattr(network.network_address, "ipv4_mapped", None)
        if mapped and network.prefixlen >= 96:  # ::ffff:a.b.c.d is the IPv4 address a.b.c.d
            network = ipaddress.ip_network(f"{mapped}/{network.prefixlen - 96}")
        return "net", network
    text = text.lower().removesuffix(".")
    if wildcard and text.startswith("*.") and HOST.match(text[2:]) and "." in text[2:]:
        return "wild", text[1:]
    if HOST.match(text):
        return "host", text
    raise ValueError(f"bad target: {value!r}")


def matches(rule, target, overlap=False):
    """overlap=True is for exclusions: any shared address or name counts."""
    (rk, rv), (tk, tv) = rule, target
    if rk == "net" or tk == "net":
        if rk != tk or rv.version != tv.version:
            return False
        return rv.overlaps(tv) if overlap else tv.subnet_of(rv)
    return tv.endswith(rv) if rk == "wild" else tv == rv


def moment(text):
    """ISO 8601, also accepting a trailing Z on Python older than 3.11."""
    return datetime.fromisoformat(text[:-1] + "+00:00" if text.endswith("Z") else text)


def window(entry):
    start, end = (moment(entry[k]) for k in ("starts", "ends"))
    if start.tzinfo is None or end.tzinfo is None:
        raise ValueError("starts and ends need a time zone")
    return start, end


def in_hours(hours, now):
    """testing_hours: {"days": ["mon"], "from": "09:00", "to": "18:00", "utc_offset": "+04:00"}."""
    zone = datetime.fromisoformat("2000-01-01T00:00:00" + hours["utc_offset"]).tzinfo
    if zone is None:
        raise ValueError("testing_hours needs utc_offset")
    local = now.astimezone(zone)
    first, last = (clock.fromisoformat(hours[k]) for k in ("from", "to"))
    if first >= last:
        raise ValueError("testing_hours 'from' must be before 'to'")
    day = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")[local.weekday()]
    return day in hours["days"] and first <= local.time() < last


def approved(scope, action, wanted, now):
    for entry in scope.get("approvals", []):
        if entry["action"] != action:
            continue
        for key in ("approved_by", "reference"):
            if not entry[key].strip() or entry[key].startswith("REPLACE"):
                raise ValueError(f"approval {key} is not filled in")
        start, end = window(entry)
        rules = [parse(r, wildcard=True) for r in entry["targets"]]
        if start <= now <= end and any(matches(r, wanted) for r in rules):
            return True
    return False


def check(scope, target, action, now=None):
    """Return (allowed, reason). Raises on malformed input."""
    for key in ("client", "engagement_id", "authorization_ref", "approved_by"):
        value = scope[key]
        if not isinstance(value, str) or not value.strip() or value.startswith("REPLACE"):
            raise ValueError(f"{key} is not filled in")
    for key in ("in_scope", "out_of_scope", "allowed_actions"):
        if not isinstance(scope[key], list):
            raise ValueError(f"{key} must be a list")
    start, end = window(scope)
    included = [parse(r, wildcard=True) for r in scope["in_scope"]]
    excluded = [parse(r, wildcard=True) for r in scope["out_of_scope"]]
    wanted = parse(target)
    now = now or datetime.now(timezone.utc)
    if action in NEVER:
        return False, f"{action!r} is never permitted"
    if not start <= now <= end:
        return False, "outside the authorized time window"
    if action not in ACTIONS or action not in scope["allowed_actions"]:
        return False, f"action {action!r} is not allowed"
    if any(matches(r, wanted, overlap=True) for r in excluded):
        return False, "target is excluded"
    if not any(matches(r, wanted) for r in included):
        return False, "target is not in scope"
    if "testing_hours" in scope and action not in ANY_TIME and not in_hours(scope["testing_hours"], now):
        return False, "outside testing hours"
    if action in ELEVATED | HUMAN_ONLY and not approved(scope, action, wanted, now):
        return False, f"{action!r} needs a current approval for this target"
    if action in HUMAN_ONLY:
        return True, "approved for a HUMAN to perform; the agent may only plan and record"
    return True, "in scope"


def main(argv):
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        with open(argv[0], encoding="utf-8") as handle:
            allowed, reason = check(json.load(handle), argv[1], argv[2])
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        print(f"DENY (bad input): {error}")
        return 2
    print(("ALLOW: " if allowed else "DENY: ") + reason)
    return 0 if allowed else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
