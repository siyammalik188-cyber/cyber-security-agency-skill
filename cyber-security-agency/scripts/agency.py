#!/usr/bin/env python3
"""Everyday agency tools (Python standard library only). Run `agency.py -h`."""
import argparse
import collections
import email
import email.policy
import hashlib
import http.client
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import extras
from check_scope import ELEVATED, HUMAN_ONLY, NEVER, STANDARD, check

MAX_BYTES = 5_000_000
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}
SEVERITIES = ("Critical", "High", "Medium", "Low")
STATUSES = ("confirmed", "probable", "unverified")


def stamp():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


# ---- audit log (hash chained: shows edits and gaps, not proof against a full rewrite) ----

def digest(entry):
    return hashlib.sha256(json.dumps(entry, sort_keys=True).encode()).hexdigest()


def log_event(path, event):
    path = Path(path)
    lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    entry = {"time": stamp(), "prev": json.loads(lines[-1])["hash"] if lines else "", **event}
    entry["hash"] = digest(entry)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry) + "\n")


def verify_log(path):
    previous = ""
    for number, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        entry = json.loads(line)
        claimed = entry.pop("hash")
        if entry["prev"] != previous or digest(entry) != claimed:
            raise ValueError(f"audit log broken at line {number}")
        previous = claimed
    return "audit log intact"


# ---- scope gate for tools that touch the network ----

def gate(args, host, action):
    """Scope-check the name and every address it resolves to. Return the address to connect to."""
    scope = load(args.scope)
    args.log = args.log or Path(args.scope).with_name("audit.jsonl")
    allowed, reason = check(scope, host, action)
    addresses = []
    if allowed:
        addresses = sorted({item[4][0] for item in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)})
        for address in addresses:
            allowed, reason = check(scope, address, action)
            if not allowed:
                reason = f"resolved address {address}: {reason}"
                break
    log_event(args.log, {"engagement": scope["engagement_id"], "action": action, "target": host,
                         "addresses": addresses, "allowed": allowed, "reason": reason})
    if not allowed:
        raise PermissionError(reason)
    return addresses[0]


def cmd_ports(args):
    ports = sorted({int(p) for p in args.ports.split(",")})
    if not ports or len(ports) > 100 or not all(0 < p < 65536 for p in ports):
        raise ValueError("give 1 to 100 valid ports")
    address = gate(args, args.host, "port-scan")
    result = {}
    for port in ports:
        try:
            with socket.create_connection((address, port), timeout=2):
                result[port] = "open"
        except ConnectionRefusedError:
            result[port] = "closed"
        except OSError:
            result[port] = "no answer"
        time.sleep(max(args.delay, 0.1))
    return {"host": args.host, "address": address, "ports": result}


def cmd_headers(args):
    address = gate(args, args.host, "web-test")
    port = args.port or (80 if args.http else 443)
    cls = http.client.HTTPConnection if args.http else http.client.HTTPSConnection
    conn = cls(args.host, port, timeout=10)
    # Connect to the address that passed the scope check; keep the name for Host and TLS.
    conn._create_connection = lambda _, *a, **k: socket.create_connection((address, port), *a, **k)
    try:
        conn.request("HEAD", "/")
        response = conn.getresponse()
        headers = {k.lower(): v for k, v in response.getheaders()}
    finally:
        conn.close()
    wanted = ["content-security-policy", "x-content-type-options", "referrer-policy"]
    if not args.http:
        wanted.append("strict-transport-security")
    cookies = [v.split("=")[0] for k, v in response.getheaders() if k.lower() == "set-cookie"
               and not ("secure" in v.lower() and "httponly" in v.lower())]
    return {"status": response.status, "redirect_not_followed": headers.get("location"),
            "missing_headers": [h for h in wanted if h not in headers],
            "server": headers.get("server"), "cookies_missing_secure_or_httponly": cookies}


def cmd_tls(args):
    address = gate(args, args.host, "tls-check")
    context = ssl.create_default_context()
    try:
        with socket.create_connection((address, args.port), timeout=10) as raw:
            with context.wrap_socket(raw, server_hostname=args.host) as tls:
                certificate = tls.getpeercert()
                days = int((ssl.cert_time_to_seconds(certificate["notAfter"]) - time.time()) // 86400)
                return {"certificate_valid": True, "protocol": tls.version(),
                        "cipher": tls.cipher()[0], "expires": certificate["notAfter"], "days_left": days}
    except ssl.SSLError as error:
        return {"certificate_valid": False, "error": str(error)}


# ---- offline tools for material the client handed over ----

def files(root):
    root = Path(root)
    if not root.exists():
        raise ValueError(f"no such path: {root}")
    if root.is_file():
        yield root
        return
    for folder, names, filenames in os.walk(root):
        names[:] = sorted(n for n in names if n not in SKIP_DIRS)
        for name in sorted(filenames):
            path = Path(folder, name)
            if path.is_file() and not path.is_symlink():
                yield path


SECRETS = {
    "aws-access-key-id": r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
    "github-token": r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})",
    "slack-token": r"\bxox[abpr]-[A-Za-z0-9-]{10,}",
    "google-api-key": r"\bAIza[0-9A-Za-z_-]{35}",
    "api-key": r"\bsk-[A-Za-z0-9_-]{20,}",
    "env-secret": r"^\s*(?:export\s+)?[A-Z0-9_]*(?:PASSWORD|SECRET|TOKEN|API_KEY|ACCESS_KEY)[A-Z0-9_]*=([^\s\"'$<{]{8,})",
    "private-key": r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
    "assigned-secret": r"""(?i)(?:password|passwd|secret|api_?key|token)["']?\s*[:=]\s*(?:"([^"\n]{8,})"|'([^'\n]{8,})')""",
}


def cmd_secrets(args):
    findings, skipped, scanned = [], [], 0
    for path in files(args.path):
        if path.stat().st_size > MAX_BYTES:
            skipped.append(str(path))
            continue
        scanned += 1
        for number, line in enumerate(path.read_text(errors="ignore").splitlines(), 1):
            for kind, pattern in SECRETS.items():
                for match in re.finditer(pattern, line):
                    value = match.group(match.lastindex or 0)
                    findings.append({"file": str(path), "line": number, "type": kind,
                                     "ends_with": "" if kind == "private-key" else value[-4:]})
    return {"files_scanned": scanned, "skipped_too_large": skipped, "findings": findings}


def cmd_iocs(args):
    text = Path(args.file).read_text(errors="ignore")
    text = text.replace("[.]", ".").replace("hxxp", "http")
    addresses = set()
    for item in re.findall(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d]|\.\d)", text):
        try:
            addresses.add(str(ipaddress.ip_address(item)))
        except ValueError:
            pass

    def unique(pattern):
        return sorted(set(re.findall(pattern, text)))

    def defang(values):
        return [v.replace("http", "hxxp").replace(".", "[.]") for v in values]

    return {"ipv4": defang(sorted(addresses)), "urls": defang(unique(r"https?://[^\s\"'<>)\]]+")),
            "emails": defang(unique(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")),
            "sha256": unique(r"\b[a-fA-F0-9]{64}\b"), "md5": unique(r"\b[a-fA-F0-9]{32}\b")}


def cmd_email(args):
    message = email.message_from_bytes(Path(args.file).read_bytes(), policy=email.policy.default)

    def domain(name):
        found = re.search(r"@([\w.-]+)", str(message.get(name, "")))
        return found.group(1).lower() if found else None

    auth = " ".join(str(v) for v in message.get_all("Authentication-Results", []))
    sender = domain("From")
    return {"from": str(message.get("From")), "subject": str(message.get("Subject")),
            "mismatched_domains": {n: domain(n) for n in ("Reply-To", "Return-Path")
                                   if domain(n) and domain(n) != sender},
            "claimed_auth_results": {k: re.findall(rf"\b{k}=(\w+)", auth) for k in ("spf", "dkim", "dmarc")},
            "received_hops": len(message.get_all("Received", [])),
            "attachments": [{"name": p.get_filename(),
                             "sha256": hashlib.sha256(p.get_payload(decode=True) or b"").hexdigest()}
                            for p in message.iter_attachments()],
            "note": "Headers can be forged; trust only results added by the client's own mail server."}


def cmd_logins(args):
    """Summarise OpenSSH auth log lines."""
    failed, succeeded = collections.Counter(), []
    with open(args.file, errors="ignore") as handle:
        for line in handle:
            match = re.search(r"sshd\S*: (Failed|Accepted) \S+ for (?:invalid user )?(\S*) from (\S+) port", line)
            if match and match.group(1) == "Failed":
                failed[match.group(3)] += 1
            elif match:
                succeeded.append((match.group(2), match.group(3)))
    noisy = {ip: n for ip, n in failed.most_common() if n >= args.threshold}
    return {"failed_total": sum(failed.values()), "accepted_total": len(succeeded),
            "sources_over_threshold": noisy,
            "accepted_from_those_sources": sorted({f"{u} from {ip}" for u, ip in succeeded if ip in noisy})}


def hash_file(path):
    sha = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            sha.update(block)
    return sha.hexdigest()


def cmd_evidence(args):
    root = Path(args.path)
    if not root.is_dir():
        raise ValueError("evidence path must be a folder")
    current = {p.relative_to(root).as_posix(): hash_file(p)
               for p in sorted(root.rglob("*")) if p.is_file() and not p.is_symlink()}
    manifest = Path(args.manifest)
    if args.mode == "create":
        if manifest.resolve().is_relative_to(root.resolve()):
            raise ValueError("keep the manifest outside the evidence folder")
        with manifest.open("x", encoding="utf-8") as handle:
            json.dump({"created": stamp(), "files": current}, handle, indent=1)
        return {"recorded": len(current)}
    before = load(manifest)["files"]
    return {"changed": sorted(k for k in before if k in current and before[k] != current[k]),
            "missing": sorted(set(before) - set(current)), "added": sorted(set(current) - set(before))}


def cmd_report(args):
    data = load(args.findings)
    findings = data["findings"]
    for item in findings:
        missing = [k for k in ("title", "severity", "status", "affected", "description",
                               "impact", "evidence", "fix", "verify") if not item.get(k)]
        if missing or item["severity"] not in SEVERITIES or item["status"] not in STATUSES:
            raise ValueError(f"finding {item.get('title')!r}: missing or invalid {missing or 'severity/status'}")
    if not data.get("not_tested"):
        raise ValueError("not_tested must say what was not covered")
    findings.sort(key=lambda f: SEVERITIES.index(f["severity"]))
    count = collections.Counter(f["severity"] for f in findings)
    out = [f"# Security assessment: {data['client']}", "", "**DRAFT: needs human review**", "",
           f"Engagement {data['engagement_id']}, {data['dates']}", "", "## Summary", "", data["summary"], "",
           "| " + " | ".join(SEVERITIES) + " |", "|---|---|---|---|",
           "| " + " | ".join(str(count[s]) for s in SEVERITIES) + " |", "", "## Findings"]
    for number, item in enumerate(findings, 1):
        out += ["", f"### {number}. {item['title']}", "",
                f"{item['severity']} | {item['status']} | {item['affected']}"]
        for key, heading in (("description", "What is wrong"), ("impact", "Impact"),
                             ("evidence", "Evidence"), ("fix", "Fix"), ("verify", "How to verify")):
            out += ["", f"**{heading}**", "", item[key]]
    out += ["", "## Not tested", "", data["not_tested"], ""]
    with open(args.out, "x", encoding="utf-8") as handle:
        handle.write("\n".join(out))
    return {"written": args.out, "findings": len(findings)}


EXTERNAL = ["nmap", "nuclei", "zap.sh", "nikto", "testssl.sh", "semgrep", "gitleaks", "trivy",
            "osv-scanner", "prowler", "lynis", "yara", "tshark", "vol"]


def parser():
    top = argparse.ArgumentParser(description=__doc__)
    commands = top.add_subparsers(dest="command", required=True)

    def add(name, help_text, func):
        command = commands.add_parser(name, help=help_text)
        command.set_defaults(func=func)
        return command

    for name, help_text, func in (("ports", "TCP connect check", cmd_ports),
                                  ("headers", "HTTP security headers", cmd_headers),
                                  ("tls", "certificate and protocol", cmd_tls)):
        command = add(name, help_text, func)
        command.add_argument("host")
        command.add_argument("--scope", required=True)
        command.add_argument("--log", help="default: audit.jsonl beside the scope file")
        if name == "ports":
            command.add_argument("--ports", default="22,25,80,443,445,3306,3389,5432,8080,8443")
            command.add_argument("--delay", type=float, default=0.2)
        else:
            command.add_argument("--port", type=int, default=443 if name == "tls" else None)
        if name == "headers":
            command.add_argument("--http", action="store_true")
    add("secrets", "find secrets, redacted", cmd_secrets).add_argument("path")
    add("iocs", "extract indicators, defanged", cmd_iocs).add_argument("file")
    add("email", "triage a .eml file", cmd_email).add_argument("file")
    logins = add("logins", "summarise an SSH auth log", cmd_logins)
    logins.add_argument("file")
    logins.add_argument("--threshold", type=int, default=10)
    evidence = add("evidence", "hash manifest", cmd_evidence)
    evidence.add_argument("mode", choices=["create", "verify"])
    evidence.add_argument("path")
    evidence.add_argument("manifest")
    report = add("report", "findings JSON to Markdown", cmd_report)
    report.add_argument("findings")
    report.add_argument("out")
    add("audit", "verify the audit log", lambda a: verify_log(a.log)).add_argument("log")
    add("toolbox", "which external tools are installed",
        lambda a: {t: bool(shutil.which(t)) for t in EXTERNAL})
    add("actions", "list action types",
        lambda a: {"standard": sorted(STANDARD), "elevated": sorted(ELEVATED),
                   "human_only": sorted(HUMAN_ONLY), "never": sorted(NEVER)})
    extras.register(add)
    return top


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        print(json.dumps(args.func(args), indent=2))
    except PermissionError as error:
        print(f"DENY: {error}", file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, TypeError, AttributeError, http.client.HTTPException) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
