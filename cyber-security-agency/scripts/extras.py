"""More everyday tools for agency.py. All offline: they read files and never contact a target."""
import base64
import collections
import hashlib
import ipaddress
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import unquote_plus

from check_scope import ACTIONS, check, moment

SEVERITIES = ("Critical", "High", "Medium", "Low")
STATUSES = ("confirmed", "probable", "unverified")


def text_of(path):
    path = Path(path)
    if path.stat().st_size > 20_000_000:
        raise ValueError(f"{path} is over 20 MB; split it first")
    return path.read_text(encoding="utf-8", errors="replace")


def cmd_init(args):
    """Create a new engagement folder. The scope is deliberately unusable until a person fills it in."""
    folder = Path(args.folder)
    folder.mkdir(parents=True, exist_ok=False)
    (folder / "evidence").mkdir()
    now = datetime.now(timezone.utc).replace(microsecond=0)
    scope = {"client": args.client, "engagement_id": args.id,
             "authorization_ref": "REPLACE-with-signed-document-reference",
             "approved_by": "REPLACE-name-and-role",
             "starts": now.isoformat(), "ends": (now + timedelta(days=14)).isoformat(),
             "in_scope": [], "out_of_scope": [], "allowed_actions": [], "approvals": []}
    (folder / "scope.json").write_text(json.dumps(scope, indent=2), encoding="utf-8")
    findings = {"client": args.client, "engagement_id": args.id, "dates": "", "summary": "",
                "not_tested": "", "findings": []}
    (folder / "findings.json").write_text(json.dumps(findings, indent=2), encoding="utf-8")
    return {"created": str(folder), "next": "A person fills scope.json from the signed authorization, "
            "then run: agency.py doctor " + str(folder / "scope.json")}


def cmd_doctor(args):
    """Explain in plain language whether a scope file is ready and what it allows."""
    scope = json.loads(text_of(args.scope))
    problems = []
    for key in ("client", "engagement_id", "authorization_ref", "approved_by"):
        value = str(scope.get(key, ""))
        if not value.strip() or value.startswith("REPLACE"):
            problems.append(f"{key} is not filled in")
    for key in ("in_scope", "allowed_actions"):
        if not scope.get(key):
            problems.append(f"{key} is empty")
    problems += [f"unknown action: {a}" for a in scope.get("allowed_actions", []) if a not in ACTIONS]
    now = datetime.now(timezone.utc)
    try:
        if not moment(scope["starts"]) <= now <= moment(scope["ends"]):
            problems.append("today is outside the starts/ends window")
    except (KeyError, TypeError, ValueError):
        problems.append("starts and ends must be ISO 8601 times with a time zone")
    allowed = {}
    if not problems:
        for target in scope["in_scope"]:
            if target.startswith("*."):
                target = "example" + target[1:]
            names = [a for a in scope["allowed_actions"] if check(scope, target, a)[0]]
            allowed[target] = names
    return {"ready": not problems, "problems": problems, "allowed_right_now": allowed}


def cmd_finding(args):
    path = Path(args.findings)
    data = json.loads(text_of(path))
    item = {k: getattr(args, k) for k in ("title", "severity", "status", "affected", "description",
                                          "impact", "evidence", "fix", "verify")}
    empty = [k for k, v in item.items() if not v.strip()]
    if empty:
        raise ValueError(f"empty fields: {empty}")
    data["findings"].append(item)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(data, indent=2), encoding="utf-8")
    temporary.replace(path)
    return {"findings_total": len(data["findings"])}


REDACTIONS = [
    ("PRIVATE-KEY", r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)"),
    ("JWT", r"\beyJ[\w-]+\.[\w-]+\.[\w-]*"),
    ("AWS-KEY", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("TOKEN", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_\w{60,}|xox[abpr]-[A-Za-z0-9-]{10,})"),
    ("AUTHORIZATION", r"(?im)(?<=authorization: )[^\r\n]+"),
    ("COOKIE", r"(?im)(?<=cookie: )[^\r\n]+"),
    ("URL-PASSWORD", r"(?<=://)[^/\s:@]+:[^/\s@]+(?=@)"),
    ("API-KEY", r"\b(?:sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35})"),
    ("SECRET", r"""(?i)((?:password|passwd|secret|token|api[_-]?key|access[_-]?key)[\w-]*["']?[ \t]*[:=][ \t]*)"""
               r"""(?:"(?:[^"\\\n]|\\.)*"|'[^'\n]*'|[^\s&"'\[][^\s&]*)"""),
    ("EMAIL", r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+"),
    ("CARD-OR-ID", r"\b\d(?:[ -]?\d){12,18}\b"),
]


def cmd_redact(args):
    """Mask secrets and personal data before text is shared. Best effort: read the result."""
    text, counts = text_of(args.file), {}
    for label, pattern in REDACTIONS:
        flags = re.DOTALL if label == "PRIVATE-KEY" else 0
        replacement = rf"\1[{label}]" if label == "SECRET" else f"[{label}]"
        text, number = re.subn(pattern, replacement, text, flags=flags)
        if number:
            counts[label] = number
    with open(args.out, "x", encoding="utf-8") as handle:
        handle.write(text)
    return {"written": args.out, "masked": counts, "warning": "Review before sharing; names and "
            "unusual secret formats are not detected."}


def cmd_jwt(args):
    """Inspect a token from a file. The signature is NOT verified and the token is not printed."""
    token = text_of(args.file).strip().removeprefix("Bearer ").strip()
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("not a three-part JWT")
    header, claims = (json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4))) for p in parts[:2])
    notes = []
    if str(header.get("alg", "")).lower() == "none" or not parts[2]:
        notes.append("unsigned token: check the server rejects it")
    if "exp" not in claims:
        notes.append("no expiry claim")
    elif claims["exp"] < datetime.now(timezone.utc).timestamp():
        notes.append("expired")
    return {"header": header, "claim_names": sorted(claims), "notes": notes, "signature_verified": False}


def cmd_subnet(args):
    network = ipaddress.ip_network(args.cidr, strict=False)
    return {"network": str(network), "addresses": network.num_addresses, "first": str(network[0]),
            "last": str(network[-1]), "private": network.is_private}


def cmd_hash(args):
    sums = {name: hashlib.new(name) for name in ("md5", "sha1", "sha256")}
    with open(args.file, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            for item in sums.values():
                item.update(block)
    return {name: item.hexdigest() for name, item in sums.items()}


ATTACKS = {
    "sql-injection": r"(?i)union\s+(?:all\s+)?select|\bor\s+1\s*=\s*1|information_schema|sleep\(\d",
    "path-traversal": r"(?i)\.\./|\.\.\\|/etc/passwd",
    "script-injection": r"(?i)<script|javascript:|onerror\s*=",
    "command-injection": r"(?i)[;|`]\s*(?:cat|wget|curl|bash|sh|nc)\b|\$\(",
    "sensitive-path": r"(?i)/\.env\b|/\.git/|wp-config|/phpmyadmin",
}
ACCESS = re.compile(r'^(\S+) .*?"[A-Z]+ (\S+)[^"]*" (\d{3})')


def cmd_weblog(args):
    hits, sources, served, lines, parsed = collections.Counter(), collections.Counter(), [], 0, 0
    for number, line in enumerate(text_of(args.file).splitlines(), 1):
        lines += 1
        match = ACCESS.match(line)
        if not match:
            continue
        parsed += 1
        source, url, status = match.groups()
        decoded = unquote_plus(unquote_plus(url))
        kinds = [k for k, p in ATTACKS.items() if re.search(p, decoded)]
        if kinds:
            hits.update(kinds)
            sources[source] += 1
            if status.startswith("2"):
                served.append({"line": number, "source": source, "types": kinds, "status": int(status)})
    return {"lines": lines, "lines_understood": parsed, "suspicious_by_type": dict(hits),
            "top_sources": dict(sources.most_common(10)), "check_first_answered_2xx": served[:50],
            "answered_2xx_total": len(served),
            "note": "Pattern hits are leads, not proof of compromise."}


CONFIG_RULES = {
    "sshd": [(r"^permitrootlogin\s+yes", "High", "root can log in directly"),
             (r"^passwordauthentication\s+yes", "Medium", "password logins are enabled"),
             (r"^permitemptypasswords\s+yes", "Critical", "empty passwords are accepted"),
             (r"^x11forwarding\s+yes", "Low", "X11 forwarding is enabled")],
    "dockerfile": [(r"^from\s+\S+:latest\b|^from\s+(?!scratch)[^\s:@]+(?:\s|$)", "Low", "base image is not pinned"),
                   (r"^user\s+(?:root|0)\b", "Medium", "container runs as root"),
                   (r"^add\s+https?://", "Medium", "remote file added without a checksum step"),
                   (r"(?:curl|wget)[^|]*\|\s*(?:ba)?sh\b", "High", "downloads and runs a script"),
                   (r"^(?:env|arg)\s+\S*(?:password|secret|token|key)\S*[= ]\S+", "High", "secret baked into image")],
    "nginx": [(r"^ssl_protocols\s.*tlsv1(?:\.1)?[\s;]", "High", "TLS 1.0 or 1.1 is enabled"),
              (r"^autoindex\s+on", "Medium", "directory listing is on"),
              (r"^server_tokens\s+on", "Low", "version is disclosed")],
}


def cmd_config(args):
    findings = []
    lines = text_of(args.file).splitlines()
    for number, line in enumerate(lines, 1):
        for pattern, severity, message in CONFIG_RULES[args.kind]:
            if re.search(pattern, line.strip(), re.IGNORECASE):
                findings.append({"line": number, "severity": severity, "issue": message})
    if args.kind == "dockerfile" and not any(l.strip().lower().startswith("user ") for l in lines):
        findings.append({"line": 0, "severity": "Medium", "issue": "no USER line; may run as root"})
    return {"findings": findings, "note": "Checks a few common settings only. Includes, defaults and "
            "conditional blocks are not evaluated."}


CODE_RULES = [
    (r"\beval\s*\(|\bexec\s*\(", "dynamic code execution", (".py", ".js", ".ts", ".php")),
    (r"pickle\.loads?\(|yaml\.load\((?!.*SafeLoader)", "unsafe deserialization", (".py",)),
    (r"shell\s*=\s*True|os\.system\(", "shell command", (".py",)),
    (r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true",
     "TLS verification off", (".py", ".js", ".ts", ".go")),
    (r"\.innerHTML\s*=|dangerouslySetInnerHTML|document\.write\(", "possible XSS sink", (".js", ".ts", ".jsx", ".tsx")),
    (r"""(?i)(?:execute|query)\s*\(\s*(?:f["']|["'].*["']\s*[+%])""", "query built from strings", (".py", ".js", ".ts", ".php")),
    (r"\b(?:md5|sha1)\s*\(|createHash\(['\"](?:md5|sha1)", "weak hash", (".py", ".js", ".ts", ".php")),
]
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "vendor"}


def cmd_code(args):
    root = Path(args.path)
    if not root.exists():
        raise ValueError(f"no such path: {root}")
    paths = [root] if root.is_file() else sorted(root.rglob("*"))
    findings, scanned = [], 0
    for path in paths:
        relative = path.relative_to(root).parts if path != root else ()
        suffix = path.suffix.lower()
        if (path.is_symlink() or not path.is_file() or SKIP_DIRS & set(relative[:-1])
                or not any(suffix in r[2] for r in CODE_RULES) or path.stat().st_size > 1_000_000):
            continue
        scanned += 1
        for number, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
            findings += [{"file": str(path), "line": number, "issue": message}
                         for pattern, message, kinds in CODE_RULES if suffix in kinds and re.search(pattern, line)]
    return {"files_scanned": scanned, "findings": findings,
            "note": "Leads only (status unverified). Trace each one; use Semgrep for real analysis."}


def cmd_deps(args):
    """Inventory direct dependencies and flag unpinned ones. Does not look up vulnerabilities."""
    path = Path(args.file)
    found = []
    if path.name.endswith(".json"):
        data = json.loads(text_of(path))
        for group in ("dependencies", "devDependencies"):
            for name, version in data.get(group, {}).items():
                found.append({"name": name, "version": version,
                              "pinned": bool(re.fullmatch(r"\d+\.\d+\.\d+(?:-[\w.]+)?", version))})
    else:
        for line in text_of(path).splitlines():
            line = line.split("#")[0].strip()
            if line and not line.startswith("-"):
                match = re.match(r"([\w.\[\],-]+)\s*(.*)", line)
                if match:
                    name, version = match.groups()
                    found.append({"name": name, "version": version,
                                  "pinned": version.startswith("==") and "*" not in version})
    return {"count": len(found), "unpinned": [d["name"] for d in found if not d["pinned"]],
            "dependencies": found, "vulnerabilities_checked": False}


def cmd_timeline(args):
    """Order lines that begin with an ISO 8601 time, converted to UTC."""
    events, skipped = [], 0
    for name in args.files:
        for number, line in enumerate(text_of(name).splitlines(), 1):
            if not line.strip():
                continue
            stamp, _, rest = line.strip().partition(" ")
            try:
                when = moment(stamp)
                if when.tzinfo is None:
                    raise ValueError("no time zone")
            except ValueError:
                skipped += 1
                continue
            events.append((when.astimezone(timezone.utc), f"{Path(name).name}:{number}", rest))
    return {"events": [{"utc": t.isoformat(), "source": s, "event": e} for t, s, e in sorted(events)],
            "lines_skipped_without_zoned_time": skipped}


def register(add):
    command = add("init", "start a new engagement folder", cmd_init)
    command.add_argument("folder")
    command.add_argument("--client", required=True)
    command.add_argument("--id", required=True)
    add("doctor", "is the scope file ready, and what does it allow?", cmd_doctor).add_argument("scope")
    command = add("finding", "add one finding to findings.json", cmd_finding)
    command.add_argument("findings")
    command.add_argument("--severity", required=True, choices=SEVERITIES)
    command.add_argument("--status", required=True, choices=STATUSES)
    for name in ("title", "affected", "description", "impact", "evidence", "fix", "verify"):
        command.add_argument(f"--{name}", required=True)
    command = add("redact", "mask secrets and personal data", cmd_redact)
    command.add_argument("file")
    command.add_argument("out")
    add("jwt", "inspect a token stored in a file", cmd_jwt).add_argument("file")
    add("subnet", "explain an IP range", cmd_subnet).add_argument("cidr")
    add("hash", "file fingerprints", cmd_hash).add_argument("file")
    add("weblog", "find attack patterns in a web access log", cmd_weblog).add_argument("file")
    command = add("config", "check sshd, Dockerfile or nginx settings", cmd_config)
    command.add_argument("kind", choices=sorted(CONFIG_RULES))
    command.add_argument("file")
    add("code", "find risky code patterns", cmd_code).add_argument("path")
    add("deps", "list dependencies and unpinned versions", cmd_deps).add_argument("file")
    add("timeline", "merge timestamped notes into UTC order", cmd_timeline).add_argument("files", nargs="+")
