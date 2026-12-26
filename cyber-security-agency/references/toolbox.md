# Tools

## Built in (Python 3.9+, no installs)

Run as `python scripts/agency.py <command>`; add `-h` for options.

| Daily task | Command |
|---|---|
| Check permission | `python scripts/check_scope.py scope.json TARGET ACTION` |
| Open ports (scope-gated) | `ports HOST --scope scope.json` |
| Web security headers (scope-gated) | `headers HOST --scope scope.json` |
| Certificate and TLS (scope-gated) | `tls HOST --scope scope.json` |
| Secrets in files | `secrets PATH` |
| Indicators from a report or log | `iocs FILE` |
| Suspicious email | `email FILE.eml` |
| SSH login attacks | `logins AUTH_LOG` |
| Evidence integrity | `evidence create FOLDER MANIFEST` / `evidence verify FOLDER MANIFEST` |
| Client report draft | `report findings.json report.md` |
| Audit trail | `audit audit.jsonl` |
| Installed external tools | `toolbox` |
| New engagement folder | `init FOLDER --client NAME --id ID` |
| Is the scope ready? | `doctor scope.json` |
| Add a finding | `finding findings.json ...` (see `finding -h`) |
| Mask secrets before sharing | `redact IN OUT` |
| Risky code patterns | `code PATH` |
| Dependency inventory | `deps requirements.txt` or `deps package.json` |
| Server and container settings | `config sshd`, `config nginx` or `config dockerfile`, then the file |
| Web attack patterns | `weblog ACCESS_LOG` |
| Incident timeline | `timeline FILE...` (lines start with an ISO time and zone) |
| Inspect a JWT | `jwt FILE` |
| IP range details | `subnet CIDR` |
| File fingerprints | `hash FILE` |
| Action types | `actions` |

These are first-pass checks with narrow coverage, not replacements for dedicated scanners.

## External (install only with approval; check each licence)

| Need | Tools |
|---|---|
| Network | nmap |
| Web | OWASP ZAP, nuclei, nikto, testssl.sh |
| Code and dependencies | Semgrep, gitleaks, Trivy, OSV-Scanner |
| Cloud and host | Prowler, Lynis |
| Incident and forensics | YARA, tshark, Volatility 3 |

External tools do not read `scope.json`. Run the scope check before each use, restrict their targets and rate, and disable intrusive templates or modules.
