# Cyber Security Agency skill

A portable [Agent Skill](https://agentskills.io/specification) that helps AI assistants do defensive security work inside explicit, written authorization limits.

- Scope file with four action levels: standard, elevated, human-only and never
- Code, server-setting, log, email and secret checks that run offline
- Port, header and TLS checks that are limited to the scope file
- Evidence hashing, activity log, findings and draft reports
- Python 3.9+ standard library only

## Use it

Copy the [`cyber-security-agency`](cyber-security-agency) folder into your agent's skills folder. Setup for agents without skill support is in [its README](cyber-security-agency/README.md).

## Test

    python -m unittest discover -s cyber-security-agency/scripts

## Important

Use it only on systems you own or have written permission to test. The rules guide an AI but cannot force it: also limit its network access and accounts. The built-in checks are first-pass pattern checks, not a full audit, and a qualified person must review the results. Provided without warranty.

## License

[Apache-2.0](LICENSE)
