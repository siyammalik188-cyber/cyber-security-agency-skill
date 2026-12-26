# Engagement scope

Copy `assets/scope.example.json` to `scope.json` and fill it from the signed agreement. A human at the agency creates and changes it; the agent only reads it.

| Field | Meaning |
|---|---|
| `client`, `engagement_id` | Who and which job |
| `authorization_ref` | Where the signed permission is kept |
| `approved_by` | Person at the client with authority over the assets |
| `starts`, `ends` | ISO 8601 with time zone |
| `in_scope` | Hostnames, `*.domain` (subdomains only, not the domain itself), IPs, CIDR ranges |
| `out_of_scope` | Same forms; always wins |
| `allowed_actions` | Every permitted action, named one by one |
| `testing_hours` | Optional `days`, `from`, `to`, `utc_offset` |
| `approvals` | For elevated and human-only actions: `action`, `targets`, `approved_by`, `reference`, `starts`, `ends` |

## Action levels

| Level | Actions | Needs |
|---|---|---|
| Standard | `passive-recon` `dns-enum` `port-scan` `service-enum` `vuln-scan` `web-test` `api-test` `mobile-test` `wireless-review` `tls-check` `config-review` `cloud-review` `code-review` `log-review` `forensics` `threat-hunt` | Listed in scope |
| Elevated | `auth-test` `credential-validation` `password-audit` `exploit-validation` `privilege-escalation-check` `containment` | Listed, plus a current approval naming the target |
| Human only | `lateral-movement` `phishing-simulation` `social-engineering` `physical-test` `red-team-exercise` | Listed and approved; a person performs it, the agent plans and records |
| Never | `denial-of-service` `destructive-action` `persistence` `data-exfiltration` `detection-evasion` | Denied even if listed |

Wireless networks, physical sites and people are not hostnames or IPs: give each an asset name such as `office-wifi.client.test` in scope.

Also record: emergency contact, rate limits, testing hours, data handling and deletion date, and whether client data may be sent to an AI model.

Cloud, SaaS and shared hosting: check the provider's testing policy. The client cannot authorize testing of the provider's own infrastructure.

## Limits of check_scope.py

It compares text and address ranges. It does not verify signatures, resolve DNS, follow redirects, or enforce anything on other tools. Real enforcement needs network or tool-level controls.
