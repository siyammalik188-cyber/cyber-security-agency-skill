# Findings and reports

Use `assets/finding.md` for each finding.

Severity reflects impact and likelihood **in this client's environment**. Give a CVSS v4.0 vector only if you can justify every metric.

| Severity | Typical meaning | Suggested fix window |
|---|---|---|
| Critical | Actively exploited, or direct compromise of key systems or data | Immediately |
| High | Serious compromise with realistic effort | 7 days |
| Medium | Needs conditions or gives limited impact | 30 days |
| Low | Hardening | 90 days |

Fix windows are defaults; the client's contract or policy overrides them.

Report order: summary in plain language for decision makers; scope, dates and method; findings by severity; what was not tested and why; prioritized actions. A clean result means "nothing found within this coverage", never "secure". A human reviews every report before it reaches the client.
