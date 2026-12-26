# Secure code review

1. Map entry points, trust boundaries, sensitive data and authentication.
2. Check, in order: access control (object and function level), injection, authentication and sessions, secrets, cryptography, deserialization, SSRF and path traversal, file upload, error handling, logging, dependencies, build and CI/CD.
3. Trace each suspect from untrusted input to the dangerous operation. A pattern match alone is `unverified`.
4. Use the project's own tools and whatever is installed (for example Semgrep, gitleaks, osv-scanner, the language's audit command). Ask before installing tools or uploading code. Record versions.
5. Do not run untrusted repository code outside an isolated environment. Install and build scripts count as running it.
6. Exposed secret: report it, and tell the client to revoke and rotate. Removing it from the latest commit is not enough.

Frameworks: OWASP Top 10:2025 to group findings, OWASP ASVS 5.0 for testable requirements.
