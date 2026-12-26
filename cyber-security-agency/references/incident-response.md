# Incident response

Guide: NIST SP 800-61 Rev. 3.

1. **Triage:** what was seen, when (with time zone), which systems, still happening? Name an incident lead and a contact channel that the attacker cannot read.
2. **Preserve before changing:** logs, memory and disk images, emails with full headers. Work on copies, record SHA-256 hashes and who handled what. Do not power off or wipe without the lead's decision.
3. **Contain** only with approval: isolate hosts, revoke sessions and keys, block indicators. Note what each action may destroy or alert.
4. **Investigate:** one timeline in UTC; separate observed facts from hypotheses; find the entry point and the full set of affected accounts and systems.
5. **Eradicate and recover:** remove access, patch the cause, restore from known-good backups, monitor for return.
6. **Notify:** legal and regulatory deadlines may already be running. Tell the client's lead early to involve counsel. Do not decide notification yourself.

Never contact or act against the attacker's systems. Never open suspicious files or links outside an isolated environment. Uploading a client file to a public scanning service publishes it: look up the hash only, if the engagement allows.
