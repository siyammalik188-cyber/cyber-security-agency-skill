# Network, web, API, cloud and host assessment

Scope check first, for every target and action.

1. **Passive:** inventory from client records, DNS and certificate data.
2. **Discovery:** rate-limited port and service detection. Keep within testing hours.
3. **Analysis:** versions against vendor advisories. A version banner is not proof (backports); mark `probable` at most.
4. **Web and API:** use test accounts the client provides. Check authorization between two accounts you control, input handling, session settings, headers, TLS.
5. **Cloud and host:** read-only credentials. Public exposure, identity permissions, multi-factor, encryption, logging, patching, backups and restore testing.
6. **Stop** at proof. Do not pivot, dump data or leave tooling behind. Remove test accounts and artifacts, and list any you could not remove.

Validate scanner results by hand before reporting them as `confirmed`.
