# Security design notes

- **Stays in the network.** No telemetry and no call-home. The licence is an Ed25519-signed file checked offline. Online advisory lookups (OSV.dev) are off unless `PAYSEC_OSV_ONLINE=1`.
- **Sealed scan sandbox.** Code scans run in a separate container with `network_mode: none`, read-only mounts, no Linux capabilities, `no-new-privileges`, memory and process limits, as a non-root user. Scanners read files as text and never run the code they scan.
- **Open-source engines** (Semgrep, Trivy, Gitleaks) run inside the same sandbox as separate processes, with metrics, telemetry and version checks turned off and no network. Trivy's vulnerability database is downloaded by the app container (which has network) into the shared data volume, and the sandbox reads a private copy. Semgrep runs only PaySec's own rule files unless the bank adds its own.
- **Scan scope.** Folder scans are limited to `PAYSEC_SCAN_ROOTS`. Uploaded archives are checked for path traversal and size limits, and symlinks are skipped.
- **Authorisation.** Every scan requires the system owner's name, a reference and an explicit confirmation, all stored with the scan and shown on the report.
- **Accounts.** Passwords are hashed with scrypt. Sessions are random 256-bit tokens in HttpOnly, SameSite=Strict cookies (Secure when `PAYSEC_SECURE_COOKIE=1`), and expire after 10 hours. SSO uses the OpenID Connect authorization code flow with a state check. Roles map from IdP groups.
- **Segregation of duties** is enforced server-side on every workflow action, not just in the UI.
- **Secrets in findings** are masked before they're stored, so the database and reports never hold the full secret value.
- **Connector credentials** are environment variables only and never returned by the API.
- **Web hardening.** CSP, X-Frame-Options DENY, nosniff and no-referrer headers on every response. React escapes all rendered text. Report templates are auto-escaped.
- **Audit.** Sign-ins, failed sign-ins, scans, workflow steps, reports and user changes are written to an append-only audit table, and can be forwarded to Splunk or Sentinel.
- **Database.** PostgreSQL on an internal-only Docker network, with nightly backups.

Known limits for this version: no MFA for local accounts (use SSO for MFA); rule-based scanners can miss issues and raise false positives, which is why the human sign-off exists; live URL checks are configuration checks, not exploitation.
