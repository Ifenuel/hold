# Security

Hold handles email evidence, supplier bank details and clinical records. This file explains how Hold protects them, what data leaves a machine, how to deploy Hold safely and how to report a vulnerability.

## Reporting a vulnerability

Please report security issues through GitHub private vulnerability reporting on this repository. Do not open a public issue with exploit details, customer data or secrets.

Include the affected page or command, the steps to reproduce the issue, the impact and any proof you can share safely. I acknowledge a report as soon as I can and aim to give a first response within three business days.

## Data handling and privacy

- **Local install:** cases, suppliers, the vault database, the vault key and evidence packs stay in the Hold data folder on that machine.
- **Hosted or server install:** set `HOLD_DB_URL` to a Postgres connection string so cases, suppliers, original emails and the custody log survive restarts. Without it, a serverless host can lose local files between requests.
- **No malware upload service:** Hold reads email attachments itself and does not upload them to VirusTotal or another outside checker.
- **External links:** for up to three external links in an email, Hold fetches the destination as data, up to 2 MB per link and up to four redirects. It never runs page scripts or files, and it blocks private network addresses and odd ports. Known email tracking links are unwrapped so Hold can check the real target domain.
- **Domain check:** the `/domain` page and its PDF report read public DNS records and one public HTTPS page for the domain entered. Hold keeps no copy of the report. It blocks private addresses and non-standard ports before any HTTPS request and never scans ports.
- **Remote images:** when a check runs online, Hold fetches up to three remote images, each up to 1.5 MB, to read QR codes. Images behind a private address or blocked port are skipped.
- **DNS and registry lookups:** Hold sends the sender and link domain names to public DNS resolvers, RDAP and WHOIS services to read authentication records, domain age and registrar.
- **Sender location:** when the sender IP is public, Hold sends it to ipwho.is for an approximate city, region, country and provider. The result is labelled an estimate.
- **Email delivery:** when email is configured, Hold uses Brevo to send workspace and alert emails. Alert email addresses are saved only for that workspace.
- **Mail credentials:** mailbox watch passwords and Microsoft 365 / Google Workspace connector credentials are encrypted at rest with a key derived from the deployment secret (`HOLD_PLATFORM_SECRET` for the platform or the vault key for the main app). Keep the secret backed up. Losing or changing it makes saved credentials unreadable.
- **Cloud metadata:** do not paste private email contents into public issue trackers or support forms.

## Access controls

- Team accounts use salted password hashes and signed session tokens. Login errors do not reveal whether an email address exists.
- Four workspace roles control access: owner, admin, analyst and viewer. Write actions check the role.
- API calls need an API key. A workspace key starts with `hld_`; the deployment owner holds the master key. Every organisation is isolated from every other organisation on reads and writes.
- Forms carry a one-time token in a cookie and a hidden field. A form post without it is rejected with 403.
- Vault roles restrict clinical fields to doctors and nurses. Reception sees demographics and appointments only.

## Encryption and integrity

- **Patient vault:** charts are encrypted with AES-256-GCM before they reach the database. The key lives in `HOLD_VAULT_KEY` or the local data folder, never in the database or code. Passwords use scrypt.
- **Record versions:** every edit creates a new version with a SHA-256 hash and keeps the old version. A version is checked before it is read.
- **Audit log:** every sign-in, view, save, export, backup, device report and policy change is appended to a log where each entry carries the hash of the entry before it. A broken chain is visible.
- **Evidence packs:** each case keeps the original email, a SHA-256 hash and a hash-chained custody log. PDF evidence packs and recall letters are rebuilt from the saved case.
- **Backups:** the vault makes an encrypted backup and checks the restore hash. Store a copy off the machine, for example on a mounted USB drive or another folder.
- **Licence keys:** self-installed higher limits use an Ed25519 signed licence key. An expired, edited or fake key is ignored and the limit stays at 25 checks a day. The private signing key is never stored in this repository.

## Web and network protections

- Security headers set a Content Security Policy, frame restrictions, `nosniff`, referrer policy and permissions policy.
- Forms use origin checks and one-time tokens.
- Output is escaped to stop stored and reflected cross-site scripting.
- Database access uses parameterised queries.
- Static file serving stays inside the static folder to stop path traversal.
- Link and image fetchers block localhost, private network ranges, link-local addresses and non-standard ports to reduce server-side request forgery risk.
- The Docker Compose service runs as an unprivileged user, drops Linux capabilities, uses a read-only root filesystem with a small temporary filesystem and keeps database data in a named volume. Startup stops if required secrets are missing.
- The SMTP gateway binds to the configured address. Give it a certificate and key and use `--require-tls` so clients must upgrade with STARTTLS. Without TLS, expose only the mail port on a private network or behind a mail server or TLS proxy.
- Run the web app behind HTTPS. Set `HOLD_PLATFORM_COOKIE_SECURE=1` and `HOLD_PLATFORM_TRUST_PROXY=1` when a TLS reverse proxy sets forwarded headers.

## Safe deployment checklist

1. Copy `.env.example` to `.env` and set strong random values for every secret. Never commit `.env` or `.env.*`.
2. Set a persistent database URL for the hosted or server deployment (`HOLD_DB_URL` for the main app, `HOLD_PLATFORM_DB_URL` for the platform).
3. Put the web app behind HTTPS and keep port 8000 closed to the public internet.
4. Keep `HOLD_VAULT_KEY` backed up separately from the database and the server.
5. Restrict the Hold data folder to the service account. Back up the database and data folder, and test a restore.
6. Run the server guard and fix high findings: `python -m hold.cli guard --out guard.pdf`.
7. Schedule a daily encrypted vault backup with `python -m hold.cli vault backup` and check the audit page for a valid chain.
8. If you enable the mail gateway, allow only the mail port on the internal network and place TLS in front of it.
9. For the platform, create the first owner with `python -m hold_platform.cli create-org` and set `HOLD_PLATFORM_MAIL_ONLINE=0` for offline tests.
10. Review the dashboard on your own server and test with a copy of real mail before blocking live mail.

## Security testing

The repository includes automated tests for email checks, DMARC and DKIM verification, lookalike and brand domains, forwarded invites, bank account changes, stolen mailbox signs, tracking-link unwrapping, file and archive checks, hidden Office macros, image and disk image checks, PE ransomware markers, zip bombs, locked files, QR decoding, SMS and call text rules, domain checks, TLS and header checks, endpoint audit, the vault, server guard and the platform API.

- `python3 -m pytest -q tests/test_hold.py` runs the main test suite.
- `PYTHONPATH=platform:. python3 -m pytest -q tests platform/tests/test_platform.py` runs the main and platform suites together.
- `sh tools/security_scan.sh` runs bandit, OSV and pytest.
- OWASP ZAP active scan steps and the full tool list are in [docs/security-tools.md](docs/security-tools.md).
- Attack coverage, real-data results and known limits are in [docs/security-tests.md](docs/security-tests.md).

## Known limits

- Hold is a decision aid, not a legal finding or a guarantee. A stolen mailbox that sends a perfect email with the same bank account and no bad link can still pass. Call the saved number before money moves.
- Hold is not a full antivirus engine. It does not stop live file encryption, decrypt ransomware files, remove a running program or verify UEFI firmware signatures.
- Workspace sign-in asks for a second code from an authenticator app after the password, unless `HOLD_REQUIRE_MFA=0`. Recovery codes are shown once and each code works once. Five wrong passwords on the same email lock that email for ten minutes. The count is stored with the workspace, not only in memory. The patient vault still uses its own lockout.
- The public website accepts email uploads up to 2 MB because of the host request limit. The local CLI scans large files in a stream.
- Old `.doc`, `.xls` and `.ppt` locked files may need their own tools. Unknown document passwords are not guessed.
- Hold cannot guarantee zero false positives or zero misses. It separates sender authentication from content checks, resolves known tracking wrappers to the real target and keeps high-risk checks active for trusted senders, but a careful fraud email can still pass and a harmless email can still need review.
- The domain check reads public DNS and one public HTTPS page. It checks common DKIM selectors unless a selector is entered. It does not scan ports, test forms or prove that a site is safe.
- No independent human penetration test has been completed. Automated tests and scans are not a substitute for one.
- Android SMS checking works only after the user grants permission and does not work on an iPhone. Results depend on the on-device rules; live permission prompts and SMS delivery need a test on the target Android device.
- Docker Compose and Helm files are provided for self-hosting; run their tests and check the dashboard on your own infrastructure before blocking live mail.
