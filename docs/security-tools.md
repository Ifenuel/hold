# Security tools and how to run them

This page lists the security tools used to build and test Hold, with install and run steps so a reviewer can repeat the same checks.

## Runtime and libraries

| Tool | What it does in Hold |
| --- | --- |
| Python 3.11 | Main language for the app, email engine, vault, guard and platform. |
| FastAPI and uvicorn | Web app and platform API server. |
| Jinja2 | HTML pages and reports. |
| httpx | Fetches up to three external email links as data (2 MB each, four redirects), sends Brevo alerts and makes registry requests. Blocks private network addresses and odd ports. |
| dnspython | TXT, MX and A lookups for SPF, DKIM and DMARC. |
| dkimpy and cryptography | DKIM signature checks against the key in DNS. |
| RDAP and WHOIS | Live registry data for domain age and registrar. No API key. |
| ReportLab | PDF evidence packs, recall letters, call sheets and reports. |
| pypdf | Reads the PDF object tree for JavaScript, launch actions and embedded files without false flags from normal font names. Opens a locked PDF in memory with a password from the email or password box. |
| msoffcrypto-tool | Opens a locked modern Office file in memory with a password, then checks the opened package for macros and embedded programs. |
| ipwho.is | Approximate city, region, country and provider for a public sender IP. The result is labelled an estimate. |
| zipfile and XML checks | Reads `.docx`, `.xlsx` and `.pptx` packages for hidden macro projects, embedded programs and external templates. |
| zxing-cpp 3.2.2 and Pillow | Reads QR codes in attached, inline and remote email images and extracts payment details. Remote images are capped at three per check and 1.5 MB each. |
| SQLite and PostgreSQL | Stores suppliers, calls, cases, team workspaces, platform data and the patient vault. |
| hashlib and HMAC | SHA-256 for emails, versions and the custody chain; signed session cookies. |
| cryptography | AES-256-GCM for patient charts and encrypted backups, scrypt for password hashing, Ed25519 for signed licence keys. |
| imaplib | Mailbox watcher: reads unread mail over IMAP and moves risky mail into Hold folders. |
| asyncio and smtplib | SMTP mail gateway: checks mail and blocks risky messages with a 550 reply before delivery. |
| Brevo | Sends workspace and alert emails when configured. |
| YARA-X 1.25.0 | Scans every attachment and uploaded file as bytes against eight built-in rules, including files inside zip and Office packages, in memory. Catches the EICAR test string, hidden PowerShell downloads, Office macros, shadow-copy deletion, credential phishing pages, credential-store access, reverse shells and loaders. |
| pySigma 2.5.0 and Sigma rules | Validates the Sigma rule files in `hold/rules/sigma/` and checks workspace audit events against nine insider-risk rules. High matches create a HOLD alert and medium matches create a CHECK alert. |
| Wazuh, Velociraptor, Suricata, Zeek, OpenSearch ingest | Hold Platform accepts events from these tools through per-source tokens, maps severity, creates alerts and logs an audit event. OpenSearch can be pulled over HTTPS. Endpoint and network collectors still run on the customer's network. |

## Automated tests

`python3 -m pytest -q tests/test_hold.py` runs the main suite. `PYTHONPATH=platform:. python3 -m pytest -q tests platform/tests/test_platform.py` runs the main suite and the platform API suite together.

The tests cover email checks, SPF/DKIM/DMARC, DMARC alignment, lookalike domains, brand mimicry, forwarded invitations, bank account changes, stolen mailbox signs, thread hijack, supplier call sheets, the patient vault, the mail gateway, the server guard, attachment checks, image and disk image checks, PE ransomware markers, zip bombs, firmware volume detection, remote QR images, SMS and call text checks, writing-style cues, endpoint audit, external link checks and locked files.

QR decoding uses zxing-cpp 3.2.2 with Pillow. It runs on attached, inline and up to three remote images fetched safely when the check runs online. Hold does not run scripts or open files from a QR link page; it reads the page as data with the link reader.

PDF checks use pypdf to walk the PDF object tree for JavaScript, launch actions and embedded files. If an email includes the password for a locked PDF, Hold tries that password in memory and scans the opened PDF. It never saves the password in the file record and never guesses a password. Office `.docx`, `.xlsx` and `.pptx` packages are read for hidden macros, embedded programs and external templates.

For up to three external links in an email, Hold fetches the destination as data with httpx, up to 2 MB each and up to four redirects. It never runs a page or file and blocks private network addresses. It does not upload the email or attachments to VirusTotal or another outside malware checker.

## Static and dependency scans

`sh tools/security_scan.sh` runs three checks:

- **bandit** reads Python code for risky calls: shell use, weak hashing, hard-coded secrets and bind-all sockets. The SMTP gateway binds to all interfaces so a clinic mail server can reach it; limit that port with a firewall or a private network.
- **OSV** checks `requirements.txt` against the public vulnerability database. Unpinned requirements are resolved by the hosting build; pin them for a fixed deployment.
- **pytest** runs the attack cases in `tests/test_hold.py`.

Run it from the repository root:

```bash
sh tools/security_scan.sh
```

## OWASP ZAP active scan

OWASP ZAP crawls the local Hold web app and runs a passive and active scan. It needs Java 21. Install and run it from the repository root:

```bash
curl -L -o jre.tar.gz "https://api.adoptium.net/v3/binary/latest/21/ga/linux/x64/jre/hotspot/normal/eclipse"
tar xzf jre.tar.gz
curl -L -o zap.tar.gz https://github.com/zaproxy/zaproxy/releases/download/v2.17.1/ZAP_2.17.1_Linux.tar.gz
tar xzf zap.tar.gz
JAVA_HOME=$PWD/jdk-21.0.13.1+2-jre PATH=$JAVA_HOME/bin:$PATH \
  ./ZAP_2.17.1/zap.sh -dir zap-home -cmd -autorun tools/zap-plan.yaml
```

The plan in `tools/zap-plan.yaml` starts the app, crawls it, runs the active scan for three minutes and writes an HTML report. Latest local result: **0 high, 0 medium, 1 low, 2 informational notes**. Re-run the scan after any change to routes, forms or headers.

## Browser and dashboard checks

The platform dashboard is checked in Chromium with Playwright at 1440 desktop, 768 tablet and 390 phone widths, in light and dark mode. The script checks all six tabs, page overflow, button sizes of 44px or taller, form field widths and status messages after actions. Run the platform tests with:

```bash
PYTHONPATH=platform:. python3 -m pytest -q platform/tests/test_platform.py
```

Start the platform locally with `PYTHONPATH=platform:. python -m hold_platform.cli serve --host 127.0.0.1 --port 8000` after creating an organisation, sign in with a seeded account and test the checklist in [SECURITY.md](../SECURITY.md).

## Build and helper tools

- `Dockerfile` and `docker-compose.yml` run the main app as an unprivileged user with a read-only root filesystem and persistent data volume.
- `platform/Dockerfile`, `platform/docker-compose.yml` and the Helm chart in `platform/helm/` deploy the platform with PostgreSQL.
- Android build tools 34.0.0, `apksigner` and `aapt2` build and verify the Hold Phone Guard APK in `android/`. `cd android && ./test.sh` runs 17 Java tests for SMS and call text rules.
- Gradle 8.7, Android SDK 34 and JDK 17 build the Hold Platform Android agent in `agents/android/`. The standard build has no SMS permissions; the optional `sms` build adds SMS rules for managed deployments.
- Go builds the Linux desktop agent in `agents/desktop/`. ClamAV and YARA are optional local engines enabled by policy on the device.
- GitHub Actions workflows under `.github/workflows/` run tests, build unsigned agent packages and publish SHA-256 checksums.

## Manual release checks

Before a release, check these paths by hand on a copy of real mail:

- a real signed sender asking for a new bank account gets HOLD
- a changed account number against the saved supplier gets HOLD
- a sender mailbox not saved as the supplier contact gets CHECK
- a fake `Re:` with no thread headers gets CHECK
- a reply chain from another domain gets CHECK
- a fake Slack, SharePoint or DocuSign invite gets HOLD
- a forwarded fake invite gets HOLD on the original sender, not the forwarder
- a QR payment request gets CHECK and the decoded payee, account and amount appear in the finding
- the call sheet shows the saved number, not a number from the email
- a link that says `.pdf` but opens an HTML page gets HOLD
- a locked PDF with JavaScript and the password in the email gets HOLD
- a real public PDF link passes clean
- a clean locked PDF with the password in the email opens in memory and passes clean

## Limits

A scanner cannot read the mind of the real person whose mailbox was stolen. If a stolen mailbox sends a perfect email that keeps the same bank account, has no bad link and asks for nothing unusual, it can pass. Hold therefore tells staff to call the saved number before money moves and keeps the call sheet and log for that step.

Hold reads up to three external links and up to 2 MB from each. A locked PDF or modern Office file opens only when the password is in the same email, typed in the password box or not needed. The password is used in memory and never saved. A locked file with an unknown password is noted and not read. Old `.doc`, `.xls` and `.ppt` files may need other tools.

Image checks read the real header, metadata and bytes after the end of the image. Disk image checks read MBR, GPT and ISO 9660 structure and scan every byte of large files in a stream. See [security-tests.md](security-tests.md) for each attack type and its test status.


## YARA-X and Sigma for insider and malware defence

Hold uses two rule-driven tools so a business can protect money, mail and evidence from both outside malware and inside misuse.

### YARA-X file scanner

Install the Python package:

```bash
pip install yara-x==1.25.0
```

YARA-X loads every `.yar` or `.yara` file in `hold/rules/yara/` at startup. The built-in `hold_core.yar` file has eight rules:

- `Hold_EICAR_Test_String`: EICAR antivirus test file.
- `Hold_PowerShell_Encoded_Download`: PowerShell with encoded commands or web download calls.
- `Hold_Office_Macro_AutoOpen`: Office macro with auto-open and shell hooks.
- `Hold_Ransomware_Shadow_Deletion`: commands that delete shadow copies, backups or event logs.
- `Hold_Phishing_Credential_Form`: HTML login form that posts a password to another site.
- `Hold_Credential_Store_Exfil`: access to saved browser or Windows credential stores.
- `Hold_Reverse_Shell`: reverse shell tools and connection strings.
- `Hold_Loader_Hidden_Command`: downloaders that hide or run a second stage.

`hold/yara_scan.py` reads files as bytes only. It scans zip and Office package members in memory, with an 8 MB limit per member, a 25 MB total limit and a 100 entry limit. Results appear as high or medium findings in the same email report and evidence pack as the other attachment checks. Hold never opens, extracts to disk or runs a scanned file.

To check the engine and rules:

```bash
python3 -m pytest -q tests/test_security_tools.py -k yara
```

### Sigma insider-risk rules

Install the Python package:

```bash
pip install pySigma==2.5.0
```

Sigma rules are in `hold/rules/sigma/`. Each file is read and validated with pySigma at startup. Hold's own evaluator supports the rule fields used by this pack: selections, wildcards, contains, startswith, endswith, regular expressions, CIDR, comparisons, boolean operators and `1 of`, `any of` and `all of` with `them` or wildcard names. Its log source is the workspace's `org_events` audit table.

The nine rules cover:

- Admin or role changes that give a member full workspace control.
- A change to the webhook or alert email address, which an insider could use to silence alerts.
- Clearing five or more unread alerts at once.
- Removing a watch that protects a mailbox or domain.
- Removing a supplier.
- Trusting a sender as legitimate.
- An analyst adding a supplier, which can be used to point checks at a fake account.
- Exporting ten or more evidence files in one hour.
- An owner or admin signing in between 22:00 and 06:00 Lagos time.

Every workspace sign-in, sign-out, member change, API key create or revoke, supplier add or remove, supplier call log, watch add or remove, watch run, alert read, settings change, trusted sender, workspace creation and case export (PDF, recall letter, JSON or call sheet) is saved in `org_events` with actor, role, target, metadata, IP and UTC time. A matching rule creates an alert in the workspace alert list (`/team/alerts`) with kind `sigma`. The Security page (`/team/security`) shows the engine state, rule lists and a paginated event history.

To check the engine and rules:

```bash
python3 -m pytest -q tests/test_security_tools.py -k sigma
```

### What is tested and what is not

- **Tested already:** YARA-X compiles all eight rules; the EICAR string, an encoded PowerShell sample and an EICAR file inside a zip match; clean text does not match; `scan_attachment` includes YARA-X findings and notes; pySigma validates all nine Sigma rules with zero errors; rule matches and non-matches are checked; workspace event logging, Sigma HOLD and CHECK alerts, evidence export counting, event pagination, the Security page, member add, supplier save, settings change, sign-out and sign-in are covered by automated tests. Workspace backup create, download, restore and the automatic pre-removal snapshot are tested, along with audit filters, CSV export, the settings test alert, webhook Slack/Teams payload text, the iPhone Home Screen app routes and the platform integration ingest, parser and backup tests. iPhone Gmail inbox connect, first check, alert display, manual run and disconnect are tested with a fake IMAP server. The full suite passes (159 tests).
- **Mock-tested:** alert creation from Sigma rules is tested on a local test app with no webhook or email delivery. Webhook and email delivery themselves use the earlier mocked delivery tests.
- **Untested on the live server:** the deployment build must install `yara-x` and `pySigma` on Vercel. If either package fails to install, Hold shows the engine as inactive on `/team/security` and email checks still run without it. A live check after deploy is required. OpenSearch pull is mock-tested only; no live cluster was used. Native iOS built on a Mac is untested.

### Limits and other tools

- YARA-X rules cover common malware patterns. A new or custom-built file can miss every rule. A clean YARA-X result is one layer of protection, not proof that a file is safe.
- Zip and Office member scanning skips a member larger than 8 MB, stops at 25 MB total and stops after 100 entries. A password-protected archive is not opened by YARA-X; Hold reports protected files separately.
- Sigma rules use Hold's own workspace events. Hold does not read Windows Event Logs, Sysmon, firewall logs or bank core logs directly. Hold Platform now accepts Wazuh, Velociraptor, Suricata, Zeek, OpenSearch and generic webhook events over token-authenticated endpoints, and turns them into platform alerts and audit events. Machine-level log collection still needs the customer to run the collector, for example a Wazuh agent or a Suricata sensor.
- The outside-hours login rule uses Lagos time (UTC+1) and a fixed 22:00 to 06:00 window.
- Other open-source tools I reviewed for a wider business deployment are Wazuh (endpoint and log monitoring, active response), Velociraptor (endpoint hunting and forensics), Suricata or Zeek (network monitoring), ClamAV and YARA (already used locally on the endpoint agent and optional in checks), and OpenSearch or the ELK stack for long-term log search. Wazuh, Velociraptor, Suricata, Zeek and OpenSearch now have built-in ingest in Hold Platform. They still need endpoint or network log access, so the customer runs the collector on their own machines or network. A live bank deployment with those collectors is not tested yet.
