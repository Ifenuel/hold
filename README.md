# Hold

I built Hold because small clinics, firms and suppliers lose money to fake emails that look real. The sender name looks right, the bank account is one line off, and the person is in a hurry. Most small teams have no one to read mail headers or check a link before money moves.

Hold checks one email and gives a plain answer: **HOLD**, **CHECK** or **OK**. It explains each reason and offers the next safe step. It also keeps proof in a PDF pack that a bank, a lawyer or the police can read. Beyond email, Hold protects patient records, checks an office server and can block risky mail before it reaches the inbox.

Try the hosted app at [hold-woad.vercel.app](https://hold-woad.vercel.app). You can also run Hold on an office computer or server with Python and optional Docker. The hosted app keeps a team workspace in Postgres. A self-hosted install keeps its cases, suppliers and patient records on that machine.

## What a verdict means

| Verdict | Meaning | What to do |
| --- | --- | --- |
| **HOLD** | Hold found a strong fraud signal, such as a forged sender, a changed bank account, a dangerous file or a fake login link. | Stop. Do not pay, click, reply or open the file. Call the sender on the number already saved. |
| **CHECK** | Hold found one or more warnings that need a person to confirm. | Do not act until you confirm through a channel you already trust. |
| **OK** | Hold found no red flag in the checks that ran. | Continue with normal care. A clean check is not a promise that a stolen mailbox is safe. |

Each finding states what Hold saw and what to do next. Hold does not ask staff to read SPF, DKIM or DMARC records to understand the answer.

## What Hold checks

### Sender and identity

Hold reads the full message headers and checks the real sender, not only the display name.

- Checks SPF, DKIM and DMARC against live DNS and checks the sender domain's age and registrar through RDAP.
- Checks Reply-To, Return-Path, Message-ID and display names for mismatches.
- Flags a display name that claims a bank or a major service, such as Microsoft, Google, Slack, PayPal, DHL, DocuSign or LinkedIn, while the email comes from another domain.
- Flags sender domains that copy a bank or brand name with extra words, such as `paypal-verify.top` or `microsoft-login.shop`.
- Reads forwarded messages: Hold parses the quoted original sender and checks the links and content against that sender, not against the friend who pressed Forward.
- Checks invitations and shared documents: Hold compares the service named in the message with the document host. A Slack invite that opens an Evernote document, an inviter on a cheap domain with a long numeric name, or an automatically generated Slack workspace name is flagged.
- Checks link text against the real destination. If the text says "Open in PayPal" and the link opens another site, Hold flags it.
- Lists writing-style cues as a hint only. Style cues never change the verdict by themselves.

### Money and supplier fraud

- Finds bank account numbers, amounts, change-of-account wording and pressure words.
- Compares the account in the email with the account saved for that supplier. A different account is a **HOLD**.
- Catches stolen mailboxes: SPF, DKIM and DMARC can all pass when a criminal uses a real mailbox. Hold still flags a signed sender that asks for a new bank account, a new mailbox on the same domain, a fake `Re:` without thread headers, a reply chain from another domain and a QR code payment request.
- Reads QR codes in attached, inline and remote email images with zxing-cpp and Pillow. It extracts the payee, account, bank and amount, compares the account with the saved supplier and records the decoded text in the finding and evidence pack. A QR link that opens another domain is flagged.
- Saves the supplier phone number and prints a one-page call sheet with the questions to ask. The staff member logs the call outcome with the case.
- **Trusted staff and supplier senders:** in the workspace Suppliers page, owners and writers can add a staff email, a supplier contact or the company domain. Hold waives routine low and medium checks for that sender in that workspace only. High-risk findings still run, including changed bank accounts, dangerous files, password lures and broken SPF, DKIM or DMARC, because a real mailbox can be stolen. Every add and remove is in the audit log.

### Links, files and attachments

- For up to three external links in an email, Hold fetches a small part of the destination as data: up to 2 MB from each link, following up to four redirects. It never runs JavaScript, never opens a file and blocks private network addresses and odd ports. It catches a link that promises a document but opens a web page, a file behind a link with malware signs and an unknown page that asks for a password. Known document viewers such as Google Drive, SharePoint, DocuSign, Dropbox and Box are skipped as normal destinations.
- Known tracking links from email platforms are opened to find the real target. Hold compares the target domain with the sender. A target on the sender's domain or a known safe site can pass. A target on an unknown domain is still flagged.
- Checks the real file type of each attachment, not only the file name. It flags double endings like `invoice.pdf.exe`, archives with a hidden program, scripts, a PDF with JavaScript, launch actions or embedded files, and a fake PDF that is not a PDF.
- Checks `.docx`, `.xlsx` and `.pptx` files for hidden macros, embedded programs, web pages and outside templates or macro links.
- Opens locked PDFs and modern Office files safely when the sender wrote the password in the same email, the user types it in the password box or the file needs no password. The password is used in memory only and is never saved in the record. An unknown password is noted and not guessed.
- Checks images for fake headers, decompression bombs, script words in metadata and an executable, archive, PDF or script appended after the image end. This covers attached images, inline email images and images inside Office files.
- Parses Windows PE files as data and flags ransomware behaviour markers such as shadow copy deletion, backup deletion, recovery disabling, event log clearing, hidden PowerShell, ransom note words, packed sections and hidden programs after the code. It also flags `.efi` files and zip bombs without unpacking them.
- Reads disk image files without mounting them: MBR and GPT partition signatures, ISO 9660 file lists and UEFI firmware volume signatures. `hold scan PATH` streams large files, hashes every byte and checks for high-signal malware and script markers.

### YARA-X, Sigma and insider risk controls

- **YARA-X file scanning:** every attachment and uploaded file is read as bytes and scanned with YARA-X, VirusTotal's faster YARA engine. The rule pack covers the EICAR test file, hidden PowerShell downloads, Office auto-open macros, shadow-copy deletion, credential phishing forms, credential-store access, reverse shells and loaders. Zip and Office packages are scanned member by member in memory with size limits. Hold never opens or runs the file.
- **Sigma insider detection:** workspace actions are written to an audit trail and checked against nine Sigma rules validated with pySigma. High matches create a HOLD alert and medium matches create a CHECK alert. The rules cover admin role grants, alert delivery changes, mass alert clearing, watch removal, supplier removal by an analyst, trusted-sender changes, bulk evidence exports and owner or admin sign-in outside working hours.
- **Security page:** `/team/security` in the workspace shows the loaded YARA-X and Sigma engines, the active rules and a paginated list of security events. The trail records sign-in, sign-out, member changes, API key create and revoke, supplier add, remove and call log, watch add, remove and run, alert reads, settings changes, trusted senders, workspace creation and case exports.
- **Signature and rule update:** rules live in `hold/rules/yara/` and `hold/rules/sigma/` as readable files. You can add a YARA-X or Sigma rule without changing Python code.

### Learning from your feedback

- Every email report has two feedback buttons: **This was phishing — teach Hold** and **This is legitimate — remember this sender**. The legitimate button also trusts that sender in the workspace, so future routine mail from them is not flagged.
- A label can be corrected on the same case. Each workspace has its own model and its own labels. Another workspace cannot see them.
- Hold trains a small sparse logistic regression model from your labels. It learns from rule findings, link and payment signals, attachment types and short hashes of wording and word pairs. It never sends your email or labels to a third party and does not store raw body text in the model.
- Hold needs at least **8 labels** in that workspace, with at least 2 phishing and 2 legitimate labels, before the model starts. Each new label retrains it.
- The model can add up to **10 points** or lower the score by up to **8 points**. It never removes a rule finding and never lowers a score when a high-risk finding exists.
- A positive nudge needs an existing rule score of at least 10, or a model probability of 98% or higher. This stops the model from inventing a warning from zero evidence.
- The report page shows the model probability, score change, label counts and the patterns that moved the score.

### Phone messages and Android guard

- The `/message` page and `python -m hold.cli message` check pasted SMS or call transcripts for requests for a code or PIN, remote control apps, urgent transfers, gift cards, crypto promises, bank impersonation, prize bait and short links.
- The Hold Phone Guard Android app reads incoming SMS with permission, checks each SMS on the phone and sends a HOLD or CHECK notification. It scans the inbox (last 30, last 100, last 7 days or all messages), checks a pasted or spoken transcript, can watch for calls and alert when one starts so the user can listen on speaker, and checks an uploaded text transcript or audio recording. It does not record the call line, send SMS or upload messages. Email Guard in the app connects a mailbox by IMAP over TLS and checks recent emails on the phone. Web Guard in the app checks a pasted web link on the phone and can show a warning over Chrome, Firefox, Edge, Brave, Opera and Samsung Internet when the browser address looks risky. Reports can build a PDF summary on the phone and save it with Android's file picker. The APK is at `/devices` and `/static/HoldPhoneGuard-1.6.apk`; source is in `android/`.

### Mail gateway, mailbox watch and domain radar

- **Mail gateway:** an SMTP gateway checks each message before the real mail server sees it. A HOLD message gets a 550 rejection; clean mail is forwarded. With `--block-check`, CHECK mail is blocked too. It supports STARTTLS with `--tls-cert`, `--tls-key` and `--require-tls`.
- **Mailbox watcher:** over IMAP, Hold checks all mail in batches of 20, including old and read mail. It records HOLD or CHECK alerts and does not move or delete mail. This happens after delivery; it does not block at the gateway.
- **Check any mail:** open a mailbox watch and press Check any mail to see every message in the inbox. Search by sender or subject, open any page, 20 messages per page, and press Check with Hold on any mail. The result popup explains why Hold gave OK, CHECK or HOLD and links to the full report and PDF evidence.
- **Watches:** a mailbox watch checks all mail on a schedule with the same engine and records an alert for HOLD or CHECK. A Microsoft 365 watch signs in with an Entra app registration and a Google Workspace watch signs in with a service account and domain-wide delegation. Both check new unread mail or all mail on the same schedule and never move or delete mail. They are tested with local mock servers and still need a live tenant test. A domain watch checks live registry data for new lookalike domains and records the registration date and registrar.
- **Alerts:** each alert is kept in the workspace, sent to the workspace webhook when set and emailed to the saved alert address through Brevo when email is configured. Hold also sends a welcome email when a workspace is created. The alerts page has All, Unread, Archived and Deleted tabs, 10 alerts per page and compact actions. Tap an unread card to mark it read, use Archive or Delete to clear the main list, and Restore from the archived or deleted tab. Archive and delete are soft actions: the record stays in the database and the audit log.
- **Lookalike radar:** `python -m hold.cli radar yourdomain.com` builds common imitations of a domain, including added or removed letters, hyphens, `verify-` prefixes and other endings like `.ng`, `.com.ng`, `.co` and `.xyz`, then checks which ones are registered.
- **Domain security check:** the `/domain` page checks any domain for SPF, DMARC, common DKIM selectors, MX records, TLS certificate expiry and browser security headers (HSTS, CSP, clickjacking protection, MIME sniffing and Referrer-Policy). It gives a HOLD, CHECK or OK verdict with a risk score, a plain report and a PDF download. It reads public DNS and one public HTTPS page only, blocks private addresses and never scans ports.

### Evidence and response

Hold stores the original email, a SHA-256 hash, a hash-chained custody log, a JSON report, a PDF evidence pack and a one-page bank recall letter with the case details filled in. The JSON report includes link read results.

The recall letter carries the case ID, original email hash, bank account and amount from the fake email, sender, subject and findings. The account name, bank name, date and signature stay blank for the account holder to fill and sign. It asks the bank to freeze the beneficiary account and start a recall.

### Patient records vault

The vault is a working record system for a small clinic, not only a storage box.

- Roles for admin, doctor, nurse and reception. Reception sees demographics and appointments only; doctors and nurses see clinical fields.
- Encrypted charts with AES-256-GCM before data reaches the database. Passwords are hashed with scrypt.
- Every edit creates a new version and keeps the old one. Each version carries a SHA-256 hash and is checked before it is read.
- Visits, lab results and appointments are recorded in order. The record page, JSON export and PDF extract show the clinical history.
- Every sign-in, view, save, export and backup is appended to an audit log where each entry carries the hash of the one before it.
- One command makes an encrypted backup and checks the restore. Exports are available as PDF and JSON and can write a second copy to a mounted drive or another folder.
- Runs on SQLite by default; set `HOLD_VAULT_DB_URL` to a Postgres connection string for a larger clinic. The vault then uses the `hold_vault` schema.

### Server guard and local tools

- **Server guard:** checks root login over SSH, password login over SSH, dangerous services open to the network, firewall state, accounts with empty passwords, world-writable system files, risky cron jobs, Hold data and `.env` file permissions, backup age, disk space, pending restart and automatic security updates. Each finding has a severity and the exact command or change to fix it. It is read-only.
- **Endpoint audit:** `python -m hold.cli endpoint` lists browser cookie and login files, flags files other users can read, checks startup entries for active scripts and checks running processes for remote control tools, crypto miners and browser debug ports. It does not decrypt cookies or passwords, change files or stop a process.
- **Offline first-response kit:** for a clinic hit by ransomware or a patient-record leak, `python -m hold.cli kit scan /path/to/drive --out /tmp/kit-report` walks a folder or mounted copy, hashes every file with SHA-256, looks for ransomware notes, ransom file endings, plain-text patient files and recent changes, and reports a recovery confidence. `python -m hold.cli kit image /dev/sdb --out /tmp/kit-image` makes a read-only raw bit-level (DD) image of an unmounted drive or image file with SHA-256 and a custody log. `python -m hold.cli kit net 192.168.1.0/24 --out /tmp/kit-net` checks open common ports on a private network. Each tool writes a PDF, JSON and a hash-chained `custody.jsonl`. Hold does not decrypt ransomware files or promise every file is recoverable.
- **Approximate sender location:** when the sender IP is public, Hold shows the IP, approximate city, region, country, provider and network number. The result is labelled an estimate. A VPN, proxy, mobile network or mail provider can hide the real location.

### Hosted workspace and API

Open `/team` to create a workspace or sign in. A team gets one workspace with:

- Members and roles: owner, admin, analyst and viewer.
- Shared suppliers, a shared case list, API keys, webhook alerts, mailbox watches and domain watches.
- **Settings, audit log and backup:** `/team/settings` explains the optional webhook add-on (where to get a Slack, Teams or Discord webhook URL, or your own receiver) and has a Send test alert button. Owners and admins get an Audit & backup page at `/team/audit` with filters, CSV export, encrypted workspace snapshots and restore. Hold saves a safety snapshot before a supplier removal, member removal, watch removal or settings change. The audit trail is hash-chained and also feeds the Sigma insider rules.
- **Cases:** `/team/cases` is the security desk queue for mail, phone, server and sign-in findings. Each case has a reference like `SC-20261221-8F3A`, a severity, a status (new, triaged, contained, closed), an owner, a due time and one timeline. A new finding joins an open case when it shares a host, user, IP, sender, domain or phone number. The page has filters, search, a CSV export, an Edge sensor list and a form to open a case by hand. A case page shows the timeline, linked items, a note box, case settings and a response action form.
- A workspace ID badge on the settings page for support.
- A team API at `POST /api/v1/check` with an `X-API-Key` header. A workspace key starts with `hld_`; the deployment owner's master key also works for the public API. Optional fields `expected_account`, `expected_bank` and `expected_domain` compare payment details with what the caller expects. The response includes the verdict, score, findings, case ID, report JSON URL, evidence PDF URL and checks left.

The public API also supports:

- `POST /api/v1/edge/heartbeat`, `POST /api/v1/edge/findings`, `GET /api/v1/edge/actions` and `POST /api/v1/edge/actions/{id}/result` with a workspace `X-API-Key`. The Edge Bridge sends server findings, registers its host and pulls queued response actions. Findings carry an `external_id`; Hold drops a repeat of the same id.

- `GET /api/cron/watch` with the cron secret: run active mailbox and domain watches.
- `GET /healthz`: health check.
- `GET /` and `POST /check`: check page and form check.
- `GET /case/{id}`, `/case/{id}/evidence.pdf`, `/case/{id}/recall-letter.pdf`, `/case/{id}/report.json`: case report and files.
- `GET /hospitals`, `/message`, `/domain`, `/domain/report.pdf`.
- `GET /suppliers`, `POST /suppliers/add`, `POST /suppliers/{id}/delete`, `GET /suppliers/{id}/call-sheet.pdf`, `POST /suppliers/{id}/call-log`.

Every form carries a one-time token in a cookie and a hidden field. A post without it gets a 403.

### Hold Edge for server cover

Hold Edge runs on a Linux host your company owns. It sends server findings to the case queue and runs queued response actions on that host. It talks to Hold Cloud over outbound HTTPS only.

What the host needs: at least 4 CPU cores, 8 GB RAM and 50 GB free disk for up to 25 agents and 90 days of alerts (8 vCPU, 8 to 16 GB RAM and 100 GB for 26 to 50 agents; 8 vCPU, 16 GB and 200 GB for 51 to 100). The Wazuh agent uses about 35 MB of RAM on each server.

Steps on the Edge host:

1. Create an API key in the workspace at `/team/keys`.
2. Copy the `edge/` folder to the host and run `sudo bash setup-edge.sh`. It checks the host size, installs the Wazuh central components with Wazuh's official installation assistant, asks for the workspace key and the Wazuh indexer admin password, then starts the Hold Bridge with Docker Compose. The bridge settings live in `edge/.env`; `edge/.env.example` lists every value.
3. On each Linux server run `sudo bash install-agent.sh <edge-manager-ip> <agent-name>`. The agent installs, registers with the Edge host and starts.
4. Open `/team/cases`. The server appears under Edge sensors, and alerts open or join cases.

Response actions run on the Edge host only. The bridge allows `block_ip`, `kill_process` and `disable_user`, builds each command as a fixed argument list and never uses a shell. It starts in dry-run mode (`HOLD_EDGE_DRY_RUN=1`): it reports the command without running it. Set it to `0` after you test the host.

The bridge pulls alerts from the Wazuh indexer, maps the rule level to Hold severity (12 and above critical, 8 to 11 high, 5 to 7 medium, lower low), reads the host name, user and IP, and sends one finding per alert. It keeps the last timestamp and sent ids in `data/state.json`, so a restart does not resend the same alerts.

### Self-hosted platform and endpoint agents

Hold Platform is a self-hosted backend and fleet console for businesses that want to run their own device and mail protection.

- **Platform backend and dashboard:** multi-tenant organisations, roles, one-time device enrolment, policy versioning, report upload, risk scoring, alerts, audit log and Microsoft 365 / Google Workspace mail connectors that reuse the Hold email engine. It ships with Docker Compose, a Helm chart and a `render.yaml` blueprint for online deployment. The dashboard has eight tabs (Overview, Devices, Alerts, Policy, Setup, Integrations, Team, Audit) in the Hold navy and blue design, with layouts for desktop and phone widths. Every list has pagination, and devices, alerts, mailboxes, integrations and team members can be removed from the dashboard with a confirmation popup.
- **Integrations built in:** Wazuh, Velociraptor, Suricata EVE, Zeek notice, OpenSearch search results and a generic webhook. Each source gets its own token and posts events to `/api/v1/integrations/{id}/ingest`; Hold maps severity, creates alerts and writes the audit log. OpenSearch can also be pulled on demand over HTTPS. Owners can export an organisation backup from `/api/v1/backup`. The collectors still run on the customer's own network or endpoints; Hold Platform receives and analyses their events.
- **Online deployment:** the main Hold app runs online at `https://hold-woad.vercel.app`. The separate Hold Platform backend is ready to run online on Render with the root `render.yaml` or on any Docker host with PostgreSQL. It is not tied to localhost; a public instance needs a server or database account and an owner password to launch.
- **Android agent (Kotlin):** installed app and permission checks, risky combinations, patch level, developer mode and file SHA-256 hashing. An optional `sms` build adds SMS rules for managed or sideloaded builds; the standard build has no SMS permissions.
- **Desktop agent (Go):** tested on Linux. Checks OS and kernel, packages, root and config permissions, hashes files locally and can run locally installed ClamAV and YARA when policy enables them.
- **iPhone app (`/ios`):** installable Home Screen web app that works today on iOS with no Mac or certificate. Sign in to the workspace, connect personal Gmail once with a Google app password, and Hold checks new unread Gmail every few minutes, sends HOLD or CHECK alerts, and shows them in the app. No `.eml` download or paste is needed for connected Gmail. The app also checks one email from a file or pasted text and checks SMS or call text. Apple blocks SMS inbox access, call recording, app scans and deep file scans, so the page says this plainly. A native limited iOS client is also in the repo; it builds only on a Mac with Xcode and an Apple certificate.
- **Android Phone Guard and Android agent:** signed APKs on `/devices` with SHA-256 checksums. The Phone Guard reads incoming SMS with permission; the platform agent reports device checks to your workspace.

Run steps and connector requirements are in [platform/README.md](platform/README.md) and [agents/README.md](agents/README.md). The published Android APKs are signed. Windows MSI, macOS PKG and native iOS builds are unsigned until their signing secrets are added; treat those as testing builds and do not deploy them to staff devices. The iPhone Home Screen app at `/ios` needs no signing.

## Real results

I ran Hold on **118 real phishing emails** from the public PhishingPot dataset with live DNS and RDAP checks on. **86 came back HOLD, 29 came back CHECK and 3 came back OK.** The three OK messages had only a weak or missing DKIM result and no failed sender check, link mismatch or payment demand. Two real legitimate emails, a LinkedIn new-device notice and a Polaris Bank security newsletter, came back **OK with 0 flags**.

I tested the learned model on a held-out split with network checks off. I trained it on 100 PhishingPot emails and 140 SpamAssassin easy-ham emails, then tested it on 18 unseen PhishingPot emails and 60 unseen easy-ham emails. Before the model, 15 of 18 unseen phishing emails came back CHECK or HOLD (14 CHECK, 1 HOLD) and 3 came back OK. After the model, 16 of 18 came back CHECK or HOLD (14 CHECK, 2 HOLD) and 2 came back OK. On the 60 unseen legitimate easy-ham emails, OK rose from 16 to 34 and CHECK fell from 42 to 24; HOLD stayed at 2. The LinkedIn new-device notice and Polaris Bank newsletter stayed OK with 0 flags before and after. This is a small offline test on older public mail, so I do not claim a general accuracy rate. In the live app the model learns only from labels in that workspace.

I also tested live behaviour with real files and links: a fake `.pdf` link to an HTML installer, a link that says `Offer letter.pdf` but opens a plain page, a locked PDF with JavaScript and the password in the email, a clean locked PDF, a locked PDF with an unknown password, a locked Office file with a macro, clean and fake images, and real legitimate PDFs. The automated suite covers the rest.

Full test coverage, tool versions and known limits are in [docs/security-tests.md](docs/security-tests.md) and [docs/security-tools.md](docs/security-tools.md).

## Run Hold

### Hosted app

Open [hold-woad.vercel.app](https://hold-woad.vercel.app). On the check page, upload the original `.eml` file or paste the full email with headers. In Gmail on a computer, open the message, click the three dots and choose **Download message**. In Outlook, choose **More actions** then **Save as file**. Then upload that file.

Short start guides are in [docs/install.md](docs/install.md).

### Run locally or on a server

With Python 3.11 or newer:

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
python -m hold.cli check demo/real-cloud-suspension.eml
python -m hold.cli serve
# open http://127.0.0.1:8000
```

With Docker:

```bash
docker compose up -d --build
# open http://127.0.0.1:8000
```

The container binds to `127.0.0.1` and keeps its data in the `hold-data` volume. Put it behind an HTTPS reverse proxy before staff use it from other computers. Keep `.env` and `.env.*` out of Git; use `.env.example` for the variable names and put real keys in the hosting environment or local `.env` only.

Save a supplier so Hold can catch a changed account number:

```bash
python -m hold.cli suppliers add --name "Acme Supplies" --domain acmesupplies.com --bank "Zenith Bank" --account 0123456789 --phone "0803 555 0199"
python -m hold.cli suppliers-import suppliers.csv
```

Add the first vault admin and set a vault key:

```bash
HOLD_VAULT_KEY="$(python3 -c 'import base64,os;print(base64.b64encode(os.urandom(32)).decode())')"
python -m hold.cli vault add-user --email admin@yourclinic.com --name "Your Name" --role admin
```

Keep a copy of `HOLD_VAULT_KEY` off the machine. Without it, Hold creates `data/vault.key` on first run.

### Mail gateway with STARTTLS

1. Put your domain certificate and private key on the server:
   - `/etc/hold/tls/fullchain.pem`
   - `/etc/hold/tls/privkey.pem`
2. Start the gateway with TLS required:

```bash
python -m hold.cli gateway --host 0.0.0.0 --port 2525 --upstream 127.0.0.1:25 \
  --tls-cert /etc/hold/tls/fullchain.pem --tls-key /etc/hold/tls/privkey.pem \
  --require-tls --data-dir /var/lib/hold
```

3. Open port 2525 only to your mail server or mail routing service.
4. Point your domain MX record to this server and forward port 25 to 2525, or set a routing rule in Gmail or Microsoft 365 so incoming mail reaches the Hold gateway first.

The gateway advertises STARTTLS after EHLO. With `--require-tls`, it rejects mail until the client upgrades to TLS. Without a certificate and key, it runs plain SMTP and should stay on a private network.

### Server guard and scheduled checks

```bash
python -m hold.cli guard --out /var/log/hold-guard.pdf
python -m hold.cli watch --once
```

`./scripts/install-server.sh` installs Hold to `/opt/hold` on Debian or Ubuntu as root, creates a virtual environment and sets up the web app, the daily server guard timer and the five-minute mailbox watcher timer. The mail gateway service is installed and left off until the mail server is ready.

## Data, privacy and security

- On a local install, cases, suppliers, the vault database, vault key and evidence packs stay in the Hold data folder on that machine.
- On hosted or server deployments, set `HOLD_DB_URL` to a Postgres connection string to keep cases, suppliers, original emails and the custody log in the `hold_app` schema. Serverless disks are wiped between requests, so a persistent database is required.
- Hold does not upload emails or attachments to VirusTotal or another outside malware checker. For up to three external links in a check, Hold fetches the destination page as data from the site the link points to; it never runs that page or file. It also fetches up to three remote images to read QR codes when the check runs online. Private network addresses are blocked.
- Hold sends alert and workspace emails through Brevo only when email is configured.
- The vault encrypts charts before they reach the database. Backups are encrypted and checked. Postgres vault installs need the database's own backup tool.
- See [SECURITY.md](SECURITY.md) for the security model, safe deployment steps and vulnerability reporting.

## Limits and boundaries

Hold is one check in a workflow, not a final legal finding. When money is on the line, call the person on the number already saved.

- Hold does not dial a supplier; it prints the call sheet and keeps the call log.
- A perfect email from a stolen mailbox with the same bank account, no bad link and no unusual request can still pass.
- Hold does not block mail inside a personal free Gmail inbox without mail routing. The IMAP watcher labels risky mail after delivery; only the mail gateway blocks before delivery.
- Hold reads up to three external links, up to 2 MB from each, with up to four redirects. A link that times out, asks for a login or is larger is not fully inspected. It cannot see a login page built only after a click or a script.
- The hosted upload accepts an email file up to 2 MB because of the host request limit. The local command `hold scan PATH` streams large files from disk. The email reader keeps each attachment up to 5 MB and up to 10 attachments in one email.
- A locked PDF or modern Office file opens only when the sender put the password in the same email, the user types it in the password box or the file needs no password. Old `.doc`, `.xls` and `.ppt` formats may need their own tools.
- Hold checks images for fake headers, scripts, bombs and appended programs. It does not prove that no hidden steganography exists.
- Hold is not a full antivirus and does not stop file encryption or decrypt ransomware files. It also does not remove a running program, watch files in the background or verify UEFI firmware signatures or Secure Boot. The first-response image tool writes a raw bit-level copy of an unmounted drive or image file; it does not create an E01 forensic container or test a physical drive. Use a write blocker, managed endpoint protection and tested backups for those jobs.
- The domain check reads public DNS and one public HTTPS page. It checks common DKIM selectors unless you enter a selector. It does not scan ports, test forms or prove that a site is safe.
- Hold reduces false positives by unwrapping known tracking links and by letting a workspace mark a sender as legitimate for routine checks. It cannot guarantee that every real email passes or that every fraud email is caught. High-risk checks still run for trusted senders.
- The network check looks for open common ports on a private network up to a /24. It does not log in to devices, test passwords or map every service. Scan only networks you own or have written permission to test.
- The mail gateway supports STARTTLS when you give it a certificate and key. Without them it runs plain SMTP and should stay on a private network. The server guard is read-only and does not patch software. The patient vault does not run its own scheduled backup service.
- The Android Phone Guard reads SMS only after the user grants permission. It does not run on an iPhone, does not record live call audio and cannot listen to a call. On iPhone, use the `/ios` Home Screen app, `/message` page or CLI to check pasted words or an uploaded email. Apple does not let App Store or Home Screen apps read the SMS inbox, record calls or deep-scan the phone.
- Sender location is an estimate. A VPN, proxy, mobile network, webmail provider or mail host can hide the real location.
- The platform backend, Docker and Helm files are in active use; run the test commands in [platform/README.md](platform/README.md) and check the dashboard on your own server before blocking live mail. Wazuh, Velociraptor, Suricata, Zeek and OpenSearch parsing and ingest are tested with sample events; OpenSearch pull is mock-tested and no live OpenSearch cluster was used. The Android platform agent logic is unit-tested; check it on your own device before deploying.
- Hold Edge needs a real Linux host with 8 GB RAM. The case queue, the Edge API, the bridge alert mapping and the action builder are tested in the automated suite with recorded alert shapes. The `setup-edge.sh` and `install-agent.sh` scripts are syntax-checked only; no live Wazuh host was used for this build. Treat the first install as a supervised test, keep dry-run on, and check each sensor and action on your own host. The bridge does not cover a server without the Wazuh agent, has no network sensor or mirror port capture, and does not include automatic mail quarantine or account disable in Microsoft 365 or Google Workspace yet. If the tenant does not have an Entra ID P1 or P2 licence, the Microsoft sign-in log API refuses access; free Entra keeps seven days of sign-ins. Company-wide sender blocks in Microsoft 365 need Exchange admin rights, and Google Workspace mail actions need Workspace admin approval once.

## Sources

- FBI IC3, 2025 Internet Crime Report: https://www.ic3.gov/AnnualReport/Reports/2025_IC3Report.pdf
- INTERPOL, African Cyberthreat Assessment Report 2026: https://www.interpol.int/content/download/24663/file/INTERPOL%20AFRICAN%20CYBERTHREAT%20ASSESSMENT%20REPORT%202026.pdf
- AFP, 2025 Payments Fraud and Control Survey: https://www.truist.com/content/dam/truist-bank/us/en/documents/info/cci/2025-afp-payments-fraud-control-survey-report-key-highlights.pdf
- Palo Alto Unit 42, Operation Falcon II: https://unit42.paloaltonetworks.com/operation-falcon-ii-silverterrier-nigerian-bec/
- NIBSS, digital payment fraud 2025: https://nibss-plc.com.ng/digital-payment-fraud-drops-51-to-n25-85b-lagos-accounts-for-63
- Microsoft Source EMEA, healthcare under attack, 13 March 2026: https://news.microsoft.com/source/emea/features/healthcare-under-attack-why-cybersecurity-is-now-critical-care
- PhishingPot dataset: https://github.com/rf-peixoto/phishing_pot
- Full African threat data and test sources: [docs/security-tests.md](docs/security-tests.md)
