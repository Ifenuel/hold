# Hold

I built Hold because small clinics, firms and suppliers lose money to fake emails that look real. The sender name looks right, the bank account is one line off, and the person is in a hurry. Most small teams have no one to read mail headers or check a link before money moves.

Hold checks one email and gives a plain answer: **HOLD**, **CHECK** or **OK**. It explains each reason and offers the next safe step. It also keeps proof in a PDF pack that a bank, a lawyer or the police can read. Before money moves, Hold can check the account the bank would pay: the name on that account has to match the supplier you saved, and a new account stays blocked until a confirmed call is on file. Beyond email, Hold protects patient records, watches an office server, checks sign-ins and keeps a security desk for small teams.

Try the hosted app at [hold-woad.vercel.app](https://hold-woad.vercel.app). You can also run Hold on an office computer or server with Python and optional Docker.

## What a verdict means

| Verdict | Meaning | What to do |
| --- | --- | --- |
| **HOLD** | Hold found a strong fraud signal, such as a forged sender, a changed bank account, a dangerous file or a fake login link. | Stop. Do not pay, click, reply or open the file. Call the sender on the number already saved. |
| **CHECK** | Hold found one or more warnings that need a person to confirm. | Do not act until you confirm through a channel you already trust. |
| **OK** | Hold found no red flag in the checks that ran. | Continue with normal care. A clean check is not a promise that a stolen mailbox is safe. |

Each finding states what Hold saw and what to do next. Staff do not need to read SPF, DKIM or DMARC records to understand the answer.

## What Hold checks

### Sender and identity

- Checks SPF, DKIM and DMARC against live DNS, and checks the sender domain's age and registrar.
- Checks Reply-To, Return-Path, Message-ID and display names for mismatches.
- Flags a display name that claims a bank or a major service while the email comes from another domain.
- Flags sender domains that copy a brand name with extra words, such as `paypal-verify.top`.
- Reads forwarded messages and checks the original sender, not the person who pressed Forward.
- Checks link text against the real destination.

### Money and supplier fraud

- Finds bank account numbers, amounts, change-of-account wording and pressure words.
- Compares the account in the email with the account saved for that supplier. A different account is a **HOLD**.
- `POST /api/v1/pay-check` does the same check on the account itself, before a transfer. The name the bank holds for that NUBAN has to match the supplier. A different account is a **HOLD** until someone logs a confirmed call on the number already saved.
- Catches stolen mailboxes: a signed sender that asks for a new bank account, a fake reply chain, or a QR code payment request.
- Reads QR codes in email images, extracts the payee, account, bank and amount, and compares the account with the saved supplier.
- Prints a one-page call sheet with questions to ask the supplier, and keeps the call outcome on the case.
- Trusted staff and supplier senders can be saved per workspace. Routine low and medium checks are waived for them. High-risk checks still run, because a real mailbox can be stolen.

### Links, files and attachments

- Reads up to three external links as data, without running scripts or opening files. It blocks private network addresses and odd ports, and follows known tracking links to the real target.
- Checks the real file type of each attachment, not only the name. Flags double endings like `invoice.pdf.exe`, hidden programs in archives, scripts, PDFs with JavaScript or embedded files, and fake PDFs.
- Checks Office files for hidden macros, embedded programs and outside templates.
- Opens locked PDFs and Office files safely when the sender wrote the password in the email or you type it in. The password is never saved.
- Checks images for fake headers, script words in metadata and appended programs.
- Scans files with YARA-X and the workspace audit trail with Sigma rules for insider risk.

### Phone messages and Android guard

- The `/message` page checks pasted SMS or call transcripts for requests for a code or PIN, remote control apps, urgent transfers, gift cards, crypto promises and bank impersonation.
- The Hold Phone Guard app for Android reads incoming SMS with permission, checks each SMS on the phone and sends a HOLD or CHECK alert. It also checks pasted or spoken transcripts, watches for calls to alert you when one starts, checks links and shows a browser warning over Chrome, Firefox, Edge, Brave, Opera and Samsung Internet when an address looks risky. Reports can be saved as PDF. The APK is at `/devices`; source is in `android/`.

### Mail gateway, mailbox watch and domain checks

- **Mail gateway:** an SMTP gateway checks each message before your mail server sees it. A HOLD message gets a 550 rejection; clean mail is forwarded. With `--block-check`, CHECK mail is blocked too. STARTTLS is supported.
- **Mailbox watch:** over IMAP, Hold checks mail in batches, records HOLD or CHECK alerts and never moves or deletes mail.
- **Check any mail:** open a mailbox watch and press Check any mail to see every message, search by sender or subject, and check any mail with one click. The result links to the full report and PDF evidence.
- **Microsoft 365 and Google Workspace watches:** check new mail on a schedule and record alerts. You can tick one box to also watch sign-in logs.
- **Domain watch and lookalike radar:** checks registry data for new lookalike domains and records the registration date and registrar.
- **Domain security check:** the `/domain` page checks any domain for SPF, DMARC, DKIM, MX records, TLS certificate expiry and browser security headers, with a plain report and PDF download.

### Evidence and patient records

- Hold stores the original email, a SHA-256 hash, a hash-chained custody log, a JSON report, a PDF evidence pack and a one-page bank recall letter with the case details filled in. The account name, bank name, date and signature stay blank for the account holder to fill and sign.
- The patient vault is a working record system for a small clinic: roles for admin, doctor, nurse and reception, encrypted charts, version history, visits, lab results, appointments, audit log, and encrypted backup and restore. Exports are available as PDF and JSON.

## Security desk

The workspace at `/team` gives a team one place to see security work. Sign in and open **Cases**.

### Case queue

- One queue for mail, phone, server, sign-in, network and leak findings. Each case has a reference like `SC-20261221-8F3A`, a severity, a status (new, triaged, contained, closed), an owner, a due time and one timeline.
- A new finding joins an open case when it shares a host, user, IP, sender, domain or phone number. Severity rises when a worse finding joins.
- Filters, search, CSV export, an Edge sensor list and a form to open a case by hand. A case page holds the timeline, linked items, notes, case settings and response actions.
- Close a false alarm with **Close as false positive** so the metrics stay honest.

### Response actions

Actions run in two places:

- **Hold Edge (your server):** block an IP on the host firewall, stop a process, disable a local host user, isolate a host with firewall rules (needs approval).
- **Hold Cloud (mail and accounts):** move one message to Spam or Junk, block a sender for the company (needs approval), disable a mail account (needs approval), sign a user out of all sessions (needs approval).

Dry run is on by default in **Desk setup**. Hold records what it would do and changes nothing until you turn dry run off. An owner or admin approves or rejects actions that change a company or account. Every action, approval, rejection and result is on the case timeline and audit log.

### Desk setup, alerts and metrics

- **Desk setup** (`/team/desk`): dry run, on-call email, escalation delay, daily digest hour, Leak Watch terms and GitHub token, and a lookalike watch for a supplier domain.
- **Escalation:** an open High or Critical case with no owner after the delay goes to the on-call email as an alert.
- **Daily digest:** one scheduled message a day lists every open low and medium case, so no low alert disappears. Hold skips the email on days with no open cases. You can build and send a digest now from the Metrics page.
- **Metrics** (`/team/metrics`): open and closed cases, severity and source counts, overdue and unassigned cases, mean time to close, false-positive rate, alerts raised, action results and the last digest.
- **Leaks** (`/team/leaks`): Leak Watch searches public code for your company terms, domain and supplier emails. Every hit is listed for you to confirm or dismiss by hand before a case is opened.
- **Vulnerabilities** (`/team/vulnerabilities`): known software flaws found on your servers by Hold Edge, ranked by severity, with host, package and CVE. Patch the worst first.

## Hold Edge for server cover

Hold Edge runs on a Linux host your company owns. It sends server findings and the patch list to the workspace and runs queued server actions on that host. It talks to Hold Cloud over outbound HTTPS only.

What the host needs: at least 4 CPU cores, 8 GB RAM and 50 GB free disk for up to 25 agents and 90 days of alerts (8 vCPU, 8 to 16 GB RAM and 100 GB for 26 to 50 agents; 8 vCPU, 16 GB and 200 GB for 51 to 100). The agent on each server uses about 35 MB of RAM.

Steps on the Edge host:

1. Create an API key in the workspace at `/team/keys`.
2. Copy the `edge/` folder to the host and run `sudo bash setup-edge.sh`. It checks the host size, installs the Wazuh central components with Wazuh's official installation assistant, asks for the workspace key and the Wazuh indexer admin password, then starts the Hold Bridge with Docker Compose. Bridge settings live in `edge/.env`; `edge/.env.example` lists every value.
3. On each Linux server run `sudo bash install-agent.sh <edge-manager-ip> <agent-name>`. The agent installs, registers with the Edge host and starts.
4. Open `/team/cases`. The server appears under Edge sensors, and alerts open or join cases.

Server response actions run on the Edge host only. The bridge starts in dry-run mode (`HOLD_EDGE_DRY_RUN=1`): it reports the command without running it. Set it to `0` after you test the host.

## Workspace and API

Open `/team` to create a workspace or sign in. After the password, Hold asks for a code from an authenticator app. Save the recovery codes. They are shown once. A workspace has members and roles (owner, admin, analyst, viewer), shared suppliers, cases, API keys, watches and alerts. Settings, the audit log and backups are at `/team/settings` and `/team/audit`. You can download a backup as a readable PDF report that lists what is inside it. Passwords and secret keys are never shown in that report. The encrypted restore file stays in Hold. The audit log exports as a PDF report or a CSV file.

The team API uses an `X-API-Key` header. A workspace key starts with `hld_`.

- `POST /api/v1/check` checks an email with optional `expected_account`, `expected_bank` and `expected_domain`, and returns the verdict, score, findings, case ID, report links and checks left.
- `POST /api/v1/pay-check` checks one Nigerian account before money moves. Send `account`, `bank_code` (or `bank`), `supplier` or `supplier_id`, and `amount` in naira. Hold asks the bank for the account name. A name you type in is ignored. The answer is **ALLOW** or **HOLD**, with an `enquiry_id` that lasts ten minutes. If Hold has no name enquiry configured, the answer is **HOLD**.
- `POST /api/v1/pay-release` sends nothing. It returns a `debit_token` only when the check was **ALLOW**, the name came from the bank, and `account`, `bank_code` and `amount` are the same as that check. A check can be released once. A HOLD cannot be released.
- `POST /api/v1/pay-verify` is the call your payment app makes before it debits. Send the `debit_token`. It returns `ok` once. A second call, a mismatch, an expired token or a HOLD is rejected. Do not send the money unless this call returns `ok`.
- `POST /api/v1/edge/heartbeat`, `POST /api/v1/edge/findings`, `POST /api/v1/edge/vulnerabilities`, `GET /api/v1/edge/actions` and `POST /api/v1/edge/actions/{id}/result` let a Hold Edge bridge register its host, send findings and the patch list, and pull and answer queued actions. A repeated `external_id` is dropped.
- `GET /api/cron/watch` with the cron secret runs active watches, escalation and the daily digest.
- `GET /healthz` is a health check.

Every form carries a token in a cookie and a hidden field. A post without it gets a 403.

## Run Hold

### Hosted app

Open [hold-woad.vercel.app](https://hold-woad.vercel.app). On the check page, upload the original `.eml` file or paste the full email with headers. In Gmail on a computer, open the message, click the three dots and choose **Download message**. In Outlook, choose **More actions** then **Save as file**.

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

1. Put your domain certificate and private key on the server at `/etc/hold/tls/fullchain.pem` and `/etc/hold/tls/privkey.pem`.
2. Start the gateway with TLS required:

```bash
python -m hold.cli gateway --host 0.0.0.0 --port 2525 --upstream 127.0.0.1:25 \
  --tls-cert /etc/hold/tls/fullchain.pem --tls-key /etc/hold/tls/privkey.pem \
  --require-tls --data-dir /var/lib/hold
```

3. Open port 2525 only to your mail server or mail routing service.
4. Point your domain MX record to this server and forward port 25 to 2525, or set a routing rule in Gmail or Microsoft 365 so incoming mail reaches the Hold gateway first.

Without a certificate and key, the gateway runs plain SMTP and should stay on a private network.

### Server guard and scheduled checks

```bash
python -m hold.cli guard --out /var/log/hold-guard.pdf
python -m hold.cli watch --once
```

`./scripts/install-server.sh` installs Hold to `/opt/hold` on Debian or Ubuntu as root, creates a virtual environment and sets up the web app, the daily server guard timer and the five-minute mailbox watcher timer. The mail gateway service is installed and left off until the mail server is ready.

## Data, privacy and security

- On a local install, cases, suppliers, the vault database, vault key and evidence packs stay in the Hold data folder on that machine.
- On hosted or server deployments, set `HOLD_DB_URL` to a Postgres connection string to keep workspace data in the `hold_app` schema. Serverless disks are wiped between requests, so a persistent database is required.
- Hold does not upload emails or attachments to VirusTotal or another outside malware checker. For up to three external links in a check, Hold fetches the destination page as data; it never runs that page or file. It also fetches up to three remote images to read QR codes. Private network addresses are blocked.
- Hold sends alert and workspace emails through Brevo only when email is configured.
- The vault encrypts charts before they reach the database. Backups are encrypted and checked.
- See [SECURITY.md](SECURITY.md) for the security model, safe deployment steps and vulnerability reporting.

## Limits and boundaries

Hold is one check in a workflow, not a final legal finding. When money is on the line, call the person on the number already saved.

- Hold does not dial a supplier; it prints the call sheet and keeps the call log.
- A pay check does not move money and does not reverse it. The app that calls Hold has to call `POST /api/v1/pay-verify` and refuse the debit unless that call returns `ok`.
- Hold does not trust a name your server types in. Set `HOLD_NAME_ENQUIRY_URL` or `HOLD_PAYSTACK_SECRET_KEY`. If neither is set, every pay check is a **HOLD**.
- A confirmed call means someone logged `confirmed` on that supplier in the last 7 days. Hold does not place the call, and it does not change the saved account.
- A perfect email from a stolen mailbox with the same bank account, no bad link and no unusual request can still pass.
- Hold does not block mail inside a personal free Gmail inbox without mail routing. The IMAP watcher records alerts after delivery; only the mail gateway blocks before delivery.
- Hold reads up to three external links, up to 2 MB from each, with up to four redirects. A link that times out, asks for a login or is larger is not fully inspected. It cannot see a login page built only after a click or a script.
- The hosted upload accepts an email file up to 2 MB. The local command `hold scan PATH` streams large files from disk. The email reader keeps each attachment up to 5 MB and up to 10 attachments in one email.
- A locked PDF or Office file opens only when the sender put the password in the same email, you type it in the password box or the file needs no password. Old `.doc`, `.xls` and `.ppt` formats may need their own tools.
- Hold checks images for fake headers, scripts, bombs and appended programs. It does not prove that no hidden steganography exists.
- Hold is not a full antivirus and does not stop file encryption or decrypt ransomware files. It does not remove a running program, watch files in the background or verify firmware signatures. Use managed endpoint protection and tested backups for those jobs.
- The domain check reads public DNS and one public HTTPS page. It does not scan ports, test forms or prove that a site is safe.
- Sender location is an estimate. A VPN, proxy, mobile network or mail provider can hide the real location.
- The Android Phone Guard reads SMS only after you grant permission. It does not run on an iPhone, does not record live call audio and cannot listen to a call. Apple does not let iPhone apps read the SMS inbox, record calls or deep-scan the phone; on iPhone use the `/ios` Home Screen app or the `/message` page.
- A server is covered only when the Wazuh agent is installed on it. Hold Edge does not capture switched network traffic and has no mirror port sensor.
- Sign-in watch on Microsoft 365 needs an Entra ID P1 or P2 licence; free Entra keeps seven days of sign-ins and refuses the log API. Google sign-in logs need the admin audit scope allowed for the service account.
- Company-wide sender blocks on Microsoft 365 need Exchange admin rights, so Hold cannot change the tenant with the mail permission alone. Google Workspace mail and account actions need the extra scopes allowed for the service account once. Google Workspace has no API call to sign out all sessions in this setup; suspend the user or reset the password in the Admin console.
- Leak Watch reads public repositories only and needs a GitHub token with public code read access. Every hit is checked by hand before a case is opened.
- Hold does not run a 24/7 staffed shift and holds no security certification. A person still decides big cases.

## Sources

- FBI IC3, 2025 Internet Crime Report: https://www.ic3.gov/AnnualReport/Reports/2025_IC3Report.pdf
- INTERPOL, African Cyberthreat Assessment Report 2026: https://www.interpol.int/content/download/24663/file/INTERPOL%20AFRICAN%20CYBERTHREAT%20ASSESSMENT%20REPORT%202026.pdf
- AFP, 2025 Payments Fraud and Control Survey: https://www.truist.com/content/dam/truist-bank/us/en/documents/info/cci/2025-afp-payments-fraud-control-survey-report-key-highlights.pdf
- Palo Alto Unit 42, Operation Falcon II: https://unit42.paloaltonetworks.com/operation-falcon-ii-silverterrier-nigerian-bec/
- NIBSS, digital payment fraud 2025: https://nibss-plc.com.ng/digital-payment-fraud-drops-51-to-n25-85b-lagos-accounts-for-63
- Microsoft Source EMEA, healthcare under attack, 13 March 2026: https://news.microsoft.com/source/emea/features/healthcare-under-attack-why-cybersecurity-is-now-critical-care
