# Hold

Hold is a free security toolkit for small clinics, firms and suppliers that have no security team. It stops payment fraud and protects patient records, and it runs on one clinic or office server or even a USB stick. No cloud account is needed for the core checks.

What Hold does:

- Checks an email before money leaves: full headers, SPF, DKIM, DMARC, sender domain age through RDAP and WHOIS, lookalike domains, links, dangerous attachments, payment demands and the bank account against your saved supplier list. It gives a clear verdict: HOLD, CHECK or OK.
- Gives staff a supplier call workflow: save the phone number you already know, print a one-page call sheet with the questions to ask, and log the call outcome with the case ID and notes. If the supplier made no request, treat the email as fraud.
- Catches stolen real mailboxes and exact-copy emails: a signed sender that asks for a new bank account is still held; a sender mailbox that is not the saved contact, a fake Re: with no thread headers, a reply chain from another domain and a QR code payment request are flagged. SPF, DKIM and DMARC passing is not treated as proof that a payment change is safe.
- Reads QR codes in email images with zxing-cpp and Pillow. Hold decodes attached and inline images, pulls out the payee, UPI ID, bank account, bank name and amount, compares the account with the saved supplier account, and shows the decoded text in the finding and the evidence pack. A QR link that opens another domain is flagged too.
- Keeps proof: SHA-256 of the original email, a hash-chained custody log, a PDF evidence pack, a JSON report and a bank recall letter with the case details filled in.
- Blocks phishing before delivery as a mail gateway: Hold sits in front of the mail server as an SMTP gateway. Risky mail gets a 550 rejection before it reaches any inbox. Clean mail is forwarded to the real mail server. Stress tested at 100 messages over 20 parallel connections: 50 risky blocked, 50 clean passed.
- Watches a mailbox over IMAP and moves risky mail into Hold folders, then lets staff check any message with a Gmail add-on or the API.
- Checks hospital emails for the attacks they get: patient-record extortion, ransom demands, crypto deadlines, staff password lures and supplier invoice fraud.
- Protects patient records in an encrypted vault: role sign-in for admin, doctor, nurse and reception, AES-256-GCM charts, record versions with SHA-256, a hash-chained audit log, encrypted backup with a restore check, JSON and PDF export, and optional Postgres.
- Gives an offline first-response kit: scans a folder or mounted drive for ransomware notes, ransom file endings, plain-text patient files and recent changes, hashes every file and writes a custody log with a PDF report.
- Checks the clinic or hospital server itself: the server guard looks at SSH settings, open ports, firewall, empty password accounts, world-writable system files, risky cron jobs, data folder permissions, backup age, disk space and pending updates. It returns a score, a verdict, exact next steps for each weak spot, and a PDF report. Run it daily from a timer.
- Finds lookalike domains with the radar, and installs on a Linux server in one script with the web app, mail gateway, mailbox watcher and daily guard timers.

I built this because business email compromise is the second costliest crime type in the FBI's 2025 report and the top route for payments fraud in the AFP survey. Small firms in Nigeria and across Africa have no one to check a message for them.

## Why I picked this problem

The FBI's 2025 Internet Crime Report records 24,768 business email compromise complaints and $3,046,598,558 in reported losses. That is about $123,000 per complaint, and it is the second costliest crime type in the report. 86 per cent of those payments left by wire transfer. ([IC3 2025](https://www.ic3.gov/AnnualReport/Reports/2025_IC3Report.pdf))

INTERPOL's African Cyberthreat Assessment Report 2026 says West Africa is the most active region in the world for business email compromise detections. ([INTERPOL, 2026](https://www.interpol.int/content/download/24663/file/INTERPOL%20AFRICAN%20CYBERTHREAT%20ASSESSMENT%20REPORT%202026.pdf))

In the 2025 AFP Payments Fraud and Control Survey, business email compromise was the top avenue for payments fraud, named by 63 per cent of organisations. Spoofed email was the most common form, named by 79 per cent. Invoice fraud rose from 14 per cent of organisations in 2023 to 24 per cent in 2024. ([AFP survey, 2025](https://www.truist.com/content/dam/truist-bank/us/en/documents/info/cci/2025-afp-payments-fraud-control-survey-report-key-highlights.pdf))

Palo Alto Unit 42 tied 285 domains to one BEC actor, many of them made to look like banks and companies. ([Unit 42, Operation Falcon II](https://unit42.paloaltonetworks.com/operation-falcon-ii-silverterrier-nigerian-bec/))

And in Nigeria, NIBSS reported 67,518 digital payment fraud cases and N25.85 billion lost in 2025. Internet banking was about 7 per cent of the cases and about 52 per cent of the money, N13.37 billion. ([NIBSS](https://nibss-plc.com.ng/digital-payment-fraud-drops-51-to-n25-85b-lagos-accounts-for-63))

The tools that check DMARC and lookalike domains exist for large companies with security teams. A small supplier, a clinic, a school or a shop does not have one. Hold is that one check and the evidence that follows it.

## What it does

- Reads the raw email with all headers and keeps the original bytes.
- Runs SPF against the real sending IP and the envelope sender.
- Verifies the DKIM signature with the public key from DNS, and reports an expired or broken signature.
- Fetches the DMARC record and checks alignment against the From domain.
- Flags a Reply-To on another domain, a display name that carries a different address, and a display name that claims a bank while the mail comes from a free or unrelated domain.
- Looks up the sender domain's registration date through RDAP. A domain under 30 days old is a red flag. Under 180 days is a warning.
- Compares the sender domain with your saved suppliers and your own domains: one or two letters different, a hyphen added, the real name plus a word like verify, or lookalike letters.
- Finds 10-digit account numbers in payment context, amounts, change-of-account wording and pressure words.
- Compares the account in the email with the account you saved for that supplier. A different account stops the payment.
- Flags patient-record extortion: a message that talks about patient or medical records together with a leak, a sale, or a payment demand.
- Flags ransom and crypto demands: ransom, bitcoin, BTC, USDT, monero, pay within a deadline.
- Flags staff password lures: reset your password, sign in to Office 365 or webmail, contact IT support, especially when links lead to another domain.
- Lists links whose domain is not the sender's domain, and flags attachments that can run code or hide files.
- Keeps a SHA-256 of the original email and a custody log where every entry carries the hash of the entry before it.
- Writes a PDF evidence pack and a JSON report.

## Tools I used

| Tool | What it does here |
| --- | --- |
| Python 3.11 | The language of the project. |
| dnspython | TXT, MX and A lookups for SPF, DKIM and DMARC records. |
| dkimpy | Verifies DKIM signatures against the key published in DNS. |
| cryptography | RSA keys and signature verification underneath dkimpy. |
| RDAP (rdap.org) | Real registry data for domain registration date and registrar. No API key. |
| FastAPI and uvicorn | The local web app. |
| Jinja2 | The HTML pages. |
| ReportLab | The PDF evidence pack. |
| SQLite | Stores saved suppliers and past cases. |
| hashlib | SHA-256 hashing for the email and the custody chain. |
| cryptography | AES-256-GCM encryption for patient charts and encrypted backups, plus the scrypt password hashing in the vault. |
| HMAC and hashlib | Signed session cookie for the vault, SHA-256 hashes for record versions and the audit chain. |
| imaplib | Mailbox watcher: reads unread mail over IMAP and moves risky mail to Hold folders. |
| asyncio and smtplib | The mail gateway: listens for SMTP mail, checks it with Hold and blocks risky mail with a 550 reply before delivery. |
| Subprocess and /proc | Server guard: reads SSH settings, listening ports, cron jobs, permissions and disk state. |
| OWASP ZAP 2.17.1 | Active scan of the local app before release. Result: 0 high, 0 medium, 1 low (the scan ran on 127.0.0.1, so ZAP notes the local address itself). |
| pytest | 34 tests, including real phishing emails and a signed message that passes, then fails after one character changes. |

No email is sent to a third-party checker. Hold only asks DNS and RDAP, and keeps the message on your machine.

## Run it

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Check one email from the command line:

```bash
python -m hold.cli check demo/real-cloud-suspension.eml
```

Run the web app:

```bash
python -m hold.cli serve
# open http://127.0.0.1:8000
```

Save the suppliers you pay so Hold can catch a changed account number:

```bash
python -m hold.cli suppliers add --name "Acme Supplies" --domain acmesupplies.com --bank "Zenith Bank" --account 0123456789 --phone "0803 555 0199"
```

In Gmail, open the email, click the three dots and choose Download message. In Outlook, choose More actions then Save as file. Upload that file, or paste the full email with headers.

## Real examples in this repo

The `demo` folder has three real phishing emails from the PhishingPot research dataset (CC BY-NC 4.0, collected by honey pots and anonymised by its maintainer). I did not write or edit them. Verdicts from a live run against real DNS:

- `real-payment-lure.eml`: a PayPal charge and invoice lure sent from a free Gmail address. Verdict CHECK. A payment request from free mail, an expired DKIM signature, pressure words and a generic greeting.
- `real-cloud-suspension.eml`: a fake cloud storage suspension from a domain with no SPF, DKIM or DMARC. Verdict HOLD. No SPF, no DKIM, no DMARC, links to another domain, pressure words.
- `real-payout-lure.eml`: a fake crypto payout claim. Verdict HOLD. Broken DKIM, DMARC failed, links to another domain.

## Patient records vault

The vault is a working record system for a small clinic, not only a storage box. A doctor opens a patient and writes the day's visit: complaint, vitals, examination, diagnosis, plan and drugs. The lab adds results with test name, value, unit and lab. Reception books appointments by date, time and reason, and sees only demographics and appointments. Each entry is encrypted with the chart, makes a new version, and is written into the audit chain. The record page, the JSON export and the PDF extract show visits, results and appointments in order. Daily clinical notes are added from the patient page in one tap and the saved message appears at the top.

The vault is for clinics, small hospitals and health agencies that keep patient details in plain files or one shared login. It runs on the same Hold server and the same data folder.

Why I built it, with dated cases:

- 1 January 2024, National Hospital Abuja: the digital records platform crashed. Thousands of patients could not be found and old hospital numbers stopped working. Staff said no backup was left. ([The Sun Nigeria, 11 January 2024](https://thesun.ng/confusion-in-national-hospital-over-patients-missing-records))
- 21 July 2022, PLASCHEMA, Plateau State: 45 GB and over 75,000 files with identity cards, birth certificates and photos were left open on the internet, exposing about 37,000 residents. ([Technext, 21 July 2022](https://technext24.com/investigative-report/plaschema-personal-data-citizens-unsecured/))
- 22 June 2024, South Africa's National Health Laboratory Service: ransomware hit lab systems and backups. About 6.3 million blood tests waited and results were offline for weeks. ([NHLS statement, 25 June 2024](https://bhekisisa.org/wp-content/uploads/2024/07/twitter_f781c7d3ebddfd73425a3aa99cee7c91.jpeg.pdf); [Techpoint, 3 July 2024](https://techpoint.africa/news/cyber-security-attack-south-africas-healthcare))
- 17 to 25 October 2025, M-Tiba (CarePay), Kenya: attackers used a provider's stolen login and took about 4.8 million beneficiary and claim records. The breach was found 10 days later. ([TechCabal, 28 October 2025](https://techcabal.com/2025/10/28/safaricom-backed-m-tiba-hacked-exposing-4-8-patient-records); [TechCabal, 12 November 2025](https://techcabal.com/2025/11/12/m-tiba-took-10-days-detect-breach-exposed-kenyan-health-data))
- 9 October 2025: a dark web seller posted 129,825 patient rows said to come from a Nigerian healthcare provider, with names, payer and card numbers, phone, age, birth date and address. This is the seller's claim, not verified. ([CYFIRMA](https://www.cyfirma.com/research/cyber-threat-assessment-on-nigeria))
- May 2025, Mediclinic Southern Africa: cyber extortion took HR data. Later in 2025, Lancet Laboratories was fined under South Africa's POPIA law for not telling patients about breaches. ([Microsoft Source EMEA, 13 March 2026](https://news.microsoft.com/source/emea/features/healthcare-under-attack-why-cybersecurity-is-now-critical-care))
- 16 April 2026: Kenya's data protection office ordered St Luke's Orthopaedic and Trauma Hospital in Eldoret to pay KSh 525,000. It gave a patient another patient's results and shared data with a third-party lab without consent. ([Capital FM via allAfrica, 16 April 2026](https://allafrica.com/stories/202604160267.html))
- 2024: more than 60 per cent of emergency patients in Nigerian public hospitals arrived without transferable medical records. ([Punch Healthwise 2024, cited by The Guardian Nigeria, 8 October 2025](https://guardian.ng/news/when-paper-records-cost-lives-the-hidden-risk-in-nigerias-hospitals))
- The NDPC Annual Report 2024 shows 213 investigations across health, telecom, banking and hospitality, up from 17 in 2021, 117 in 2022 and 177 in 2023. The 2025 report lists health among the sectors under investigation. ([NDPC 2024](https://ndpc.gov.ng/wp-content/uploads/2025/01/NDPC-Annual-Report-2024.pdf); [NDPC 2025](https://ndpc.gov.ng/wp-content/uploads/2026/06/NDPC-Annual-Report-2025-1.pdf))

What the vault does about each part of the CIA triad:

- Confidentiality: patient charts are encrypted with AES-256-GCM before they touch the database. The key lives in the data folder or in `HOLD_VAULT_KEY`, never in the database or the code. Passwords are hashed with scrypt. Reception sees demographics only; doctors and nurses see clinical fields.
- Integrity: every edit makes a new version and keeps the old one. Each version carries a SHA-256 hash and is checked before it is read. Every sign-in, view, save, export and backup is appended to an audit log where each entry carries the hash of the one before it.
- Availability: one command makes an encrypted backup. Restore checks the backup hash and writes a verified copy. The audit page shows the chain state and the last backup time.

The vault also exports a patient case as PDF and JSON. The backup command can write a second copy to a mounted USB drive or another folder with `--copy-to`. For a large hospital, set `HOLD_VAULT_DB_URL` to a Postgres connection string; the vault then keeps its tables in the `hold_vault` schema. Backup and restore use the local SQLite file, so a Postgres install needs the database's own backup tool.

To run a daily backup automatically, add this line to the server's crontab:

```
0 22 * * * cd /srv/hold && python -m hold.cli vault backup --email admin@yourclinic.com --password "$HOLD_ADMIN_PASSWORD" --copy-to /mnt/backup >> /var/log/hold-backup.log 2>&1
```

What the vault does not do yet: it checks one clinic at a time and does not run a full scheduled backup service by itself.

## Where data lives

On a local install, cases, suppliers and the patient vault stay in files and SQLite on that machine. On cloud hosting, serverless disks are wiped between requests, so set `HOLD_DB_URL` to a Postgres connection string and Hold keeps cases and suppliers in the `hold_app` schema (the vault already used Postgres through `HOLD_VAULT_DB_URL`). The evidence PDF is rebuilt from the stored report when it is not on disk.

## Mailbox watcher

Hold can read a mailbox over IMAP, check every unread email, and move the risky ones into folders that act as labels in Gmail: `Hold/Hold` for a red HOLD and `Hold/Review` for CHECK. The mail is moved after it arrives; Hold does not block it at your mail gateway. Set `HOLD_IMAP_HOST`, `HOLD_IMAP_PORT`, `HOLD_IMAP_USER` and `HOLD_IMAP_PASSWORD` in the environment. For Gmail, use an app password from your Google account, never your real password. Then run it every five minutes from cron:

```
*/5 * * * * cd /srv/hold && python -m hold.cli watch --once >> /var/log/hold-watch.log 2>&1
```

The Gmail add-on in `addon/` stays for checking an email you already have open.

## Lookalike radar

`python -m hold.cli radar yourdomain.com` builds the usual imitations of your domain: one letter added, one letter removed, a hyphen or prefix like `verify-`, and other endings like `.ng`, `.com.ng`, `.co` and `.xyz`. It checks every variant against RDAP and lists the ones that are registered, with their creation date and registrar. A live run on example.com checked 25 variants and found 5 registered lookalikes. If RDAP has no record for a domain ending, Hold asks the registry WHOIS server instead.

## Bank recall letter

Every checked email case now has a bank recall letter as PDF: `/case/{id}/recall-letter.pdf`. It carries the case ID, the original email hash, the bank account and amount from the fake email, the sender, the subject and the findings. The account name, bank name, date and signature stay blank for the account holder to fill and sign. It asks the bank to freeze the beneficiary account and start a recall.

## Offline first-response kit

For a hospital or clinic hit by ransomware or a patient-record leak, run the kit from a USB stick on the affected computer's drive or a mounted copy:

```bash
python -m hold.cli kit scan /media/usb/affected-drive --out /tmp/kit-report
```

It walks the folder, hashes every file with SHA-256, looks for ransomware notes, files with ransomware endings, files holding patient details in plain text, and files changed in the last 24 hours. It writes `kit-report.pdf`, `kit-report.json` and a hash-chained `custody.jsonl`. It reads files; it does not make a bit-level disk image, so a real investigation should copy the drive with a write blocker too.

## Supplier list import

`python -m hold.cli suppliers-import suppliers.csv` adds suppliers in bulk. The file has one header row: `name,domain,email,bank,account`.

## Who else does this, and what is left

Before building, I checked the field. None of these do the whole job on one free, local machine, but each covers part of it:

- MXRay (August 2026) reads `.eml`, `.pst` and other mail files for forensics and spoof checks. It is an analyst tool, not a small-firm check with a verdict, supplier account memory or a recall letter.
- Sublime Security, Abnormal Security and Microsoft Defender for Office are strong BEC defences, but they are paid cloud services for large companies and keep the mail on their servers.
- Rspamd and other gateway filters stop mail as it arrives. They need a mail server and a mail administrator, which a small clinic or shop does not have.
- Velociraptor and similar incident-response tools collect from machines at enterprise scale. They do not read a hospital's patient-record store or give a clinic a one-button report in plain words.
- OpenEMR and similar open health record systems hold patient records, but they depend on a working database backup, and none of them give the same case: encrypted charts, hash-chained audit log, encrypted backup check and an email custody pack in one local app.

The place Hold fits: the small clinic or firm that has no security team, no cloud budget and no one to read headers. It runs from one folder or USB stick, keeps the data on the machine, and hands over proof a bank, the police or a data protection officer can read.

What is still not done, plainly: Hold does not dial the supplier for you; it prints the call sheet and keeps the call log, and a person makes the call. It does not block mail inside a free personal Gmail inbox without mail routing, does not make a bit-level disk image, and a HOLD is evidence for a decision, not a legal finding. When money is on the line, call the person on the number you already have.

## How it did on real emails

I ran Hold on 118 real phishing emails from the PhishingPot dataset with live DNS and RDAP checks on. 76 came back HOLD, 39 came back CHECK, and 3 came back OK. The three OK ones had no failed authentication check, no mismatched links and no payment demand. Hold is one check, not a verdict by itself. The full run is the same engine this page uses.

## Install it on your own server

Hold runs on one machine in your network. It only needs outbound DNS and HTTPS for the registry lookup. The emails, the database and the evidence packs stay in one data folder on that machine.

With Docker:

```bash
docker compose up -d --build
# open http://127.0.0.1:8000
```

The container binds to 127.0.0.1 and keeps its data in the `hold-data` volume. Put it behind an HTTPS reverse proxy (Caddy or Nginx) before staff use it from other computers, because the form token and passwords must not travel in plain HTTP.

Without Docker, on any machine with Python 3.11 or newer:

```bash
pip install -r requirements.txt
HOLD_DATA_DIR=/var/lib/hold python -m hold.cli serve --host 127.0.0.1 --port 8000
```

Set the environment from `.env.example`: `HOLD_DATA_DIR` (where cases live), `HOLD_OWN_DOMAINS` (your own domains to catch lookalikes), `HOLD_DNS_TIMEOUT` and `HOLD_HTTP_TIMEOUT`. Back up the data folder; it holds the suppliers list, the case database, the vault database, the vault key and every evidence pack.

Add the first vault admin user, then open `/vault`:

```bash
python -m hold.cli vault add-user --email admin@yourclinic.com --name "Your Name" --role admin
```

For a real clinic, set `HOLD_VAULT_KEY` (32 random bytes in base64) and keep a copy of it off the machine. Without it, Hold creates `data/vault.key` on first run.

## Mail gateway: block phishing before delivery

The gateway is a small SMTP server that sits in front of the real mail server. Every message is checked by the same Hold engine before the mail server ever sees it. A HOLD message gets an SMTP 550 reply and is not delivered. A clean message is forwarded to the real mail server. With `--block-check`, CHECK messages are blocked too. Every checked message is saved as a Hold case with its evidence pack.

```bash
python -m hold.cli gateway --host 0.0.0.0 --port 2525 --upstream 127.0.0.1:25 --data-dir /var/lib/hold
```

How to put it in front of real mail:

- Own mail server (Postfix, Zimbra, MDaemon, Mailcow): set the mail server to relay all outbound and inbound mail through Hold on port 2525, or make Hold the inbound MX target on your network and set `--upstream` to the real mail server. In Postfix, set `relayhost = [127.0.0.1]:2525` and `mydestination =` for a relay, or use `content_filter` for one-way checking.
- Gmail or Microsoft 365: an admin sets a routing rule (Gmail: Hosts and routing, Microsoft 365: connector and transport rule) so incoming mail goes to the Hold server first, and Hold forwards clean mail back to the mail provider on port 25 or 587. The gateway forwards to whatever `--upstream` points at.
- No admin rights, personal mailbox only: use the IMAP watcher. It cannot block before delivery; it moves risky mail to the Hold folder right after it arrives.

The gateway has no STARTTLS of its own yet. Run it on the mail server itself or on a private network, and let the mail server or a TLS proxy (for example stunnel or Caddy) handle encryption on the public side.

## Server guard: check the hospital server

```bash
python -m hold.cli guard --out /var/log/hold-guard.pdf
# or --out /var/log/hold-guard.json, and --json to print it
```

It checks: root login over SSH, password login over SSH, dangerous services open to the network (databases, Redis, RDP, SMB, Telnet and others), firewall on or off, accounts with empty passwords, world-writable system files, cron jobs that download and run code, Hold data and `.env` file permissions, backup age, disk space, pending restart and automatic security updates. Each finding has a severity and the exact command or change to fix it. For example:

```
Server guard: AT RISK  score 40/100  host clinic-server
  [HIGH] Root can sign in over SSH — In /etc/ssh/sshd_config set PermitRootLogin no, then restart ssh.
  [HIGH] No firewall is active — sudo apt install ufw && sudo ufw enable
```

The guard is read-only. It reports weak spots, it does not patch software, remove viruses or fix an unknown vulnerability. After a check, run the suggested command or hand the PDF to your IT person. Run it daily with the timer in `deploy/hold-guard.timer`.

## One-script server install

On Debian or Ubuntu as root, from the project folder:

```bash
sudo ./scripts/install-server.sh
```

It installs Hold to `/opt/hold`, creates a virtual environment, copies `.env.example` to `.env`, and sets up the web app, the server guard timer (daily) and the mailbox watcher timer (every five minutes). The mail gateway service is installed but left off until you have your mail server ready; turn it on with `sudo systemctl enable --now hold-gateway` and then point your mail server or Gmail routing at port 2525. The unit files are in `deploy/`.

## Mailbox add-in for Gmail

The `addon` folder holds a Gmail add-on. Open an email, press Check with Hold, and the verdict and findings show beside the message. It calls `POST /api/v1/check` with the raw email and an API key.

1. Set `HOLD_API_KEY` on the Hold server (in your `.env` or host settings). The API answers only with that key in `X-Api-Key`.
2. Open Apps Script, make a project, paste `addon/Code.gs` and `addon/appsscript.json`.
3. In Project Settings, add script properties `HOLD_URL` (for example `https://hold-woad.vercel.app`) and `HOLD_API_KEY` (the same key).
4. In Apps Script, open Deploy, then Test deployments. Choose Google Workspace Add-on, press Install, and approve the permissions. Open Gmail, open any email and press the Hold icon in the side panel, then press Check with Hold. The card shows the verdict, the findings and a button to open the evidence pack.

## API

- `POST /api/v1/check` with a `.eml` file or `{"raw": "..."}` JSON and an `X-Api-Key` header: returns verdict, score, findings and case link
- `GET /healthz` returns `{"ok": true}`
- `GET /` the check page
- `POST /check` with a `.eml` file or `raw` text
- `GET /case/{id}` the report page
- `GET /case/{id}/evidence.pdf` the evidence pack
- `GET /case/{id}/report.json` the JSON report
- `GET /hospitals` the hospital checks page
- `GET /suppliers`, `POST /suppliers/add`, `POST /suppliers/{id}/delete`, `GET /suppliers/{id}/call-sheet.pdf`, `POST /suppliers/{id}/call-log`

Every form carries a one-time token in a cookie and a hidden field. A post without it gets a 403.

## What Hold does not do yet

The mail gateway blocks before delivery when it sits in front of the mail server or mail routing; it cannot do that inside a free personal Gmail account. The server guard checks common weak spots and gives advice; it does not patch software, scan every file for viruses, or find every unknown flaw on a server.  The first-response kit scans files and does not make a bit-level disk image. Hold does not dial a supplier, connect to a bank or freeze accounts: a staff member rings the saved number using the printed call sheet and logs what the supplier says. Automated checks give evidence for a decision; they are not a legal finding. A QR code that is loaded from the internet instead of attached to the email is not downloaded, for privacy and safety; Hold flags it as unreadable. A picture of a QR code that is blurry or cut off cannot be read. A perfect email from a stolen mailbox with the same bank account, no bad link and no unusual request can still pass. When money is on the line, call the person on the number you already have.

## Sources

- FBI IC3, 2025 Internet Crime Report: https://www.ic3.gov/AnnualReport/Reports/2025_IC3Report.pdf
- INTERPOL, African Cyberthreat Assessment Report 2026: https://www.interpol.int/content/download/24663/file/INTERPOL%20AFRICAN%20CYBERTHREAT%20ASSESSMENT%20REPORT%202026.pdf
- AFP, 2025 Payments Fraud and Control Survey: https://www.truist.com/content/dam/truist-bank/us/en/documents/info/cci/2025-afp-payments-fraud-control-survey-report-key-highlights.pdf
- Palo Alto Unit 42, Operation Falcon II: https://unit42.paloaltonetworks.com/operation-falcon-ii-silverterrier-nigerian-bec/
- NIBSS, digital payment fraud 2025: https://nibss-plc.com.ng/digital-payment-fraud-drops-51-to-n25-85b-lagos-accounts-for-63
- PhishingPot dataset: https://github.com/rf-peixoto/phishing_pot
