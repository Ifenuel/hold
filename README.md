# Hold

Hold checks an email before money leaves, and it keeps patient records safe. The vault encrypts patient charts, limits each staff role to what it needs, and writes every action into a hash-chained audit log. Hold also checks the emails hospitals get: patient-record extortion, ransom demands and staff password lures. The page explains the problem, the aim and the checks, and lets you run a real email through it. You give it the full message with its headers. It checks SPF, DKIM and DMARC, looks at how old the sender domain is and how close it is to a domain you already trust, finds the bank account in the message, and compares that account with the one you saved for that supplier. Then it keeps the proof: the original email by its SHA-256 hash, a hash-chained custody log, and a PDF evidence pack you can send to your bank, a lawyer or the police.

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
| OWASP ZAP 2.17.1 | Active scan of the local app before release. Result: 0 high, 0 medium, 1 low (the scan ran on 127.0.0.1, so ZAP notes the local address itself). |
| pytest | 30 tests, including real phishing emails and a signed message that passes, then fails after one character changes. |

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
python -m hold.cli suppliers add --name "Acme Supplies" --domain acmesupplies.com --bank "Zenith Bank" --account 0123456789
```

In Gmail, open the email, click the three dots and choose Download message. In Outlook, choose More actions then Save as file. Upload that file, or paste the full email with headers.

## Real examples in this repo

The `demo` folder has three real phishing emails from the PhishingPot research dataset (CC BY-NC 4.0, collected by honey pots and anonymised by its maintainer). I did not write or edit them. Verdicts from a live run against real DNS:

- `real-payment-lure.eml`: a PayPal charge and invoice lure sent from a free Gmail address. Verdict CHECK. A payment request from free mail, an expired DKIM signature, pressure words and a generic greeting.
- `real-cloud-suspension.eml`: a fake cloud storage suspension from a domain with no SPF, DKIM or DMARC. Verdict HOLD. No SPF, no DKIM, no DMARC, links to another domain, pressure words.
- `real-payout-lure.eml`: a fake crypto payout claim. Verdict HOLD. Broken DKIM, DMARC failed, links to another domain.

## Patient records vault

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

What is still not done, plainly: Hold does not call the supplier for you, does not block mail before delivery, does not make a bit-level disk image, and a HOLD is evidence for a decision, not a legal finding. When money is on the line, call the person on the number you already have.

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

## Mailbox add-in for Gmail

The `addon` folder holds a Gmail add-on. Open an email, press Check with Hold, and the verdict and findings show beside the message. It calls `POST /api/v1/check` with the raw email and an API key.

1. Set `HOLD_API_KEY` on the Hold server (in your `.env` or host settings). The API answers only with that key in `X-Api-Key`.
2. Open Apps Script, make a project, paste `addon/Code.gs` and `addon/appsscript.json`.
3. In Project Settings, add script properties `HOLD_URL` (for example `https://hold-woad.vercel.app`) and `HOLD_API_KEY` (the same key).
4. Deploy as an add-on and open it in Gmail. The test in this repo covers the API call; the add-on step itself runs in your Google account.

## API

- `POST /api/v1/check` with a `.eml` file or `{"raw": "..."}` JSON and an `X-Api-Key` header: returns verdict, score, findings and case link
- `GET /healthz` returns `{"ok": true}`
- `GET /` the check page
- `POST /check` with a `.eml` file or `raw` text
- `GET /case/{id}` the report page
- `GET /case/{id}/evidence.pdf` the evidence pack
- `GET /case/{id}/report.json` the JSON report
- `GET /hospitals` the hospital checks page
- `GET /suppliers`, `POST /suppliers/add`, `POST /suppliers/{id}/delete`

Every form carries a one-time token in a cookie and a hidden field. A post without it gets a 403.

## What v0.2 does not do yet

I check one email at a time in the checker and in the mailbox watcher, so very large mailboxes need a limit. Hold does not connect to the supplier's bank, does not freeze accounts and does not verify that the receiving server's DMARC was enforced. RDAP and WHOIS data are missing for some domain endings, the supplier list starts empty until you add people, and the kit scans files without making a bit-level disk image. An automated check gives evidence to support a decision; it is not a legal finding. When money is on the line, call the person on the number you already have.

## Sources

- FBI IC3, 2025 Internet Crime Report: https://www.ic3.gov/AnnualReport/Reports/2025_IC3Report.pdf
- INTERPOL, African Cyberthreat Assessment Report 2026: https://www.interpol.int/content/download/24663/file/INTERPOL%20AFRICAN%20CYBERTHREAT%20ASSESSMENT%20REPORT%202026.pdf
- AFP, 2025 Payments Fraud and Control Survey: https://www.truist.com/content/dam/truist-bank/us/en/documents/info/cci/2025-afp-payments-fraud-control-survey-report-key-highlights.pdf
- Palo Alto Unit 42, Operation Falcon II: https://unit42.paloaltonetworks.com/operation-falcon-ii-silverterrier-nigerian-bec/
- NIBSS, digital payment fraud 2025: https://nibss-plc.com.ng/digital-payment-fraud-drops-51-to-n25-85b-lagos-accounts-for-63
- PhishingPot dataset: https://github.com/rf-peixoto/phishing_pot
