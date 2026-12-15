# Hold

I built Hold because small clinics, firms and suppliers lose money to fake emails that look real. The bank details are wrong by one line. The sender name looks right. The person is in a hurry. Nobody has a security team to check the message before the transfer leaves.

Hold checks one email in plain words and gives a verdict: HOLD, CHECK or OK. It keeps proof in a PDF pack that a bank, a lawyer or the police can read. It also protects patient records, checks the office server and blocks risky mail before delivery when it sits in front of the mail server.

Hold runs as a hosted cloud workspace at hold-woad.vercel.app. It can also run on a clinic or office server or laptop with Python installed. The offline first-response kit can run from a USB stick on a computer with Python installed; the full web app is not a standalone program on a USB stick. On the cloud workspace, a team signs in, keeps its suppliers and cases together, runs always-on mailbox and domain watches, and gets alert emails and webhook alerts. On a local install, the email, the evidence and the supplier list stay on the machine.

## What Hold does now

- **Checks the sender.** It reads the full email headers, checks SPF, DKIM and DMARC against live DNS, checks the domain age through RDAP, looks for lookalike domains, and checks the Reply-To, Return-Path and display name.
- **Checks the money.** It finds bank accounts, amounts, change-of-account wording and pressure words. It compares the account in the email with the account I saved for that supplier. A different account stops the payment.
- **Checks stolen mailboxes.** SPF, DKIM and DMARC can all pass when a criminal steals a real mailbox. Hold still holds a signed sender that asks for a new bank account, flags a new mailbox on the same domain, a fake `Re:` with no thread headers, a reply chain from another domain and a QR code payment request.
- **Reads QR codes in email images.** Hold decodes attached, inline and remote email images with zxing-cpp and Pillow. It pulls out the payee, UPI ID, bank account, bank name and amount, compares the account with the saved supplier account, and shows the decoded text in the finding and the evidence pack. It fetches up to 3 remote images safely (each up to 1.5 MB), and a QR link that opens another domain is flagged. QR links are also checked with the link reader when the check runs online.
- **Reads every attached file and file link for malware.** Hold checks the real file type, not only the name. It flags a file with two endings like `invoice.pdf.exe`, an archive with a hidden program, a script, a PDF with JavaScript, launch actions or embedded files, and a fake PDF that is not a PDF.
- **Checks Office files for hidden content.** For `.docx`, `.xlsx` and `.pptx` files, Hold checks for a hidden macro project, embedded programs or web pages, and an outside template or link to a macro file.
- **Opens locked PDFs and Office files safely.** If the sender wrote the password in the same email, Hold reads it. If the password came in another message, the user can type it in the password box on the check page or send it in the API. Hold tries it in memory only, scans the opened file, and never saves the password in the file record. If the password is unknown, Hold notes that the file is locked and does not false-flag it.
- **Checks images for hidden threats.** Hold reads the real image header, dimensions and metadata. It flags a fake image, an image bomb, script words in metadata, and a program, archive, PDF or script appended after the image end. It checks images attached to the email, inline images in the email body, and images embedded inside Office files.
- **Checks Windows programs for ransomware behaviour.** Hold parses Windows PE files as data and flags shadow copy deletion, backup deletion, recovery disabling, event log clearing, hidden PowerShell, ransom note words, high-entropy packed sections and hidden programs after the code. It also flags `.efi` files and zip bombs without unpacking them.
- **Checks disk images and large files read-only.** Hold reads MBR and GPT partition signatures, ISO 9660 file lists and UEFI firmware volume signatures in disk image files. It scans every byte of large files in a stream for high-signal malware and script markers and hashes the whole file with SHA-256. It never mounts, opens or runs the file. Use `python -m hold.cli scan PATH` for a large file or disk image.
- **Checks a pasted SMS or call transcript.** The `/message` page and `python -m hold.cli message` check words for requests for a code or PIN, remote control app requests, urgent transfers, gift cards, crypto promises, bank impersonation, prize bait and short links. Hold cannot listen to a live call or read a phone inbox.
- **Reads SMS on an Android phone.** The Hold Phone Guard Android app reads incoming SMS with the user's permission, checks each SMS on the phone and sends a HOLD or CHECK notification. It can scan the last 30 SMS in the inbox. It can also check a pasted or spoken call transcript. It does not record live call audio, send SMS or upload messages. Download it at `/message` or `/static/HoldPhoneGuard-1.0.apk`. The source is in `android/`.
- **Checks AI writing style as a cue.** Reports and the message checker list common AI-writing style cues. This is a cue list, not proof, and it does not change the verdict by itself.
- **Audits one computer locally, read-only.** `python -m hold.cli endpoint` lists browser cookie and login files, flags files other users can read, checks startup entries for active scripts, and checks running processes for remote control tools, crypto miners and browser debug ports. It does not decrypt cookies or passwords, does not change files and does not stop a running program.
- **Shows an approximate sender location when the IP is public.** Hold shows the sender IP, approximate city, region, country, internet provider and network number, with a clear note that it is an estimate. A VPN, proxy, mobile network or mail host can hide the real location, and Hold labels hosting, webmail and VPN exits when known. For example, Gmail sends mail through Google servers in other countries, so the city shown is the Google server's city, not the sender's city.
- **Reads where links really go.** For up to three external links in an email, Hold fetches a small part of the destination as data: up to 2 MB from each link, following up to four redirects. It never runs JavaScript, never opens a file and blocks private network addresses and odd ports. It catches a link that promises a document but opens a web page, a file behind a link with malware signs, and an unknown page that asks for a password. It skips known document viewers such as Google Drive, SharePoint, DocuSign, Dropbox and Box.
- **Keeps evidence.** Hold stores the original email, a SHA-256 hash, a hash-chained custody log, a JSON report, a PDF evidence pack and a one-page bank recall letter with the case details filled in. The JSON report includes the link read results.
- **Gives staff a call step.** Save the supplier phone number I already know, print a one-page call sheet with the questions to ask, and log the call outcome with the case and notes. If the supplier made no request, the email is fraud.
- **Blocks mail before delivery.** As an SMTP mail gateway, Hold checks each message before the mail server sees it. A HOLD message gets a 550 rejection. Clean mail is forwarded. With `--block-check`, CHECK mail is blocked too.
- **Watches a mailbox.** Over IMAP, Hold checks unread mail and moves risky messages into `Hold/Hold` and `Hold/Review` folders. This happens after delivery; it does not block at the gateway.
- **Checks a mailbox or domain on a schedule.** A mailbox watch checks unread mail with the same engine and writes an alert for HOLD or CHECK. A domain watch checks live registry data for new lookalike domains and writes an alert with the registration date and registrar. Watches run through a scheduler that calls `/api/cron/watch`.
- **Sends alerts.** When a watch finds a risk, Hold records the alert in the workspace, calls the workspace webhook if one is set, and emails the alert address saved in Settings through Brevo. Hold also sends a welcome email when a workspace is created and a new-workspace notice to the owner address.
- **Protects patient records.** The encrypted vault has role sign-in for admin, doctor, nurse and reception, AES-256-GCM charts, visit notes, lab results, appointments, record versions, a hash-chained audit log, encrypted backup with restore check, and JSON and PDF export.
- **Checks the server.** The server guard looks at SSH settings, open ports, firewall, empty password accounts, world-writable files, risky cron jobs, data folder permissions, backup age, disk space and pending updates. It gives exact next steps and a PDF report.
- **Finds lookalike domains.** The radar builds variants of my domain and checks which ones are registered.
- **Works offline after an incident.** The first-response kit scans a folder or mounted drive for ransomware notes, ransom file endings, plain-text patient files and recent changes, hashes every file and writes a custody log and PDF report.
- **Checks hospital-specific attacks.** Hold flags patient-record extortion, ransom and crypto demands, staff password lures and supplier invoice fraud.
- **Keeps the free test fair.** Each visitor, workspace or installed copy gets 25 checks a day. The count resets the next day. After the limit, wait until tomorrow or use the Email me link. A self-installed copy can take a signed licence key to raise the daily limit after payment.

## What it brings to a business

**A clear answer before money leaves.** A staff member does not need to read SPF or DMARC records. Hold gives one word: HOLD, CHECK or OK. Each finding says what Hold saw and what to do next. That is the difference between a payment stopped and a payment gone.

**A check that knows the supplier.** Most invoice fraud works because the account number changed. Hold remembers the account and domain I saved for each supplier. A new account in an email becomes a HOLD, not a routine payment.

**Proof for the bank and the police.** A screenshot is weak evidence. Hold keeps the original email, its hash and a custody chain that shows whether anyone edited the record. The PDF pack and recall letter carry the case ID, sender, account, amount and findings. The bank gets the facts it needs to freeze the beneficiary account and start a recall.

**A phone call built into the process.** A scanner cannot read the mind of the person whose mailbox was stolen. Hold prints the saved number and the questions to ask. The staff member calls and logs the answer. That one step stops the cases that pass every technical check.

**Patient records that stay private and recoverable.** The vault encrypts charts before they reach the database. Reception sees demographics and appointments only. Every edit keeps an old version. Every action goes into an audit chain. One command makes an encrypted backup and checks the restore. If a laptop or server is stolen, the records are not plain files.

**A safer server and mail path.** The gateway blocks risky mail before delivery. The guard shows the weak places on the server and how to fix them. The watcher gives a small team labels in Gmail without a mail administrator.

**A shared cloud workspace.** An organisation gets one workspace with members and roles (owner, admin, analyst, viewer), shared suppliers, a shared case list, API keys, webhook alerts, mailbox watches and lookalike-domain watches.

**Free test: 25 checks a day.** Each visitor, workspace or installed copy gets 25 email checks a day. The count resets the next day. When the limit is reached, wait until the next day. For a business that needs more, use the Email me link on the site. After payment is confirmed, I raise the daily limit or issue a signed licence key for an installed copy. No card is charged from the site.

**Alerts before the payment leaves.** A mailbox watch reads only unread mail over IMAP, checks each message with the same engine, and writes an alert for HOLD or CHECK. A domain watch checks live registry data for new lookalike domains. Every alert is kept in the workspace and sent to the team webhook and alert email if set. A scheduled runner calls `/api/cron/watch` with the cron secret; GitHub Actions and Vercel cron both call it.

**Lower cost than a security team, without locking out the cloud.** Hold runs as a hosted cloud app at hold-woad.vercel.app, and it can also run on a small office computer or fully offline. The payment check, supplier list, mailbox watcher, server guard, patient vault and evidence pack sit in one place. A small clinic or supplier gets the first real check it has ever had.

**Where a bank fits.** A bank's security stack checks mail and endpoints. Hold adds the payment step: it compares the beneficiary account in the email with the supplier account on file, flags a changed account even when SPF, DKIM and DMARC pass, and gives the fraud desk an evidence pack and recall letter it can act on. A bank can call the API at `/api/v1/check` before a payment is released, run Hold inside its own private cloud, or offer it to business banking customers. A pilot with one accounts-payable team can measure stopped payments and recall time.

## What the numbers say

Hold does not have a paid customer study yet, so I will not invent a savings percentage. These are real reported losses from public sources. They show the size of the problem Hold is built to stop.

- The FBI 2025 Internet Crime Report records **24,768 business email compromise complaints** and **$3,046,598,558 in reported losses**. That is about **$123,000 per complaint**. BEC is the second costliest crime type in the report. **86 per cent** of those payments left by wire transfer. ([FBI IC3, 2025](https://www.ic3.gov/AnnualReport/Reports/2025_IC3Report.pdf))
- In the 2025 AFP Payments Fraud and Control Survey, **63 per cent** of organisations named business email compromise as the top avenue for payments fraud. **79 per cent** named spoofed email as the most common form. Invoice fraud rose from **14 per cent** in 2023 to **24 per cent** in 2024. ([AFP survey, 2025](https://www.truist.com/content/dam/truist-bank/us/en/documents/info/cci/2025-afp-payments-fraud-control-survey-report-key-highlights.pdf))
- INTERPOL's African Cyberthreat Assessment Report 2026 says **West Africa is the most active region in the world for business email compromise detections**. ([INTERPOL, 2026](https://www.interpol.int/content/download/24663/file/INTERPOL%20AFRICAN%20CYBERTHREAT%20ASSESSMENT%20REPORT%202026.pdf))
- In Nigeria, NIBSS reported **67,518 digital payment fraud cases** and **N25.85 billion lost** in 2025. Internet banking was about **7 per cent of the cases** and about **52 per cent of the money**, N13.37 billion. ([NIBSS, 2025](https://nibss-plc.com.ng/digital-payment-fraud-drops-51-to-n25-85b-lagos-accounts-for-63))
- In healthcare, Microsoft reported **3,575 weekly attacks** on healthcare organisations and a **38 per cent increase** in one year. ([Microsoft Source EMEA, 13 March 2026](https://news.microsoft.com/source/emea/features/healthcare-under-attack-why-cybersecurity-is-now-critical-care))
- Palo Alto Unit 42 tied **285 domains** to one BEC actor, many made to look like banks and companies. ([Unit 42, Operation Falcon II](https://unit42.paloaltonetworks.com/operation-falcon-ii-silverterrier-nigerian-bec/))

I also wrote the full threat coverage and test status against each attack type, with the African data and sources, in [docs/security-tests.md](docs/security-tests.md).

The simple arithmetic for a small business: one stopped BEC payment at the IC3 average is about **$123,000 kept**. One clinic that stops one fraudulent invoice in a year covers the time spent checking email many times over. The 2025 AFP survey shows the problem is common: spoofed email and invoice fraud are not rare events, they are the main route for payments fraud.

## Real results on real emails

I ran Hold on **118 real phishing emails** from the public PhishingPot dataset with live DNS and RDAP checks on. **76 came back HOLD, 39 came back CHECK and 3 came back OK.** The three OK messages had no failed authentication check, no mismatched link and no payment demand.

The `demo` folder has three real phishing emails from PhishingPot (CC BY-NC 4.0, collected by honey pots and anonymised by its maintainer). I did not write or edit them. Verdicts from a live run against real DNS:

- `real-payment-lure.eml`: a PayPal charge and invoice lure from a free Gmail address. Verdict CHECK. A payment request from free mail, an expired DKIM signature, pressure words and a generic greeting.
- `real-cloud-suspension.eml`: a fake cloud storage suspension from a domain with no SPF, DKIM or DMARC. Verdict HOLD. No SPF, no DKIM, no DMARC, links to another domain, pressure words.
- `real-payout-lure.eml`: a fake crypto payout claim. Verdict HOLD. Broken DKIM, DMARC failed, links to another domain.

After the last file and link checks, I tested these live:

- A real LinkedIn email: **OK, 0 flags**.
- A real friend's offer email with a fake `.pdf` link to an HTML installer: **HOLD, high fake-file finding**.
- A real public PDF link: read, **clean**.
- A link that says `Offer letter.pdf` but opens a plain web page: **HOLD, high fake-file finding**.
- A locked PDF with JavaScript and the password in the email: **HOLD, high active-content finding**.
- A locked clean PDF with the password in the email: opened in memory, **clean**.
- A locked PDF with no password: noted, **not false-flagged**.
- A locked PDF opened with a password typed in the password box: **HOLD, high active-content finding**, and the password is not saved.
- A locked Office file with an embedded macro and a typed password: **HOLD, high macro finding**.
- A clean PNG image: **clean**. A fake JPG, an image with an EXE appended, an image with script metadata, and an image inside an Office file: **HOLD**.
- Fifteen real PDF files, including Google Docs exports, UNILAG documents and my CU Boulder I-20: **zero flags**.

Hold is one check, not a final verdict by itself. When money is on the line, call the person on the number I already have.

## Tools I used

| Tool | What it does here |
| --- | --- |
| Python 3.11 | The language of the project. |
| FastAPI and uvicorn | The web app. |
| Jinja2 | The HTML pages. |
| httpx | Reads the destination of up to three external email links as data (2 MB each), sends Brevo email alerts, and makes registry requests. |
| dnspython | TXT, MX and A lookups for SPF, DKIM and DMARC records. |
| dkimpy and cryptography | DKIM signature checks against the key in DNS. |
| RDAP (rdap.org) and WHOIS | Real registry data for domain date and registrar. No API key. |
| ReportLab | The PDF evidence pack, recall letter, call sheet and reports. |
| pypdf | Reads the PDF object tree for JavaScript, launch actions and embedded files without false flags from normal font names. It also opens a locked PDF in memory with a password from the email or the password box. |
| msoffcrypto-tool | Opens a locked modern Office file in memory with a password from the email or the password box, then checks the opened package for macros and embedded programs. |
| ipwho.is | Looks up the approximate city, region, country and internet provider for a public sender IP. The result is labelled as an estimate, not proof of a person's address. |
| Python zipfile and XML checks | Reads `.docx`, `.xlsx` and `.pptx` packages for hidden macro projects, embedded programs and external templates. |
| zxing-cpp 3.2.2 and Pillow | Reads QR codes in attached and inline email images and extracts the payment details. |
| SQLite and PostgreSQL | Stores suppliers, calls and cases locally, or in Postgres on a hosted server. |
| hashlib and HMAC | SHA-256 for the email, record versions and the custody chain; signed vault session cookies. |
| cryptography | AES-256-GCM for patient charts and encrypted backups; scrypt for password hashing; Ed25519 signed licence keys for higher daily limits on installed copies. |
| imaplib | Mailbox watcher: reads unread mail over IMAP and moves risky mail to Hold folders. |
| asyncio and smtplib | Mail gateway: checks SMTP mail and blocks risky mail with a 550 reply before delivery. |
| Subprocess and /proc | Server guard: reads SSH settings, listening ports, cron jobs, permissions and disk state. |
| Brevo | Sends workspace welcome email, new-workspace notice and HOLD/CHECK alert emails when configured. |
| OWASP ZAP 2.17.1 | Active scan of the local app. Result: 0 high, 0 medium, 1 low. |
| bandit | Python code scan. Result: 0 high, 3 medium, 19 low; the medium findings are the mail gateway binding to all interfaces so a mail server can reach it. |
| OSV | Vulnerability database check for the pinned dependency. Result: 0 advisories. |
| pytest and Android Java test | 113 Python tests, including real phishing emails, QR payment images, remote QR image decoding, fake PDF links, malicious PDF and attachment parsing, locked PDFs and Office files, image payloads, disk image ISO checks, firmware volume detection, PE ransomware command markers, zip bombs, a 33 MB stream scan, real legitimate PDF files, link destination checks, hidden Office macros, a signed message that fails after one character changes, AI style cues, SMS and call text checks, endpoint audit checks, and lost temp-file recovery. 17 Java tests cover the same SMS and call rules inside the Android app. |

The full tool notes and install steps are in [docs/security-tools.md](docs/security-tools.md). The threat coverage, test status for each attack type and the African threat data behind it are in [docs/security-tests.md](docs/security-tests.md).

Hold does not upload emails or attachments to an outside malware checker. It reads the files itself. For up to three external links in a check, Hold fetches the destination as data from the site the link points to, such as a file-sharing host; it never runs that page or file. It also fetches up to three remote images when the check runs online to read QR codes in them. It blocks private network addresses. Hold sends alert and workspace emails through Brevo only when email is configured.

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

Save the suppliers I pay so Hold can catch a changed account number:

```bash
python -m hold.cli suppliers add --name "Acme Supplies" --domain acmesupplies.com --bank "Zenith Bank" --account 0123456789 --phone "0803 555 0199"
```

On the website, upload the original `.eml` file or paste the full email with headers. In Gmail on a computer, open the message, click the three dots and choose Download message. In Outlook, choose More actions then Save as file. Then upload that file.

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

On a local install, cases, suppliers and the patient vault stay in files and SQLite on that machine. On cloud hosting, serverless disks are wiped between requests, so set `HOLD_DB_URL` to a Postgres connection string and Hold keeps cases, suppliers, the original email and the custody log in the `hold_app` schema. The evidence PDF and recall letter are rebuilt from the saved case when the temp file is gone. Keep `.env` and `.env.*` out of Git. Use `.env.example` for the variable names and keep real keys and database passwords in the hosting environment or the local `.env` only.

## Mailbox watcher

Hold can read a mailbox over IMAP, check every unread email, and move the risky ones into folders that act as labels in Gmail: `Hold/Hold` for a red HOLD and `Hold/Review` for CHECK. The mail is moved after it arrives; Hold does not block it at your mail gateway. Set `HOLD_IMAP_HOST`, `HOLD_IMAP_PORT`, `HOLD_IMAP_USER` and `HOLD_IMAP_PASSWORD` in the environment. For Gmail, use an app password from your Google account, never your real password. Then run it every five minutes from cron:

```
*/5 * * * * cd /srv/hold && python -m hold.cli watch --once >> /var/log/hold-watch.log 2>&1
```


## Cloud team workspace and watches

Open `/team` to create a workspace or sign in. `/app` redirects to the same workspace pages. The owner can add members on `/team/members`, create API keys on `/team/keys`, set a webhook and alert email and see the larger-plan email button on `/team/settings`, and add watches on `/team/watches`. Team suppliers live on `/team/suppliers`. Suppliers saved while signed in belong to that workspace and are used for every team check.

The team API is `POST /api/v1/check` with an `X-API-Key` header. A workspace key starts with `hld_`; the master `HOLD_API_KEY` still works for the public API. Optional form fields `expected_account`, `expected_bank` and `expected_domain` check the payment details in the email against what the caller expects. The response includes the verdict, score, findings, case ID, report JSON URL, evidence PDF URL and the checks left for the workspace. The JSON report includes `link_scans`.

How a higher daily limit is switched on: the customer uses the **Email me** link on `/limits` or in Settings and tells me how many checks a day the team needs. The workspace id is in Settings and in the message. I send an invoice by email. After payment is confirmed, the deployment owner raises the workspace daily limit with the master API key. No payment link is shown on the site, and no card is charged automatically.

Set `CRON_SECRET` on the deployment and call `GET /api/cron/watch` with `Authorization: Bearer <secret>` or `?secret=<secret>`. The scheduled runner checks every active mailbox and domain watch across all workspaces and records each result on the watch. With `HOLD_DB_URL` set, workspaces, watches, alerts and keys are stored in Postgres in the `hold_app` schema. Watch mailbox passwords are stored encrypted with the vault key.

Alert email is sent through Brevo when `HOLD_BREVO_API_KEY` and a verified `HOLD_MAIL_FROM` are set. If no alert email is saved for the workspace, Hold keeps the alert on the site and calls the webhook if one is set.

On a server, the local CLI watcher still runs with:

```
*/5 * * * * cd /srv/hold && python -m hold.cli watch --once >> /var/log/hold-watch.log 2>&1
```

## Lookalike radar

`python -m hold.cli radar yourdomain.com` builds the usual imitations of my domain: one letter added, one letter removed, a hyphen or prefix like `verify-`, and other endings like `.ng`, `.com.ng`, `.co` and `.xyz`. It checks every variant against RDAP and lists the ones that are registered, with their creation date and registrar. A live run on example.com checked 25 variants and found 5 registered lookalikes. If RDAP has no record for a domain ending, Hold asks the registry WHOIS server instead.

## Bank recall letter

Every checked email case has a bank recall letter as PDF: `/case/{id}/recall-letter.pdf`. It carries the case ID, the original email hash, the bank account and amount from the fake email, the sender, the subject and the findings. The account name, bank name, date and signature stay blank for the account holder to fill and sign. It asks the bank to freeze the beneficiary account and start a recall.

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
- VirusTotal and large sandboxes can scan a password-protected file when the password is supplied, but they upload the document to an outside service. Hold reads files locally and does not upload them to a malware checker.

The place Hold fits: the small clinic or firm that has no security team and no one to read headers. It runs as a cloud workspace for the team, or from one folder on an office computer where local data is needed. The offline first-response kit can run from a USB stick on a computer with Python installed. It hands over proof a bank, the police or a data protection officer can read.

What is still not done, plainly:

- Hold does not dial the supplier for me; it prints the call sheet and keeps the call log, and a person makes the call.
- Hold does not block mail inside a free personal Gmail inbox without mail routing. The IMAP watcher labels risky mail after delivery; only the mail gateway blocks before delivery, and it needs a server with port 25 or a mail routing rule.
- A HOLD is evidence for a decision, not a legal finding.
- A remote QR image is fetched only when the check runs online, up to 3 images per check and each up to 1.5 MB. An image behind a private address or blocked port is skipped. A blurry or cut-off QR image cannot be read.
- Hold reads up to three external links and up to 2 MB from each; a link that times out, asks for a login, or is larger than that is not fully inspected.
- A locked PDF or modern Office file is opened only when the sender wrote the password in the same email, the user types it in the password box, or the file uses an empty owner password. A locked file with an unknown password is noted and not read. Old `.doc`, `.xls` and `.ppt` unlock support depends on the format and was not tested on real files.
- A perfect email from a stolen mailbox with the same bank account, no bad link and no unusual request can still pass. When money is on the line, call the person on the number I already have.
- Hold does not make a bit-level copy of a physical drive. That needs a write blocker and a computer connected to the drive. Hold can scan an existing disk image file read-only with `hold scan disk.img`, including large images, MBR and GPT structure, ISO file lists, UEFI firmware volume warning and a full-byte marker scan. It does not mount or boot the image, does not parse every file system inside it, and does not verify firmware signatures or Secure Boot.
- Hold checks images for fake headers, metadata scripts, decompression bombs and appended programs. It does not prove that an image has no hidden steganography, and it does not upload files to a full antivirus service.
- Hold does not stop file encryption, decrypt ransomware files, remove a running program or watch files in the background. Use a managed endpoint protection tool for that.
- Hold cannot listen to a call or check who owns a caller number. The `/message` page and `hold message` command check words a person pastes in.
- The Android app reads incoming SMS only after the user grants SMS permission. It does not work on an iPhone, because iOS does not allow apps to read SMS or record calls. The Android app uses Android speech typing for a spoken transcript; it does not record live call audio. Android 10 and newer block third-party call recording. The app's rule logic and APK manifest were tested here, but I did not test it on a physical Android phone.
- The AI writing style check lists style cues. It is not proof that AI wrote a message. A clean, well-written message can pass when it has no fraud sign.
- `hold endpoint` is a read-only local audit. It does not decrypt browser cookies or password managers, does not change files and does not stop a process.
- The public cloud upload accepts an email up to 2 MB because of the host limit. Use the local command `hold scan PATH` for large files or disk images.
- Hold shows an approximate IP city, country and provider when the sender IP is public. It cannot reveal a real location behind a VPN, proxy or mail provider, and it does not claim to. A Gmail message often shows a Google server city in another country, such as Helsinki for a sender in Nigeria; the report now explains this on the page.
- The mail gateway has no STARTTLS of its own yet. Run it on the mail server or a private network, and let the mail server or a TLS proxy handle encryption on the public side.
- The server guard is read-only. It reports weak spots, it does not patch software or remove viruses.
- The patient vault does not run its own scheduled backup service, and a Postgres vault needs the database's own backup tool.
- Hold has not had an outside human security review or a paid clinic pilot yet.

## Install it on your own server

Hold runs on one machine in the network. It only needs outbound DNS and HTTPS for the registry lookup. The emails, the database and the evidence packs stay in one data folder on that machine.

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

Set the environment from `.env.example`: `HOLD_DATA_DIR` (where cases live), `HOLD_OWN_DOMAINS` (my own domains to catch lookalikes), `HOLD_DNS_TIMEOUT` and `HOLD_HTTP_TIMEOUT`. Back up the data folder; it holds the supplier list, the case database, the vault database, the vault key and every evidence pack.

Add the first vault admin user, then open `/vault`:

```bash
python -m hold.cli vault add-user --email admin@yourclinic.com --name "Your Name" --role admin
```

For a real clinic, set `HOLD_VAULT_KEY` (32 random bytes in base64) and keep a copy of it off the machine. Without it, Hold creates `data/vault.key` on first run.

A self-installed copy starts on the same free limit: 25 checks a day. For a higher daily limit, a signed licence key can be placed in `HOLD_LICENSE_KEY` or saved as `data/hold-license.key`. A key without a valid signature is ignored and the limit stays at 25 a day.

### How a paying customer gets a licence key

I keep the Ed25519 signing key off GitHub in a private file. To make a key for a paying customer:

```bash
python3 tools/issue_licence.py --id "customer-001" --daily-limit 1000 --expires 2027-12-31 --private-key-file /path/to/hold-licence-private-key.txt
```

The `--id` can be a short alias instead of the customer's real name. The command prints one line: the signed licence key. Send that line to the customer. Never commit the private key.

The customer uses the key in one of two ways:

- **Self-installed copy:** put the key in `.env` as `HOLD_LICENSE_KEY=<key>`, or save the key text as `data/hold-license.key` in the Hold data folder. Restart Hold. The dashboard and daily check limit use the signed daily limit. An expired, edited or fake key is ignored and the limit falls back to 25 a day.
- **Cloud workspace:** send me the workspace ID and the daily limit after payment. I set the plan through the master API, which changes the workspace daily limit. The workspace ID is shown on the dashboard.

For example, a customer who needs 1,000 checks a day for one year gets a key with `daily_limit=1000` and an expiry date. A key with `daily_limit` below 25 is rejected. No card is charged from the site; payment is arranged directly, and the key is sent after payment is confirmed.

## Mail gateway: block phishing before delivery

The gateway is a small SMTP server that sits in front of the real mail server. Every message is checked by the same Hold engine before the mail server sees it. A HOLD message gets an SMTP 550 reply and is not delivered. A clean message is forwarded to the real mail server. With `--block-check`, CHECK messages are blocked too. Every checked message is saved as a Hold case with its evidence pack.

```bash
python -m hold.cli gateway --host 0.0.0.0 --port 2525 --upstream 127.0.0.1:25 --data-dir /var/lib/hold
```

How to put it in front of real mail:

- Own mail server (Postfix, Zimbra, MDaemon, Mailcow): set the mail server to relay all outbound and inbound mail through Hold on port 2525, or make Hold the inbound MX target on the network and set `--upstream` to the real mail server. In Postfix, set `relayhost = [127.0.0.1]:2525` and `mydestination =` for a relay, or use `content_filter` for one-way checking.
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

The guard is read-only. It reports weak spots, it does not patch software, remove viruses or fix an unknown vulnerability. After a check, run the suggested command or hand the PDF to an IT person. Run it daily with the timer in `deploy/hold-guard.timer`.

## One-script server install

On Debian or Ubuntu as root, from the project folder:

```bash
sudo ./scripts/install-server.sh
```

It installs Hold to `/opt/hold`, creates a virtual environment, copies `.env.example` to `.env`, and sets up the web app, the server guard timer (daily) and the mailbox watcher timer (every five minutes). The mail gateway service is installed but left off until the mail server is ready; turn it on with `sudo systemctl enable --now hold-gateway` and then point the mail server or Gmail routing at port 2525. The unit files are in `deploy/`.

## API

- `POST /api/v1/check` with a `.eml` file or `{"raw": "..."}` JSON and an `X-Api-Key` header: returns verdict, score, findings and case link
- `GET /api/cron/watch` with the cron secret: run active mailbox and domain watches
- `GET /healthz` returns `{"ok": true}`
- `GET /` the check page
- `POST /check` with a `.eml` file or `raw` text
- `GET /case/{id}` the report page
- `GET /case/{id}/evidence.pdf` the evidence pack
- `GET /case/{id}/recall-letter.pdf` the bank recall letter
- `GET /case/{id}/report.json` the JSON report
- `GET /hospitals` the hospital checks page
- `GET /suppliers`, `POST /suppliers/add`, `POST /suppliers/{id}/delete`, `GET /suppliers/{id}/call-sheet.pdf`, `POST /suppliers/{id}/call-log`

Every form carries a one-time token in a cookie and a hidden field. A post without it gets a 403.

## Sources

- FBI IC3, 2025 Internet Crime Report: https://www.ic3.gov/AnnualReport/Reports/2025_IC3Report.pdf
- INTERPOL, African Cyberthreat Assessment Report 2026: https://www.interpol.int/content/download/24663/file/INTERPOL%20AFRICAN%20CYBERTHREAT%20ASSESSMENT%20REPORT%202026.pdf
- AFP, 2025 Payments Fraud and Control Survey: https://www.truist.com/content/dam/truist-bank/us/en/documents/info/cci/2025-afp-payments-fraud-control-survey-report-key-highlights.pdf
- Palo Alto Unit 42, Operation Falcon II: https://unit42.paloaltonetworks.com/operation-falcon-ii-silverterrier-nigerian-bec/
- NIBSS, digital payment fraud 2025: https://nibss-plc.com.ng/digital-payment-fraud-drops-51-to-n25-85b-lagos-accounts-for-63
- Microsoft Source EMEA, healthcare under attack, 13 March 2026: https://news.microsoft.com/source/emea/features/healthcare-under-attack-why-cybersecurity-is-now-critical-care
- PhishingPot dataset: https://github.com/rf-peixoto/phishing_pot

## Self-hosted Hold Platform and endpoint agents

I also built a self-hosted Hold Platform backend and endpoint agents for businesses that want to run their own fleet console.

- **Platform backend + dashboard**: multi-tenant organisations, roles, one-time device enrollment, policy versioning, report upload, risk scoring, alerts, audit log, and Microsoft 365 / Google Workspace mail connectors that reuse the existing Hold email engine. It ships with Docker Compose and a Helm chart. Run steps, live-tenant requirements and status labels are in `platform/README.md`; the threat model is in `platform/docs/threat-model.md`, and the signed update design is in `platform/docs/update-signing.md`.
- **Android agent (Kotlin)**: installed app and permission checks, risky combinations, patch level, developer mode, and file SHA-256 hashing. A separate optional `sms` flavor adds SMS rules for sideloaded or MDM builds; the standard flavor has no SMS permissions for Google Play. Source in `agents/android/`.
- **Desktop agent (Go)**: tested on Linux. Checks OS/kernel, packages, root/config permissions, hashes files locally, and can run locally installed ClamAV and YARA when policy enables them. Source and Linux build in `agents/desktop/`.
- **iOS limited client**: OS baseline, passcode/biometric check, MDM managed-config presence, local link/message check and an IdentityLookup message filter. No deep scanning. Source in `agents/ios/`.

**Unsigned builds warning:** builds from the CI workflows and local builds are unsigned unless I add signing secrets. Windows, macOS, Android and iOS show security warnings for unsigned software, and iOS/Android will not install unsigned or unprovisioned packages on a real device. Unsigned builds are for testing only. Do not deploy them to staff devices.

**Checksums:** SHA-256 checksums for the tested Linux Go agent (`agents/desktop/dist/`) and the locally built Android unsigned APKs (`agents/android/dist/`) are committed. Every GitHub Actions build workflow computes and uploads SHA-256 checksums beside its artifacts. Details and agent status labels are in `agents/README.md`.
