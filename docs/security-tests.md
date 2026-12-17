# Security checks, test coverage and limits

This file shows what Hold checks, what the automated tests cover and where the real limits are. It uses three simple labels:

- **Tested:** an automated test or a live end-to-end check passed.
- **Partly tested:** Hold covers one part of the attack, or the test used a safe sample.
- **Outside Hold:** Hold does not claim to stop this attack.

Last full test run: 17 December 2026. **154 automated tests pass** (149 in `tests/test_hold.py` and 5 in `tests/test_ml.py`), **8 platform API tests pass**, **17 Java tests pass** for Hold Phone Guard and the Android platform agent has its own JVM unit tests. The hosted app was also checked by hand.

## Real-data results

I ran Hold on **118 real phishing emails** from the public PhishingPot dataset with live DNS and RDAP checks on.

- **86 came back HOLD.**
- **29 came back CHECK.**
- **3 came back OK.** Those three had only an expired or missing DKIM result and no failed sender check, link mismatch or payment demand.

Two real legitimate emails, a LinkedIn new-device notice and a Polaris Bank security newsletter, came back **OK with 0 flags**.

I also tested the learned model on a held-out split with network checks off. Training used 100 PhishingPot emails and 140 SpamAssassin easy-ham emails; testing used 18 unseen PhishingPot emails and 60 unseen easy-ham emails.

- Unseen phishing, before the model: 14 CHECK, 1 HOLD, 3 OK.
- Unseen phishing, after the model: 14 CHECK, 2 HOLD, 2 OK.
- Unseen easy-ham, before the model: 16 OK, 42 CHECK, 2 HOLD.
- Unseen easy-ham, after the model: 34 OK, 24 CHECK, 2 HOLD.
- The LinkedIn new-device notice and Polaris Bank newsletter stayed OK with 0 flags before and after.

This is a small offline test on older public mail. The live model learns only from feedback labels in each workspace. I have not measured it on a large live customer mailbox, so I do not claim a general accuracy rate.

I also tested live behaviour with real files and links: a fake `.pdf` link to an HTML installer, a link that says `Offer letter.pdf` but opens a plain page, a locked PDF with JavaScript and the password in the email, a clean locked PDF, a locked PDF with an unknown password, a locked Office file with a macro, clean and fake images, and real legitimate PDF files.

## Attack coverage

### Malware and files

| Attack | What Hold does | Status |
| --- | --- | --- |
| Ransomware | Flags ransom and crypto extortion emails, patient-record leak threats and pressure words. Parses Windows PE files as data and flags ransomware markers such as shadow copy deletion, backup deletion, recovery disabling, event log clearing, hidden PowerShell, ransom note words, packed sections and hidden programs. Flags zip bombs without unpacking them. The offline first-response kit finds ransom notes, ransom file endings, plain-text patient files and recent changes, hashes every file, reports a recovery confidence and writes a custody log and PDF. `hold kit image` makes a read-only raw bit-level image with SHA-256 and a custody log. | **Partly tested.** Hold detects many known markers and the image tool was tested on an image file; it does not decrypt ransomware files, stop live file encryption or test a physical drive. |
| Viruses, worms and trojans | Reads attachment bytes as data. Flags runnable types, fake PDFs and fake images, archives with a runnable file or web page, archive bombs, documents with hidden programs, images with appended programs and files with active content. `hold scan PATH` streams large files and hashes every byte. | **Partly tested.** Hold is not a full antivirus engine with a large signature database. A new program with no known marker can pass. |
| Infostealers | Flags credential lures, fake login links, hidden scripts, runnable attachments and malware markers. `hold endpoint` audits one computer read-only: browser cookie and login files, world-readable files, startup scripts and running remote control tools, miners and debug ports. | **Partly tested.** Hold does not decrypt browser stores, watch files in the background or stop a running program. |
| Bootkits and firmware | Reads MBR and GPT signatures in disk image files, lists ISO 9660 files, flags UEFI firmware volume signatures and `.efi` files, and scans every byte of disk images for high-signal markers. | **Partly tested.** Hold does not verify UEFI Secure Boot keys or vendor firmware signatures and does not boot images. |
| Malware hidden in images | Checks image headers, dimensions, metadata and bytes after the image end. Flags fake images, image bombs, script metadata and appended executable, archive, PDF or script data. Covers attached, inline and Office-embedded images. | **Tested for these checks.** Hold does not prove that no hidden steganography exists. |

### Email fraud and social engineering

| Attack | What Hold does | Status |
| --- | --- | --- |
| Email phishing and credential phishing | Checks SPF, DKIM and DMARC, Reply-To, Return-Path, display name, domain age, link destinations, link text versus file type and versus brand name, login forms on unknown domains, brand lookalike domains and password or sign-in lures. | **Tested.** Real PhishingPot results are above. Automated tests cover real samples and synthetic phishing cases. |
| Fake invitations and shared documents | Reads forwarded headers and the quoted sender. Checks the service named in the message against the document host, the inviter address for cheap domains and long numeric names, random Slack workspace names, link text claiming a brand, and forwarder versus original sender. | **Tested.** Covers a forwarded Slack invite with an Evernote lure, a lookalike Slack domain, fake SharePoint and DocuSign invites, fake PayPal suspension and fake delivery lures, plus clean Slack, Microsoft, PayPal, DHL and Google Docs mail. |
| Business email compromise and invoice fraud | Compares the bank account in the email with the saved supplier account. Flags a changed account, a request to change bank details, a stolen real mailbox that asks for a new account, a mismatched Reply-To, a new mailbox on the same domain, a broken reply thread, a generic greeting and pressure next to a payment. | **Tested.** Account change, same account, Reply-To mismatch, display-name claim, authenticated sender bank change, thread hijack and fake `Re:` tests pass. |
| QR code phishing | Reads QR codes in attached, inline and remote images, flags payment QR codes, compares the payee account with the saved supplier, and flags a QR link that opens another domain. Checks the QR link destination with the link reader. | **Tested for static, inline and remote QR images.** Hold reads up to 3 remote images and 3 link destinations per check and does not run scripts on the QR page. |
| Pretexting and vishing | Flags requests for a code, PIN or password, remote control app requests, urgent transfers, gift cards, crypto promises, bank impersonation, prize bait and short links in pasted SMS or call text. | **Partly tested.** Text checking works. Hold cannot listen to a live call or verify a caller number. |
| Smishing | Hold Phone Guard reads SMS on Android with permission, checks each SMS on the phone and sends a HOLD or CHECK notification. On iPhone and web, paste the SMS into `/message`. | **Tested for pasted SMS text and Android rule logic; needs a test on the target Android phone.** iPhone SMS reading is outside Hold. |

### Network, web and account protection

| Attack | What Hold does | Status |
| --- | --- | --- |
| Web attacks (SQL injection, XSS, CSRF, path traversal) | Uses parameterised queries, escapes output, requires a one-time form token, checks origin, sets CSP, frame, nosniff, referrer and permissions headers, and keeps static files inside the static folder. | **Tested for the tested attacks.** No independent human penetration test yet. |
| Supply chain | Flags outside Office templates and macro links, watches domains for lookalikes, checks DMARC and domain age, and compares supplier accounts. | **Partly tested.** Hold does not audit vendor source code or cloud accounts. |
| Server weak spots | The server guard checks SSH settings, open ports, firewall, empty passwords, world-writable files, risky cron jobs, data folder permissions, backup age, disk space and pending updates. `hold kit net` checks common open ports on a private network and writes a custody log. | **Partly tested.** Read-only report with exact fix steps; it does not exploit or patch the server or log in to devices. |
| Credential abuse, privilege escalation and sessions | Team accounts use salted password hashes, login errors do not reveal whether an email exists, roles limit writes, API calls need a key, organisations are isolated, cookies are HTTP-only and SameSite=Lax, and logout clears the cookie. | **Tested for role isolation and access checks.** No built-in MFA or high-volume login lockout; put internet-facing deployments behind a reverse proxy with rate limiting. |
| Machine-written phishing | Uses checks that do not rely on bad grammar: sender authentication, link destination, account change, saved supplier account, reply header checks, brand mimicry and attachment bytes. Adds writing-style cues as a hint only. A sparse logistic regression model learns from workspace phishing and legitimate feedback labels, changes the score by at most +10 or -8, never removes a rule finding, and cannot lower a score with a high-risk finding. | **Tested in unit tests and a held-out offline split.** The model needs 8 labels with at least 2 per class. It is not tested on a large live customer mailbox. Style cues are not proof and never change the verdict by themselves. |

## Limits and things Hold cannot do

- **A physical drive copy needs a computer connected to the drive.** `hold kit image` reads a block device or image file read-only and refuses a mounted block device. Use a hardware write blocker for forensic work. It writes a raw DD image, not an E01 container. Hold cannot decrypt ransomware files or promise full recovery.
- **The network check is limited to private IPv4 ranges up to a /24.** It checks common open ports only, does not log in to devices and is not a full asset inventory. Scan only networks you own or have written permission to test.
- **A locked file with an unknown password cannot be read.** Hold tries a password written in the same email, typed in the password box or not needed. The password stays in memory only. Old `.doc`, `.xls` and `.ppt` files may need other tools.
- **No full antivirus and no live ransomware stop.** Hold does not upload files to VirusTotal and cannot stop file encryption or decrypt files. Use managed endpoint protection and tested backups.
- **Upload size differs by path.** The hosted page accepts an email up to 2 MB because of the host request limit. `hold scan PATH` streams large files. The email reader keeps each attachment up to 5 MB and up to 10 attachments in one email.
- **Link checks have limits.** Hold fetches up to 3 external links, up to 2 MB each, with up to 4 redirects. It reads the page as data, does not run JavaScript and cannot see a login page built only after a click or script. A timeout is noted, not guessed.
- **Sender location is an estimate.** A VPN, proxy, mobile network, webmail provider or mail host can hide the real location. A Gmail message may show a Google server city in another country, not the sender's city.
- **A stolen mailbox can still pass.** If a criminal sends a perfect email from a real mailbox with the same bank account, no bad link and no unusual request, Hold can miss it. Call the saved number before money moves.
- **The phone guard is Android only.** It reads SMS only after permission, does not work on iPhone, does not record live call audio and cannot listen to a live call.
- **No remote computer control.** Hold cannot inspect another computer from the cloud, decrypt browser cookies, stop a program or encrypt files back. `hold endpoint` audits the local computer read-only.
- **No firmware signature check.** Hold can spot a UEFI firmware volume and flag `.efi` files, but cannot verify Secure Boot keys or a vendor signature. Do not boot or flash an untrusted image.
- **No independent human security review yet.** Automated tests and scans are not a penetration test.
- **Outside Hold:** live vishing, iPhone SMS reading, DDoS floods, network interception, live ransomware stop, endpoint malware removal, UEFI signature verification and full vendor software supply-chain audits.

## How to run the tests

```bash
python3 -m pytest -q tests/test_hold.py tests/test_ml.py
PYTHONPATH=platform:. python3 -m pytest -q tests platform/tests/test_platform.py
python3 -m hold.cli scan suspicious.pdf --password "the-password"
python3 -m hold.cli scan disk.img
python3 -m hold.cli message "Send me the OTP now" --kind call
python3 -m hold.cli endpoint
```

The `message` command and `/message` page check pasted SMS or call words. The `endpoint` command audits the local computer read-only and changes no files. The `scan` command prints the verdict, file size, SHA-256 hash, findings and notes without mounting, opening or running the file.

## Sources

1. INTERPOL, African Cyberthreat Assessment Report 2026 and news release, 3 August 2026.
2. INTERPOL, 2025 Africa Cyberthreat Assessment Report news release, 23 June 2025.
3. INTERPOL, Operation Sentinel, 19 December 2025; Operation Red Card 2.0, 18 February 2026; Operation Serengeti III, 22 October 2026.
4. Sophos, The State of Ransomware in South Africa 2026, July 2026.
5. Kaspersky, 78% of South African SMBs encountered cybersecurity incidents, 31 August 2026.
6. NIBSS, digital payment fraud figures, 22 January 2026; FITC, Fraud and Forgeries Q3 2025.
7. GSMA, Mobile money fraud typologies and mitigation strategies, March 2024.
8. SABRIC, Annual Crime Statistics 2025, 2026.
9. EY, Africa Cybersecurity Threat Outlook 2026.
10. Verizon, 2026 Data Breach Investigations Report, Executive Summary.
11. World Economic Forum, Global Cybersecurity Outlook 2026.
12. TransUnion, H1 2025 Africa Digital Fraud Trends Report.
13. PhishingPot dataset: https://github.com/rf-peixoto/phishing_pot (CC BY-NC 4.0).
