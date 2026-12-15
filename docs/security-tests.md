# Hold security tests and threat coverage

I wrote this file to show what Hold checks, what I tested, and what Hold does **not** do. I mark each item as one of three states:

- **Tested — works:** an automated test or a live end-to-end check passed.
- **Partly tested:** Hold covers one part of the attack, or the test used a safe sample.
- **Not tested / outside Hold:** Hold does not claim to stop this attack, or the test needs hardware, a live person, or a service that is not part of Hold.

Last test run: 15 December 2026. **98 automated tests pass** in `tests/test_hold.py`, and I checked the live cloud app by hand.

## Why this matters in African businesses

I built these checks around the attacks reported against real people and businesses in Africa. The numbers below come from public reports.

- **Cybercrime losses in Africa more than doubled since 2024.** INTERPOL's African Cyberthreat Assessment Report 2026 puts reported losses at **USD 192 million in 2024 and USD 484 million in 2025**. It says AI is linked to **55 per cent** of reported cybercrimes in Africa, and **72 per cent** of surveyed countries reported scam centres. Online scams including phishing were **17 per cent** of reported cases, BEC **10 per cent**, data breach **11 per cent**, identity theft and financial fraud **14 per cent**, and ransomware or banking trojan stealers **7 per cent**. ([INTERPOL, 3 August 2026](https://www.interpol.int/en/News-and-Events/News/2026/INTERPOL-report-finds-AI-linked-to-more-than-half-of-cybercrime-in-Africa); [report](https://www.interpol.int/en/content/download/24663/file/INTERPOL%20AFRICAN%20CYBERTHREAT%20ASSESSMENT%20REPORT%202026.pdf))
- **West and East Africa carry cybercrime as more than 30 per cent of reported crime.** INTERPOL's 2025 report says ransomware detections in 2024 were highest in **South Africa (17,849)** and **Egypt (12,281)**, followed by **Nigeria (3,459)** and **Kenya (3,030)**. Suspected scam notifications rose by up to **3,000 per cent** in some African countries. ([INTERPOL, 23 June 2025](https://www.interpol.int/en/News-and-Events/News/2025/New-INTERPOL-report-warns-of-sharp-rise-in-cybercrime-in-Africa))
- **Mobile money fraud is a main street attack.** INTERPOL's 2026 report says **97 per cent** of surveyed countries reported mobile money fraud. In Kenya, SIM swap fraud rose **327 per cent** in 2025, with **more than 123,000 fraudulent SIM cards issued** and about **USD 3.8 million** drained from mobile wallets. ([INTERPOL 2026](https://www.interpol.int/content/download/24663/file/INTERPOL%20AFRICAN%20CYBERTHREAT%20ASSESSMENT%20REPORT%202026.pdf)) A GSMA survey of mobile money fraud in 34 countries found identity fraud in **90.38 per cent** of responses, social engineering in **88.46 per cent**, insider fraud in **86.54 per cent**, and SIM swap fraud in **78.85 per cent**. ([GSMA, 2024](https://www.gsma.com/solutions-and-impact/connectivity-for-good/mobile-for-development/wp-content/uploads/2024/03/GSMA-Fraud-Typologies-04-03-24.pdf))
- **BEC and digital extortion cost African businesses millions.** INTERPOL's Operation Sentinel in late 2025 covered **19 countries** and **574 arrests**, took down **more than 6,000 malicious links**, decrypted **six ransomware variants**, and linked cases to more than **USD 21 million** in losses from BEC, digital extortion and ransomware. ([INTERPOL, 19 December 2025](https://www.interpol.int/en/News-and-Events/News/2025/574-arrests-and-USD-3-million-recovered-in-coordinated-cybercrime-operation-across-Africa))
- **Nigeria's bank fraud numbers show why one changed account matters.** NIBSS reported **N52.26 billion** lost to digital payment fraud in 2024, including one **N31.1 billion** incident. Losses fell to **N25.85 billion** in 2025, with **67,518** cases. Lagos accounted for **63.43 per cent** of fraud activity. ([NIBSS, 22 January 2026](https://nibss-plc.com.ng/digital-payment-fraud-drops-51-to-n25-85b-lagos-accounts-for-63)) FITC's Q3 2025 report recorded **14,697 fraud cases**, up **38.8 per cent** from Q2. **9,601** cases were on computer or web channels, **2,699** on mobile and **1,597** at POS terminals. ([FITC, Q3 2025](https://fitc-ng.com/wp-content/uploads/2025/12/Q3-F-F-2025.pdf))
- **South African businesses are hit hard, and the way in is often email or a stolen password.** Sophos's 2026 South Africa ransomware report found compromised credentials as the root cause in **27 per cent** of attacks, exploited vulnerabilities in **25 per cent**, and malicious email in **22 per cent**. The median ransom demand was **USD 427,000**, **63 per cent** of attacks encrypted data, **58 per cent** paid, and **85 per cent** said the incident was the same event as their most significant identity attack. ([Sophos, July 2026](https://assets.sophos.com/X24WTUEQ/at/5jhs42gj95pssx6gr9k5nj/sophos-state-of-ransomware-in-south-africa-2026.pdf)) Kaspersky found **78 per cent** of South African SMBs had a cyber incident in the past year; social engineering hit **23 per cent**, while phishing, weak or stolen credentials and BEC each hit **18 per cent**. ([Kaspersky, 31 August 2026](https://www.kaspersky.co.za/about/press-releases/78-of-south-african-smbs-encountered-cybersecurity-incidents-over-the-past-year-kaspersky-research-shows))
- **The fraud often starts in a message, not in the bank app.** SABRIC's 2025 crime statistics put South African digital banking fraud claims at **R2.406 billion** in 2025, up from **R1.862 billion** in 2024. The banking app was the channel in **70.5 per cent** of claims. SABRIC says that in many cases the fraud began outside the bank when criminals impersonated a trusted organisation, created urgency and guided the customer through a payment. ([SABRIC, 2026](https://www.sabric.co.za/wp-content/uploads/2026/08/SABRIC-Annual-Crime-Statistics-Report-2025.pdf))
- **Ransomware in Africa is mainly a shutdown threat.** EY's Africa Cybersecurity Threat Outlook 2026 says ransomware was **25.9 per cent** of reported incidents in 2025, and that attacks in Africa target healthcare, municipalities, utilities, logistics and financial administration to stop services. ([EY, 2026](https://www.ey.com/content/dam/ey-unified-site/ey-com/en-za/insights/risk/documents/ey-africa-cybersecurity-threat-outlook-2026.pdf))
- **Global reports show the same direction.** Verizon's 2026 DBIR puts third-party involvement in **48 per cent** of breaches, up **60 per cent** year on year, and says vulnerability exploitation became the top entry point at **31 per cent**, ahead of stolen credentials at **13 per cent**. ([Verizon DBIR 2026](https://www.verizon.com/business/resources/executivebriefs/2026-dbir-executive-summary.pdf)) The World Economic Forum's Global Cybersecurity Outlook 2026 says **87 per cent** of leaders named AI-related vulnerabilities as the fastest-growing risk, and **77 per cent** reported an increase in cyber-enabled fraud and phishing. ([WEF, 2026](https://www.weforum.org/publications/global-cybersecurity-outlook-2026)) TransUnion's Africa research found consumers most often reported smishing (**39 per cent**), phishing (**36 per cent**) and vishing (**33 per cent**) as fraud schemes. ([TransUnion, H1 2025](https://www.transunion.co.za/content/dam/transunion/za/business/fraud-trends/H1-2025-TransUnion-Africa-Digital-Fraud-Trends-Report-Final.pdf))

## The attack tests

### Malware-based attacks

| Attack | What Hold does | Status | Test evidence |
|---|---|---|---|
| Ransomware | Flags ransom and crypto extortion emails, patient-record leak threats and pressure words. The offline first-response kit scans a folder or mounted drive for ransom notes, ransom file endings, plain-text patient files and recently changed files, hashes every file and writes a custody log and PDF. | **Partly tested.** Hold does not detect or decrypt every ransomware program, and it does not stop file encryption on a computer. | Automated extortion and health-data threat test; kit scan test; PDF custody chain test. A real ransomware binary is not run on purpose. |
| Viruses, worms and trojans | Reads attachment bytes as data. Flags runnable types such as `.exe`, `.scr`, `.bat`, `.cmd`, `.js`, `.vbs`, `.ps1`, `.hta`, `.lnk`, `.msi` and `.jar`. Flags a file named `.pdf` or `.jpg` that is really a Windows or Linux program. Flags archives with a runnable file or web page, scripts, macros, and documents with hidden programs appended after an image. Scans every byte of large files through `hold scan`. | **Partly tested.** Hold is not a full antivirus engine with a large signature database. A brand-new program with no known marker can pass. Worms spreading from one machine to another are outside Hold. | Tests pass for fake PDF, fake image, ZIP with EXE, image with appended EXE, image with script metadata, OOXML macro, OOXML external template, EICAR test marker, and a 33 MB file with a marker at the end. |
| Infostealers | Flags credential phishing, fake login links, hidden scripts, runnable attachments and files with malware markers. Keeps evidence for the bank and the police. | **Partly tested.** Hold does not inspect browser cookie stores, password managers or running computers. | Credential lure tests; login page on another domain test; script marker tests. |
| Bootkits and firmware implants | Parses MBR and GPT signatures in disk image files and lists ISO 9660 files. Flags script or malware keywords in the boot area and runnable files inside an ISO. Scans every byte of large disk images for high-signal markers. | **Not fully tested / outside Hold.** Hold does not verify UEFI Secure Boot, firmware signatures or a real boot-chain. It does not mount or boot a disk image. | Synthetic MBR and ISO tests pass. No real firmware sample was tested. |
| Malware hidden in images | Checks the real image header, dimensions, metadata and bytes after the image end. Flags fake images, image bombs, script words in metadata, and appended executable, archive, PDF or script data. Scans images inline in the email and images inside Office files. | **Tested — works for the checks above.** Hold does not prove that no steganographic payload exists; it flags unexplained hidden bytes after the image end and known active markers. | Clean PNG passes; fake JPG, PNG with appended EXE, PNG with metadata script, inline image in email, and image inside Office tests pass. |

### Social engineering and human attacks

| Attack | What Hold does | Status | Test evidence |
|---|---|---|---|
| Email phishing and credential phishing | Checks SPF, DKIM and DMARC, Reply-To, Return-Path, display name, link destination, link text versus real file type, login forms on unknown domains, and pressure or password words. | **Tested — works.** | **118 real phishing emails** from the public PhishingPot dataset: **76 HOLD, 39 CHECK, 3 OK**. The 3 OK messages had no failed authentication, no mismatched link and no payment demand. Automated tests cover real samples, a fake cloud suspension, a payout lure and a password-reset lure. |
| Business email compromise (BEC) and invoice fraud | Compares the bank account in the email with the saved supplier account. Flags a changed account, a request to change bank details, a stolen real mailbox that asks for a new account, a mismatched Reply-To, a new mailbox on the same domain, a broken reply thread, a generic greeting and pressure next to a payment. | **Tested — works.** | Account change, same account, Reply-To mismatch, display-name bank claim, authenticated sender bank change, thread hijack and fake `Re:` tests pass. |
| Quishing (QR code phishing) | Reads QR codes in attached and inline images. Flags payment QR codes, compares the payee account with the saved supplier, and flags a QR link that opens a different domain. | **Partly tested.** Static QR images in the email are read. A QR image loaded from an internet link is not decoded. A QR link is compared by domain; Hold does not open the QR link page unless it is also a normal link. | QR payment and QR link mismatch tests pass; one gap is documented below. |
| Pretexting | Flags payment, urgency, change-of-account and invoice wording, and checks who really sent the message. | **Partly tested.** Hold reads the message; it does not listen to a live conversation or a phone call. | Payment and urgency tests pass. No live social-engineering call test. |
| Baiting | Flags fake payout, cloud suspension, investment and urgent offer lures in the message, and follows links to see where they really go. | **Partly tested.** Hold does not have a full web reputation service or news-site scam database. | Real payout and cloud suspension samples tested; link destination tests pass. Fake baiting news sites are not in the test set. |
| Vishing (voice phishing) | Hold does not listen to phone calls. It can flag call-back wording and a phone number in an email, but it cannot verify a caller. | **Not tested / outside Hold.** | None. Use staff training and call-back to a saved number. |
| Smishing (SMS phishing) | Hold reads email, not SMS. | **Not tested / outside Hold.** | None. |

### Network and application attacks

| Attack | What Hold does | Status | Test evidence |
|---|---|---|---|
| Denial of service (DoS/DDoS) | Hold is an application behind the hosting provider. It counts daily checks, but it does not have its own burst rate limiter or DDoS filter. | **Not tested / outside Hold.** | No load or flood test was run. The hosting provider and firewall must handle floods. |
| Man-in-the-middle (MitM) | SPF, DKIM and DMARC show whether a message was altered or sent by an allowed server. Links are fetched with HTTPS where the site supports it. | **Partly tested.** Hold cannot stop a network attacker between a phone and a site. Use HTTPS and HSTS at the hosting layer. | SPF/DKIM/DMARC tests pass, including a one-character tamper in a signed message. No network interception test. |
| Web application attacks (SQL injection, XSS, CSRF, path traversal) | Uses parameterised database queries, escapes page output, requires a CSRF token for forms, checks the form origin, sets CSP, frame, nosniff, referrer and permissions headers, and never serves files outside the static folder. | **Tested — works for the tested attacks.** | Automated tests pass: SQL injection in login returns 401, stored `<script>` is escaped, missing CSRF token returns 403, path traversal returns 404, security headers are present. No independent human penetration test has been done. |
| Supply chain attacks | Flags outside Office templates and macro links, watches supplier domains for new lookalike domains, checks DMARC and domain age, and compares supplier accounts. | **Partly tested.** Hold does not audit vendor software builds, source code, npm or Python packages, or cloud accounts. | Office external-template test and lookalike-domain radar test pass. No software supply-chain audit test. |
| Server weak spots | The server guard checks SSH settings, open ports, firewall, empty password accounts, world-writable files, risky cron jobs, data folder permissions, backup age, disk space and pending updates. | **Partly tested.** It reads the server and gives steps; it does not exploit or patch the server. | Guard parser and scan tests pass. No live external server exploit test. |

### Identity and access attacks

| Attack | What Hold does | Status | Test evidence |
|---|---|---|---|
| Credential abuse and brute force | Team accounts have salted password hashes, login errors do not say whether an email exists, API keys are required for the API, and master admin calls need the master key. | **Partly tested.** Hold does not have MFA or a login lockout/rate limit built in; the hosting layer must slow brute force. | Wrong password, wrong API key, role limits and workspace isolation tests pass. No high-volume brute-force test. |
| Privilege escalation | Four workspace roles: owner, admin, analyst and viewer. Write actions check the role; a viewer cannot add members or change settings. | **Tested — works for role checks.** | Role and permission tests pass. No independent privilege-escalation audit. |
| Session hijacking | Session cookies are HTTP-only and SameSite=Lax; vault and team sessions are signed; logout clears the cookie. | **Partly tested.** CSRF and cookie tests pass; there is no device binding or token-theft detection. | Team and vault login/logout and role isolation tests pass. |

### AI and emerging attacks

| Attack | What Hold does | Status | Test evidence |
|---|---|---|---|
| AI-powered phishing and AI-written BEC | Uses checks that do not depend on bad grammar: sender authentication, link destination, account change, saved supplier account, reply-to and attachment bytes. Good writing does not pass a changed bank account. | **Partly tested.** A clean, well-written message with no payment demand, no mismatch and a passing sender can pass. Hold has no AI-text detector. | Real samples include clean authentication on a stolen or signed sender in the bank-change test. No AI-generated test set was measured. |
| AI model distillation | Hold has no trained machine-learning model of its own. | **Not applicable / not tested.** | None. |
| AI agent exploitation | Hold is a web app and API. It does not run an autonomous agent. API calls need a key. | **Not tested / outside Hold.** | None. |
| Vulnerability exploitation | Hold checks mail and files, not the patch level of every app on a network. The server guard reports pending updates and open ports. | **Partly tested.** Hold is not a vulnerability scanner or endpoint detection tool. | Guard server checks pass. No CVE exploitation test. |

## What Hold physically cannot do, or does not claim

These limits are real. I would rather write them here than let a business believe Hold covers them.

- **A physical drive copy needs hardware at the machine.** Hold cannot plug a cable into a drive from the cloud. A raw copy of a physical drive needs a **write blocker** and a tool such as `dd` on a computer at that machine. I added `hold scan PATH` for large files and disk image files. It hashes and reads every byte in a stream, parses MBR, GPT and ISO 9660 structure when present, and never mounts or boots the image. It does not copy a physical drive by itself.
- **A locked file with no password cannot be read.** Hold now has a password box on the check page and the API. It tries the typed password in memory only, never stores it, and can open locked PDFs and modern locked Office files. If the password is wrong or missing, the file stays unread and the case notes it. Old `.doc`, `.xls` and `.ppt` unlock support depends on the file format and was not tested on real files.
- **No full antivirus engine.** Hold uses content checks, structure checks and a small set of high-signal markers, including the EICAR test string. It does not upload files to VirusTotal and does not have an endpoint agent. A brand-new binary with no marker can pass.
- **Cloud uploads are smaller than local scans.** The public website accepts an email file up to **2 MB** because the web host has a request limit. The local command `hold scan PATH` streams large files from disk. Hold's email reader keeps each attachment up to 5 MB, up to 10 attachments in one email.
- **Link and page checks have limits.** Hold fetches up to **3 external links** in one email, up to **2 MB** from each link, with up to **4 redirects**. It reads the link page as data. It does not run JavaScript, cannot see a login page built only after a click or a script, and a timeout is noted, not guessed.
- **Sender location is only an estimate.** When the sender IP is public, Hold shows the IP, approximate city, region, country, internet provider and network number. A VPN, proxy, mobile network or mail provider can hide the real location. Hold labels the location as an estimate and flags hosting or VPN exits when known. It cannot prove a person's address from email alone.
- **No independent human security review yet.** Automated tests are not a penetration test.
- **Outside Hold's job:** phone vishing, SMS smishing, DDoS floods, network interception, endpoint malware, browser cookie theft, UEFI/firmware verification, AI model distillation and full vendor software supply-chain audits. A business needs backups, MFA or passkeys, patching, endpoint protection, staff training and a firewall for those.

## How to run the tests yourself

```bash
python3 -m pytest -q tests/test_hold.py
python3 -m hold.cli scan suspicious.pdf --password "the-password"
python3 -m hold.cli scan disk.img
```

The `scan` command prints the verdict, file size, SHA-256 hash, findings and notes. It does not mount, open or run the file.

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
