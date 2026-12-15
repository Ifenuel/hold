# The security tools I run on Hold

Every tool below runs on my machine. The commands are here so a reviewer can run the same
checks and see the same answers.

## What runs on every change

`python -m pytest` runs 109 tests. They cover the email checks, DMARC and DKIM verification,
lookalike domains, bank account changes, stolen mailbox checks, the case files, the custody
chain, the supplier call sheet, the patient vault, the mail gateway, the server guard,
attachment checks, image and disk image checks, PE ransomware markers, zip bombs, firmware
volume detection, remote QR images, SMS and call text checks, AI style cues, endpoint audit
checks, external link checks and locked files.

QR decoding uses zxing-cpp 3.2.2 with Pillow. It runs on attached, inline and up to three remote images fetched safely when the check runs online. Each remote image is capped at 1.5 MB. Hold does not run scripts or open files from a QR link page; it reads the page as data with the same link reader used for normal links.

PDF checks use pypdf to walk the PDF object tree for JavaScript, launch actions and embedded
files. If an email includes the password for a locked PDF, Hold tries that password in memory
and scans the opened PDF; it never saves the password in the file record and never guesses a
password. Office `.docx`, `.xlsx` and `.pptx` packages are read for hidden macros, embedded
programs and external templates.

For up to three external links in an email, Hold fetches the destination as data with httpx
(up to 2 MB each, up to four redirects). It never runs a page or a file and blocks private
network addresses. It does not upload the email or attachments to VirusTotal or another
outside malware checker.

The free test is 25 checks a day for each visitor, workspace or installed copy. A local
copy can take a signed Ed25519 licence key to raise the daily limit after payment; the
private signing key stays out of the repo. `tools/issue_licence.py` issues a key when the
private key is supplied from the environment or a file outside the repo.

`sh tools/security_scan.sh` runs three things:

- **bandit** reads my Python for risky calls: shell use, weak hashing, hard-coded secrets,
  bind-all sockets. Current result: 0 high, 3 medium, 19 low. The 3 medium findings are the
  SMTP gateway binding to `0.0.0.0` so a clinic mail server can reach it; the server guard
  and the install guide tell the clinic to close every port except the mail port with the
  firewall.
- **OSV** checks the pinned package in `requirements.txt` against the public vulnerability
  database. Current result: 1 pinned package checked (`psycopg2-binary==2.9.10`), 0
  advisories. The other requirements are unpinned and are resolved by the hosting build.
  QR reading uses zxing-cpp 3.2.2 and Pillow; PDF and link checks use pypdf and httpx.
- **pytest** runs the attack cases in `tests/test_hold.py`.

## What I ran against the running site

**OWASP ZAP 2.17.1** crawls the local Hold web app and runs a passive and active scan. It
needs Java 21. Current result: 0 high, 0 medium, 1 low, 2 informational notes. Install and
run it like this:

```
curl -L -o jre.tar.gz "https://api.adoptium.net/v3/binary/latest/21/ga/linux/x64/jre/hotspot/normal/eclipse"
tar xzf jre.tar.gz
curl -L -o zap.tar.gz https://github.com/zaproxy/zaproxy/releases/download/v2.17.1/ZAP_2.17.1_Linux.tar.gz
tar xzf zap.tar.gz
JAVA_HOME=$PWD/jdk-21.0.13.1+2-jre PATH=$JAVA_HOME/bin:$PATH \
  ./ZAP_2.17.1/zap.sh -dir zap-home -cmd -autorun tools/zap-plan.yaml
```

The plan in `tools/zap-plan.yaml` starts the app, crawls it, runs the active scan for three
minutes and writes an HTML report.

I also checked every live path by hand after deploy: email check, evidence PDF and JSON,
case page, supplier add, call sheet PDF, call log, recall letter PDF, patient vault login,
visit note, lab result, appointment, export PDF and JSON, audit chain, mail gateway 550
block and clean forward and the server guard report.

## What I check by hand before a release

- a real signed sender that asks for a new bank account gets HOLD
- a changed account number against the saved supplier gets HOLD
- a sender mailbox that is not the saved contact gets CHECK
- a fake `Re:` with no thread headers gets CHECK
- a reply chain from another domain gets CHECK
- a QR code payment request gets CHECK, and the decoded payee, account and amount appear in the finding
- the phone number on the call sheet is the saved number, not a number in the email
- a link that says `.pdf` but opens an HTML page gets HOLD
- a locked PDF with JavaScript and the password in the email gets HOLD
- a real public PDF link is read and passes clean
- a locked clean PDF with the password in the email opens in memory and passes clean

## Limits

A scanner cannot read the mind of a real person whose mailbox was stolen. If a stolen
mailbox sends a perfect email that keeps the same bank account, has no bad link and asks
for nothing unusual, it can pass. That is why Hold tells staff to call the saved number
before money moves. The call sheet and the call log exist for that step.

Hold reads up to three external links and up to 2 MB from each. A locked PDF or modern
Office file opens only when the password is in the same email, typed in the password box
or not needed. The password is used in memory and never saved. A locked file with an
unknown password is noted and not read. Old `.doc`, `.xls` and `.ppt` formats were not
tested on real files.

Image checks read the real header, metadata and bytes after the end of the image. Disk
image checks read MBR, GPT and ISO 9660 structure and scan every byte of large files in a
stream. See [security-tests.md](security-tests.md) for each attack type and its test status.

## Before a clinic pilot

No independent person has tested Hold yet. A clinic pilot should run on a copy of
real mail with the clinic's permission before it blocks live mail.


## Android phone guard checks

The Android app in `android/` uses plain Java with no outside libraries. `cd android && ./test.sh` runs **17 Java tests** for the SMS and call text rules. The cases cover normal OTP messages, bank debit alerts, a call asking for an OTP, a call asking for the four digits sent to the phone, card details, remote control apps, safe-account transfers, gift cards, crypto, prize fees, short links and call-back numbers.

`android/build.sh` compiles, dexes, aligns and signs the APK with Android build-tools 34.0.0. I verified the signature with `apksigner verify` and checked the manifest permissions and SMS receiver with `aapt2 dump`. I did not have a physical Android phone in the cloud workspace, so the permission prompts and real SMS delivery were not tested on a phone.
