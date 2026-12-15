# The security tools I run on Hold

Every tool below runs on my machine. The commands are here so a reviewer can run the same
checks and see the same answers.

## What runs on every change

`python -m pytest` runs 42 tests. They cover the email checks, DMARC and DKIM verification,
lookalike domains, bank account changes, stolen mailbox checks, the case files, the custody
chain, the supplier call sheet, the patient vault, the mail gateway and the server guard.

QR decoding uses zxing-cpp 3.2.2 with Pillow. It runs on attached or inline images and does not fetch remote images.

`sh tools/security_scan.sh` runs three things:

- **bandit** reads my Python for risky calls: shell use, weak hashing, hard-coded secrets,
  bind-all sockets. Current result: 0 high, 3 medium, 19 low. The 3 medium findings are the
  SMTP gateway binding to `0.0.0.0` so a clinic mail server can reach it; the server guard
  and the install guide tell the clinic to close every port except the mail port with the
  firewall.
- **OSV** checks the pinned package in `requirements.txt` against the public vulnerability
  database. Current result: 1 pinned package checked (`psycopg2-binary==2.9.10`), 0
  advisories. The other requirements are unpinned and are resolved by the hosting build. QR reading uses zxing-cpp 3.2.2 and Pillow; both run offline in the app.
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
block and clean forward, server guard report, and the Gmail add-on card in Gmail.

## What I check by hand before a release

- a real signed sender that asks for a new bank account gets HOLD
- a changed account number against the saved supplier gets HOLD
- a sender mailbox that is not the saved contact gets CHECK
- a fake `Re:` with no thread headers gets CHECK
- a reply chain from another domain gets CHECK
- a QR code payment request gets CHECK, and the decoded payee, account and amount appear in the finding
- the phone number on the call sheet is the saved number, not a number in the email

## Limits

A scanner cannot read the mind of a real person whose mailbox was stolen. If a stolen
mailbox sends a perfect email that keeps the same bank account, has no bad link and asks
for nothing unusual, it can pass. That is why Hold tells staff to call the saved number
before money moves. The call sheet and the call log exist for that step.

## Before a clinic pilot

A person outside my team has not tested Hold yet. A clinic pilot should run on a copy of
real mail with the clinic's permission before it blocks live mail.
