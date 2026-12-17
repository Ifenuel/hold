# How to start using Hold

## One person, no install

1. Open https://hold-woad.vercel.app.
2. In Gmail on a computer, open the email, click the three dots and choose **Download message**. In Outlook, choose **More actions** then **Save as file**.
3. Upload the `.eml` file on the check page. Hold shows OK, CHECK or HOLD with the reasons and a case link.
4. To check a text message or a call, open https://hold-woad.vercel.app/message and paste the words.

The Gmail add-on puts the same check inside Gmail. Its install and publish steps are in [gmail-addon.md](gmail-addon.md).

## A clinic or hospital

1. Open https://hold-woad.vercel.app/vault/login and sign in with the clinic account.
2. Register a patient with the basic details and vitals.
3. Open the patient chart to add visit notes, lab results and appointments.
4. Open Audit log and backup to add staff, download an encrypted backup, or restore a backup file.

The first admin account is created during setup. An admin adds every other staff account on the audit page.

## A company

**Use the hosted workspace**

1. Open https://hold-woad.vercel.app/team and create a workspace with your work email.
2. Add staff and their roles.
3. Add suppliers with their bank name and account number, so Hold can catch changed bank details.
4. Open Devices to install the desktop or Android agent. Agents store files on the device and send only the results you allow.
5. Connect a mailbox with an app password if you want Hold to watch incoming mail. Connect a mail gateway if you want Hold to block risky mail before delivery.
6. To upgrade, use the email link on https://hold-woad.vercel.app/limits. You get an invoice and a signed licence key.

**Run it on your own server**

1. Clone the repository and copy `.env.example` to `.env`. Fill the secrets and your Postgres address.
2. Run `docker compose up -d --build`. The app starts on port 8000.
3. For Kubernetes, use the chart in `platform/helm/hold-platform`.
4. Point your domain at the server, add TLS at the proxy, and give staff the `/team` address.
5. The platform backend in `platform/` is the self-hosted API for devices, policies and alerts. Its own steps are in `platform/README.md`.

## Mail gateway with STARTTLS

Use this when you want Hold to block risky mail before it reaches your mail server.

1. On a Debian or Ubuntu server, run `sudo ./scripts/install-server.sh` from the Hold folder.
2. Copy your domain certificate and key to `/etc/hold/tls/fullchain.pem` and `/etc/hold/tls/privkey.pem`.
3. Check the service file uses those paths and `--require-tls`.
4. Start the gateway: `sudo systemctl enable --now hold-gateway.service`.
5. Open port 2525 only to your mail server or mail routing service.
6. Point your domain MX record to the server and forward port 25 to 2525, or set a routing rule in Gmail or Microsoft 365.
7. Send a test email. Clean mail should arrive. A HOLD email should be rejected with code 550.

Check the gateway log with `sudo journalctl -u hold-gateway -f`.

## Costs and limits

The free test limit is 25 checks a day per workspace or visitor. Limits reset at midnight UTC. Paid use is by invoice and signed licence key.

## Help

Open an issue on https://github.com/Ifenuel/hold.
