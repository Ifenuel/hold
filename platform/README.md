# Hold Platform (self-hosted backend + agent fleet)

I built Hold Platform so a business can run its own endpoint fleet, policy, alerts and mail protection on a server it controls. It reuses the existing Hold email engine (`hold/engine.py`) instead of rewriting the email checks.

## Stack choice

I kept FastAPI for the backend because the existing Hold code and tests are already Python/FastAPI, and the email engine is a Python package. Reusing that stack lets the platform call `hold.engine.analyze` directly and keeps one install, one test suite and one deployment.

## What is in this service

- Multi-tenant organisations, users and roles (`owner`, `admin`, `analyst`, `viewer`).
- One-time device enrollment tokens and device tokens (`hx_enroll_...`, `hx_dev_...`).
- Device policy fetch and policy updates with version numbers.
- Device report upload, server-side risk scoring, alerts for critical/high findings.
- Audit log for sign-in, policy, enrollment, device and mail actions.
- Microsoft 365 (Graph) and Google Workspace (Gmail API) connectors. Credentials are encrypted at rest with a key derived from `HOLD_PLATFORM_SECRET`.
- Dashboard served at `/` and `/dashboard` by the same FastAPI process, using the Hold navy and electric-blue design: 8 tabs (Overview, Devices, Alerts, Policy, Setup, Integrations, Team, Audit), a sidebar on desktop and a menu under the button on phones. Lists have pagination and search where useful. Devices, alerts, mailboxes, integrations and team members have a delete action with a confirmation popup and a success popup. The Audit tab uses server-side pagination and shows plain action names.
- Docker Compose, Dockerfile and a Helm chart for self-hosting.

## Status labels

| Area | Status | Notes |
|---|---|---|
| Multi-tenant API, roles, enrollment, reports, alerts, audit | **tested** | 13 platform tests, including cross-tenant reads/writes refused on every endpoint, delete actions and audit pagination. |
| Dashboard served | **tested in a real browser** | Hold navy/blue design with 8 tabs (Overview, Devices, Alerts, Policy, Setup, Integrations, Team, Audit). Tested in Chromium at 390px and 1440px: all tabs load, lists paginate, delete confirmations work, popups close with Escape or a backdrop click, and no page scrolls sideways. Not tested on a physical phone. |
| Integrations: Wazuh, Velociraptor, Suricata, Zeek, OpenSearch, webhook | **tested with real event samples; OpenSearch pull mock-tested** | Each source gets its own token. JSON and NDJSON ingest, severity mapping, alert creation, disable, audit and tenant isolation are tested. OpenSearch HTTPS query is tested with a mocked response; no live OpenSearch cluster was used. |
| Platform owner backup export | **tested** | `GET /api/v1/backup` returns organisation, users without password hashes, devices, reports, alerts, integrations and audit as JSON. Owner only. Full database backup still needs `pg_dump`. |
| Graph connector | **mock-tested** | Tested with an httpx mock transport; never run against a live Microsoft 365 tenant. |
| Gmail connector | **mock-tested** | Tested with an httpx mock transport; never run against a live Google Workspace tenant. |
| Mail scan using `hold.engine` | **mock-tested** | Local mock connector path tested. Live provider paths are untested. |
| Docker Compose / Dockerfile | **tested on GitHub Actions** | Compose with PostgreSQL starts and passes the health check on a GitHub runner. Not run on a local Docker daemon in my workspace. |
| Helm chart | **untested** | Written; Helm is not available in my workspace. |
| OIDC/SAML SSO, signed licence keys on the platform | **not implemented** | Documented gap. Sign-in is email + password; scrypt hashing and HMAC session tokens. SIEM and log source ingest is available through the Integrations tab and `/api/v1/integrations`. |
| File upload from agents | **not implemented** | Policy has `file_upload` (default false). Agents hash locally and run local ClamAV/YARA; when the flag is on, the Go agent reports `file_upload: not_implemented` and keeps files local. |

## Using the dashboard

1. **Overview** shows device count, open alerts, high-risk devices, mail scans and the three setup steps.
2. **Setup** creates a one-time device enrollment token and connects Google Workspace or Microsoft 365. Each form has a short guide under it.
3. **Devices** lists enrolled devices with risk score and last check-in. **Reports** shows the latest reports. **Remove** stops the device token and keeps past reports.
4. **Alerts** filters open, resolved or all alerts. **Mark resolved** closes an alert. **Delete** removes it from the list and writes the delete to the audit log.
5. **Policy** sets what agents scan and how often they report. Saving creates a new policy version.
6. **Integrations** gives each tool its own token and ingest address. A generic webhook is a private JSON address: any script can POST an event to it, and Hold creates an alert and an audit record. The tab includes a copyable curl example and setup notes for Wazuh, Suricata, Zeek, Velociraptor and OpenSearch.
7. **Team** adds or removes workspace members and sets their role. Removed members cannot sign in, and their past actions stay in the audit log.
8. **Audit** shows every recorded action newest first, 10 per page, with a detail popup for each record.

## Run with Docker Compose

From the repository root:

```bash
cp platform/.env.example platform/.env
python3 -c "import secrets; print(secrets.token_urlsafe(48))"   # HOLD_PLATFORM_SECRET
python3 -c "import secrets; print(secrets.token_urlsafe(32))"   # POSTGRES_PASSWORD
# edit platform/.env and set both values, plus HOLD_PLATFORM_BASE_URL
docker compose -f platform/docker-compose.yml --env-file platform/.env up -d --build
```

Create the first organisation and owner (password from env or interactive prompt, never on the command line):

```bash
docker compose -f platform/docker-compose.yml --env-file platform/.env exec platform \
  python -m hold_platform.cli create-org --name "Example Ltd" --email owner@example.com
```

Open `http://127.0.0.1:8000/` through an SSH tunnel, or put a TLS reverse proxy in front. Set `HOLD_PLATFORM_COOKIE_SECURE=1` and `HOLD_PLATFORM_TRUST_PROXY=1` when the proxy sets `X-Forwarded-For` and `X-Forwarded-Proto`.

The Compose service runs as uid 10001, drops all Linux capabilities, uses a read-only root filesystem with `/tmp` tmpfs, and keeps PostgreSQL data in the `hold_platform_pgdata` volume. Startup stops if `HOLD_PLATFORM_SECRET` or `POSTGRES_PASSWORD` is missing. No default secrets are committed.

## Run locally without Docker

```bash
export HOLD_PLATFORM_SECRET="$(python3 -c 'import secrets;print(secrets.token_urlsafe(48))')"
export HOLD_PLATFORM_DB_URL="sqlite:///./data/platform.db"
export HOLD_PLATFORM_BASE_URL="http://localhost:8000"
export HOLD_ADMIN_PASSWORD="choose-a-strong-password"
PYTHONPATH=platform:. python3 -m hold_platform.cli create-org --name "Example Ltd" --email owner@example.com
PYTHONPATH=platform:. python3 -m hold_platform.cli serve --host 127.0.0.1 --port 8000
```

Tests:

```bash
PYTHONPATH=platform:. python3 -m pytest -q platform/tests/test_platform.py
```

For offline tests use `HOLD_PLATFORM_MAIL_ONLINE=0`.

## Enroll an agent

1. Create an enrollment token in the dashboard (Setup tab) or `POST /api/v1/enrollment-tokens` as admin/owner.
2. Give the token to the agent. It calls `POST /api/v1/devices/enroll` once and receives a device token.
3. The agent fetches `GET /api/v1/devices/me/policy` and uploads `POST /api/v1/devices/me/reports`.

Go desktop agent example:

```bash
agents/desktop/dist/hold-agent-linux-amd64 --server https://hold.example.com \
  --enroll --enroll-token "hx_enroll_..." --device-name "Finance laptop"
agents/desktop/dist/hold-agent-linux-amd64 --server https://hold.example.com --once
```

Tokens are stored locally: Android uses Android Keystore AES-GCM, iOS uses Keychain, Go uses a config file with `0600` permissions. A compromised device can read its own token; see the threat model.

## Mail connectors: what still needs a live tenant

Both connectors are **mock-tested only**. They have not been run against real tenants.

### Microsoft 365 / Exchange Online (Graph)

Required:
- Microsoft Entra ID app registration in the customer tenant.
- Application permissions `Mail.Read` and `Mail.ReadWrite` (quarantine folder create and move), with tenant admin consent granted.
- Client secret (certificate auth not supported yet): `tenant_id`, `client_id`, `client_secret`.
- A licensed Exchange Online mailbox. An Exchange Online application access policy is recommended to limit the app to the mailboxes it should read.
- Tenant conditional access must allow client-credentials app access.

Endpoints used:
- Token: `POST https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token` (client credentials, scope `https://graph.microsoft.com/.default`).
- List unread inbox: `GET https://graph.microsoft.com/v1.0/users/{mailbox}/mailFolders/inbox/messages` (`$filter=isRead eq false`).
- Fetch MIME: `GET /v1.0/users/{mailbox}/messages/{id}/$value`.
- Quarantine: `GET/POST /v1.0/users/{mailbox}/mailFolders` (displayName `Hold Quarantine`), then `POST /v1.0/users/{mailbox}/messages/{id}/move`.

Live tests still needed: token issue, list, MIME fetch, quarantine create/move, Graph throttling and error codes.

### Google Workspace (Gmail API)

Required:
- Google Cloud project with Gmail API enabled.
- Service account JSON key (`client_email`, `private_key`; optional `token_uri`).
- Domain-wide delegation enabled by a Workspace super admin for the service account client ID with scope `https://www.googleapis.com/auth/gmail.modify`.
- A subject mailbox (admin or delegated user) the service account may act as, on a paid Workspace licence.

Endpoints used:
- Token: `POST https://oauth2.googleapis.com/token` (JWT bearer assertion with `sub` = mailbox).
- List unread inbox: `GET https://gmail.googleapis.com/gmail/v1/users/{mailbox}/messages?q=is:unread in:inbox`.
- Fetch raw MIME: `GET /gmail/v1/users/{mailbox}/messages/{id}?format=raw`.
- Quarantine: `GET/POST /gmail/v1/users/{mailbox}/labels` (`HOLD Quarantine`), then `POST /gmail/v1/users/{mailbox}/messages/{id}/modify` to add the label and remove `INBOX`/`UNREAD`.

Live tests still needed: JWT exchange with delegation, list, raw MIME fetch, label create/modify.

## Helm

```bash
helm install hold-platform platform/helm/hold-platform \
  --set secret.platformSecret="<long random secret>" \
  --set secret.databaseUrl="postgresql://hold:<password>@<postgres-host>:5432/hold"
```

Use `existingSecret` with keys `HOLD_PLATFORM_SECRET` and `HOLD_PLATFORM_DB_URL` in production. The chart is **untested** with Helm. It needs a reachable PostgreSQL database and an image built and pushed from `platform/Dockerfile`.

## Run online (proper server, not only localhost)

The main Hold app is already online at `https://hold-woad.vercel.app`. Hold Platform is the separate self-hosted fleet backend. It needs a server process and PostgreSQL. You can run it online in three ways:

1. **Render Blueprint:** push this repo to GitHub, open Render, choose New Blueprint, and select the repo. Render reads the root `render.yaml`, builds `platform/Dockerfile`, creates a managed PostgreSQL database, and generates `HOLD_PLATFORM_SECRET`. Set `HOLD_PLATFORM_BASE_URL` to the Render URL, then set `HOLD_PLATFORM_BOOTSTRAP_ORG`, `HOLD_PLATFORM_BOOTSTRAP_OWNER_EMAIL`, `HOLD_PLATFORM_BOOTSTRAP_OWNER_NAME` and `HOLD_PLATFORM_BOOTSTRAP_OWNER_PASSWORD` so the first owner is created once on the empty database. Remove the bootstrap password after the first start.
2. **Any Docker host or VPS:** run `docker compose -f platform/docker-compose.yml --env-file platform/.env up -d --build` behind HTTPS and a reverse proxy. Set `HOLD_PLATFORM_BASE_URL=https://your-domain`, `HOLD_PLATFORM_COOKIE_SECURE=1`, `HOLD_PLATFORM_TRUST_PROXY=1`.
3. **Render/Railway/Fly with the included Dockerfile:** point the build at `platform/Dockerfile` and set `HOLD_PLATFORM_DB_URL` to a managed PostgreSQL URL.

The live platform is at https://hold-platform.onrender.com. It runs on Render on the free plan with a free Postgres database. The free web service sleeps after 15 minutes of no traffic, so the first visit can take about 50 seconds to wake. The free Postgres database expires on 16 January 2027. Upgrade both before then to keep the service always on and keep the data. The desktop and mobile agents connect to the HTTPS URL and enroll with a one-time dashboard token.

## Backup and limits

- Owners can download a JSON organisation backup from the dashboard Audit tab or `GET /api/v1/backup`. It excludes password hashes and mail secrets.
- Back up PostgreSQL with `pg_dump` on a schedule, or use your cloud provider's automatic PostgreSQL backups, for full database and disaster recovery. There is no built-in scheduled `pg_dump` job in the container yet.
- Mail credentials are encrypted with a key derived from `HOLD_PLATFORM_SECRET`. Changing or losing that secret makes saved mail credentials unreadable.
- Run behind HTTPS. Agents enforce HTTPS for non-localhost servers.
- See `platform/docs/update-signing.md`.
