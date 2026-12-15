# Hold Platform threat model (short)

This covers the self-hosted platform backend and the endpoint agents (Android, Go desktop, limited iOS). It lists what I protect, who could attack it, what is implemented now, and the gaps I know about.

## Assets

- Organisation data: devices, reports, findings, alerts, policies, audit log.
- Mail connection credentials and scanned message metadata (subjects/senders, no full bodies stored by default).
- Agent credentials: one-time enrollment tokens, per-device tokens.
- Update packages and release checksums.
- On devices: installed app inventory, OS/patch posture, optional SMS findings, local file hashes.

## Trust boundaries

1. Internet to platform API/dashboard: untrusted network; must use HTTPS in production.
2. Agent to platform: device token bearer over HTTPS.
3. Platform to Microsoft Graph / Google Workspace: outbound TLS with provider credentials.
4. Local user to agent: the desktop user can read agent files and the config; Android/iOS apps use OS app sandbox and Keystore/Keychain.
5. Release pipeline to devices: unsigned artifacts today; signed update design is documented but keys are not in place yet.

## Threats and controls

| Threat | Control now | Gap / residual risk |
|---|---|---|
| One organisation reads another organisation's data | Every tenant query filters by `org_id`; tests check devices, reports, alerts, audit, users, policy and mail endpoints across two organisations. Device tokens are scoped to one org. | A bug in a future query could bypass scoping; tests must be extended with each endpoint. |
| Stolen enrollment token | One-time use, hashed at rest, expiry 1 minute to 7 days. | Token is a bearer secret until used; issue short expiries and deliver over a safe channel. |
| Stolen device token | Hashed at rest in DB; HTTPS only; Android Keystore / iOS Keychain / Go config `0600`. | No device attestation or per-device revoke endpoint yet. Revoking a device is not exposed in the dashboard. A compromised device can send false reports for itself only. |
| Fake or inflated device report | Report size limit 4 MB, findings capped at 500, severities normalised, risk capped at 100, server computes score and alerts. | Device can lie about its own posture; agents are untrusted sensors. Cross-check with MDM where possible. |
| Tenant tries to write into another tenant through report/device IDs | Device identity comes from the device token; reports are attached to that device's org; cross-org path IDs return 404. | None known in current tests. |
| Weak passwords / session theft | scrypt password hashing, HMAC-signed session tokens with expiry, no password in logs. | No SSO/MFA, no login rate limiting or lockout yet, no session revoke-all UI. Add a reverse-proxy rate limit and SSO before large deployments. |
| Mail credentials leak from database | Credentials encrypted with Fernet using a key derived from `HOLD_PLATFORM_SECRET`; API never returns the secret config. | Secret lives in environment/Helm secret; rotate by re-entering connections. No KMS integration. |
| Malicious email triggers something unsafe | Shared Hold engine parses email as data; connectors use fixed provider hosts; no message content executed. | Live tenant behaviour untested; quarantine moves can be abused by a false positive if policy enables auto-quarantine. Start with quarantine off. |
| Compromised update server pushes malware | Update manifest is Ed25519-signed and pins SHA-256; Go agent can verify manifest before download. | Keys are not provisioned yet; unsigned builds are for testing only; installer OS signing not configured. |
| MITM on API traffic | Agents require HTTPS (localhost allowed for tests); transport refuses cleartext for remote hosts. | Self-hosted deployments must put TLS in front; `HOLD_PLATFORM_COOKIE_SECURE=1` and trusted proxy flags need correct setup. |
| SMS permission abuse on Android | SMS permissions and receiver exist only in the optional `sms` flavor; standard flavor has no SMS permissions; SMS content is not uploaded, only rule-based verdicts. | Sideloaded/MDM SMS build can read inbox with user permission; Google Play restricts SMS permissions. Treat SMS flavor as sideload/MDM only. |
| File content leaves device unexpectedly | `file_upload` defaults false; agents hash locally and run local engines; upload path is not implemented in this build. | No upload feature to audit yet; when added, it needs an explicit consent screen, size/type limits and retention policy. |
| Malicious app on device reads agent token | Android Keystore key; iOS Keychain `AfterFirstUnlockThisDeviceOnly`; desktop config `0600`. | Rooted/jailbroken devices can expose data; desktop config is plain JSON with file permissions, not encrypted at rest. |
| Unsigned build warning ignored | README and release docs state unsigned builds are testing-only and show OS warnings. | Users can still install them; real deployment needs OS code signing and pinned update keys. |

## Privacy limits

- Android reports installed app package names/permissions state and findings, not APK contents.
- iOS does not scan apps, files or message history; the Messages Filter extension classifies unknown-sender SMS on demand without storing them.
- Go desktop hashes files in selected folders and sends paths, sizes and SHA-256; local ClamAV/YARA matches are sent as findings. File bytes stay local in this build.
- SMS bodies are not uploaded by the agents; only finding codes/reasons are reported.

## Known gaps to close before production

1. Signed update keys and OS code signing.
2. SSO/MFA, login rate limiting, device revoke UI.
3. Live Microsoft 365 and Google Workspace tenant tests.
4. Docker Compose and Helm runs on a real host/cluster.
5. Android APK build and on-device test; iOS build in Xcode.
6. File upload path if an organisation asks for central file analysis.
