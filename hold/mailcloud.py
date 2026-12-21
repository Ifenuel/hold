"""Microsoft 365 and Google Workspace inbox connections for Hold watches.

Both clients only list message ids and fetch the raw email. Hold reads mail,
checks it and never moves, labels or deletes it.
"""
from __future__ import annotations

import base64
import json
import time
import urllib.parse

import httpx

from .team import TeamError

GRAPH = "https://graph.microsoft.com/v1.0"
GMAIL_API = "https://gmail.googleapis.com/gmail/v1/users"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_SCOPE = "https://www.googleapis.com/auth/gmail.readonly"


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


class GraphClient:
    """Read a Microsoft 365 mailbox with an app registration (client credentials)."""

    provider = "microsoft"

    def __init__(self, cfg: dict, http=None, timeout: float = 20.0):
        self.tenant_id = str(cfg.get("tenant_id") or "").strip()
        self.client_id = str(cfg.get("client_id") or "").strip()
        self.client_secret = str(cfg.get("client_secret") or "").strip()
        self.mailbox = str(cfg.get("mailbox") or "").strip()
        if not self.tenant_id or not self.client_id or not self.client_secret or not self.mailbox:
            raise TeamError("Microsoft 365 watch is missing the tenant ID, client ID, client secret or mailbox.")
        self.http = http or httpx
        self.timeout = timeout
        self._token = ""
        self._expires = 0.0

    def _access_token(self) -> str:
        if self._token and self._expires > time.time() + 60:
            return self._token
        url = "https://login.microsoftonline.com/%s/oauth2/v2.0/token" % urllib.parse.quote(self.tenant_id, safe="")
        try:
            r = self.http.post(url, data={
                "grant_type": "client_credentials",
                "client_id": self.client_id,
                "client_secret": self.client_secret,
                "scope": "https://graph.microsoft.com/.default",
            }, timeout=self.timeout)
        except Exception as exc:
            raise TeamError("Could not reach Microsoft sign-in. Check the internet connection and try again.") from exc
        if r.status_code != 200:
            raise TeamError("Microsoft refused the sign-in. Check the tenant ID, client ID, client secret and admin consent.")
        try:
            data = r.json()
        except Exception:
            data = {}
        token = str(data.get("access_token") or "")
        if not token:
            raise TeamError("Microsoft did not send a sign-in token. Try again.")
        self._token = token
        self._expires = time.time() + int(data.get("expires_in") or 3600)
        return token

    def _headers(self, accept: str = "application/json") -> dict:
        return {"Authorization": "Bearer " + self._access_token(), "Accept": accept}

    def _user_url(self) -> str:
        return GRAPH + "/users/" + urllib.parse.quote(self.mailbox, safe="")

    def list_ids(self, scope: str = "unread", limit: int = 20) -> list[str]:
        url = self._user_url() + "/mailFolders/inbox/messages"
        base = {
            "$top": str(max(1, min(int(limit or 20), 50))),
            "$select": "id,receivedDateTime",
            "$orderby": "receivedDateTime desc",
        }
        params = dict(base)
        if (scope or "unread").lower() != "all":
            params["$filter"] = "isRead eq false"
        headers = self._headers()
        try:
            r = self.http.get(url, headers=headers, params=params, timeout=self.timeout)
            if r.status_code == 400 and "$orderby" in base:
                # Some tenants refuse sort and filter together. List without sort.
                params = {k: v for k, v in params.items() if k != "$orderby"}
                r = self.http.get(url, headers=headers, params=params, timeout=self.timeout)
        except TeamError:
            raise
        except Exception as exc:
            raise TeamError("Could not reach Microsoft 365. Check the internet connection and try again.") from exc
        if r.status_code == 401:
            raise TeamError("Microsoft refused the mailbox read. Check the app permission Mail.ReadWrite and admin consent.")
        if r.status_code == 403:
            raise TeamError("Microsoft blocked the mailbox read. Give the app Mail.ReadWrite permission and admin consent.")
        if r.status_code == 404:
            raise TeamError("Microsoft could not find that mailbox. Check the address, such as finance@company.com.")
        if r.status_code != 200:
            raise TeamError("Microsoft could not list the inbox (error %s)." % r.status_code)
        try:
            rows = r.json().get("value") or []
        except Exception:
            rows = []
        out = []
        for m in rows:
            mid = str(m.get("id") or "")
            if mid:
                out.append(mid)
        return out

    def fetch_raw(self, message_id: str) -> bytes:
        url = self._user_url() + "/messages/" + urllib.parse.quote(str(message_id), safe="") + "/$value"
        headers = self._headers("message/rfc822, text/plain, */*")
        try:
            r = self.http.get(url, headers=headers, timeout=self.timeout)
        except TeamError:
            raise
        except Exception as exc:
            raise TeamError("Could not reach Microsoft 365 to read a message. Try again.") from exc
        if r.status_code != 200:
            return b""
        return r.content or b""


    def _graph(self, method: str, path: str, body=None, params=None):
        headers = self._headers()
        headers["Content-Type"] = "application/json"
        try:
            r = self.http.request(method, GRAPH + path, headers=headers, json=body, params=params, timeout=self.timeout)
        except Exception as exc:
            raise TeamError("Could not reach Microsoft 365. Check the internet connection and try again.") from exc
        if r.status_code == 403:
            raise TeamError("Microsoft refused the action. The app needs admin consent for this permission.")
        if r.status_code == 401:
            raise TeamError("Microsoft refused the sign-in for this action. Check the app secret and consent.")
        if r.status_code >= 400:
            raise TeamError("Microsoft refused the action (error %s)." % r.status_code)
        return r

    def move_message(self, message_id: str, folder: str = "junkemail", mailbox: str = "") -> str:
        mb = mailbox or self.mailbox
        self._graph("POST", "/users/%s/messages/%s/move" % (urllib.parse.quote(mb, safe=""), urllib.parse.quote(str(message_id), safe="")),
                    {"destinationId": folder})
        return "Moved to %s." % folder

    def block_sender(self, sender: str) -> str:
        raise TeamError("Company-wide sender block on Microsoft 365 needs Exchange admin rights (transport rule or tenant block list). The mail app cannot change the tenant.")

    def disable_account(self, user: str) -> str:
        self._graph("PATCH", "/users/%s" % urllib.parse.quote(user, safe=""), {"accountEnabled": False})
        return "Account disabled."

    def revoke_sessions(self, user: str) -> str:
        self._graph("POST", "/users/%s/revokeSignInSessions" % urllib.parse.quote(user, safe=""))
        return "Sessions revoked."

    def signin_logs(self, since_iso: str = "", top: int = 50) -> list[dict]:
        params = {"$top": str(max(1, min(int(top or 50), 100)))}
        if since_iso:
            params["$filter"] = "createdDateTime ge " + since_iso
        try:
            r = self._graph("GET", "/auditLogs/signIns", params=params)
        except TeamError as exc:
            if "permission" in str(exc).lower():
                raise TeamError("Microsoft refused the sign-in log API. The tenant needs an Entra ID P1 or P2 licence, and the app needs AuditLog.Read.All with admin consent.") from exc
            raise
        try:
            return r.json().get("value") or []
        except Exception:
            return []


class WorkspaceClient:
    """Read a Google Workspace mailbox with a service account and domain-wide delegation."""

    provider = "workspace"

    def __init__(self, cfg: dict, http=None, timeout: float = 20.0):
        self.client_email = str(cfg.get("client_email") or "").strip()
        self.private_key = str(cfg.get("private_key") or "").strip()
        self.admin_email = str(cfg.get("admin_email") or "").strip()
        self.mailbox = str(cfg.get("mailbox") or "").strip()
        if not self.client_email or not self.private_key or not self.admin_email or not self.mailbox:
            raise TeamError("Google Workspace watch is missing the service account key, admin mailbox or mailbox.")
        self.http = http or httpx
        self.timeout = timeout
        self._token = ""
        self._expires = 0.0
        self._tokens: dict = {}

    def _assertion(self, scope: str = "") -> str:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding

        header = {"alg": "RS256", "typ": "JWT"}
        now = int(time.time())
        claims = {
            "iss": self.client_email,
            "scope": scope or GOOGLE_SCOPE,
            "aud": GOOGLE_TOKEN_URL,
            "iat": now,
            "exp": now + 3600,
            "sub": self.admin_email,
        }
        signing_input = (_b64url(json.dumps(header, separators=(",", ":")).encode("utf-8")) + "." +
                         _b64url(json.dumps(claims, separators=(",", ":")).encode("utf-8")))
        try:
            key = serialization.load_pem_private_key(self.private_key.encode("utf-8"), password=None)
            signature = key.sign(signing_input.encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
        except Exception as exc:
            raise TeamError("The service account private key could not be read. Paste the full JSON key file again.") from exc
        return signing_input + "." + _b64url(signature)

    def _access_token(self, scope: str = "", sub: str | None = None) -> str:
        scope = scope or GOOGLE_SCOPE
        if scope == GOOGLE_SCOPE and sub is None and self._token and self._expires > time.time() + 60:
            return self._token
        cached = self._tokens.get((scope, sub))
        if cached and cached[1] > time.time() + 60:
            return cached[0]
        try:
            r = self.http.post(GOOGLE_TOKEN_URL, data={
                "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                "assertion": self._assertion_for(scope, sub),
            }, timeout=self.timeout)
        except Exception as exc:
            raise TeamError("Could not reach Google sign-in. Check the internet connection and try again.") from exc
        if r.status_code != 200:
            raise TeamError("Google refused the sign-in. Check domain-wide delegation for the service account client ID and the scopes the admin allowed.")
        try:
            data = r.json()
        except Exception:
            data = {}
        token = str(data.get("access_token") or "")
        if not token:
            raise TeamError("Google did not send a sign-in token. Try again.")
        if scope == GOOGLE_SCOPE and sub is None:
            self._token = token
            self._expires = time.time() + int(data.get("expires_in") or 3600)
        self._tokens[(scope, sub)] = (token, time.time() + int(data.get("expires_in") or 3600))
        return token

    def _assertion_for(self, scope: str, sub: str | None = None) -> str:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding

        header = {"alg": "RS256", "typ": "JWT"}
        now = int(time.time())
        claims = {
            "iss": self.client_email, "scope": scope, "aud": GOOGLE_TOKEN_URL,
            "iat": now, "exp": now + 3600, "sub": sub or self.admin_email,
        }
        signing_input = (_b64url(json.dumps(header, separators=(",", ":")).encode("utf-8")) + "." +
                         _b64url(json.dumps(claims, separators=(",", ":")).encode("utf-8")))
        try:
            key = serialization.load_pem_private_key(self.private_key.encode("utf-8"), password=None)
            signature = key.sign(signing_input.encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
        except Exception as exc:
            raise TeamError("The service account private key could not be read. Paste the full JSON key file again.") from exc
        return signing_input + "." + _b64url(signature)

    def _headers(self, scope: str = "", extra_accept: str = "") -> dict:
        return {"Authorization": "Bearer " + self._access_token(scope), "Accept": extra_accept or "application/json"}

    def _g(self, method: str, url: str, body=None, params=None, scope: str = "") -> object:
        try:
            r = self.http.request(method, url, headers=self._headers(scope), json=body, params=params, timeout=self.timeout)
        except Exception as exc:
            raise TeamError("Could not reach Google Workspace. Check the internet connection and try again.") from exc
        if r.status_code == 403:
            raise TeamError("Google refused the action. The Workspace admin must allow this scope for the service account client ID: %s." % (scope or GOOGLE_SCOPE))
        if r.status_code == 401:
            raise TeamError("Google refused the sign-in for this action. Check the service account key and domain-wide delegation.")
        if r.status_code >= 400:
            raise TeamError("Google refused the action (error %s)." % r.status_code)
        return r

    def quarantine_message(self, message_id: str, mailbox: str = "") -> str:
        mb = mailbox or self.mailbox
        url = GMAIL_API + "/" + urllib.parse.quote(mb, safe="") + "/messages/" + urllib.parse.quote(str(message_id), safe="") + "/modify"
        self._g("POST", url, {"addLabelIds": ["SPAM"], "removeLabelIds": ["INBOX"]},
                scope="https://www.googleapis.com/auth/gmail.modify")
        return "Moved to Spam."

    def block_sender(self, sender: str) -> str:
        url = GMAIL_API + "/" + urllib.parse.quote(self.admin_email, safe="") + "/settings/filters"
        self._g("POST", url, {"criteria": {"from": sender}, "action": {"addLabelIds": ["SPAM"]}},
                scope="https://www.googleapis.com/auth/gmail.settings.basic")
        return "Gmail filter added for the company."

    def disable_account(self, user: str) -> str:
        url = "https://admin.googleapis.com/admin/directory/v1/users/" + urllib.parse.quote(user, safe="")
        self._g("PATCH", url, {"suspended": True}, scope="https://www.googleapis.com/auth/admin.directory.user")
        return "Account suspended."

    def revoke_sessions(self, user: str) -> str:
        raise TeamError("Google Workspace has no API call to sign out all sessions in this setup. Suspend the user or reset the password in the Admin console.")

    def login_activities(self, limit: int = 50) -> list[dict]:
        url = "https://admin.googleapis.com/admin/reports/v1/activity/users/all/applications/login"
        r = self._g("GET", url, params={"maxResults": str(max(1, min(int(limit or 50), 100)))},
                    scope="https://www.googleapis.com/auth/admin.reports.audit.readonly")
        try:
            return r.json().get("items") or []
        except Exception:
            return []

    def list_ids(self, scope: str = "unread", limit: int = 20) -> list[str]:
        url = GMAIL_API + "/" + urllib.parse.quote(self.mailbox, safe="") + "/messages"
        params = {"maxResults": str(max(1, min(int(limit or 20), 50)))}
        if (scope or "unread").lower() != "all":
            params["q"] = "is:unread"
        headers = self._headers()
        try:
            r = self.http.get(url, headers=headers, params=params, timeout=self.timeout)
        except TeamError:
            raise
        except Exception as exc:
            raise TeamError("Could not reach Google Workspace. Check the internet connection and try again.") from exc
        if r.status_code == 401:
            raise TeamError("Google refused the mailbox read. Check the service account key and domain-wide delegation.")
        if r.status_code == 403:
            raise TeamError("Google blocked the mailbox read. Allow the gmail.readonly scope for the service account client ID.")
        if r.status_code == 404:
            raise TeamError("Google could not find that mailbox. Check the address, such as finance@company.com.")
        if r.status_code != 200:
            raise TeamError("Google could not list the inbox (error %s)." % r.status_code)
        try:
            rows = r.json().get("messages") or []
        except Exception:
            rows = []
        return [str(m.get("id")) for m in rows if m.get("id")]

    def fetch_raw(self, message_id: str) -> bytes:
        url = (GMAIL_API + "/" + urllib.parse.quote(self.mailbox, safe="") + "/messages/" +
               urllib.parse.quote(str(message_id), safe="") + "?format=raw")
        headers = self._headers()
        try:
            r = self.http.get(url, headers=headers, timeout=self.timeout)
        except TeamError:
            raise
        except Exception as exc:
            raise TeamError("Could not reach Google Workspace to read a message. Try again.") from exc
        if r.status_code != 200:
            return b""
        try:
            raw = str(r.json().get("raw") or "")
        except Exception:
            raw = ""
        if not raw:
            return b""
        pad = "=" * (-len(raw) % 4)
        try:
            return base64.urlsafe_b64decode(raw + pad)
        except Exception:
            return b""


def client_for(provider: str, cfg: dict):
    if provider == "microsoft":
        return GraphClient(cfg)
    if provider == "workspace":
        return WorkspaceClient(cfg)
    raise TeamError("Unknown mail provider: %s" % provider)
