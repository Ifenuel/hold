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

    def _assertion(self) -> str:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding

        header = {"alg": "RS256", "typ": "JWT"}
        now = int(time.time())
        claims = {
            "iss": self.client_email,
            "scope": GOOGLE_SCOPE,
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

    def _access_token(self) -> str:
        if self._token and self._expires > time.time() + 60:
            return self._token
        try:
            r = self.http.post(GOOGLE_TOKEN_URL, data={
                "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                "assertion": self._assertion(),
            }, timeout=self.timeout)
        except Exception as exc:
            raise TeamError("Could not reach Google sign-in. Check the internet connection and try again.") from exc
        if r.status_code != 200:
            raise TeamError("Google refused the sign-in. Check domain-wide delegation for the service account and its client ID.")
        try:
            data = r.json()
        except Exception:
            data = {}
        token = str(data.get("access_token") or "")
        if not token:
            raise TeamError("Google did not send a sign-in token. Try again.")
        self._token = token
        self._expires = time.time() + int(data.get("expires_in") or 3600)
        return token

    def _headers(self) -> dict:
        return {"Authorization": "Bearer " + self._access_token(), "Accept": "application/json"}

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
