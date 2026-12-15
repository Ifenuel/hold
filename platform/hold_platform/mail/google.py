"""Google Workspace / Gmail connector using a service account with domain-wide delegation."""
from __future__ import annotations

import base64
import json
import time
import urllib.parse

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

from .base import MailConnector, MailError

GMAIL = "https://gmail.googleapis.com/gmail/v1"
SCOPE = "https://www.googleapis.com/auth/gmail.modify"


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


class GmailConnector(MailConnector):
    provider = "google"

    def __init__(self, service_account: dict, subject: str, timeout: float = 20.0,
                 transport: httpx.BaseTransport | None = None):
        if not isinstance(service_account, dict) or not service_account.get("client_email") or not service_account.get("private_key"):
            raise MailError("Google service_account needs client_email and private_key.", 422)
        self.service_account = service_account
        self.subject = subject
        self.token_uri = str(service_account.get("token_uri") or "https://oauth2.googleapis.com/token")
        self._client = httpx.Client(timeout=timeout, transport=transport, follow_redirects=False)
        self._token = ""
        self._token_expires = 0.0
        if not self.subject:
            raise MailError("Google Workspace needs a mailbox subject (admin user to act for).", 422)

    def _assertion(self) -> str:
        now = int(time.time())
        header = {"alg": "RS256", "typ": "JWT"}
        claims = {"iss": self.service_account["client_email"], "scope": SCOPE,
                  "aud": self.token_uri, "iat": now, "exp": now + 3600, "sub": self.subject}
        signing_input = (_b64e(json.dumps(header, separators=(",", ":")).encode()) + "." +
                         _b64e(json.dumps(claims, separators=(",", ":")).encode()))
        try:
            key = serialization.load_pem_private_key(str(self.service_account["private_key"]).encode("utf-8"), password=None)
            sig = key.sign(signing_input.encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
        except Exception as exc:
            raise MailError("Google service account private key is not valid: %s" % exc, 422)
        return signing_input + "." + _b64e(sig)

    def _token_value(self) -> str:
        if self._token and self._token_expires > time.time() + 60:
            return self._token
        r = self._client.post(self.token_uri, data={
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "assertion": self._assertion(),
        })
        if r.status_code != 200:
            raise MailError("Google sign-in failed (%s). Check domain-wide delegation and the admin subject." % r.status_code)
        data = r.json()
        self._token = str(data.get("access_token") or "")
        self._token_expires = time.time() + int(data.get("expires_in") or 3600)
        if not self._token:
            raise MailError("Google did not return an access token.")
        return self._token

    def _headers(self, extra: dict | None = None) -> dict:
        h = {"Authorization": "Bearer " + self._token_value(), "Accept": "application/json"}
        if extra:
            h.update(extra)
        return h

    def _user(self, mailbox: str) -> str:
        return GMAIL + "/users/" + urllib.parse.quote(mailbox, safe="")

    def list_messages(self, mailbox: str, limit: int = 20) -> list[dict]:
        r = self._client.get(self._user(mailbox) + "/messages", headers=self._headers(),
                             params={"q": "is:unread in:inbox", "maxResults": str(max(1, min(limit, 100)))})
        if r.status_code != 200:
            raise MailError("Gmail could not list mail (%s)." % r.status_code)
        return [{"id": str(m.get("id", ""))} for m in (r.json().get("messages") or []) if m.get("id")]

    def fetch_mime(self, mailbox: str, message_id: str) -> bytes:
        url = self._user(mailbox) + "/messages/" + urllib.parse.quote(message_id, safe="")
        r = self._client.get(url, headers=self._headers(), params={"format": "raw"})
        if r.status_code != 200:
            raise MailError("Gmail could not fetch the message (%s)." % r.status_code)
        raw = r.json().get("raw") or ""
        try:
            return _b64d(raw)
        except Exception:
            raise MailError("Gmail returned an unreadable message body.")

    def _quarantine_label(self, mailbox: str) -> str:
        base = self._user(mailbox) + "/labels"
        r = self._client.get(base, headers=self._headers())
        if r.status_code == 200:
            for lbl in (r.json().get("labels") or []):
                if lbl.get("name") == "HOLD Quarantine" and lbl.get("id"):
                    return str(lbl["id"])
        r = self._client.post(base, headers=self._headers({"Content-Type": "application/json"}),
                              json={"name": "HOLD Quarantine", "labelListVisibility": "labelShow", "messageListVisibility": "show"})
        if r.status_code not in (200, 201) or not r.json().get("id"):
            raise MailError("Gmail could not create the quarantine label (%s)." % r.status_code)
        return str(r.json()["id"])

    def quarantine(self, mailbox: str, message_id: str) -> dict:
        label = self._quarantine_label(mailbox)
        url = self._user(mailbox) + "/messages/" + urllib.parse.quote(message_id, safe="") + "/modify"
        r = self._client.post(url, headers=self._headers({"Content-Type": "application/json"}),
                              json={"addLabelIds": [label], "removeLabelIds": ["INBOX", "UNREAD"]})
        if r.status_code != 200:
            raise MailError("Gmail could not move the message to quarantine (%s)." % r.status_code)
        return {"provider": "google", "label": "HOLD Quarantine", "label_id": label,
                "message_id": message_id, "moved": True}
