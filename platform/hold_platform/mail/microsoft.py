"""Microsoft 365 / Outlook connector using Microsoft Graph application permissions."""
from __future__ import annotations

import re
import urllib.parse

import httpx

from .base import MailConnector, MailError

GRAPH = "https://graph.microsoft.com/v1.0"


class GraphConnector(MailConnector):
    provider = "microsoft"

    def __init__(self, tenant_id: str, client_id: str, client_secret: str, timeout: float = 20.0,
                 transport: httpx.BaseTransport | None = None):
        if not tenant_id or not client_id or not client_secret:
            raise MailError("Microsoft tenant_id, client_id and client_secret are required.", 422)
        self.tenant_id = tenant_id
        self.client_id = client_id
        self.client_secret = client_secret
        self._client = httpx.Client(timeout=timeout, transport=transport, follow_redirects=False)
        self._token = ""
        self._token_expires = 0.0

    def _token_value(self) -> str:
        import time
        if self._token and self._token_expires > time.time() + 60:
            return self._token
        url = "https://login.microsoftonline.com/%s/oauth2/v2.0/token" % self.tenant_id
        r = self._client.post(url, data={
            "grant_type": "client_credentials",
            "client_id": self.client_id,
            "client_secret": self.client_secret,
            "scope": "https://graph.microsoft.com/.default",
        })
        if r.status_code != 200:
            raise MailError("Microsoft sign-in failed (%s). Check the tenant, client id, secret and admin consent." % r.status_code)
        data = r.json()
        self._token = str(data.get("access_token") or "")
        self._token_expires = time.time() + int(data.get("expires_in") or 3600)
        if not self._token:
            raise MailError("Microsoft did not return an access token.")
        return self._token

    def _headers(self, extra: dict | None = None) -> dict:
        headers = {"Authorization": "Bearer " + self._token_value(), "Accept": "application/json"}
        if extra:
            headers.update(extra)
        return headers

    def _user(self, mailbox: str) -> str:
        return GRAPH + "/users/" + urllib.parse.quote(mailbox, safe="")

    def list_messages(self, mailbox: str, limit: int = 20) -> list[dict]:
        url = self._user(mailbox) + "/mailFolders/inbox/messages"
        params = {
            "$top": str(max(1, min(limit, 100))),
            "$select": "id,internetMessageId,subject,from,receivedDateTime,bodyPreview",
            "$filter": "isRead eq false",
        }
        r = self._client.get(url, headers=self._headers(), params=params)
        if r.status_code != 200:
            raise MailError("Microsoft Graph could not list mail (%s)." % r.status_code)
        out = []
        for m in (r.json().get("value") or []):
            sender = ((m.get("from") or {}).get("emailAddress") or {}).get("address", "")
            out.append({"id": str(m.get("id", "")), "subject": str(m.get("subject", "")),
                        "sender": sender, "received_at": str(m.get("receivedDateTime", "")),
                        "internet_message_id": str(m.get("internetMessageId", ""))})
        return out

    def fetch_mime(self, mailbox: str, message_id: str) -> bytes:
        url = self._user(mailbox) + "/messages/" + urllib.parse.quote(message_id, safe="") + "/$value"
        r = self._client.get(url, headers=self._headers({"Accept": "text/plain, message/rfc822, */*"}))
        if r.status_code != 200:
            raise MailError("Microsoft Graph could not fetch the message (%s)." % r.status_code)
        return r.content

    def _quarantine_folder(self, mailbox: str) -> str:
        base = self._user(mailbox) + "/mailFolders"
        r = self._client.get(base, headers=self._headers(), params={"$filter": "displayName eq 'Hold Quarantine'", "$top": "1"})
        if r.status_code == 200:
            for f in (r.json().get("value") or []):
                if f.get("id"):
                    return str(f["id"])
        r = self._client.post(base, headers=self._headers({"Content-Type": "application/json"}), json={"displayName": "Hold Quarantine"})
        if r.status_code not in (200, 201) or not r.json().get("id"):
            raise MailError("Microsoft Graph could not create the quarantine folder (%s)." % r.status_code)
        return str(r.json()["id"])

    def quarantine(self, mailbox: str, message_id: str) -> dict:
        folder = self._quarantine_folder(mailbox)
        url = self._user(mailbox) + "/messages/" + urllib.parse.quote(message_id, safe="") + "/move"
        r = self._client.post(url, headers=self._headers({"Content-Type": "application/json"}), json={"destinationId": folder})
        if r.status_code not in (200, 201):
            raise MailError("Microsoft Graph could not move the message to quarantine (%s)." % r.status_code)
        data = r.json() if r.content else {}
        return {"provider": "microsoft", "folder": "Hold Quarantine", "folder_id": folder,
                "message_id": str(data.get("id") or message_id), "moved": True}
