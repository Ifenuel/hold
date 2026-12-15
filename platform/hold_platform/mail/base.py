"""Shared types for mail connectors."""
from __future__ import annotations

from dataclasses import dataclass, field


class MailError(Exception):
    def __init__(self, message: str, status: int = 502):
        super().__init__(message)
        self.status = status


@dataclass
class MailMessage:
    id: str
    mailbox: str
    subject: str = ""
    sender: str = ""
    received_at: str = ""
    internet_message_id: str = ""
    raw: bytes = b""
    meta: dict = field(default_factory=dict)


class MailConnector:
    provider = "base"

    def list_messages(self, mailbox: str, limit: int = 20) -> list[dict]:
        raise NotImplementedError

    def fetch_mime(self, mailbox: str, message_id: str) -> bytes:
        raise NotImplementedError

    def quarantine(self, mailbox: str, message_id: str) -> dict:
        raise NotImplementedError

    def close(self) -> None:
        return None
