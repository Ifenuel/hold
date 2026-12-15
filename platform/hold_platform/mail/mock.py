"""Local mock connector. Used for development and tests only; not for production mail."""
from __future__ import annotations

from pathlib import Path

from .base import MailConnector, MailError, MailMessage


class LocalMockConnector(MailConnector):
    provider = "mock"

    def __init__(self, folder: str, quarantine_folder: str = ""):
        self.folder = Path(folder)
        self.quarantine_folder = Path(quarantine_folder) if quarantine_folder else self.folder / "quarantine"
        if not self.folder.is_dir():
            raise MailError("Mock mail folder does not exist.", 422)
        self.folder.mkdir(parents=True, exist_ok=True)

    def list_messages(self, mailbox: str, limit: int = 20) -> list[dict]:
        out = []
        for p in sorted(self.folder.glob("*.eml"))[:max(1, limit)]:
            raw = p.read_bytes()
            out.append({"id": p.name, "subject": "", "sender": "", "received_at": "",
                        "internet_message_id": "", "raw": raw})
        return out

    def fetch_mime(self, mailbox: str, message_id: str) -> bytes:
        p = (self.folder / Path(message_id).name)
        if not p.is_file() or p.suffix.lower() != ".eml":
            raise MailError("Mock message not found.", 404)
        return p.read_bytes()

    def quarantine(self, mailbox: str, message_id: str) -> dict:
        p = (self.folder / Path(message_id).name)
        if not p.is_file():
            raise MailError("Mock message not found.", 404)
        self.quarantine_folder.mkdir(parents=True, exist_ok=True)
        dest = self.quarantine_folder / p.name
        p.replace(dest)
        return {"provider": "mock", "moved": True, "to": str(dest)}
