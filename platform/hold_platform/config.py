"""Runtime settings for the self-hosted Hold Platform backend."""
from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass
class Settings:
    database_url: str = "sqlite:///./data/platform.db"
    secret: str = ""
    base_url: str = "http://localhost:8000"
    session_hours: int = 12
    enrollment_minutes: int = 60
    cookie_secure: bool = False
    trust_proxy_headers: bool = False
    allow_public_signup: bool = False
    allow_mock_mail: bool = False
    mail_online: bool = True
    bootstrap_org: str = ""
    bootstrap_owner_email: str = ""
    bootstrap_owner_name: str = "Owner"
    bootstrap_owner_password: str = ""

    @classmethod
    def from_env(cls) -> "Settings":
        secret = os.environ.get("HOLD_PLATFORM_SECRET", "").strip()
        if not secret:
            raise RuntimeError("HOLD_PLATFORM_SECRET is required. Generate one with: python -c \"import secrets; print(secrets.token_urlsafe(48))\"")
        return cls(
            database_url=os.environ.get("HOLD_PLATFORM_DB_URL", "sqlite:///./data/platform.db"),
            secret=secret,
            base_url=os.environ.get("HOLD_PLATFORM_BASE_URL", "http://localhost:8000").rstrip("/"),
            session_hours=int(os.environ.get("HOLD_PLATFORM_SESSION_HOURS", "12")),
            enrollment_minutes=int(os.environ.get("HOLD_PLATFORM_ENROLL_MINUTES", "60")),
            cookie_secure=os.environ.get("HOLD_PLATFORM_COOKIE_SECURE", "0") == "1",
            trust_proxy_headers=os.environ.get("HOLD_PLATFORM_TRUST_PROXY", "0") == "1",
            allow_mock_mail=os.environ.get("HOLD_PLATFORM_ALLOW_MOCK_MAIL", "0") == "1",
            mail_online=os.environ.get("HOLD_PLATFORM_MAIL_ONLINE", "1") != "0",
            bootstrap_org=os.environ.get("HOLD_PLATFORM_BOOTSTRAP_ORG", "").strip(),
            bootstrap_owner_email=os.environ.get("HOLD_PLATFORM_BOOTSTRAP_OWNER_EMAIL", "").strip(),
            bootstrap_owner_name=os.environ.get("HOLD_PLATFORM_BOOTSTRAP_OWNER_NAME", "Owner").strip() or "Owner",
            bootstrap_owner_password=os.environ.get("HOLD_PLATFORM_BOOTSTRAP_OWNER_PASSWORD", ""),
        )
