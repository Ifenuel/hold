import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("HOLD_DATA_DIR", BASE_DIR / "data"))
DNS_TIMEOUT = float(os.environ.get("HOLD_DNS_TIMEOUT", "5"))
HTTP_TIMEOUT = float(os.environ.get("HOLD_HTTP_TIMEOUT", "6"))
OFFLINE = os.environ.get("HOLD_OFFLINE", "0") == "1"
OWN_DOMAINS = [d.strip().lower() for d in os.environ.get("HOLD_OWN_DOMAINS", "").split(",") if d.strip()]
