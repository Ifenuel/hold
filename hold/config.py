import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("HOLD_DATA_DIR", BASE_DIR / "data"))
DNS_TIMEOUT = float(os.environ.get("HOLD_DNS_TIMEOUT", "5"))
HTTP_TIMEOUT = float(os.environ.get("HOLD_HTTP_TIMEOUT", "6"))
OFFLINE = os.environ.get("HOLD_OFFLINE", "0") == "1"
OWN_DOMAINS = [d.strip().lower() for d in os.environ.get("HOLD_OWN_DOMAINS", "").split(",") if d.strip()]
# Addresses that Hold itself sends from. Mail from these addresses, after
# SPF, DKIM and DMARC pass, is a Hold notice and not a phishing test.
_DEFAULT_OWN_SENDERS = "odunayoawoyo@gmail.com,odunayoawoyo@12184529.brevosend.com"
OWN_SENDERS = sorted({s.strip().lower() for s in (os.environ.get("HOLD_OWN_SENDERS") or _DEFAULT_OWN_SENDERS).split(",") if s.strip()})
