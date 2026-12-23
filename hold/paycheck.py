"""Stop a transfer until the account name, the saved supplier and the amount agree."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from pathlib import Path
from urllib.error import URLError
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from urllib.request import Request, urlopen

from .nuban import bank_code_of, digits, names_match, nuban_status
from .store import get_pay_enquiry, list_calls, list_suppliers, mark_pay_enquiry_used, mark_pay_enquiry_verified, save_pay_enquiry

TTL_SECONDS = 10 * 60


class PayError(Exception):
    def __init__(self, detail: str, status: int = 422):
        self.detail = detail
        self.status = int(status)
        super().__init__(detail)


def _now(now=None) -> datetime:
    if now is None:
        return datetime.now(timezone.utc)
    if now.tzinfo is None:
        return now.replace(tzinfo=timezone.utc)
    return now.astimezone(timezone.utc)


def _iso(when: datetime) -> str:
    return when.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def to_kobo(amount=None, amount_kobo=None) -> int | None:
    if amount_kobo not in (None, ""):
        try:
            n = int(str(amount_kobo).strip())
        except (TypeError, ValueError):
            raise PayError("Send the amount in kobo as a whole number, or send amount in naira.")
        if n < 0 or n > 10**14:
            raise PayError("That amount is not valid.")
        return n
    if amount in (None, ""):
        return None
    text = str(amount).replace(",", "").replace("₦", "").replace("NGN", "").strip()
    try:
        value = Decimal(text)
    except (InvalidOperation, ValueError):
        raise PayError("Send the amount as naira, for example 1500.00.")
    if value < 0 or value > Decimal("1000000000000"):
        raise PayError("That amount is not valid.")
    try:
        money = value.quantize(Decimal("0.01"))
    except InvalidOperation:
        raise PayError("Use at most two decimal places.")
    if money != value:
        raise PayError("Use at most two decimal places.")
    return int(money * 100)


def _lookup_custom(account: str, bank_code: str, url: str) -> tuple[str, str]:
    parts = urlsplit(url)
    if parts.scheme not in ("https", "http"):
        return "", "The name enquiry URL has to start with https."
    query = dict(parse_qsl(parts.query))
    query["account"] = account
    query["bank_code"] = bank_code
    full = urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), ""))
    headers = {"Accept": "application/json", "User-Agent": "Hold"}
    key = os.environ.get("HOLD_NAME_ENQUIRY_KEY", "").strip()
    if key:
        headers["Authorization"] = "Bearer " + key
    return _read_name(full, headers)


def _lookup_paystack(account: str, bank_code: str, secret: str) -> tuple[str, str]:
    query = urlencode({"account_number": account, "bank_code": bank_code})
    full = "https://api.paystack.co/bank/resolve?" + query
    headers = {"Accept": "application/json", "User-Agent": "Hold", "Authorization": "Bearer " + secret}
    return _read_name(full, headers)


def _read_name(full: str, headers: dict) -> tuple[str, str]:
    try:
        timeout = float(os.environ.get("HOLD_HTTP_TIMEOUT", "6") or "6")
    except ValueError:
        timeout = 6.0
    try:
        req = Request(full, headers=headers, method="GET")
        with urlopen(req, timeout=timeout) as resp:
            raw = resp.read(20000)
        data = json.loads(raw.decode("utf-8", errors="replace"))
    except (URLError, TimeoutError, OSError, ValueError, json.JSONDecodeError):
        return "", "I could not read the account name from the bank. Do not send the money."
    name = ""
    if isinstance(data, dict):
        name = data.get("account_name") or data.get("accountName") or ""
        inner = data.get("data")
        if not name and isinstance(inner, dict):
            name = inner.get("account_name") or inner.get("accountName") or ""
    name = str(name or "").strip()
    if not name:
        return "", "The bank did not return an account name. Do not send the money."
    return name, ""


def lookup_account_name(account: str, bank_code: str) -> tuple[str, str]:
    """Ask the bank. An empty name and an empty error means Hold has no enquiry configured."""
    url = os.environ.get("HOLD_NAME_ENQUIRY_URL", "").strip()
    if url:
        return _lookup_custom(account, bank_code, url)
    secret = os.environ.get("HOLD_PAYSTACK_SECRET_KEY", "").strip()
    if secret:
        return _lookup_paystack(account, bank_code, secret)
    return "", ""


def _recent_confirm(calls: list[dict], now: datetime, days: int = 7) -> bool:
    cutoff = now - timedelta(days=days)
    for call in calls:
        if str(call.get("outcome") or "").strip() != "confirmed":
            continue
        created = call.get("created_at")
        if created is None:
            continue
        if hasattr(created, "timestamp"):
            when = created
            if when.tzinfo is None:
                when = when.replace(tzinfo=timezone.utc)
        else:
            text = str(created).strip().replace("Z", "+00:00")
            try:
                when = datetime.fromisoformat(text)
            except ValueError:
                try:
                    when = datetime.strptime(text[:19], "%Y-%m-%d %H:%M:%S")
                except ValueError:
                    continue
            if when.tzinfo is None:
                when = when.replace(tzinfo=timezone.utc)
        if when >= cutoff:
            return True
    return False


def _find_supplier(rows: list[dict], supplier_id, supplier_name: str) -> tuple[dict | None, str]:
    if supplier_id not in (None, ""):
        try:
            wanted = int(supplier_id)
        except (TypeError, ValueError):
            return None, "Send supplier_id as a number."
        for row in rows:
            if int(row["id"]) == wanted:
                return row, ""
        return None, "I do not have that supplier in this workspace."
    name = (supplier_name or "").strip().lower()
    if not name:
        return None, "Send the supplier name or supplier_id. I will not pay an account that is not already saved."
    hits = [row for row in rows if str(row.get("name") or "").strip().lower() == name]
    if len(hits) > 1:
        return None, "More than one supplier uses that name. Send supplier_id."
    if not hits:
        return None, "I do not have this supplier saved. Do not pay an account from a message alone."
    return hits[0], ""


def decide(account: str, bank_code: str, supplier: dict | None, calls: list[dict], resolved_name: str,
           amount_kobo: int | None, now: datetime | None = None, find_error: str = "", nuban: str = "") -> dict:
    when = _now(now)
    reasons: list[str] = []
    held = False

    def hold(text: str) -> None:
        nonlocal held
        held = True
        reasons.append(text)

    acct = digits(account)
    if find_error:
        hold(find_error)
    if len(acct) != 10:
        hold("A Nigerian account number is 10 digits.")
    elif nuban == "bad":
        hold("The account number does not pass the check digit for this bank.")
    elif nuban == "unchecked":
        reasons.append("I did not check the last digit, because this bank code is not the 3-digit kind.")
    if amount_kobo is None:
        hold("Send the amount. I will not approve a transfer with no figure.")
    elif amount_kobo <= 0:
        hold("The amount has to be more than zero.")
    name_ok = bool(supplier and resolved_name and names_match(supplier.get("name") or "", resolved_name))
    if not resolved_name:
        hold("Hold did not get this account name from the bank. Do not send the money.")
    elif supplier and not name_ok:
        hold("The account name is %s. The supplier on file is %s." % (resolved_name, supplier.get("name") or ""))
    saved = digits((supplier or {}).get("account") or "")
    same = bool(supplier) and len(saved) == 10 and saved == acct
    confirmed = _recent_confirm(calls, when) if supplier else False
    if name_ok and same:
        if not held:
            reasons.append("The account name matches %s and this is the account already saved." % (supplier.get("name") or "the supplier"))
    elif name_ok and confirmed:
        if not held:
            reasons.append("The account is not the one saved for %s, but a confirmed call from the last 7 days is on file. The saved account was not changed." % (supplier.get("name") or "this supplier"))
    elif name_ok:
        if saved:
            hold("This is not the account saved for %s. Call the number already on file. Log the call as confirmed before this account can be paid." % (supplier.get("name") or "this supplier"))
        else:
            hold("This supplier has no account saved. Call the number already on file and log that they confirmed it before you pay.")
    verdict = "HOLD" if held else "ALLOW"
    return {
        "verdict": verdict,
        "reasons": reasons,
        "account": acct,
        "bank_code": bank_code,
        "resolved_name": resolved_name,
        "amount_kobo": amount_kobo,
        "supplier_id": int(supplier["id"]) if supplier else None,
        "supplier_name": (supplier or {}).get("name") or "",
        "checked_at": _iso(when),
    }


def check_payment(db_path: Path, org_id: str, body: dict, resolver=None, now=None) -> dict:
    if not isinstance(body, dict):
        raise PayError("Send a JSON object.")
    account = digits(str(body.get("account") or ""))
    code, label = bank_code_of(str(body.get("bank_code") or body.get("bank") or ""))
    if not code:
        raise PayError("Send bank_code or the bank name.")
    amount_kobo = to_kobo(body.get("amount"), body.get("amount_kobo"))
    rows = list_suppliers(db_path, org_id or "")
    supplier, find_error = _find_supplier(rows, body.get("supplier_id"), str(body.get("supplier") or body.get("supplier_name") or ""))
    calls = list_calls(db_path, int(supplier["id"])) if supplier else []
    resolved = ""
    name_source = ""
    if resolver is not None:
        resolved, err = resolver(account, code)
        name_source = "bank"
        if err:
            raise PayError(err, 502)
    else:
        looked, err = lookup_account_name(account, code)
        if err:
            raise PayError(err, 502)
        if looked:
            resolved = looked
            name_source = "bank"
    resolved = str(resolved or "").strip()
    if name_source != "bank":
        resolved = ""
    nuban = nuban_status(code, account) if len(account) == 10 else "bad"
    when = _now(now)
    result = decide(account, code, supplier, calls, resolved, amount_kobo, now=when, find_error=find_error, nuban=nuban)
    enquiry_id = "pay_" + secrets.token_hex(12)
    save_pay_enquiry(
        db_path,
        enquiry_id=enquiry_id,
        org_id=org_id or "",
        supplier_id=result["supplier_id"],
        account=result["account"],
        bank_code=code,
        bank_name=label,
        resolved_name=resolved,
        name_source=name_source,
        amount_kobo=amount_kobo,
        verdict=result["verdict"],
        reasons=result["reasons"],
        created_at=result["checked_at"],
    )
    result.update({
        "enquiry_id": enquiry_id,
        "bank_name": label,
        "name_source": name_source,
        "expires_in": TTL_SECONDS,
    })
    return result


def release_payment(db_path: Path, org_id: str, body: dict, now=None) -> dict:
    if not isinstance(body, dict):
        raise PayError("Send a JSON object.")
    enquiry_id = str(body.get("enquiry_id") or "").strip()
    if not enquiry_id:
        raise PayError("Send the enquiry_id from the pay check.")
    row = get_pay_enquiry(db_path, enquiry_id)
    if not row or str(row.get("org_id") or "") != str(org_id or ""):
        raise PayError("That pay check is not in this workspace.", 404)
    if str(row.get("used_at") or "").strip():
        raise PayError("This pay check was already used.", 409)
    when = _now(now)
    try:
        created = datetime.strptime(str(row.get("created_at") or ""), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        raise PayError("This pay check has expired. Check the account again.", 409)
    if when - created > timedelta(seconds=TTL_SECONDS):
        raise PayError("This pay check has expired. Check the account again.", 409)
    if str(row.get("verdict") or "") != "ALLOW":
        raise PayError("This pay check was a HOLD. Do not send the money.", 409)
    if str(row.get("name_source") or "") != "bank":
        raise PayError("This pay check did not use a name from the bank. Do not send the money.", 409)
    account = digits(str(body.get("account") or ""))
    code, _label = bank_code_of(str(body.get("bank_code") or body.get("bank") or ""))
    amount_kobo = to_kobo(body.get("amount"), body.get("amount_kobo"))
    saved_amount = row.get("amount_kobo")
    if saved_amount is not None and saved_amount != "":
        saved_amount = int(saved_amount)
    else:
        saved_amount = None
    if account != digits(str(row.get("account") or "")) or code != str(row.get("bank_code") or "") or amount_kobo != saved_amount:
        raise PayError("The account, bank or amount does not match the pay check.", 409)
    if not mark_pay_enquiry_used(db_path, enquiry_id, _iso(when)):
        raise PayError("This pay check was already used.", 409)
    exp = int(created.timestamp()) + TTL_SECONDS
    token = _sign_debit(db_path, {
        "id": enquiry_id,
        "account": account,
        "bank_code": code,
        "amount_kobo": amount_kobo,
        "org_id": str(org_id or ""),
        "exp": exp,
    })
    return {
        "verdict": "ALLOW",
        "enquiry_id": enquiry_id,
        "account": account,
        "bank_code": code,
        "resolved_name": row.get("resolved_name") or "",
        "amount_kobo": amount_kobo,
        "supplier_id": row.get("supplier_id"),
        "debit_token": token,
        "reasons": json.loads(row.get("reasons") or "[]"),
        "next": "POST /api/v1/pay-verify with this debit_token. Send the money only when that call returns ok. A second call is rejected.",
    }


def _debit_secret(db_path: Path) -> bytes:
    env = (os.environ.get("HOLD_DEBIT_SECRET") or os.environ.get("HOLD_VAULT_KEY") or "").strip()
    if env:
        return hashlib.sha256(b"hold-debit-v1:" + env.encode()).digest()
    path = Path(db_path).parent / "debit.key"
    if not path.is_file():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(secrets.token_bytes(32))
    return hashlib.sha256(b"hold-debit-v1:" + path.read_bytes()).digest()


def _sign_debit(db_path: Path, payload: dict) -> str:
    body = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode()).decode().rstrip("=")
    sig = hmac.new(_debit_secret(db_path), body.encode(), hashlib.sha256).hexdigest()
    return body + "." + sig


def _open_debit(db_path: Path, token: str) -> dict | None:
    text = (token or "").strip()
    if "." not in text:
        return None
    body, sig = text.rsplit(".", 1)
    good = hmac.new(_debit_secret(db_path), body.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, good):
        return None
    try:
        padded = body + "=" * (-len(body) % 4)
        data = json.loads(base64.urlsafe_b64decode(padded.encode()))
    except (ValueError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def verify_payment(db_path: Path, org_id: str, body: dict, now=None) -> dict:
    if not isinstance(body, dict):
        raise PayError("Send a JSON object.")
    payload = _open_debit(db_path, str(body.get("debit_token") or ""))
    if not payload:
        raise PayError("That debit token is not valid. Do not send the money.", 409)
    when = _now(now)
    try:
        exp = int(payload.get("exp") or 0)
    except (TypeError, ValueError):
        exp = 0
    if exp < int(when.timestamp()):
        raise PayError("This debit token has expired. Check the account again.", 409)
    enquiry_id = str(payload.get("id") or "")
    row = get_pay_enquiry(db_path, enquiry_id)
    if not row or str(row.get("org_id") or "") != str(payload.get("org_id") or "") or str(row.get("org_id") or "") != str(org_id or ""):
        raise PayError("That pay check is not in this workspace.", 404)
    if str(row.get("name_source") or "") != "bank" or str(row.get("verdict") or "") != "ALLOW":
        raise PayError("This pay check cannot be debited.", 409)
    if not str(row.get("used_at") or "").strip():
        raise PayError("Release the pay check before you debit.", 409)
    if str(row.get("verified_at") or "").strip():
        raise PayError("This debit token was already used.", 409)
    account = digits(str(body.get("account") or payload.get("account") or ""))
    code, _label = bank_code_of(str(body.get("bank_code") or body.get("bank") or payload.get("bank_code") or ""))
    if body.get("amount") not in (None, "") or body.get("amount_kobo") not in (None, ""):
        amount_kobo = to_kobo(body.get("amount"), body.get("amount_kobo"))
    else:
        amount_kobo = to_kobo(None, payload.get("amount_kobo"))
    saved_amount = row.get("amount_kobo")
    saved_amount = int(saved_amount) if saved_amount not in (None, "") else None
    if account != digits(str(row.get("account") or "")) or code != str(row.get("bank_code") or "") or amount_kobo != saved_amount:
        raise PayError("The account, bank or amount does not match the pay check.", 409)
    if account != digits(str(payload.get("account") or "")) or code != str(payload.get("bank_code") or "") or amount_kobo != int(payload.get("amount_kobo") or -1):
        raise PayError("The account, bank or amount does not match the debit token.", 409)
    if not mark_pay_enquiry_verified(db_path, enquiry_id, _iso(when)):
        raise PayError("This debit token was already used.", 409)
    return {
        "ok": True,
        "enquiry_id": enquiry_id,
        "account": account,
        "bank_code": code,
        "amount_kobo": amount_kobo,
        "resolved_name": row.get("resolved_name") or "",
        "supplier_id": row.get("supplier_id"),
    }
