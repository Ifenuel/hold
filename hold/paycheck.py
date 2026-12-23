"""Stop a transfer until the account name, the saved supplier and the amount agree."""
from __future__ import annotations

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
from .store import get_pay_enquiry, list_calls, list_suppliers, mark_pay_enquiry_used, save_pay_enquiry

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


def lookup_account_name(account: str, bank_code: str) -> tuple[str, str]:
    """Ask HOLD_NAME_ENQUIRY_URL. Empty name and empty error means the URL is not set."""
    url = os.environ.get("HOLD_NAME_ENQUIRY_URL", "").strip()
    if not url:
        return "", ""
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
        hold("I do not have the name on this account.")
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
    name_source = "caller"
    resolved = str(body.get("enquiry_name") or body.get("account_name") or "").strip()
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
    if name_source == "caller" and result["verdict"] == "ALLOW":
        result["reasons"] = list(result["reasons"]) + [
            "The name came from your server, not from a name enquiry Hold made. Set HOLD_NAME_ENQUIRY_URL if Hold should ask the bank itself."
        ]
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
    return {
        "verdict": "ALLOW",
        "enquiry_id": enquiry_id,
        "account": account,
        "bank_code": code,
        "resolved_name": row.get("resolved_name") or "",
        "amount_kobo": amount_kobo,
        "supplier_id": row.get("supplier_id"),
        "reasons": json.loads(row.get("reasons") or "[]"),
    }
