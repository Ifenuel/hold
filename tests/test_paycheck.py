from datetime import datetime, timedelta, timezone

import pytest

from hold.nuban import make_nuban, names_match, nuban_status
from hold.paycheck import PayError, check_payment, lookup_account_name, release_payment, verify_payment
from hold.store import add_supplier, log_call

ACCOUNT = make_nuban("058", "000000001")
OTHER = make_nuban("058", "000000002")


def _supplier(tmp_path, account=ACCOUNT, name="Acme Supplies Ltd"):
    return add_supplier(tmp_path / "hold.db", name, bank="GTBank", account=account, phone="08030000000", org_id="ORG1")


def _body(supplier, account=ACCOUNT, name="ACME SUPPLIES LIMITED", amount="1500.00"):
    return {
        "account": account,
        "bank_code": "058",
        "supplier_id": supplier["id"],
        "amount": amount,
        "enquiry_name": name,
    }


def _bank(name="ACME SUPPLIES LIMITED"):
    def resolver(account, code):
        return name, ""
    return resolver


def test_nuban_check_digit():
    assert ACCOUNT.endswith("8")
    assert nuban_status("058", ACCOUNT) == "ok"
    assert nuban_status("058", ACCOUNT[:-1] + "9") == "bad"
    assert names_match("Acme Supplies Ltd", "ACME SUPPLIES LIMITED")
    assert not names_match("Acme Supplies Ltd", "CHINEDU OKONKWO")


def test_typed_name_is_not_enough(tmp_path, monkeypatch):
    monkeypatch.delenv("HOLD_DB_URL", raising=False)
    monkeypatch.delenv("HOLD_NAME_ENQUIRY_URL", raising=False)
    monkeypatch.delenv("HOLD_PAYSTACK_SECRET_KEY", raising=False)
    supplier = _supplier(tmp_path)
    out = check_payment(tmp_path / "hold.db", "ORG1", _body(supplier))
    assert out["verdict"] == "HOLD"
    assert out["name_source"] != "bank"
    with pytest.raises(PayError) as caught:
        release_payment(tmp_path / "hold.db", "ORG1", {
            "enquiry_id": out["enquiry_id"],
            "account": ACCOUNT,
            "bank_code": "058",
            "amount": "1500",
        })
    assert caught.value.status == 409


def test_saved_account_allows_and_release_is_once(tmp_path, monkeypatch):
    monkeypatch.delenv("HOLD_DB_URL", raising=False)
    monkeypatch.delenv("HOLD_NAME_ENQUIRY_URL", raising=False)
    monkeypatch.delenv("HOLD_PAYSTACK_SECRET_KEY", raising=False)
    supplier = _supplier(tmp_path)
    out = check_payment(tmp_path / "hold.db", "ORG1", _body(supplier), resolver=_bank())
    assert out["verdict"] == "ALLOW"
    assert out["name_source"] == "bank"
    assert "already saved" in " ".join(out["reasons"])
    released = release_payment(tmp_path / "hold.db", "ORG1", {
        "enquiry_id": out["enquiry_id"],
        "account": ACCOUNT,
        "bank": "GTBank",
        "amount": "1500",
    })
    assert released["verdict"] == "ALLOW"
    assert released["resolved_name"] == "ACME SUPPLIES LIMITED"
    assert released["debit_token"]
    verified = verify_payment(tmp_path / "hold.db", "ORG1", {"debit_token": released["debit_token"]})
    assert verified["ok"] is True and verified["account"] == ACCOUNT
    with pytest.raises(PayError) as again:
        verify_payment(tmp_path / "hold.db", "ORG1", {"debit_token": released["debit_token"]})
    assert again.value.status == 409
    with pytest.raises(PayError) as caught:
        release_payment(tmp_path / "hold.db", "ORG1", {
            "enquiry_id": out["enquiry_id"],
            "account": ACCOUNT,
            "bank_code": "058",
            "amount": "1500",
        })
    assert caught.value.status == 409


def test_wrong_name_and_wrong_account_hold(tmp_path, monkeypatch):
    monkeypatch.delenv("HOLD_DB_URL", raising=False)
    supplier = _supplier(tmp_path)
    bad_name = check_payment(tmp_path / "hold.db", "ORG1", _body(supplier), resolver=_bank("CHINEDU OKONKWO"))
    assert bad_name["verdict"] == "HOLD"
    assert "CHINEDU OKONKWO" in " ".join(bad_name["reasons"])
    changed = check_payment(tmp_path / "hold.db", "ORG1", _body(supplier, account=OTHER), resolver=_bank())
    assert changed["verdict"] == "HOLD"
    with pytest.raises(PayError) as caught:
        release_payment(tmp_path / "hold.db", "ORG1", {
            "enquiry_id": changed["enquiry_id"],
            "account": OTHER,
            "bank_code": "058",
            "amount": "1500",
        })
    assert "HOLD" in str(caught.value)


def test_confirmed_call_allows_a_new_account(tmp_path, monkeypatch):
    monkeypatch.delenv("HOLD_DB_URL", raising=False)
    supplier = _supplier(tmp_path)
    log_call(tmp_path / "hold.db", supplier["id"], "confirmed", "Called the saved number")
    out = check_payment(tmp_path / "hold.db", "ORG1", _body(supplier, account=OTHER), resolver=_bank())
    assert out["verdict"] == "ALLOW"
    with pytest.raises(PayError) as caught:
        release_payment(tmp_path / "hold.db", "ORG1", {
            "enquiry_id": out["enquiry_id"],
            "account": ACCOUNT,
            "bank_code": "058",
            "amount": "1500",
        })
    assert caught.value.status == 409


def test_other_workspace_cannot_release(tmp_path, monkeypatch):
    monkeypatch.delenv("HOLD_DB_URL", raising=False)
    supplier = _supplier(tmp_path)
    out = check_payment(tmp_path / "hold.db", "ORG1", _body(supplier), resolver=_bank())
    with pytest.raises(PayError) as caught:
        release_payment(tmp_path / "hold.db", "ORG2", {
            "enquiry_id": out["enquiry_id"],
            "account": ACCOUNT,
            "bank_code": "058",
            "amount": "1500",
        })
    assert caught.value.status == 404


def test_expired_check_cannot_release(tmp_path, monkeypatch):
    monkeypatch.delenv("HOLD_DB_URL", raising=False)
    supplier = _supplier(tmp_path)
    then = datetime.now(timezone.utc) - timedelta(minutes=11)
    out = check_payment(tmp_path / "hold.db", "ORG1", _body(supplier), resolver=_bank(), now=then)
    with pytest.raises(PayError) as caught:
        release_payment(tmp_path / "hold.db", "ORG1", {
            "enquiry_id": out["enquiry_id"],
            "account": ACCOUNT,
            "bank_code": "058",
            "amount": "1500",
        })
    assert "expired" in str(caught.value).lower()


def test_unknown_supplier_holds(tmp_path, monkeypatch):
    monkeypatch.delenv("HOLD_DB_URL", raising=False)
    out = check_payment(tmp_path / "hold.db", "ORG1", {
        "account": ACCOUNT,
        "bank_code": "058",
        "supplier": "Nobody Ltd",
        "amount": "10",
        "enquiry_name": "NOBODY LTD",
    }, resolver=_bank("NOBODY LTD"))
    assert out["verdict"] == "HOLD"
    assert out["enquiry_id"].startswith("pay_")


def test_bank_lookup_beats_a_typed_name(tmp_path, monkeypatch):
    monkeypatch.delenv("HOLD_DB_URL", raising=False)
    supplier = _supplier(tmp_path)

    def resolver(account, bank_code):
        assert account == ACCOUNT
        assert bank_code == "058"
        return "CHINEDU OKONKWO", ""

    out = check_payment(tmp_path / "hold.db", "ORG1", _body(supplier, name="ACME SUPPLIES LIMITED"), resolver=resolver)
    assert out["verdict"] == "HOLD"
    assert out["name_source"] == "bank"
    assert "CHINEDU OKONKWO" in " ".join(out["reasons"])


def test_paystack_resolve(monkeypatch):
    monkeypatch.delenv("HOLD_NAME_ENQUIRY_URL", raising=False)
    monkeypatch.setenv("HOLD_PAYSTACK_SECRET_KEY", "sk_test_x")

    class Response:
        def read(self, n):
            return b'{"status":true,"data":{"account_name":"ACME SUPPLIES LIMITED"}}'

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    monkeypatch.setattr("hold.paycheck.urlopen", lambda *args, **kwargs: Response())
    name, err = lookup_account_name(ACCOUNT, "058")
    assert name == "ACME SUPPLIES LIMITED" and err == ""
