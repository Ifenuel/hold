from hold import ai_text


def make_report(verdict="CHECK", score=25, subject="", body="", own_mail=False):
    return {
        "verdict": verdict,
        "score": score,
        "own_mail": own_mail,
        "email": {"subject": subject, "from_addr": "sender@example.com"},
        "body_excerpt": body,
        "findings": [{"severity": "medium", "code": "test", "title": "Test finding"}] if score else [],
        "summary": [],
    }


def test_missing_model_never_changes_report(monkeypatch, tmp_path):
    monkeypatch.setenv("HOLD_AI_MODEL_DIR", str(tmp_path / "missing"))
    report = make_report()
    out = ai_text.apply_email(report)
    assert out["score"] == 25 and out["verdict"] == "CHECK"
    assert out["ai_text"]["checked"] is False
    assert out["ai_text"]["applied"] is False


def test_ai_never_flags_clean_message_by_itself(monkeypatch):
    monkeypatch.setattr(ai_text, "classify", lambda text, domain="email": {
        "checked": True, "label": "phishing", "phishing": 0.999, "spam": 0.0, "legitimate": 0.001,
        "note": "test",
    })
    report = make_report(verdict="OK", score=0)
    out = ai_text.apply_email(report)
    assert out["verdict"] == "OK" and out["score"] == 0
    assert out["ai_text"]["applied"] is False


def test_ai_changes_score_when_rules_already_found_something(monkeypatch):
    monkeypatch.setattr(ai_text, "classify", lambda text, domain="email": {
        "checked": True, "label": "phishing", "phishing": 0.986, "spam": 0.008, "legitimate": 0.006,
        "note": "test",
    })
    report = make_report(verdict="CHECK", score=25)
    out = ai_text.apply_email(report)
    assert out["score"] > 25
    assert out["ai_text"]["applied"] is True
    assert any("Local AI text check added" in line for line in out["summary"])


def test_ai_never_lowers_high_risk_hold(monkeypatch):
    monkeypatch.setattr(ai_text, "classify", lambda text, domain="email": {
        "checked": True, "label": "legit", "phishing": 0.001, "spam": 0.01, "legitimate": 0.989,
        "note": "test",
    })
    report = make_report(verdict="HOLD", score=65)
    report["findings"] = [{"severity": "high", "code": "test", "title": "High"}]
    out = ai_text.apply_email(report)
    assert out["score"] == 65 and out["verdict"] == "HOLD"


def test_local_ai_model_when_installed():
    if not ai_text.model_files_ready():
        return
    phish = ai_text.classify(
        "Subject: Urgent: Your account is suspended\n\nDear Customer, verify your account now at "
        "http://secure-uba-verify.example-login.net and enter your card number, PIN and OTP.",
        "email",
    )
    legit = ai_text.classify(
        "Subject: Re: Thursday planning meeting\n\nHi Emmanuel, thanks for sending the draft. "
        "Can we move the meeting to 3 pm? I will bring the budget numbers. Best, Tom",
        "email",
    )
    assert phish["checked"] is True and phish["phishing"] >= 0.95
    assert legit["checked"] is True and legit["legitimate"] >= 0.95
