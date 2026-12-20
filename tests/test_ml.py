import re
from pathlib import Path

from hold import ml
from hold.service import Hold

ROOT = Path(__file__).resolve().parent.parent
DEMO = ROOT / "demo"


def raw(rel):
    return (DEMO / rel).read_bytes()


def small_report(score=20, findings=None, subject="", body="", pay_words=None):
    return {
        "verdict": "CHECK" if 15 <= score < 40 else ("HOLD" if score >= 40 else "OK"),
        "score": score,
        "summary": [],
        "findings": findings or [],
        "email": {"from_domain": "example.com", "reply_to_addr": "", "return_path": "bounce@example.com", "subject": subject},
        "body_excerpt": body,
        "links": [],
        "payments": {"keywords": pay_words or [], "change_words": [], "urgency_words": [], "accounts": [], "amounts": [], "bank_check": {}},
        "attachments": [],
        "files": [],
    }


def test_ml_feature_extraction_hashes_wording_and_keeps_signals():
    from hold.engine import analyze

    report = analyze(raw("real-payment-lure.eml"), online=False)
    features = ml.extract_features(report)
    assert any(k.startswith("finding:") for k in features)
    assert any(k.startswith("word:") for k in features)
    # The raw wording is not stored in the model, only its short hash.
    assert not any("invoice" in k.lower() for k in features if k.startswith("word:"))
    assert all(len(k.split(":", 1)[1]) == 8 for k in features if k.startswith(("word:", "bigram:")))
    assert "Invoice" not in " ".join(features)


def test_ml_trains_from_feedback_labels_and_changes_borderline_score():
    positives = []
    negatives = []
    for i in range(4):
        positives.append(ml.extract_features(small_report(
            subject="Urgent invoice payment %d" % i,
            body="Please confirm the bank payment today",
            findings=[{"code": "link_mismatch", "severity": "low"}],
            pay_words=["payment"],
        )))
        negatives.append(ml.extract_features(small_report(
            subject="Team weekly report %d" % i,
            body="Here is the weekly lab report for review",
        )))
    model = ml.train_model([(f, 1) for f in positives] + [(f, 0) for f in negatives])
    assert model["ready"] is True
    assert model["examples"] == 8 and model["pos"] == 4 and model["neg"] == 4

    borderline = small_report(
        subject="Urgent invoice payment",
        body="Please confirm the bank payment today",
        findings=[{"code": "link_mismatch", "severity": "low"}],
    )
    before = borderline["score"]
    out = ml.apply_model(borderline, model, "public")
    assert out["ml"]["applied"] is True
    assert out["ml"]["delta"] > 0
    assert out["score"] > before
    assert "ml" in out


def test_ml_never_lowers_score_with_high_risk_finding():
    positives = [ml.extract_features(small_report(
        subject="Urgent payout", body="Send the payment now", pay_words=["payment", "bank"],
    )) for _ in range(4)]
    negatives = [ml.extract_features(small_report(
        subject="Lab report", body="The weekly lab report is ready",
        findings=[{"code": "link_mismatch", "severity": "low"}],
    )) for _ in range(4)]
    model = ml.train_model([(f, 1) for f in positives] + [(f, 0) for f in negatives])
    report = small_report(
        score=70,
        subject="Lab report", body="The weekly lab report is ready",
        findings=[{"code": "dangerous_attachment", "severity": "high"}, {"code": "link_mismatch", "severity": "low"}],
    )
    out = ml.apply_model(report, model, "public")
    assert out["ml"]["delta"] == 0
    assert out["score"] == 70
    assert out["verdict"] == "HOLD"


def test_service_feedback_waits_for_eight_labels_then_learns_per_scope(tmp_path):
    h = Hold(tmp_path, online=False)
    phish = raw("real-payment-lure.eml")
    legit = b"From: Lab Desk <lab@example.com>\r\nTo: me@example.com\r\nSubject: Weekly lab report\r\n\r\nHere is the weekly lab report."
    cases = []
    for _ in range(4):
        r = h.check(phish, "lure.eml")
        h.feedback(r["case_id"], 1, scope="public")
        cases.append(r["case_id"])
    status = h.ml_status("public")
    assert status["ready"] is False
    assert status["examples"] == 4
    for _ in range(4):
        r = h.check(legit, "lab.eml")
        h.feedback(r["case_id"], 0, scope="public")
        cases.append(r["case_id"])
    status = h.ml_status("public")
    assert status["ready"] is True
    assert status["examples"] == 8 and status["pos"] == 4 and status["neg"] == 4
    # Another workspace has its own model and does not see public labels.
    other = h.ml_status("ORG-OTHER")
    assert other["ready"] is False and other["examples"] == 0
    # A new check after training returns the learned model diagnostics.
    checked = h.check(legit, "lab2.eml")
    assert checked["ml"]["ready"] is True
    assert checked["ml"]["examples"] == 8
    assert "probability" in checked["ml"]


def test_web_feedback_routes_save_labels_and_render_model(tmp_path):
    from fastapi.testclient import TestClient
    from hold.web import create_app

    app = create_app(str(tmp_path), online=False)
    c = TestClient(app)
    home = c.get("/")
    tok = re.search(r'name="csrf_token" value="([^"]+)"', home.text).group(1)
    eml = raw("real-payment-lure.eml").decode("utf-8", errors="replace")
    r = c.post("/check", data={"raw": eml, "csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 303
    case_id = r.headers["location"].split("?")[0].rsplit("/", 1)[-1]
    page = c.get("/case/" + case_id)
    assert "/case/%s/feedback" % case_id in page.text
    assert "This was phishing" in page.text
    j = c.get("/case/%s/report.json" % case_id).json()
    assert "ml" in j and j["ml"]["ready"] is False

    r = c.post("/case/%s/feedback" % case_id, data={"label": "phishing", "csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 303
    assert "Feedback+saved" in r.headers["location"]
    page = c.get(r.headers["location"])
    assert "Feedback saved." in page.text
    assert "LEARNED MODEL" not in page.text
    assert "Labels in this workspace" not in page.text

    r = c.post("/case/%s/legitimate" % case_id, data={"csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 303
    assert "Feedback+saved" in r.headers["location"]
    page = c.get(r.headers["location"])
    # One case has one current label; marking it legitimate corrects the label.
    assert "Feedback saved for the learned model." in page.text
    assert "LEARNED MODEL" not in page.text
    assert "Labels in this workspace" not in page.text

    # A forged or missing CSRF token is still rejected.
    r = c.post("/case/%s/feedback" % case_id, data={"label": "phishing"}, follow_redirects=False)
    assert r.status_code == 403
