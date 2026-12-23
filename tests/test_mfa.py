from fastapi.testclient import TestClient

from hold.mfa import totp
from hold.web import create_app


def _csrf(text):
    import re
    return re.search(r'name="csrf_token" value="([^"]+)"', text).group(1)


def test_signup_requires_a_second_code(tmp_path, monkeypatch):
    monkeypatch.setenv("HOLD_REQUIRE_MFA", "1")
    app = create_app(str(tmp_path), online=False)
    c = TestClient(app)
    page = c.get("/team")
    tok = _csrf(page.text)
    made = c.post("/team/signup", data={
        "org_name": "Lagoon Clinic", "name": "Ada Obi", "email": "ada@lagoon.ng",
        "password": "strongpass1", "csrf_token": tok,
    }, follow_redirects=False)
    assert made.status_code == 303 and made.headers["location"] == "/team/mfa/setup"
    assert c.get("/team", follow_redirects=False).status_code == 200
    assert "Checks today" not in c.get("/team").text
    setup = c.get("/team/mfa/setup")
    assert setup.status_code == 200 and "authenticator" in setup.text.lower()
    secret = setup.text.split("<code>")[1].split("</code>")[0].replace(" ", "")
    raw = __import__("base64").b32decode(secret + "=" * (-len(secret) % 8))
    code = totp(raw)
    done = c.post("/team/mfa/setup", data={"code": code, "csrf_token": _csrf(setup.text)})
    assert done.status_code == 200 and "recovery" in done.text.lower()
    home = c.get("/team")
    assert home.status_code == 200 and "Lagoon Clinic" in home.text

    c.post("/team/logout", data={"csrf_token": _csrf(home.text)}, follow_redirects=False)
    again = c.post("/team/login", data={"email": "ada@lagoon.ng", "password": "strongpass1", "csrf_token": _csrf(c.get("/team").text)}, follow_redirects=False)
    assert again.status_code == 303 and again.headers["location"] == "/team/mfa"
    bad = c.post("/team/mfa", data={"code": "000000", "csrf_token": _csrf(c.get("/team/mfa").text)}, follow_redirects=False)
    assert bad.status_code == 401
    good = c.post("/team/mfa", data={"code": totp(raw), "csrf_token": _csrf(c.get("/team/mfa").text)}, follow_redirects=False)
    assert good.status_code == 303 and good.headers["location"].startswith("/team")
