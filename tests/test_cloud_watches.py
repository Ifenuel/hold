import base64
import json
import re
from pathlib import Path

from fastapi.testclient import TestClient

from hold.service import Hold
from hold.team import Team, TeamError
from hold.watches import run_watch
from hold.web import create_app

ROOT = Path(__file__).resolve().parent.parent
DEMO = ROOT / "demo"


def raw(rel):
    return (DEMO / rel).read_bytes()


class FakeCloud:
    def __init__(self, ids, mails):
        self.ids = ids
        self.mails = mails
        self.fetched = []

    def list_ids(self, scope="unread", limit=20):
        return list(self.ids)

    def fetch_raw(self, message_id):
        self.fetched.append(message_id)
        return self.mails.get(message_id, b"")


def test_microsoft_watch_checks_new_mail_once(tmp_path):
    team = Team(tmp_path / "ms", b"m" * 32)
    org, owner = team.create_org("Mail Co", "Owner", "owner@mail.co", "strongpass1")
    hold = Hold(tmp_path / "ms", online=False)
    team.add_microsoft_watch(owner, "Finance", "tenant-1", "client-1", "secret-1", "finance@mail.co")
    w = team.watch_raw(team.watchers(org["id"])[0]["id"])
    assert w["kind"] == "microsoft"
    mails = {"m1": raw("real-payment-lure.eml"), "m2": raw("real-cloud-suspension.eml")}
    fake = FakeCloud(["m1", "m2"], mails)
    res = run_watch(hold, team, org, w, cloud_factory=fake)
    assert res["checked"] == 2
    assert res["alerts"] >= 1
    assert team.watchers(org["id"])[0]["last_status"] == "ok"
    assert team.usage(org["id"])["checks_used"] == 2
    assert team.unread_alerts(org["id"]) >= 1
    w2 = team.watch_raw(w["id"])
    res2 = run_watch(hold, team, org, w2, cloud_factory=fake)
    assert res2["checked"] == 0
    assert team.usage(org["id"])["checks_used"] == 2


def test_workspace_watch_checks_mail_and_skips_missing(tmp_path):
    team = Team(tmp_path / "ws", b"w" * 32)
    org, owner = team.create_org("Mail Co", "Owner", "owner@mail.co", "strongpass1")
    hold = Hold(tmp_path / "ws", online=False)
    acct = {"type": "service_account", "client_email": "hold@proj.iam.gserviceaccount.com",
            "private_key": "-----BEGIN PRIVATE KEY-----\nFAKE\n-----END PRIVATE KEY-----\n"}
    team.add_workspace_watch(owner, "Support", json.dumps(acct), "admin@mail.co", "support@mail.co")
    w = team.watch_raw(team.watchers(org["id"])[0]["id"])
    assert w["kind"] == "workspace"
    fake = FakeCloud(["g1", "g2"], {"g1": raw("real-payment-lure.eml")})
    res = run_watch(hold, team, org, w, cloud_factory=fake)
    assert res["checked"] == 1
    w2 = team.watch_raw(w["id"])
    state = json.loads(w2["state"])
    assert "g1" in state["seen"] and "g2" in state["seen"]
    # The missing message does not use a daily check.
    assert team.usage(org["id"])["checks_used"] == 1


def test_cloud_watch_validation_and_hidden_secrets(tmp_path):
    team = Team(tmp_path / "v", b"v" * 32)
    org, owner = team.create_org("Mail Co", "Owner", "owner@mail.co", "strongpass1")
    try:
        team.add_microsoft_watch(owner, "Bad", "", "c", "s", "finance@mail.co")
        assert False, "missing tenant must fail"
    except TeamError as exc:
        assert "tenant" in str(exc).lower()
    try:
        team.add_microsoft_watch(owner, "Bad", "t", "c", "s", "not-an-email")
        assert False
    except TeamError as exc:
        assert "mailbox" in str(exc).lower()
    try:
        team.add_workspace_watch(owner, "Bad", "{not json", "admin@mail.co", "support@mail.co")
        assert False
    except TeamError:
        pass
    try:
        team.add_workspace_watch(owner, "Bad", json.dumps({"client_email": "x@y"}), "admin@mail.co", "support@mail.co")
        assert False
    except TeamError as exc:
        assert "private_key" in str(exc) or "private key" in str(exc).lower()
    team.add_microsoft_watch(owner, "Finance", "tenant-1", "client-1", "super-secret", "finance@mail.co")
    listed = team.watchers(org["id"])[0]
    text = json.dumps(listed)
    assert "super-secret" not in text
    assert "client_secret" not in listed["config"]


def test_cloud_web_routes_and_page(tmp_path):
    app = create_app(str(tmp_path), online=False)
    c = TestClient(app)

    def csrf(html):
        m = re.search(r'name="csrf_token" value="([^"]+)"', html)
        return m.group(1)

    tok = csrf(c.get("/team").text)
    r = c.post("/team/signup", data={"org_name": "Cloud Co", "name": "Owner", "email": "owner@cloud.co",
                                     "password": "strongpass1", "csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 303
    page = c.get("/team/watches")
    assert page.status_code == 200
    assert "Connect Microsoft 365" in page.text and "Connect Google Workspace" in page.text
    tok = csrf(page.text)
    r = c.post("/team/watches/microsoft", data={
        "label": "Finance", "mailbox": "finance@cloud.co", "tenant_id": "tenant-1",
        "client_id": "client-1", "client_secret": "secret-1", "scope": "unread", "csrf_token": tok,
    }, follow_redirects=False)
    assert r.status_code == 303 and "msg=" in r.headers["location"]
    page = c.get("/team/watches")
    assert "Microsoft 365: finance@cloud.co" in page.text
    # The free plan allows one watch, so the second cloud watch is refused.
    tok = csrf(page.text)
    acct = json.dumps({"type": "service_account", "client_email": "hold@p.iam.gserviceaccount.com",
                       "private_key": "-----BEGIN PRIVATE KEY-----\nFAKE\n-----END PRIVATE KEY-----\n"})
    r = c.post("/team/watches/workspace", data={
        "label": "Support", "mailbox": "support@cloud.co", "admin_email": "admin@cloud.co",
        "service_account": acct, "scope": "unread", "csrf_token": tok,
    }, follow_redirects=False)
    assert r.status_code == 303 and "err=" in r.headers["location"]


class _Resp:
    def __init__(self, status=200, payload=None, content=b""):
        self.status_code = status
        self._payload = payload
        self.content = content

    def json(self):
        return self._payload


class _Http:
    def __init__(self, routes):
        self.routes = routes
        self.calls = []

    def _find(self, url):
        for key, handler in self.routes.items():
            if key in url:
                return handler
        return lambda *a, **k: _Resp(404, {})

    def get(self, url, headers=None, params=None, timeout=None):
        self.calls.append(("GET", url, params))
        return self._find(url)(url, headers=headers, params=params)

    def post(self, url, data=None, headers=None, timeout=None):
        self.calls.append(("POST", url, data))
        return self._find(url)(url, data=data)


def test_graph_client_reads_mailbox():
    from hold.mailcloud import GraphClient

    mime = raw("real-payment-lure.eml")
    http = _Http({
        "login.microsoftonline.com": lambda *a, **k: _Resp(200, {"access_token": "tok", "expires_in": 3600}),
        "/mailFolders/inbox/messages": lambda *a, **k: _Resp(200, {"value": [{"id": "AAA-1"}, {"id": "AAA-2"}]}),
        "/messages/AAA-1/$value": lambda *a, **k: _Resp(200, content=mime),
    })
    client = GraphClient({"tenant_id": "t", "client_id": "c", "client_secret": "s", "mailbox": "finance@co.test"}, http=http)
    ids = client.list_ids("unread", limit=5)
    assert ids == ["AAA-1", "AAA-2"]
    assert client.fetch_raw("AAA-1") == mime
    gets = [c for c in http.calls if c[0] == "GET"]
    assert gets[0][2]["$filter"] == "isRead eq false"
    assert any(c[0] == "POST" and c[2]["grant_type"] == "client_credentials" for c in http.calls)


def test_graph_client_clear_errors():
    from hold.mailcloud import GraphClient

    http = _Http({"login.microsoftonline.com": lambda *a, **k: _Resp(401, {})})
    client = GraphClient({"tenant_id": "t", "client_id": "c", "client_secret": "s", "mailbox": "finance@co.test"}, http=http)
    try:
        client.list_ids("unread")
        assert False
    except TeamError as exc:
        assert "admin consent" in str(exc)


def test_workspace_client_signs_and_reads():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from hold.mailcloud import WorkspaceClient

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption()).decode("ascii")
    mime = raw("real-payment-lure.eml")
    raw_b64 = base64.urlsafe_b64encode(mime).decode("ascii").rstrip("=")
    http = _Http({
        "oauth2.googleapis.com/token": lambda *a, **k: _Resp(200, {"access_token": "gtok", "expires_in": 3600}),
        "/messages/g1?format=raw": lambda *a, **k: _Resp(200, {"raw": raw_b64}),
        "/messages": lambda *a, **k: _Resp(200, {"messages": [{"id": "g1"}]}),
    })
    client = WorkspaceClient({"client_email": "hold@p.iam.gserviceaccount.com", "private_key": pem,
                              "admin_email": "admin@co.test", "mailbox": "support@co.test"}, http=http)
    ids = client.list_ids("unread", limit=5)
    assert ids == ["g1"]
    assert client.fetch_raw("g1") == mime
    post_calls = [c for c in http.calls if c[0] == "POST"]
    assert post_calls and post_calls[0][2]["grant_type"] == "urn:ietf:params:oauth:grant-type:jwt-bearer"
    gets = [c for c in http.calls if c[0] == "GET"]
    assert gets[0][2]["q"] == "is:unread"
