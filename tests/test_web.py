import pytest
from conftest import PASSWORD, make_alert

import manage
from soc_tickets import auth
from soc_tickets.security import MAX_BODY_BYTES


@pytest.mark.parametrize("url", ["/", "/alerts/1", "/metrics", "/audit", "/import"])
def test_pages_need_login(client, url):
    response = client.get(url)
    assert (response.status_code, response.headers["location"]) == (303, "/login")


@pytest.mark.parametrize("host, status", [
    ("127.0.0.1:8765", 200), ("localhost", 200), ("[::1]:8765", 200),
    ("evil.example", 400), ("127.0.0.1.evil.example", 400), ("", 400),
])
def test_host_header(client, host, status):
    assert client.get("/login", headers={"Host": host}).status_code == status


def test_cross_site_post_is_refused(client):
    for origin in ("http://evil.example", "null"):
        response = client.post("/login", data={"username": "alice", "password": PASSWORD},
                               headers={"Origin": origin})
        assert response.status_code == 403


def test_cookie_flags_and_security_headers(client):
    response = client.post("/login", data={"username": "alice", "password": PASSWORD})
    cookie = response.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    assert "default-src 'none'" in response.headers["content-security-policy"]


def test_login_locks_after_failures(client):
    for _ in range(auth.MAX_FAILURES):
        client.post("/login", data={"username": "alice", "password": "wrong"})
    response = client.post("/login", data={"username": "alice", "password": PASSWORD})
    assert response.status_code == 401


def test_logout_and_disable_end_the_session(logged_in, conn):
    auth.disable_user(conn, "alice")
    assert logged_in.get("/").status_code == 303


def test_forms_need_csrf_token(logged_in, conn, api_headers):
    logged_in.post("/api/alerts", json=make_alert(), headers=api_headers)
    for data in ({}, {"csrf": "wrong"}):
        response = logged_in.post("/alerts/1/acknowledge", data=data)
        assert response.status_code == 403
    assert conn.execute("SELECT status FROM alerts").fetchone()[0] == "new"


def test_full_flow_in_the_browser_pages(logged_in, api_headers):
    logged_in.post("/api/alerts", json=make_alert(), headers=api_headers)
    token = {"csrf": logged_in.csrf}
    for url, data in [("assign", {"assignee": "alice"}), ("comment", {"body": "checked"}),
                      ("close", {"decision": "true_positive", "reason": "confirmed"})]:
        assert logged_in.post(f"/alerts/1/{url}", data=token | data).status_code == 303
    text = logged_in.get("/alerts/1").text
    assert "true positive" in text and "confirmed" in text and "checked" in text
    refused = logged_in.post("/alerts/1/acknowledge", data=token)
    assert refused.status_code == 400 and "closed" in refused.text
    for url in ("/", "/?status=all", "/metrics", "/audit", "/import"):
        assert logged_in.get(url).status_code == 200
    assert logged_in.post("/logout", data=token).status_code == 303
    assert logged_in.get("/").status_code == 303


def test_alert_text_is_escaped_everywhere(logged_in, api_headers):
    bad = "<script>alert(1)</script>\"'>"
    fields = {name: bad for name in ("title", "host", "user", "description", "source",
                                     "rule_id", "category")}
    logged_in.post("/api/alerts", json=make_alert(**fields), headers=api_headers)
    logged_in.post("/alerts/1/comment", data={"csrf": logged_in.csrf, "body": bad})
    for url in ("/", "/alerts/1", "/audit", "/metrics"):
        assert "<script>" not in logged_in.get(url).text
    assert "&lt;script&gt;" in logged_in.get("/alerts/1").text


def test_import_page(logged_in):
    data = b"source,rule_id,title,timestamp\ns,r,Imported,2026-01-01T00:00:00Z\ns,r,,x\n"
    response = logged_in.post("/import", data={"csrf": logged_in.csrf},
                              files={"file": ("a.csv", data)})
    assert "Created 1" in response.text and "item 2" in response.text
    response = logged_in.post("/import", data={"csrf": logged_in.csrf},
                              files={"file": ("a.exe", b"x")})
    assert response.status_code == 400


def test_api_needs_token_even_with_session_cookie(logged_in):
    assert logged_in.post("/api/alerts", json=make_alert()).status_code == 401
    wrong = {"Authorization": "Bearer nope"}
    assert logged_in.post("/api/alerts", json=make_alert(), headers=wrong).status_code == 401


def test_api_input_errors(client, api_headers):
    json_type = api_headers | {"Content-Type": "application/json"}
    assert client.post("/api/alerts", content=b"{", headers=json_type).status_code == 400
    assert client.post("/api/alerts", content=b"a=1", headers=api_headers).status_code == 415
    big = b" " * (MAX_BODY_BYTES + 1)
    assert client.post("/api/alerts", content=big, headers=json_type).status_code == 413


def test_unknown_alert_and_bad_id(logged_in):
    assert logged_in.get("/alerts/999").status_code == 404
    assert logged_in.get("/alerts/abc").status_code == 400


@pytest.mark.parametrize("argv", [
    ["--host", "0.0.0.0"],
    ["--host", "0.0.0.0", "--allowed-host", "soc.lan"],
    ["--certfile", "c.pem"],
])
def test_unsafe_bind_is_refused(tmp_path, argv):
    with pytest.raises(SystemExit) as error:
        manage.main(["--db", str(tmp_path / "x.db"), "serve", *argv])
    assert "--" in str(error.value)


def test_serve_without_users_is_refused(tmp_path):
    with pytest.raises(SystemExit, match="No users"):
        manage.main(["--db", str(tmp_path / "x.db"), "serve"])


def test_admin_commands(tmp_path, monkeypatch, capsys):
    database = str(tmp_path / "cli.db")
    monkeypatch.setattr("getpass.getpass", lambda prompt: PASSWORD)
    manage.main(["--db", database, "add-user", "bob"])
    manage.main(["--db", database, "add-token", "siem"])
    manage.main(["--db", database, "import", "sample_data/example_import.csv"])
    manage.main(["--db", database, "backup", str(tmp_path / "copy.db")])
    manage.main(["--db", database, "revoke-token", "siem"])
    manage.main(["--db", database, "disable-user", "bob"])
    output = capsys.readouterr().out
    assert "created 2, merged 1" in output and "Backup written" in output


def test_short_password_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr("getpass.getpass", lambda prompt: "short")
    with pytest.raises(SystemExit, match="at least 12"):
        manage.main(["--db", str(tmp_path / "cli.db"), "add-user", "bob"])
