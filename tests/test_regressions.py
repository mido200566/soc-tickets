"""One test per problem found in review."""
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from conftest import PASSWORD, make_alert

import manage
from soc_tickets import auth, db, ingest

HUGE = "9" * 9000


@pytest.mark.parametrize("first, second", [
    ({"command_line": "whoami"}, {"command_line": "mimikatz"}),
    ({"timestamp": "2026-01-01T10:00:00.100Z"}, {"timestamp": "2026-01-01T10:00:00.900Z"}),
])
def test_records_that_differ_are_both_stored(conn, first, second):
    base = make_alert(timestamp="2026-01-01T10:00:00Z")
    assert ingest.add_alert(conn, base | first, "t")[0] == "created"
    assert ingest.add_alert(conn, base | second, "t")[0] == "merged"
    assert ingest.add_alert(conn, base | second, "t")[0] == "duplicate"
    assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 2


def test_parallel_logins_cannot_beat_the_lockout(path, conn, monkeypatch):
    checked = []

    def slow_wrong_password(password, stored):
        checked.append(1)
        time.sleep(0.2)
        return False

    monkeypatch.setattr(auth, "check_password", slow_wrong_password)
    start = threading.Barrier(50)

    def attempt(number):
        own = db.connect(path)
        start.wait()
        try:
            return auth.login(own, "alice", "wrong")
        finally:
            own.close()

    with ThreadPoolExecutor(50) as pool:
        assert set(pool.map(attempt, range(50))) == {None}
    assert len(checked) == auth.MAX_FAILURES


def test_many_other_names_do_not_reset_a_lockout():
    for _ in range(auth.MAX_FAILURES):
        auth.reserve_attempt("alice")
    for number in range(2000):
        auth.reserve_attempt(f"made-up-{number}")
    assert not auth.reserve_attempt("alice")


def bad_batch():
    """Three good alerts with every bad kind between them, as JSON text."""
    good = [json.dumps(make_alert(host=f"good-{n}")) for n in range(3)]
    bad = [
        json.dumps(make_alert(timestamp="0001-01-01T00:00:00Z")),
        json.dumps(make_alert(timestamp="0001-01-01T00:00:00+05:00")),
        json.dumps(make_alert(title="\\ud800".encode().decode("unicode_escape"))),
        json.dumps(make_alert())[:-1] + ', "event_id": ' + HUGE + "}",
        json.dumps(make_alert())[:-1] + ', "extra": ' + HUGE + "}",
        json.dumps(make_alert())[:-1] + ', "extra": 1e999}',
    ]
    return [good[0], *bad[:3], good[1], *bad[3:], good[2]]


def test_api_rejects_bad_items_and_keeps_the_rest(client, conn, api_headers):
    response = client.post("/api/alerts", content="[" + ",".join(bad_batch()) + "]",
                           headers=api_headers | {"Content-Type": "application/json"})
    assert response.status_code == 200
    assert (response.json()["created"], len(response.json()["errors"])) == (3, 6)


def test_import_page_rejects_bad_items_and_keeps_the_rest(logged_in):
    data = "\n".join(bad_batch()).encode()
    response = logged_in.post("/import", data={"csrf": logged_in.csrf},
                              files={"file": ("a.jsonl", data)})
    assert response.status_code == 200
    assert "Created 3" in response.text and "rejected 6" in response.text


def test_csv_row_with_extra_values_is_rejected_alone(conn):
    data = (b"source,rule_id,title,timestamp\n"
            b"s,r,one,2026-01-01T00:00:00Z,surplus\ns,r,two,2026-01-01T00:00:00Z\n")
    result = ingest.add_many(conn, ingest.parse_file("a.csv", data), "t")
    assert (result["created"], len(result["errors"])) == (1, 1)


@pytest.mark.parametrize("origin", ["http://[", "http://[abc", "garbage"])
def test_malformed_origin_is_refused(client, origin):
    response = client.post("/login", data={"username": "alice", "password": PASSWORD},
                           headers={"Origin": origin})
    assert response.status_code == 403


def test_huge_alert_id_is_not_found(logged_in):
    url = "/alerts/99999999999999999999"
    assert logged_in.get(url).status_code == 404
    for action in ("acknowledge", "assign", "comment", "close", "reopen"):
        data = {"csrf": logged_in.csrf, "body": "x", "reason": "x", "assignee": "alice",
                "decision": "duplicate"}
        assert logged_in.post(f"{url}/{action}", data=data).status_code == 404


@pytest.mark.parametrize("command", [["serve"], ["revoke-token", "x"], ["backup", "out.db"]])
def test_file_that_is_not_a_database_gives_a_message(tmp_path, monkeypatch, command):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "notes.txt").write_text("this is not a database " * 100)
    with pytest.raises(SystemExit, match="not a database"):
        manage.main(["--db", "notes.txt", *command])
    assert not (tmp_path / "out.db").exists()


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16", "utf-16-le", "utf-32"])
def test_api_accepts_common_unicode_encodings(client, api_headers, encoding):
    body = json.dumps(make_alert()).encode(encoding)
    response = client.post("/api/alerts", content=body,
                           headers=api_headers | {"Content-Type": "application/json"})
    assert (response.status_code, response.json()["created"]) == (200, 1)


@pytest.mark.parametrize("extra", [",", ",,", ", "])
def test_csv_row_with_empty_extra_values_is_accepted(conn, extra):
    data = ("source,rule_id,title,timestamp\n"
            f"s,r,one,2026-01-01T00:00:00Z{extra}\n").encode()
    result = ingest.add_many(conn, ingest.parse_file("a.csv", data), "t")
    assert (result["created"], result["errors"]) == (1, [])
    plain = b"source,rule_id,title,timestamp\ns,r,one,2026-01-01T00:00:00Z\n"
    assert ingest.add_many(conn, ingest.parse_file("a.csv", plain), "t")["duplicate"] == 1


def test_error_messages_name_the_actual_problem(conn):
    data = b"source,rule_id,title,timestamp\ns,r,t,2026-01-01T00:00:00Z,surplus\n"
    result = ingest.add_many(conn, ingest.parse_file("a.csv", data), "t")
    assert "more values than there are column names" in result["errors"][0]
    huge = ingest.load_json('{"extra": ' + HUGE + "}")
    message = ingest.add_many(conn, [huge], "t")["errors"][0]
    assert "more than 100 digits" in message and "column" not in message
