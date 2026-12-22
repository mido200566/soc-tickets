from datetime import timedelta

import pytest
from conftest import make_alert

from soc_tickets import db, ingest, rules


def alert_row(conn, alert_id):
    return conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()


def ago(**delta):
    return db.to_text(db.utcnow() - timedelta(**delta))


@pytest.mark.parametrize("args, expected", [
    (("info", "", False, False, 1), "low"),
    (("low", "", False, False, 1), "low"),
    (("", "", False, False, 1), "medium"),
    (("medium", "malware", False, False, 1), "high"),
    (("low", "", True, True, 1), "high"),
    (("low", "", False, False, rules.REPEAT_THRESHOLD - 1), "low"),
    (("low", "", False, False, rules.REPEAT_THRESHOLD), "medium"),
    (("critical", "malware", True, True, 50), "critical"),
])
def test_severity_rules(args, expected):
    assert rules.score(*args)[0] == expected


def test_duplicates_are_merged_and_redelivery_ignored(conn):
    first = make_alert(timestamp=ago(hours=2))
    assert ingest.add_alert(conn, first, "t") == ("created", 1)
    assert ingest.add_alert(conn, make_alert(), "t") == ("merged", 1)
    assert ingest.add_alert(conn, first, "t") == ("duplicate", 1)
    assert alert_row(conn, 1)["event_count"] == 2


def test_event_id_identifies_a_redelivery(conn):
    ingest.add_alert(conn, make_alert(event_id="e1"), "t")
    assert ingest.add_alert(conn, make_alert(event_id="e1", title="other"), "t")[0] == "duplicate"


def test_different_host_or_old_event_or_synthetic_is_not_merged(conn):
    ingest.add_alert(conn, make_alert(), "t")
    assert ingest.add_alert(conn, make_alert(host="lab-02"), "t")[0] == "created"
    assert ingest.add_alert(conn, make_alert(timestamp=ago(days=3)), "t")[0] == "created"
    assert ingest.add_alert(conn, make_alert(synthetic=True), "t")[0] == "created"


def test_closed_alert_is_not_reused(conn):
    ingest.add_alert(conn, make_alert(timestamp=ago(hours=2)), "t")
    conn.execute("UPDATE alerts SET status = 'closed'")
    assert ingest.add_alert(conn, make_alert(), "t") == ("created", 2)


def test_repeats_raise_severity(conn):
    for minute in range(rules.REPEAT_THRESHOLD):
        ingest.add_alert(conn, make_alert(timestamp=ago(minutes=60 - minute)), "t")
    row = alert_row(conn, 1)
    assert (row["event_count"], row["severity"]) == (10, "high")


@pytest.mark.parametrize("changes", [
    {"title": ""}, {"source": None}, {"timestamp": "yesterday"},
    {"timestamp": "2026-01-01T10:00:00"}, {"timestamp": "2999-01-01T00:00:00Z"},
    {"title": "x" * 301}, {"host": {"a": 1}},
])
def test_bad_alerts_are_rejected(conn, changes):
    with pytest.raises(ingest.AlertError):
        ingest.add_alert(conn, make_alert(**changes), "t")


def test_batch_keeps_good_items_and_reports_bad_ones(conn):
    result = ingest.add_many(conn, [make_alert(), "nonsense"], "t")
    assert result["created"] == 1
    assert result["errors"] == ["item 2: each alert must be a JSON object"]


def test_sql_in_alert_text_is_just_text(conn):
    nasty = "x'); DROP TABLE alerts;--"
    ingest.add_alert(conn, make_alert(title=nasty), "t")
    assert alert_row(conn, 1)["title"] == nasty


def test_file_formats():
    csv_data = b"\xef\xbb\xbfsource,rule_id,title,timestamp\ns,r,t,2026-01-01T00:00:00Z\n"
    assert ingest.parse_file("a.CSV", csv_data)[0]["source"] == "s"
    assert len(ingest.parse_file("a.jsonl", b'{"a":1}\n\n{"a":2}\n')) == 2
    assert ingest.parse_file("a.json", b'{"a":1}') == [{"a": 1}]
    for name, data in [("a.txt", b""), ("a.json", b"{"), ("a.json", b"\xff")]:
        with pytest.raises(ingest.AlertError):
            ingest.parse_file(name, data)
