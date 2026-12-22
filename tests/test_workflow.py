import sqlite3
from datetime import timedelta

import pytest
from conftest import make_alert

from soc_tickets import db, ingest, workflow


@pytest.fixture
def alert_id(conn):
    return ingest.add_alert(conn, make_alert(), "t")[1]


def later(conn, alert_id, minutes):
    created = db.from_text(workflow.get_alert(conn, alert_id)["created_at"])
    return created + timedelta(minutes=minutes)


def test_close_records_decision_reason_and_times(conn, alert_id):
    workflow.assign(conn, alert_id, "alice", "alice", later(conn, alert_id, 5))
    workflow.close(conn, alert_id, "false_positive", " backup job ", "alice",
                   later(conn, alert_id, 30))
    row = workflow.get_alert(conn, alert_id)
    assert (row["status"], row["decision"], row["close_reason"]) == (
        "closed", "false_positive", "backup job")
    totals = workflow.metrics(conn)["rows"][0]
    assert totals["ack"]["median"] == 300
    assert totals["close"]["mean"] == 1800


def test_only_the_first_acknowledgement_counts(conn, alert_id):
    workflow.acknowledge(conn, alert_id, "alice", later(conn, alert_id, 2))
    first = workflow.get_alert(conn, alert_id)["acknowledged_at"]
    workflow.acknowledge(conn, alert_id, "alice", later(conn, alert_id, 9))
    assert workflow.get_alert(conn, alert_id)["acknowledged_at"] == first


def test_refused_actions(conn, alert_id):
    for action in [
            lambda: workflow.close(conn, alert_id, "unsure", "r", "alice"),
            lambda: workflow.close(conn, alert_id, "true_positive", "  ", "alice"),
            lambda: workflow.assign(conn, alert_id, "nobody", "alice"),
            lambda: workflow.reopen(conn, alert_id, "r", "alice"),
            lambda: workflow.comment(conn, 999, "x", "alice")]:
        with pytest.raises(workflow.WorkflowError):
            action()
    assert workflow.get_alert(conn, alert_id)["status"] == "new"


def test_closed_alert_must_be_reopened(conn, alert_id):
    workflow.close(conn, alert_id, "true_positive", "confirmed", "alice")
    with pytest.raises(workflow.WorkflowError):
        workflow.close(conn, alert_id, "false_positive", "again", "alice")
    workflow.reopen(conn, alert_id, "new evidence", "alice")
    row = workflow.get_alert(conn, alert_id)
    assert (row["status"], row["closed_at"], row["decision"]) == ("acknowledged", None, None)


def test_audit_trail_records_actions_and_cannot_be_changed(conn, alert_id):
    workflow.comment(conn, alert_id, "looking", "alice")
    actions = [r[0] for r in conn.execute(
        "SELECT action FROM audit WHERE alert_id = ? ORDER BY id", (alert_id,))]
    assert actions == ["created", "commented"]
    for sql in ("DELETE FROM audit", "UPDATE audit SET actor = 'x'"):
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(sql)


def test_queue_order_and_filters(conn, alert_id):
    ingest.add_alert(conn, make_alert(host="b", source_severity="critical"), "t")
    assert [r["severity"] for r in workflow.queue(conn)] == ["critical", "medium"]
    assert len(workflow.queue(conn, "open", "critical")) == 1
    assert workflow.queue(conn, "closed") == []


def test_metrics_with_no_data(conn):
    assert workflow.metrics(conn)["rows"][0]["ack"] == {
        "count": 0, "median": None, "mean": None}


def test_backup_is_a_readable_copy(conn, alert_id, path, tmp_path):
    target = tmp_path / "copy.db"
    db.backup(path, target)
    copy = db.connect(target)
    assert copy.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 1
    copy.close()
    with pytest.raises(FileExistsError):
        db.backup(path, target)
