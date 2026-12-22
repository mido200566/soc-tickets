"""What an analyst can do with an alert, and the queue metrics.

Status moves new -> acknowledged -> closed (closed alerts can be reopened).
Every change writes one audit row in the same transaction.
"""
import statistics

from .db import from_text, to_text, transaction, utcnow
from .ingest import log
from .rules import LEVELS

DECISIONS = {
    "true_positive": "True positive (real and malicious)",
    "benign_positive": "Benign positive (real but expected)",
    "false_positive": "False positive (detection was wrong)",
    "duplicate": "Duplicate (handled in another alert)",
}


class WorkflowError(ValueError):
    """The action is not allowed; the message says why."""


def get_alert(conn, alert_id):
    row = None
    if 0 < alert_id < 2**63:  # SQLite cannot hold larger numbers
        row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
    if row is None:
        raise WorkflowError("no such alert")
    return row


def open_alert(conn, alert_id):
    row = get_alert(conn, alert_id)
    if row["status"] == "closed":
        raise WorkflowError("this alert is closed; reopen it first")
    return row


def required_text(value, what, limit=2000) -> str:
    value = (value or "").replace("\x00", "").strip()
    if not value:
        raise WorkflowError(f"{what} is required")
    if len(value) > limit:
        raise WorkflowError(f"{what} is longer than {limit} characters")
    return value


def mark_acknowledged(conn, row, actor, now) -> None:
    """Record the first time anyone took the alert. Later calls change nothing."""
    if row["acknowledged_at"] is None:
        conn.execute(
            "UPDATE alerts SET acknowledged_at = ?, status = 'acknowledged' "
            "WHERE id = ?", (now, row["id"]))
        log(conn, row["id"], actor, "acknowledged", "", now)


def acknowledge(conn, alert_id, actor, when=None) -> None:
    now = to_text(when or utcnow())
    with transaction(conn):
        mark_acknowledged(conn, open_alert(conn, alert_id), actor, now)


def assign(conn, alert_id, assignee, actor, when=None) -> None:
    now = to_text(when or utcnow())
    with transaction(conn):
        row = open_alert(conn, alert_id)
        user = conn.execute(
            "SELECT 1 FROM users WHERE username = ? AND active = 1",
            (assignee,)).fetchone()
        if user is None:
            raise WorkflowError("choose an active user")
        conn.execute("UPDATE alerts SET assignee = ? WHERE id = ?",
                     (assignee, alert_id))
        log(conn, alert_id, actor, "assigned", f"to {assignee}", now)
        mark_acknowledged(conn, row, actor, now)


def comment(conn, alert_id, body, actor, when=None) -> None:
    body = required_text(body, "a comment")
    now = to_text(when or utcnow())
    with transaction(conn):
        get_alert(conn, alert_id)
        conn.execute(
            "INSERT INTO comments (alert_id, author, body, created_at) "
            "VALUES (?, ?, ?, ?)", (alert_id, actor, body, now))
        log(conn, alert_id, actor, "commented", "", now)


def close(conn, alert_id, decision, reason, actor, when=None) -> None:
    if decision not in DECISIONS:
        raise WorkflowError("choose a decision")
    reason = required_text(reason, "a reason")
    now = to_text(when or utcnow())
    with transaction(conn):
        row = open_alert(conn, alert_id)
        mark_acknowledged(conn, row, actor, now)
        conn.execute(
            "UPDATE alerts SET status = 'closed', closed_at = ?, decision = ?, "
            "close_reason = ? WHERE id = ?", (now, decision, reason, alert_id))
        log(conn, alert_id, actor, "closed", f"{decision}: {reason}", now)


def reopen(conn, alert_id, reason, actor, when=None) -> None:
    reason = required_text(reason, "a reason")
    now = to_text(when or utcnow())
    with transaction(conn):
        if get_alert(conn, alert_id)["status"] != "closed":
            raise WorkflowError("only a closed alert can be reopened")
        conn.execute(
            "UPDATE alerts SET status = 'acknowledged', closed_at = NULL, "
            "decision = NULL, close_reason = NULL WHERE id = ?", (alert_id,))
        log(conn, alert_id, actor, "reopened", reason, now)


def queue(conn, status="open", severity="", limit=500):
    """Alerts for the queue page: most severe first, then oldest first."""
    where, values = [], []
    if status == "open":
        where.append("status != 'closed'")
    elif status in {"new", "acknowledged", "closed"}:
        where.append("status = ?")
        values.append(status)
    if severity in LEVELS:
        where.append("severity = ?")
        values.append(severity)
    # Only fixed strings are joined into the SQL; user input goes in `values`.
    sql = "SELECT * FROM alerts"
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += (" ORDER BY CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 "
            "WHEN 'medium' THEN 2 ELSE 1 END DESC, created_at, id LIMIT ?")
    return conn.execute(sql, values + [limit]).fetchall()


def summarise(seconds) -> dict:
    if not seconds:
        return {"count": 0, "median": None, "mean": None}
    return {"count": len(seconds), "median": statistics.median(seconds),
            "mean": statistics.fmean(seconds)}


def metrics(conn) -> dict:
    """Time to acknowledge and to close, measured from when the queue got the alert."""
    rows = conn.execute(
        "SELECT severity, status, created_at, acknowledged_at, closed_at, decision "
        "FROM alerts").fetchall()

    def durations(group, column):
        return [(from_text(r[column]) - from_text(r["created_at"])).total_seconds()
                for r in group if r[column]]

    groups = [("all", rows)] + [
        (level, [r for r in rows if r["severity"] == level])
        for level in reversed(LEVELS)]
    return {
        "rows": [{
            "name": name,
            "total": len(group),
            "open": sum(r["status"] != "closed" for r in group),
            "ack": summarise(durations(group, "acknowledged_at")),
            "close": summarise(durations(group, "closed_at")),
        } for name, group in groups],
        "decisions": {key: sum(r["decision"] == key for r in rows)
                      for key in DECISIONS},
    }
