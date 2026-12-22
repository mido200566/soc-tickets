"""Validate incoming alerts, merge duplicates, and read import files."""
import csv
import hashlib
import io
import json
from datetime import datetime, timedelta, timezone

from . import rules
from .db import from_text, to_text, transaction, utcnow

MERGE_WINDOW = timedelta(hours=24)
MAX_BATCH = 5000
MAX_NUMBER_DIGITS = 100
EARLIEST = datetime(1970, 1, 1, tzinfo=timezone.utc)
REQUIRED = ("source", "rule_id", "title", "timestamp")
# field name -> longest accepted length
TEXT_FIELDS = {
    "source": 100, "rule_id": 100, "title": 300, "description": 4000,
    "category": 100, "host": 255, "user": 255, "src_ip": 64,
    "source_severity": 20, "asset_criticality": 20, "event_id": 200,
}


class AlertError(ValueError):
    """The alert is not acceptable; the message says why."""


def truthy(value) -> bool:
    return str(value).strip().lower() in {"true", "1", "yes"}


class _HugeNumber:
    """Stands for a number too long to store, so only its own item is rejected."""


def _parse_int(text):
    return int(text) if len(text) <= MAX_NUMBER_DIGITS else _HugeNumber()


def load_json(text):
    return json.loads(text, parse_int=_parse_int)


def canonical(raw) -> str:
    """The whole record as text: every field, including ones we do not use."""
    if isinstance(raw, dict) and None in raw:  # CSV values that have no column
        raise AlertError("row has more values than there are column names")
    try:
        return json.dumps(raw, sort_keys=True, allow_nan=False)
    except (TypeError, ValueError, RecursionError):
        raise AlertError("record cannot be stored: a number has more than "
                         f"{MAX_NUMBER_DIGITS} digits or is not finite, "
                         "or the data is nested too deeply")


def normalise(raw) -> dict:
    """Turn one incoming object into a clean dict, or raise AlertError."""
    if not isinstance(raw, dict):
        raise AlertError("each alert must be a JSON object")
    alert = {}
    for name, limit in TEXT_FIELDS.items():
        value = raw.get(name)
        if value is None:
            value = ""
        if isinstance(value, bool) or not isinstance(value, (str, int)):
            raise AlertError(f"field '{name}' must be text")
        value = str(value).replace("\x00", "").strip()
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:
            raise AlertError(f"field '{name}' is not valid Unicode text")
        if len(value) > limit:
            raise AlertError(f"field '{name}' is longer than {limit} characters")
        alert[name] = value
    alert["timestamp"] = str(raw.get("timestamp") or "").strip()
    missing = [name for name in REQUIRED if not alert[name]]
    if missing:
        raise AlertError("missing required field(s): " + ", ".join(missing))
    try:
        moment = datetime.fromisoformat(alert["timestamp"])
        if moment.tzinfo is None:
            raise AlertError("timestamp needs a timezone, for example ...Z or +02:00")
        if moment > utcnow() + timedelta(days=1):
            raise AlertError("timestamp is more than one day in the future")
        if moment < EARLIEST:
            raise AlertError("timestamp is before 1970")
        alert["timestamp"] = to_text(moment)
    except AlertError:
        raise
    except (ValueError, OverflowError):
        raise AlertError("timestamp must be ISO 8601, for example 2026-01-31T14:05:00Z")
    for name in ("category", "source_severity", "asset_criticality"):
        alert[name] = alert[name].lower()
    alert["critical_asset"] = alert["asset_criticality"] in {"high", "critical"}
    alert["privileged_user"] = (truthy(raw.get("privileged_user"))
                                or alert["user"].lower() in rules.PRIVILEGED_NAMES)
    alert["synthetic"] = truthy(raw.get("synthetic"))
    return alert


def digest(parts) -> str:
    return hashlib.sha256(json.dumps(parts).encode("utf-8")).hexdigest()


def fingerprint(alert) -> str:
    """Alerts with the same fingerprint are 'the same problem'."""
    keys = ("source", "rule_id", "host", "user", "src_ip")
    return digest([alert[key].lower() for key in keys] + [alert["synthetic"]])


def higher(first, second) -> str:
    """Keep the more serious of two source severities."""
    def rank(name):
        return rules.BASE_SCORE.get(name, rules.UNKNOWN_BASE_SCORE)
    return second if rank(second) > rank(first) else first


def add_alert(conn, raw, actor) -> tuple[str, int]:
    """Store one alert. Returns ("created" | "merged" | "duplicate", alert id)."""
    record = canonical(raw)
    alert = normalise(raw)
    # The same delivery seen twice (for example a file imported again) is ignored.
    # Without an event_id only a record identical in every field counts as the same.
    if alert["event_id"]:
        event_key = "id:" + alert["event_id"]
    else:
        event_key = "record:" + digest(record)
    now = to_text(utcnow())
    with transaction(conn):
        seen = conn.execute(
            "SELECT alert_id FROM events WHERE source = ? AND event_key = ?",
            (alert["source"], event_key)).fetchone()
        if seen:
            return "duplicate", seen["alert_id"]
        row = find_open_match(conn, fingerprint(alert), alert["timestamp"])
        if row is None:
            result, alert_id = "created", insert_alert(conn, alert, actor, now)
        else:
            result, alert_id = "merged", row["id"]
            merge_alert(conn, row, alert, actor, now)
        conn.execute(
            "INSERT INTO events (source, event_key, alert_id, event_time, raw_json) "
            "VALUES (?, ?, ?, ?, ?)",
            (alert["source"], event_key, alert_id, alert["timestamp"],
             json.dumps(raw)))
    return result, alert_id


def find_open_match(conn, mark, timestamp):
    """An open alert with this fingerprint seen within MERGE_WINDOW."""
    moment = from_text(timestamp)
    return conn.execute(
        "SELECT * FROM alerts WHERE fingerprint = ? AND status != 'closed' "
        "AND first_seen <= ? AND last_seen >= ? ORDER BY last_seen DESC LIMIT 1",
        (mark, to_text(moment + MERGE_WINDOW),
         to_text(moment - MERGE_WINDOW))).fetchone()


def insert_alert(conn, alert, actor, now) -> int:
    severity, reasons = rules.score(
        alert["source_severity"], alert["category"], alert["critical_asset"],
        alert["privileged_user"], 1)
    cursor = conn.execute(
        "INSERT INTO alerts (fingerprint, source, rule_id, title, description, "
        "category, host, username, src_ip, source_severity, critical_asset, "
        "privileged_user, synthetic, severity, severity_reasons, first_seen, "
        "last_seen, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (fingerprint(alert), alert["source"], alert["rule_id"], alert["title"],
         alert["description"], alert["category"], alert["host"], alert["user"],
         alert["src_ip"], alert["source_severity"], alert["critical_asset"],
         alert["privileged_user"], alert["synthetic"], severity,
         "; ".join(reasons), alert["timestamp"], alert["timestamp"], now))
    log(conn, cursor.lastrowid, actor, "created", f"severity {severity}", now)
    return cursor.lastrowid


def merge_alert(conn, row, alert, actor, now) -> None:
    count = row["event_count"] + 1
    source_severity = higher(row["source_severity"], alert["source_severity"])
    critical = bool(row["critical_asset"]) or alert["critical_asset"]
    privileged = bool(row["privileged_user"]) or alert["privileged_user"]
    category = row["category"]
    if alert["category"] in rules.HIGH_IMPACT_CATEGORIES or not category:
        category = alert["category"]
    severity, reasons = rules.score(
        source_severity, category, critical, privileged, count)
    conn.execute(
        "UPDATE alerts SET event_count = ?, source_severity = ?, category = ?, "
        "critical_asset = ?, privileged_user = ?, severity = ?, "
        "severity_reasons = ?, first_seen = ?, last_seen = ? WHERE id = ?",
        (count, source_severity, category, critical, privileged, severity,
         "; ".join(reasons), min(row["first_seen"], alert["timestamp"]),
         max(row["last_seen"], alert["timestamp"]), row["id"]))
    log(conn, row["id"], actor, "merged", f"duplicate merged, count {count}", now)
    if severity != row["severity"]:
        log(conn, row["id"], actor, "severity",
            f"{row['severity']} -> {severity}", now)


def log(conn, alert_id, actor, action, detail, when) -> None:
    conn.execute(
        "INSERT INTO audit (alert_id, actor, action, detail, created_at) "
        "VALUES (?, ?, ?, ?, ?)", (alert_id, actor, action, detail, when))


def add_many(conn, items, actor) -> dict:
    """Store a list of alerts. A bad item is reported and does not stop the rest."""
    if len(items) > MAX_BATCH:
        raise AlertError(f"at most {MAX_BATCH} alerts per request or file")
    result = {"created": 0, "merged": 0, "duplicate": 0, "errors": []}
    for number, item in enumerate(items, start=1):
        try:
            outcome, _ = add_alert(conn, item, actor)
            result[outcome] += 1
        except AlertError as error:
            result["errors"].append(f"item {number}: {error}")
    return result


def read_csv(text) -> list:
    """Read CSV rows. Empty extra values (a trailing comma) are ignored."""
    rows = list(csv.DictReader(io.StringIO(text, newline="")))
    for row in rows:
        if not any(value.strip() for value in row.get(None, [])):
            row.pop(None, None)
    return rows


def parse_file(filename: str, data: bytes) -> list:
    """Read a .json, .jsonl or .csv file into a list of objects."""
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise AlertError("file is not UTF-8 text")
    name = filename.lower()
    try:
        if name.endswith(".csv"):
            return read_csv(text)
        if name.endswith(".jsonl"):
            return [load_json(line) for line in text.splitlines() if line.strip()]
        if name.endswith(".json"):
            content = load_json(text)
            return content if isinstance(content, list) else [content]
    except (ValueError, csv.Error, RecursionError) as error:
        raise AlertError(f"could not read the file: {error}")
    raise AlertError("file name must end in .json, .jsonl or .csv")
