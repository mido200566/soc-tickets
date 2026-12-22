# soc-tickets

A small alert queue for one analyst, or a few, on one machine: FastAPI, SQLite and plain
server-rendered pages. It takes alerts in, merges duplicates, scores them by written rules,
and records who did what, when and why.

![Alert queue with synthetic alerts](docs/queue.png)

## Problem

Small labs and very small teams often track alerts in a spreadsheet or a chat channel.
Repeats bury the important alert, nobody knows who is looking at what, closing reasons are
lost, and there is no way to say how long triage takes. Full case management platforms
solve this but need several services to run. This project is the smallest version of the
idea that one person can read and explain completely.

## Demo

Requires Python 3.11 or newer.

```
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt      (Linux/macOS: .venv/bin/python)
.venv\Scripts\python demo.py
```

With the environment active (or the packages installed), the demo is just `python demo.py`.
It loads **synthetic** alerts into a temporary database, prints a new random password and
API token, and opens the browser. It uses port 8765, or the next free one. A few alerts are
acted on by script so the metrics page is not empty; **those times are scripted, not
measured**. `python demo.py --check` runs an end-to-end self test and exits.

![One alert with the reasons for its severity](docs/alert.png)

## Real use

```
python manage.py add-user alice          asks for a password (12+ characters)
python manage.py serve                   http://127.0.0.1:8765
python manage.py add-token siem          token for scripts, shown once
python manage.py import sample_data/example_import.csv
python manage.py disable-user alice
python manage.py revoke-token siem
```

The database is `data/soc_tickets.db` (change with `--db` or the `SOC_DB` variable).
`add-user` with an existing name resets that password.

### Sending alerts

```
curl http://127.0.0.1:8765/api/alerts -H "Authorization: Bearer $TOKEN" \
     -H "Content-Type: application/json" \
     -d '{"source":"lab-siem","rule_id":"AUTH-001","title":"Failed logons",
          "timestamp":"2026-01-15T08:00:00Z","host":"lab-dc01","source_severity":"medium"}'
```

The response counts `created`, `merged`, `duplicate` and lists `errors` per item. Send one
object or a list (up to 5000 items, 2 MB). The same fields work in `.json`, `.jsonl` and
`.csv` files, by command line or the Import page.

| Field | Required | Meaning |
|---|---|---|
| `source`, `rule_id`, `title` | yes | where it came from and what fired |
| `timestamp` | yes | ISO 8601 **with timezone** |
| `host`, `user`, `src_ip` | no | who and what it is about |
| `source_severity` | no | `info`, `low`, `medium`, `high`, `critical` |
| `category` | no | for example `malware`, `phishing` |
| `asset_criticality` | no | `high` or `critical` raises severity |
| `privileged_user` | no | `true` raises severity |
| `description`, `event_id`, `synthetic` | no | free text, your unique event ID, demo label |

## Method

### Duplicate handling

- **Same delivery twice** (same `source` and `event_id`, or an identical record if there is
  no `event_id`): ignored, so importing a file again changes nothing. Without an `event_id`
  every field is compared, including ones the queue does not use. With one, you promise it is
  unique per event.
- **Same problem again**: same `source`, `rule_id`, `host`, `user` and `src_ip` (and the
  same synthetic flag), while an alert is still open and the event is within 24 hours of
  it: merged, and the count goes up. Every raw event is kept.
- After an alert is closed, a new occurrence opens a new alert.

### Severity rules (`soc_tickets/rules.py`)

| Condition | Score |
|---|---|
| Source severity `info`/`low` | 1 |
| `medium`, missing or unrecognised | 2 |
| `high` | 3 |
| `critical` | 4 |
| Critical asset | +1 |
| Privileged account (flag, or user `root`, `admin`, `administrator`) | +1 |
| Category `credential-access`, `lateral-movement`, `command-and-control`, `exfiltration`, `impact` or `malware` | +1 |
| 10 or more merged events | +1 |

The total is capped to 1..4: low, medium, high, critical. Each alert shows its reasons.
These weights are a simple starting point that I chose; they are not from a standard and
have not been tuned on real data.

### Workflow and metrics

`new -> acknowledged -> closed`, and a closed alert can be reopened with a reason. Closing
needs a decision (true positive, benign positive, false positive, duplicate) and a written
reason.

- **Time to acknowledge**: from when the queue *received* the alert to the first
  acknowledge, assign or close.
- **Time to close**: from received to closed. Reopened alerts count at their last close.

The metrics page shows count, median and mean per severity.

### Security choices

| Risk | Control |
|---|---|
| Someone else on the machine, or an unattended port | Login required for every page, even on localhost. An audit trail is only useful if it knows who acted. |
| Other websites sending requests through your browser | CSRF token in every form, `SameSite=Strict` cookie, `Origin` check |
| DNS rebinding | `Host` header allow list |
| Malicious text in alerts (XSS) | Jinja2 autoescaping, Content-Security-Policy with no scripts |
| SQL injection | `?` placeholders for all values |
| Password theft from the database | scrypt hashes; only hashes of session and API tokens stored |
| Password guessing | 5 attempts without a success lock the username for 5 minutes; attempts are counted before the password is checked |
| Network exposure | Binds `127.0.0.1`. Any other address is refused without TLS certificate, key and `--allowed-host`; login still applies |

The audit table rejects `UPDATE` and `DELETE` through database triggers. Anyone who can
write the database file can still remove the triggers, so it is not tamper proof.

The API uses bearer tokens and ignores cookies, so it needs no CSRF token. A token can only
add alerts; it cannot read or close them.

### Upgrading

If you upgrade a database created by the first committed version, events already stored are
not recognised when they are sent again, so re-importing or re-sending old data counts it a
second time. Back up first, and do not re-send what is already in the queue.

### Backup and restore

```
python manage.py backup backups/soc-2026-01-31.db
```

This uses SQLite's backup API and is safe while the server runs. It refuses to overwrite.
Do not copy the `.db` file by hand while running: recent changes may be in the `-wal` file.
To restore: stop the server, delete `soc_tickets.db-wal` and `soc_tickets.db-shm` if
present, copy the backup over `data/soc_tickets.db`, and start again. The backup contains
alert data and password hashes, so store it like a secret. Avoid keeping the live database
in a cloud-synced folder (OneDrive, Dropbox): sync tools can lock or corrupt it.

## Results

What was checked, on Windows 11 with Python 3.13:

- `python -m pytest`: 82 tests pass (ingest, duplicates, severity, workflow, audit,
  backup, login, CSRF, Host header, escaping, size limit, command line, and regression tests for
  problems found in review).
- `python demo.py --check` passes: the 19 synthetic sample events become 9 alerts
  (10 merged).
- In a real browser: login and closing an alert with a decision and reason.

There are no performance or detection-quality results. Nothing here was measured on real
alerts.

## Limitations

- Built for one machine and a few users. SQLite, one server process.
- One role: every user can do every action. Users are managed from the command line.
- Severity cannot be overridden by hand, and rules are changed by editing code.
- No automatic pull from a SIEM; something must post to the API or export a file.
- No notifications, SLA timers, attachments, case grouping or observable enrichment.
- No data retention or delete function; the database only grows.
- The queue page shows the first 500 matches, the audit page the newest 500 entries, and
  there is no search.
- Login lock-outs are held in memory (cleared by restart), and someone who can reach the
  page can lock a known username for 5 minutes. Logins are not written to the audit trail.
- The TLS option for non-local use has not been tested with a real certificate. The project
  has had no independent security review.

## Project layout

```
demo.py, manage.py          demo and command line
soc_tickets/rules.py        severity rules
soc_tickets/ingest.py       validation, duplicate merging, file import
soc_tickets/workflow.py     analyst actions and metrics
soc_tickets/auth.py         passwords, sessions, API tokens
soc_tickets/security.py     Host, Origin, size limit, headers
soc_tickets/web.py          routes; templates/ and static/ hold the pages
soc_tickets/db.py           schema, transactions, backup
tests/                      pytest
```

Tests: `python -m pip install -r requirements-dev.txt`, then `python -m pytest`.
Design background and related tools: [SPEC.md](SPEC.md).

## Honest note

This project was built with AI assistance (Claude). It is a learning and portfolio project,
not a replacement for a supported case management product.

MIT licence. All sample data is synthetic.
