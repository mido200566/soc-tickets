"""One command demo with synthetic alerts.

    python demo.py            start the demo server and open the browser
    python demo.py --check    run an end-to-end self test over HTTP and exit

The demo uses a temporary database that is deleted when it stops.
"""
import argparse
import json
import secrets
import socket
import sys
import tempfile
import threading
import time
import urllib.request
import webbrowser
from datetime import timedelta
from pathlib import Path

import uvicorn

from soc_tickets import auth, db, ingest, workflow
from soc_tickets.web import create_app

SAMPLE = Path(__file__).parent / "sample_data" / "synthetic_alerts.json"
USER = "demo-analyst"


def load_synthetic(conn) -> dict:
    """Load the sample file with timestamps moved to the recent past."""
    now = db.utcnow()
    items = json.loads(SAMPLE.read_text(encoding="utf-8"))
    for item in items:
        item["timestamp"] = db.to_text(now - timedelta(minutes=item.pop("minutes_ago")))
        item["synthetic"] = True
    return ingest.add_many(conn, items, "synthetic-seed")


def script_history(conn) -> None:
    """Act on a few alerts so the metrics page is not empty.

    These times are scripted, not measured. The demo banner says so.
    """
    rows = conn.execute("SELECT id, created_at FROM alerts ORDER BY id LIMIT 3").fetchall()
    ids = [row["id"] for row in rows]
    start = db.from_text(rows[0]["created_at"])

    def at(minutes):
        return start + timedelta(minutes=minutes)

    workflow.assign(conn, ids[0], USER, USER, at(4))
    workflow.comment(conn, ids[0], "Synthetic note: checking sign-in history.", USER, at(9))
    workflow.acknowledge(conn, ids[1], USER, at(6))
    workflow.close(conn, ids[1], "benign_positive",
                   "Synthetic example: approved vulnerability scanner.", USER, at(31))
    workflow.close(conn, ids[2], "false_positive",
                   "Synthetic example: test file used by the backup job.", USER, at(18))


def free_port(preferred: int) -> int:
    for port in [preferred] + list(range(8766, 8800)):
        with socket.socket() as probe:
            try:
                probe.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    sys.exit("No free port found; try --port")


def self_test(base: str, token: str) -> None:
    """Call the running server like a real client would."""
    alert = {"source": "self-test", "rule_id": "T1", "title": "Synthetic self test",
             "timestamp": db.to_text(db.utcnow()), "synthetic": True}
    for expected in ("created", "duplicate"):
        request = urllib.request.Request(
            base + "/api/alerts", data=json.dumps(alert).encode(),
            headers={"Content-Type": "application/json",
                     "Authorization": "Bearer " + token})
        with urllib.request.urlopen(request, timeout=10) as response:
            if json.load(response)[expected] != 1:
                raise SystemExit(f"self test failed: expected {expected}")
    with urllib.request.urlopen(base + "/", timeout=10) as response:
        if not response.url.endswith("/login"):
            raise SystemExit("self test failed: queue is visible without login")
    print("Self test passed: API ingest, duplicate handling, login redirect.")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--no-browser", action="store_true")
    parser.add_argument("--check", action="store_true", help="self test, then exit")
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        path = Path(folder) / "demo.db"
        db.init(path)
        conn = db.connect(path)
        password = secrets.token_urlsafe(12)  # new on every run
        auth.set_password(conn, USER, password)
        result = load_synthetic(conn)
        script_history(conn)
        token = auth.create_api_token(conn, "demo")
        conn.close()

        port = free_port(args.port)
        base = f"http://127.0.0.1:{port}"
        server = uvicorn.Server(uvicorn.Config(
            create_app(path, demo=True), host="127.0.0.1", port=port,
            log_level="warning", proxy_headers=False, server_header=False))
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        while not server.started:
            if not thread.is_alive():
                sys.exit("Server failed to start")
            time.sleep(0.05)

        try:
            print(f"Loaded synthetic alerts: {result['created']} created, "
                  f"{result['merged']} merged duplicates.")
            if args.check:
                self_test(base, token)
                return
            print(f"\nOpen     {base}\nUser     {USER}\nPassword {password}\n"
                  f"API token {token}\n\nPress Ctrl+C to stop.")
            if not args.no_browser:
                webbrowser.open(base)
            while thread.is_alive():
                time.sleep(0.5)
        except KeyboardInterrupt:
            print("\nStopping.")
        finally:
            server.should_exit = True
            thread.join(timeout=10)


if __name__ == "__main__":
    main()
