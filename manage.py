"""Command line for running and administering soc-tickets.

    python manage.py add-user alice
    python manage.py serve
    python manage.py --help
"""
import argparse
import getpass
import os
import sqlite3
import sys
from pathlib import Path

from soc_tickets import auth, db, ingest
from soc_tickets.security import LOCAL_HOSTS

DEFAULT_DB = Path(__file__).parent / "data" / "soc_tickets.db"
DEFAULT_PORT = 8765


def check_bind(args) -> None:
    """Refuse an unsafe non-local setup. Login is always required either way."""
    if bool(args.certfile) != bool(args.keyfile):
        sys.exit("--certfile and --keyfile must be given together")
    if args.host in LOCAL_HOSTS:
        return
    if not (args.certfile and args.allowed_host):
        sys.exit("A non-local bind sends passwords over the network. It needs "
                 "--certfile, --keyfile and at least one --allowed-host.")


def serve(args) -> None:
    check_bind(args)
    conn = db.connect(args.db)
    users = conn.execute("SELECT COUNT(*) FROM users WHERE active = 1").fetchone()[0]
    conn.close()
    if not users:
        sys.exit("No users yet. Create one first: python manage.py add-user NAME")
    import uvicorn

    from soc_tickets.web import create_app
    app = create_app(args.db, allowed_hosts=args.allowed_host,
                     secure_cookie=bool(args.certfile))
    uvicorn.run(app, host=args.host, port=args.port, ssl_certfile=args.certfile,
                ssl_keyfile=args.keyfile, proxy_headers=False, server_header=False)


def ask_password() -> str:
    password = getpass.getpass("New password (12 characters or more): ")
    if password != getpass.getpass("Repeat password: "):
        sys.exit("Passwords do not match")
    return password


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description="soc-tickets administration")
    parser.add_argument("--db", default=os.environ.get("SOC_DB", str(DEFAULT_DB)),
                        help="database file (default: data/soc_tickets.db or SOC_DB)")
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("serve", help="start the web server")
    run.add_argument("--host", default="127.0.0.1")
    run.add_argument("--port", type=int, default=DEFAULT_PORT)
    run.add_argument("--allowed-host", action="append", default=[],
                     help="extra accepted Host header name (repeatable)")
    run.add_argument("--certfile")
    run.add_argument("--keyfile")
    for name, help_text in [
            ("add-user", "create a user, or reset a password"),
            ("disable-user", "block a user and end their sessions"),
            ("add-token", "create or replace an API token"),
            ("revoke-token", "delete an API token")]:
        commands.add_parser(name, help=help_text).add_argument("name")
    commands.add_parser("import", help="import a .json/.jsonl/.csv file"
                        ).add_argument("file", type=Path)
    commands.add_parser("backup", help="copy the database safely"
                        ).add_argument("target", type=Path)
    args = parser.parse_args(argv)

    try:
        if args.command == "backup":
            db.backup(args.db, args.target)
            print(f"Backup written to {args.target}")
            return
        db.init(args.db)
        if args.command == "serve":
            serve(args)
            return
        conn = db.connect(args.db)
        try:
            run_admin(conn, args)
        finally:
            conn.close()
    except sqlite3.Error as error:
        sys.exit(f"Error with database {args.db}: {error}")
    except (ValueError, OSError) as error:
        sys.exit(f"Error: {error}")


def run_admin(conn, args) -> None:
    if args.command == "add-user":
        print(f"User {auth.set_password(conn, args.name, ask_password())} saved")
    elif args.command == "disable-user":
        auth.disable_user(conn, args.name)
        print("User disabled")
    elif args.command == "add-token":
        token = auth.create_api_token(conn, args.name)
        print(f"API token (shown only once): {token}")
    elif args.command == "revoke-token":
        auth.revoke_api_token(conn, args.name)
        print("Token revoked")
    elif args.command == "import":
        items = ingest.parse_file(args.file.name, args.file.read_bytes())
        result = ingest.add_many(conn, items, "command-line")
        print(f"created {result['created']}, merged {result['merged']}, "
              f"already imported {result['duplicate']}, "
              f"rejected {len(result['errors'])}")
        for line in result["errors"]:
            print(" ", line)


if __name__ == "__main__":
    main()
