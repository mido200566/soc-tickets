"""Web pages and the JSON API.

The pages use a login session cookie plus a CSRF token in every form.
The JSON API uses a bearer token and ignores cookies.
"""
import hmac
from pathlib import Path

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.responses import PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from . import auth, db, ingest, rules, workflow
from .security import LOCAL_HOSTS, Guard

HERE = Path(__file__).parent
# Jinja2Templates escapes every {{ value }} in .html files, so alert text is
# shown as text and never runs as HTML or script.
templates = Jinja2Templates(directory=HERE / "templates")


def duration(seconds) -> str:
    if seconds is None:
        return "-"
    minutes, secs = divmod(int(seconds), 60)
    hours, minutes = divmod(minutes, 60)
    days, hours = divmod(hours, 24)
    if days:
        return f"{days}d {hours}h"
    if hours:
        return f"{hours}h {minutes}m"
    return f"{minutes}m {secs}s"


templates.env.filters["duration"] = duration
templates.env.filters["label"] = lambda text: text.replace("_", " ")


class LoginRequired(Exception):
    pass


def get_conn(request: Request):
    conn = db.connect(request.app.state.db_path)
    try:
        yield conn
    finally:
        conn.close()


def current_user(request: Request, conn=Depends(get_conn)):
    user = auth.session(conn, request.cookies.get("session"))
    if user is None:
        raise LoginRequired()
    return user


def checked_user(csrf: str = Form(""), user=Depends(current_user)):
    """For every form that changes something."""
    if not hmac.compare_digest(csrf.encode(), user["csrf_token"].encode()):
        raise HTTPException(403, "Invalid form token; reload the page and try again")
    return user


def page(request, name, user, status_code=200, **context):
    context.update(user=user, demo=request.app.state.demo)
    return templates.TemplateResponse(request, name, context, status_code=status_code)


def alert_page(request, conn, user, alert_id, error=""):
    try:
        alert = workflow.get_alert(conn, alert_id)
    except workflow.WorkflowError:
        raise HTTPException(404, "No such alert")

    def rows(sql):
        return conn.execute(sql, (alert_id,)).fetchall()

    return page(
        request, "alert.html", user, 400 if error else 200, alert=alert, error=error,
        decisions=workflow.DECISIONS,
        users=conn.execute("SELECT username FROM users WHERE active = 1 "
                           "ORDER BY username").fetchall(),
        comments=rows("SELECT * FROM comments WHERE alert_id = ? ORDER BY id"),
        audit=rows("SELECT * FROM audit WHERE alert_id = ? ORDER BY id"),
        events=rows("SELECT * FROM events WHERE alert_id = ? "
                    "ORDER BY event_time DESC LIMIT 20"))


def create_app(db_path, allowed_hosts=(), secure_cookie=False, demo=False) -> FastAPI:
    db.init(db_path)
    app = FastAPI(title="soc-tickets", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.db_path = db_path
    app.state.demo = demo
    app.add_middleware(Guard, allowed_hosts=LOCAL_HOSTS | set(allowed_hosts))
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")

    @app.exception_handler(LoginRequired)
    def go_to_login(request, error):
        return RedirectResponse("/login", 303)

    @app.exception_handler(RequestValidationError)
    def bad_input(request, error):
        return PlainTextResponse("Invalid or missing input", 400)

    @app.get("/login")
    def login_form(request: Request):
        return page(request, "login.html", None)

    @app.post("/login")
    def login(request: Request, username: str = Form(""), password: str = Form(""),
              conn=Depends(get_conn)):
        token = auth.login(conn, username, password)
        if token is None:
            return page(request, "login.html", None, 401,
                        error="Login failed. After 5 failures wait 5 minutes.")
        response = RedirectResponse("/", 303)
        response.set_cookie("session", token, httponly=True, samesite="strict",
                            secure=secure_cookie, max_age=auth.SESSION_HOURS * 3600)
        return response

    @app.post("/logout")
    def logout(request: Request, user=Depends(checked_user), conn=Depends(get_conn)):
        auth.logout(conn, request.cookies["session"])
        response = RedirectResponse("/login", 303)
        response.delete_cookie("session")
        return response

    @app.get("/")
    def queue(request: Request, status: str = "open", severity: str = "",
              user=Depends(current_user), conn=Depends(get_conn)):
        counts = dict(conn.execute(
            "SELECT severity, COUNT(*) FROM alerts WHERE status != 'closed' "
            "GROUP BY severity").fetchall())
        return page(request, "queue.html", user, status=status, severity=severity,
                    levels=list(reversed(rules.LEVELS)), counts=counts,
                    alerts=workflow.queue(conn, status, severity))

    @app.get("/alerts/{alert_id}")
    def show(request: Request, alert_id: int, user=Depends(current_user),
             conn=Depends(get_conn)):
        return alert_page(request, conn, user, alert_id)

    def act(request, conn, user, alert_id, action):
        """Run one workflow action, then redirect (or show why it was refused)."""
        try:
            action()
        except workflow.WorkflowError as error:
            return alert_page(request, conn, user, alert_id, str(error))
        return RedirectResponse(f"/alerts/{alert_id}", 303)

    @app.post("/alerts/{alert_id}/acknowledge")
    def acknowledge(request: Request, alert_id: int, user=Depends(checked_user),
                    conn=Depends(get_conn)):
        return act(request, conn, user, alert_id, lambda: workflow.acknowledge(
            conn, alert_id, user["username"]))

    @app.post("/alerts/{alert_id}/assign")
    def assign(request: Request, alert_id: int, assignee: str = Form(""),
               user=Depends(checked_user), conn=Depends(get_conn)):
        return act(request, conn, user, alert_id, lambda: workflow.assign(
            conn, alert_id, assignee, user["username"]))

    @app.post("/alerts/{alert_id}/comment")
    def comment(request: Request, alert_id: int, body: str = Form(""),
                user=Depends(checked_user), conn=Depends(get_conn)):
        return act(request, conn, user, alert_id, lambda: workflow.comment(
            conn, alert_id, body, user["username"]))

    @app.post("/alerts/{alert_id}/close")
    def close(request: Request, alert_id: int, decision: str = Form(""),
              reason: str = Form(""), user=Depends(checked_user),
              conn=Depends(get_conn)):
        return act(request, conn, user, alert_id, lambda: workflow.close(
            conn, alert_id, decision, reason, user["username"]))

    @app.post("/alerts/{alert_id}/reopen")
    def reopen(request: Request, alert_id: int, reason: str = Form(""),
               user=Depends(checked_user), conn=Depends(get_conn)):
        return act(request, conn, user, alert_id, lambda: workflow.reopen(
            conn, alert_id, reason, user["username"]))

    @app.get("/metrics")
    def metrics(request: Request, user=Depends(current_user), conn=Depends(get_conn)):
        return page(request, "metrics.html", user, data=workflow.metrics(conn),
                    decisions=workflow.DECISIONS)

    @app.get("/audit")
    def audit(request: Request, user=Depends(current_user), conn=Depends(get_conn)):
        rows = conn.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 500").fetchall()
        return page(request, "audit.html", user, rows=rows)

    @app.get("/import")
    def import_form(request: Request, user=Depends(current_user)):
        return page(request, "import.html", user)

    @app.post("/import")
    def import_file(request: Request, file: UploadFile = File(...),
                    user=Depends(checked_user), conn=Depends(get_conn)):
        try:
            items = ingest.parse_file(file.filename or "", file.file.read())
            result = ingest.add_many(conn, items, user["username"])
        except ingest.AlertError as error:
            return page(request, "import.html", user, 400, error=str(error))
        return page(request, "import.html", user, result=result)

    async def read_body(request: Request) -> bytes:
        return await request.body()

    @app.post("/api/alerts")
    def api_alerts(request: Request, body: bytes = Depends(read_body),
                   conn=Depends(get_conn)):
        client = auth.api_client(conn, request.headers.get("authorization"))
        if client is None:
            raise HTTPException(401, "Missing or wrong API token",
                                headers={"WWW-Authenticate": "Bearer"})
        if request.headers.get("content-type", "").split(";")[0] != "application/json":
            raise HTTPException(415, "Content-Type must be application/json")
        try:
            content = ingest.load_json(body.decode("utf-8"))
            items = content if isinstance(content, list) else [content]
            return ingest.add_many(conn, items, f"api:{client}")
        except ingest.AlertError as error:
            raise HTTPException(400, str(error))
        except (ValueError, RecursionError):  # includes bad JSON and bad UTF-8
            raise HTTPException(400, "Body is not valid JSON")

    return app
