import re
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from soc_tickets import auth, db
from soc_tickets.web import create_app

PASSWORD = "test-only-password-123"


def make_alert(**changes):
    """A synthetic alert, one hour old unless told otherwise."""
    alert = {"source": "synthetic-test", "rule_id": "R1", "title": "Synthetic test alert",
             "timestamp": db.to_text(db.utcnow() - timedelta(hours=1)),
             "host": "lab-01", "user": "u.sample", "source_severity": "medium"}
    alert.update(changes)
    return alert


@pytest.fixture(autouse=True)
def reset_login_lock():
    auth._failures.clear()


@pytest.fixture
def path(tmp_path):
    path = tmp_path / "test.db"
    db.init(path)
    return path


@pytest.fixture
def conn(path):
    conn = db.connect(path)
    auth.set_password(conn, "alice", PASSWORD)
    yield conn
    conn.close()


@pytest.fixture
def client(path, conn):
    return TestClient(create_app(path), base_url="http://127.0.0.1",
                      follow_redirects=False)


@pytest.fixture
def logged_in(client):
    """A logged in client with a .csrf attribute."""
    response = client.post("/login", data={"username": "alice", "password": PASSWORD})
    assert response.status_code == 303
    client.csrf = re.search(r'name="csrf" value="([^"]+)"', client.get("/").text).group(1)
    return client


@pytest.fixture
def api_headers(conn):
    return {"Authorization": "Bearer " + auth.create_api_token(conn, "test")}
