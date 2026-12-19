import pyotp
import pytest
from werkzeug.security import generate_password_hash

import app as appmod

app = appmod.app
SECRET = pyotp.random_base32()


@pytest.fixture
def client(tmp_path, monkeypatch):
    # temporary database, all defences ON
    monkeypatch.setattr(appmod, "DATABASE", str(tmp_path / "test.db"))
    monkeypatch.setitem(app.config, "WTF_CSRF_ENABLED", True)
    monkeypatch.setattr(appmod.limiter, "enabled", True)
    monkeypatch.setenv("TOTP", "on")
    appmod.limiter.reset()

    with app.app_context():
        appmod.init_db()
        db = appmod.get_db()
        db.execute("CREATE TABLE totp (user_id INTEGER PRIMARY KEY, secret TEXT NOT NULL)")
        db.execute("INSERT INTO users (id, username, password) VALUES (1, 'alice', ?)",
                   (generate_password_hash("password123"),))
        db.commit()

    return app.test_client()


@pytest.mark.parametrize("defence, expected", [(False, 302), (True, 400)])
def test_csrf(client, defence, expected):
    app.config["WTF_CSRF_ENABLED"] = defence
    with client.session_transaction() as session:
        session["user_id"] = 1
    # a form sent without the CSRF token, like the attacker's page
    response = client.post("/expenses/add", data={
        "title": "HACKED", "amount": "999",
        "category": "Other", "expense_date": "2026-12-16"})
    assert response.status_code == expected


@pytest.mark.parametrize("defence, expected", [(False, 200), (True, 429)])
def test_rate_limit(client, defence, expected):
    app.config["WTF_CSRF_ENABLED"] = False
    appmod.limiter.enabled = defence
    for _ in range(6):
        response = client.post("/login", data={"username": "alice", "password": "wrong"})
    assert response.status_code == expected


@pytest.mark.parametrize("defence, expected", [("off", 200), ("on", 302)])
def test_two_factor(client, monkeypatch, defence, expected):
    app.config["WTF_CSRF_ENABLED"] = False
    monkeypatch.setenv("TOTP", defence)
    with app.app_context():
        db = appmod.get_db()
        db.execute("INSERT INTO totp VALUES (1, ?)",
                   (appmod.cipher.encrypt(SECRET.encode()).decode(),))
        db.commit()
    # the attacker knows the password but has no phone
    client.post("/login", data={"username": "alice", "password": "password123"})
    assert client.get("/dashboard").status_code == expected

def test_ownership(client):
    app.config["WTF_CSRF_ENABLED"] = False
    with app.app_context():
        db = appmod.get_db()
        db.execute("INSERT INTO users (id, username, password) VALUES (2, 'bob', ?)",
                   (generate_password_hash("password123"),))
        db.execute("INSERT INTO expenses (id, user_id, title, amount, category, expense_date) "
                   "VALUES (1, 1, ?, 500, 'Food', '2026-12-16')",
                   (appmod.cipher.encrypt(b"Coffee").decode(),))
        db.commit()
    with client.session_transaction() as session:
        session["user_id"] = 1
    assert client.get("/expenses/edit/1").status_code == 200   # the owner
    with client.session_transaction() as session:
        session["user_id"] = 2
    assert client.get("/expenses/edit/1").status_code == 404   # someone else

def test_login_page(client):
    response = client.get("/login")
    assert response.status_code == 200


def test_register_page(client):
    response = client.get("/register")
    assert response.status_code == 200


def test_unknown_route_returns_404(client):
    response = client.get("/does-not-exist")
    assert response.status_code == 404
