from app import app


def test_expenses_requires_login():
    client = app.test_client()
    response = client.get("/expenses")

    assert response.status_code == 302
    assert response.location == "/login"