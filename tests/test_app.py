"""
Functional tests for VulnNotes.

These check that the app WORKS, not that it is secure. Security is the
scanners' and the gate's job. Note the two tests at the bottom: they prove
the planted bugs are real, so when you fix them later you flip those tests.
"""

import pytest

from app import app as app_module


@pytest.fixture
def client(tmp_path, monkeypatch):
    # Every test gets its own throwaway database file.
    monkeypatch.setattr(app_module, "DB_PATH", str(tmp_path / "test.db"))
    app_module.init_db()
    app_module.app.config["TESTING"] = True
    with app_module.app.test_client() as c:
        yield c


def test_health(client):
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.get_json() == {"status": "ok"}


def test_find_user(client):
    resp = client.get("/users?name=alice")
    assert resp.status_code == 200
    assert resp.get_json() == [{"id": 1, "name": "alice", "email": "alice@example.com"}]


def test_unknown_user_returns_empty_list(client):
    assert client.get("/users?name=nobody").get_json() == []


def test_create_and_list_notes(client):
    resp = client.post("/notes", json={"owner": "bob", "body": "hello"})
    assert resp.status_code == 201
    notes = client.get("/notes").get_json()
    assert notes == [{"id": 1, "owner": "bob", "body": "hello"}]


def test_create_note_requires_fields(client):
    assert client.post("/notes", json={"owner": "bob"}).status_code == 400


# --- Proof the planted bugs are real -------------------------------------

def test_planted_sqli_dumps_all_users(client):
    """VULN-1: a classic tautology returns every row instead of none."""
    resp = client.get("/users", query_string={"name": "' OR '1'='1"})
    assert len(resp.get_json()) == 3


def test_planted_xss_is_reflected_unescaped(client):
    """VULN-2: the script tag comes back exactly as sent."""
    payload = "<script>alert(1)</script>"
    resp = client.get("/search", query_string={"q": payload})
    assert payload in resp.get_data(as_text=True)
