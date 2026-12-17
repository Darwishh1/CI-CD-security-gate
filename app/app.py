"""
VulnNotes: a tiny, DELIBERATELY VULNERABLE Flask app.

This app exists only so the security gate has something real to catch.
Never deploy it anywhere public. Every planted bug is tagged with a
"PLANTED VULN" comment so you can find it, explain it, and later fix it.

Planted bugs in this file:
  VULN-1  SQL injection            (/users?name=...)
  VULN-2  Reflected XSS            (/search?q=...)
  VULN-3  Hardcoded secrets         (fake, but scanners can't tell)
  VULN-4  Debug mode on            (Werkzeug debugger = remote code exec)
Planted bugs elsewhere:
  VULN-5  Outdated dependencies with known CVEs   (requirements.txt)
  VULN-6  Container runs as root, old base image  (Dockerfile)
  VULN-7  Public, unencrypted S3 bucket           (terraform/main.tf)
"""

import os
import sqlite3

from flask import Flask, g, jsonify, request

app = Flask(__name__)

DB_PATH = os.environ.get("VULNNOTES_DB", "vulnnotes.db")

# PLANTED VULN-3: hardcoded secrets in source code.
# Random, fake values. They do not work, but a secret scanner has no way to
# know that, which is the point. The fix is to read them from environment
# variables or a secret manager.
#
# Story for the README: the first version of this file also had a fake AWS
# *secret access key*, and GitHub's own push protection refused the push.
# That is a real defence layer that sits in front of our gate. We keep only
# the key ID here so the push goes through and Gitleaks has work to do.
AWS_ACCESS_KEY_ID = "AKIAC4IRCQ4WICD4UD4N"
app.config["SECRET_KEY"] = "f9K2xQ7mLp4Rt8Vz1Nc6Wb3Hd5Jg0Ys"


# ---------------------------------------------------------------------------
# Database helpers
# ---------------------------------------------------------------------------

def get_db():
    """Open one SQLite connection per request and reuse it."""
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    """Create the tables and some seed data. Safe to call more than once."""
    db = sqlite3.connect(DB_PATH)
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            name TEXT UNIQUE NOT NULL,
            email TEXT NOT NULL,
            is_admin INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS notes (
            id INTEGER PRIMARY KEY,
            owner TEXT NOT NULL,
            body TEXT NOT NULL
        );
        INSERT OR IGNORE INTO users (name, email, is_admin) VALUES
            ('alice', 'alice@example.com', 1),
            ('bob',   'bob@example.com',   0),
            ('carol', 'carol@example.com', 0);
        """
    )
    db.commit()
    db.close()


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    return (
        "<h1>VulnNotes</h1>"
        "<p>A deliberately vulnerable demo app. Try "
        "<a href='/users?name=alice'>/users?name=alice</a> or "
        "<a href='/search?q=hello'>/search?q=hello</a>.</p>"
    )


@app.route("/health")
def health():
    """Used by CI (and later ZAP) to know the app is up."""
    return jsonify(status="ok")


@app.route("/users")
def find_user():
    name = request.args.get("name", "")
    # PLANTED VULN-1: SQL injection.
    # User input is glued straight into the SQL string. Try:
    #   /users?name=' OR '1'='1
    # and you get every user back. The fix is a parameterised query:
    #   db.execute("SELECT ... WHERE name = ?", (name,))
    query = f"SELECT id, name, email FROM users WHERE name = '{name}'"
    rows = get_db().execute(query).fetchall()
    return jsonify([dict(r) for r in rows])


@app.route("/search")
def search():
    q = request.args.get("q", "")
    # PLANTED VULN-2: reflected cross-site scripting (XSS).
    # The query is echoed back into HTML without escaping. Try:
    #   /search?q=<script>alert(1)</script>
    # The fix is to escape it (markupsafe.escape) or use a Jinja template,
    # which escapes by default.
    return f"<h2>Results for: {q}</h2><p>No notes found.</p>"


@app.route("/notes", methods=["GET", "POST"])
def notes():
    """A safe endpoint, here so the app has some normal behaviour too."""
    db = get_db()
    if request.method == "POST":
        data = request.get_json(silent=True) or {}
        owner = str(data.get("owner", "")).strip()
        body = str(data.get("body", "")).strip()
        if not owner or not body:
            return jsonify(error="owner and body are required"), 400
        db.execute("INSERT INTO notes (owner, body) VALUES (?, ?)", (owner, body))
        db.commit()
        return jsonify(status="created"), 201
    rows = db.execute("SELECT id, owner, body FROM notes ORDER BY id").fetchall()
    return jsonify([dict(r) for r in rows])


if __name__ == "__main__":
    init_db()
    # PLANTED VULN-4: debug mode in a network-facing app.
    # The Werkzeug debugger lets anyone who triggers an error run Python code
    # on the server. Binding to 0.0.0.0 exposes it beyond localhost.
    app.run(host="0.0.0.0", port=5000, debug=True)
