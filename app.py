import os
import secrets
import sqlite3
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path

from flask import Flask, abort, flash, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get("DATABASE_PATH", BASE_DIR / "messages.db"))
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD")
SECRET_KEY = os.environ.get("SECRET_KEY")

if not ADMIN_PASSWORD or not SECRET_KEY:
    raise RuntimeError("Set ADMIN_PASSWORD and SECRET_KEY environment variables before starting.")

app = Flask(__name__)
app.secret_key = SECRET_KEY
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "1") == "1",
    MAX_CONTENT_LENGTH=16 * 1024,
)

TERMS_VERSION = "1.0"

def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                body TEXT NOT NULL,
                sender TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                terms_version TEXT NOT NULL
            )
        """)
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(messages)")}
        if "sender" not in columns:
            conn.execute("ALTER TABLE messages ADD COLUMN sender TEXT NOT NULL DEFAULT ''")

def csrf_token():
    token = session.get("_csrf")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf"] = token
    return token

app.jinja_env.globals["csrf_token"] = csrf_token

def verify_csrf():
    expected = session.get("_csrf")
    supplied = request.form.get("_csrf", "")
    if not expected or not secrets.compare_digest(expected, supplied):
        abort(400, "Invalid form token. Refresh and try again.")

def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("admin_logged_in"):
            return redirect(url_for("login", next=request.path))
        return fn(*args, **kwargs)
    return wrapper

@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; "
        "form-action 'self'; frame-ancestors 'none'; base-uri 'self'"
    )
    return response

@app.route("/", methods=["GET", "POST"])
def home():
    if request.method == "POST":
        verify_csrf()
        body = request.form.get("message", "").strip()
        sender = request.form.get("sender", "").strip().lstrip("@")[:40]
        accepted = request.form.get("agree") == "yes"
        if not accepted:
            flash("Please read and accept the terms before sending.", "error")
        elif len(body) < 2 or len(body) > 2000:
            flash("Your message must be between 2 and 2,000 characters.", "error")
        else:
            # Deliberately do not collect names, email addresses, IP addresses, or user-agent data.
            with db() as conn:
                conn.execute(
                    "INSERT INTO messages (body, sender, created_at, terms_version) VALUES (?, ?, ?, ?)",
                    (body, sender, datetime.now(timezone.utc).isoformat(), TERMS_VERSION),
                )
            flash("Your message has been sent. Thanks for being honest!", "success")
            return redirect(url_for("home"))
    return render_template("home.html")

@app.route("/admin/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        verify_csrf()
        password = request.form.get("password", "")
        if secrets.compare_digest(password, ADMIN_PASSWORD):
            session.clear()
            session["admin_logged_in"] = True
            session["_csrf"] = secrets.token_urlsafe(32)
            return redirect(url_for("dashboard"))
        flash("Incorrect password.", "error")
    return render_template("login.html")

@app.route("/admin/logout", methods=["POST"])
@admin_required
def logout():
    verify_csrf()
    session.clear()
    return redirect(url_for("home"))

@app.route("/admin")
@admin_required
def dashboard():
    with db() as conn:
        messages = conn.execute("SELECT * FROM messages ORDER BY id DESC").fetchall()
    return render_template("dashboard.html", messages=messages)

@app.route("/admin/delete/<int:message_id>", methods=["POST"])
@admin_required
def delete_message(message_id):
    verify_csrf()
    with db() as conn:
        conn.execute("DELETE FROM messages WHERE id = ?", (message_id,))
    flash("Message deleted.", "success")
    return redirect(url_for("dashboard"))

@app.route("/health")
def health():
    return {"status": "ok"}

init_db()

if __name__ == "__main__":
    # For local development only. Use a production WSGI server when deployed.
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "5000")), debug=False)
