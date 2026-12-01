"""
CampusPortal - a small student portal.

SECURE VERSION. Each fix is marked with a  # FIX-xx  comment that matches the
VULN-xx number in the vulnerable version (see docs/VULNERABILITIES.md).
"""
import hmac
import os
import re
import secrets
import sqlite3
import tarfile

import yaml
from flask import (Flask, abort, g, redirect, render_template, request,
                   session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

app = Flask(__name__)

# FIX-01: secrets come from the environment, never from source code.
# Without SECRET_KEY a random key is generated at start-up (sessions then
# reset when the app restarts, which is fine for a demo).
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,        # JavaScript cannot read the session cookie
    SESSION_COOKIE_SAMESITE="Lax",       # cookie not sent on cross-site POSTs
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",  # set 1 behind HTTPS
    MAX_CONTENT_LENGTH=5 * 1024 * 1024,  # FIX-06: limit upload size (5 MB)
)

DATA_DIR = os.environ.get("DATA_DIR", os.path.join(os.path.dirname(__file__), "data"))
DATABASE = os.path.join(DATA_DIR, "campus.db")
UPLOAD_DIR = os.path.join(DATA_DIR, "uploads")
BACKUP_DIR = os.path.join(DATA_DIR, "backups")
ALLOWED_UPLOADS = {".pdf", ".docx", ".zip", ".txt"}
for directory in (DATA_DIR, UPLOAD_DIR, BACKUP_DIR):
    os.makedirs(directory, exist_ok=True)


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = sqlite3.connect(DATABASE)
    db.executescript(
        """
        DROP TABLE IF EXISTS students;
        DROP TABLE IF EXISTS marks;
        DROP TABLE IF EXISTS notices;
        CREATE TABLE students (id INTEGER PRIMARY KEY, username TEXT UNIQUE,
                               password TEXT, full_name TEXT, role TEXT);
        CREATE TABLE marks (student_id INTEGER, subject TEXT, score INTEGER);
        CREATE TABLE notices (id INTEGER PRIMARY KEY, title TEXT, body TEXT);
        """
    )
    # Demo accounts. Real passwords would never be in code; these exist only so
    # examiners can log in to the demo.
    demo = [("aarav", "Aarav Sharma", "student"), ("diya", "Diya Patel", "student"),
            ("admin", "Portal Admin", "admin")]
    for username, name, role in demo:
        login_word = os.environ.get("ADMIN_PASSWORD", secrets.token_urlsafe(12)) \
            if role == "admin" else username + "123"
        # FIX-02: salted, slow password hash (scrypt) instead of MD5
        db.execute(
            "INSERT INTO students (username, password, full_name, role) VALUES (?, ?, ?, ?)",
            (username, generate_password_hash(login_word), name, role),
        )
    marks = [(1, "Cloud Computing", 82), (1, "Cyber Security", 91),
             (1, "Compiler Design", 74), (2, "Cloud Computing", 88),
             (2, "Cyber Security", 79), (2, "Compiler Design", 85)]
    db.executemany("INSERT INTO marks VALUES (?, ?, ?)", marks)
    notices = [("Mid-sem exam schedule", "Mid-semester exams start on 15 Sept."),
               ("Cloud lab", "Cloud lab moved to Block C, room 204."),
               ("Project submission", "Submit 7th-sem project synopsis by 30 Aug.")]
    db.executemany("INSERT INTO notices (title, body) VALUES (?, ?)", notices)
    db.commit()
    db.close()


if not os.path.exists(DATABASE):
    init_db()


# ------------------------------------------------- security headers + CSRF --
@app.after_request
def security_headers(resp):
    # Browser-side protections that ZAP checks for
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "form-action 'self'; frame-ancestors 'none'; base-uri 'self'; object-src 'none'")
    resp.headers["X-Frame-Options"] = "DENY"                 # no clickjacking
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    if "user_id" in session:
        resp.headers["Cache-Control"] = "no-store"          # don't cache private pages
    return resp


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def check_csrf():
    # every form that changes something must carry the secret token
    if request.method == "POST":
        sent = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token", "")
        expected = session.get("csrf", "")
        # both must be present: an empty token must never match an empty session
        if not sent or not expected or not hmac.compare_digest(sent, expected):
            abort(400, "Missing or invalid CSRF token")


# ------------------------------------------------------------------ routes --
@app.route("/health")
def health():
    return {"status": "ok"}


@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        # FIX-03: parameterised query - input can never change the SQL
        user = get_db().execute(
            "SELECT * FROM students WHERE username = ?", (username,)
        ).fetchone()
        # FIX-04: one generic message; database errors are never shown
        if user and check_password_hash(user["password"], password):
            session.clear()  # new session on login (prevents session fixation)
            session["user_id"] = user["id"]
            session["name"] = user["full_name"]
            session["role"] = user["role"]
            return redirect(url_for("dashboard"))
        error = "Invalid username or password"
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/dashboard")
def dashboard():
    if "user_id" not in session:
        return redirect(url_for("login"))
    marks = get_db().execute(
        "SELECT subject, score FROM marks WHERE student_id = ?", (session["user_id"],)
    ).fetchall()
    notices = get_db().execute("SELECT title, body FROM notices").fetchall()
    return render_template("dashboard.html", marks=marks, notices=notices)


@app.route("/search")
def search():
    q = request.args.get("q", "")[:100]
    rows = get_db().execute(
        "SELECT title, body FROM notices WHERE title LIKE ?", ("%" + q + "%",)
    ).fetchall()
    # FIX-05: rendered through a Jinja2 template, which escapes the search term
    return render_template("search.html", q=q, rows=rows)


@app.route("/upload", methods=["GET", "POST"])
def upload():
    if "user_id" not in session:
        return redirect(url_for("login"))
    message, error = None, None
    if request.method == "POST":
        f = request.files.get("assignment")
        # FIX-06: safe file name + allow-list of file types
        name = secure_filename(f.filename) if f else ""
        if not name or os.path.splitext(name)[1].lower() not in ALLOWED_UPLOADS:
            error = "Please upload a PDF, DOCX, ZIP or TXT file."
        else:
            stored = f"{session['user_id']}_{secrets.token_hex(4)}_{name}"
            f.save(os.path.join(UPLOAD_DIR, stored))
            message = "Uploaded " + name
    return render_template("upload.html", message=message, error=error)


@app.route("/admin/backup", methods=["POST"])
def admin_backup():
    if session.get("role") != "admin":
        abort(403)
    name = request.form.get("name", "backup")
    # FIX-07: strict allow-list for the name, and Python's tarfile instead of a shell
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,40}", name):
        abort(400, "Backup name may only contain letters, digits, - and _")
    with tarfile.open(os.path.join(BACKUP_DIR, name + ".tgz"), "w:gz") as tar:
        tar.add(UPLOAD_DIR, arcname="uploads")
    return {"backup": name + ".tgz"}


@app.route("/admin/import-settings", methods=["POST"])
def import_settings():
    if session.get("role") != "admin":
        abort(403)
    # FIX-08: safe_load only builds plain data (dicts, lists, strings, numbers)
    settings = yaml.safe_load(request.form.get("settings", "")) or {}
    if not isinstance(settings, dict):
        abort(400, "Settings must be a mapping")
    return {"imported": len(settings)}


# FIX-09: no app.run(debug=True). In the container the app is served by
# gunicorn (see Dockerfile). For local development only:
#     flask --app app run
