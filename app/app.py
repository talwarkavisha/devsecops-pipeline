"""
CampusPortal - a small student portal.

!!! WARNING !!!
This version is DELIBERATELY VULNERABLE. It exists only so the DevSecOps
pipeline has real problems to find. Never deploy it on a public server.
Every planted flaw is marked with a  # VULN-xx  comment and listed in
docs/VULNERABILITIES.md.
"""
import hashlib
import os
import sqlite3

import yaml
from flask import (Flask, g, redirect, render_template, request, session,
                   url_for)

app = Flask(__name__)

# VULN-01: hard-coded secrets committed to source code (found by Gitleaks)
app.secret_key = "campus-portal-flask-secret-2024"
DB_PASSWORD = "Adm1n@CampusDB#2024"
JWT_SECRET_KEY = "f3a9c1d7e2b84f6a9c0d1e2f3a4b5c6d7e8f9a0b"

DATABASE = os.path.join(os.path.dirname(__file__), "campus.db")
UPLOAD_DIR = os.path.join(os.path.dirname(__file__), "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)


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


def hash_password(password):
    # VULN-02: MD5 is a broken, unsalted hash for passwords (found by Semgrep)
    return hashlib.md5(password.encode()).hexdigest()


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
    students = [
        ("aarav", "aarav123", "Aarav Sharma", "student"),
        ("diya", "diya123", "Diya Patel", "student"),
        ("admin", "admin123", "Portal Admin", "admin"),
    ]
    for username, password, name, role in students:
        db.execute(
            "INSERT INTO students (username, password, full_name, role) VALUES (?, ?, ?, ?)",
            (username, hash_password(password), name, role),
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
        # VULN-03: SQL injection - user input concatenated into SQL (Semgrep + ZAP)
        # Try username:  admin' --
        query = ("SELECT * FROM students WHERE username = '" + username +
                 "' AND password = '" + hash_password(password) + "'")
        try:
            user = get_db().execute(query).fetchone()
        except sqlite3.Error as exc:
            # VULN-04: database errors shown to the user (ZAP)
            return "Database error: %s<br>Query: %s" % (exc, query), 500
        if user:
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
    q = request.args.get("q", "")
    rows = get_db().execute(
        "SELECT title, body FROM notices WHERE title LIKE ?", ("%" + q + "%",)
    ).fetchall()
    items = "".join("<li><b>%s</b> - %s</li>" % (r["title"], r["body"]) for r in rows)
    # VULN-05: reflected XSS - search term returned without escaping (Semgrep + ZAP)
    # Try:  /search?q=<script>alert(1)</script>
    return f"<h2>Results for: {q}</h2><ul>{items}</ul><a href='/dashboard'>Back</a>"


@app.route("/upload", methods=["GET", "POST"])
def upload():
    if "user_id" not in session:
        return redirect(url_for("login"))
    message = None
    if request.method == "POST":
        f = request.files.get("assignment")
        if f:
            # VULN-06: path traversal + no file-type check - the client controls
            # the file name, so "../../app.py" overwrites the application
            f.save(os.path.join(UPLOAD_DIR, f.filename))
            message = "Uploaded " + f.filename
    return render_template("upload.html", message=message)


@app.route("/admin/backup")
def admin_backup():
    if session.get("role") != "admin":
        return "Forbidden", 403
    name = request.args.get("name", "backup")
    # VULN-07: OS command injection - user input passed to a shell (Semgrep)
    # Try:  /admin/backup?name=x; cat /etc/passwd
    os.system("tar czf /tmp/" + name + ".tgz " + UPLOAD_DIR)
    return "Backup created: /tmp/%s.tgz" % name


@app.route("/admin/import-settings", methods=["POST"])
def import_settings():
    if session.get("role") != "admin":
        return "Forbidden", 403
    # VULN-08: unsafe YAML deserialisation - can run arbitrary code (Semgrep + Trivy CVE)
    settings = yaml.load(request.data)
    return "Imported %d settings" % len(settings or {})


if __name__ == "__main__":
    init_db()
    # VULN-09: debug mode on and bound to all interfaces - exposes the
    # interactive Werkzeug debugger, which allows remote code execution (Semgrep)
    app.run(host="0.0.0.0", port=5000, debug=True)
