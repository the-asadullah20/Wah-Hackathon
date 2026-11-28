"""Kestrel Freight employee portal — FIXED build.

Same portal, same routes, same legitimate behaviour as the vulnerable build,
with the five flaws remediated. Diff this file against ../vulnerable_app/app.py
to see exactly what changed per vulnerability.

  V1 SQL injection ......... parameterized query + hashed-password verify
  V2 Auth bypass ........... /quick-login uses the same authenticate() as /login
  V3 Privilege escalation .. role read from the session only; URL role ignored
  V4 IDOR .................. owner-or-admin check on every profile request
  V5 Reflected XSS ......... autoescaping restored (no |safe); plus a CSP
"""
import os
import secrets
import sqlite3

from flask import (
    Flask, abort, g, redirect, render_template, request, session, url_for,
)
from werkzeug.security import check_password_hash

DB = os.path.join(os.path.dirname(__file__), "users.db")
BUILD = "fixed"

app = Flask(__name__)
# Strong secret from the environment, random fallback. Not committed.
app.secret_key = os.environ.get("PORTAL_SECRET", secrets.token_hex(32))
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    d = g.pop("db", None)
    if d is not None:
        d.close()


def authenticate(username, password):
    """Shared credential check: look up by username, verify a hashed password."""
    row = db().execute(
        "SELECT id, username, role, password FROM users WHERE username = ?",
        (username,),
    ).fetchone()
    if row and check_password_hash(row["password"], password):
        return row
    return None


def start_session(row):
    session.clear()  # prevent session fixation
    session["uid"] = row["id"]
    session["username"] = row["username"]
    session["role"] = row["role"]


@app.after_request
def harden(resp):
    resp.headers["X-Portal-Build"] = BUILD
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    # V5 defence in depth: no inline/remote script can run even if markup leaks.
    resp.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'none'"
    return resp


@app.context_processor
def inject_build():
    return {"build": BUILD, "me": session.get("username")}


# ----------------------------------------------------------------------------
# Routes
# ----------------------------------------------------------------------------
@app.get("/")
def index():
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        # V1 fixed: parameterized lookup + hashed-password verification.
        row = authenticate(
            request.form.get("username", ""), request.form.get("password", "")
        )
        if row:
            start_session(row)
            return redirect(url_for("dashboard"))
        error = "Those credentials did not match an account."
    return render_template("login.html", error=error)


@app.route("/quick-login", methods=["GET", "POST"])
def quick_login():
    error = None
    if request.method == "POST":
        # V2 fixed: same authentication as /login — a password is required.
        row = authenticate(
            request.form.get("username", ""), request.form.get("password", "")
        )
        if row:
            start_session(row)
            return redirect(url_for("dashboard"))
        error = "Those credentials did not match an account."
    return render_template("quick_login.html", error=error)


@app.get("/dashboard")
def dashboard():
    if "uid" not in session:
        return redirect(url_for("login"))
    return render_template("dashboard.html")


@app.get("/admin")
def admin():
    if "uid" not in session:
        return redirect(url_for("login"))
    # V3 fixed: role comes only from the server-side session; the URL is ignored.
    if session.get("role") != "admin":
        return render_template("admin.html", granted=False), 403
    return render_template("admin.html", granted=True)


@app.get("/profile/<int:user_id>")
def profile(user_id):
    if "uid" not in session:
        return redirect(url_for("login"))
    # V4 fixed: object-level authorization — owner or a genuine admin only.
    if user_id != session["uid"] and session.get("role") != "admin":
        abort(403)
    row = db().execute(
        "SELECT id, display_name, email, role FROM users WHERE id = ?",
        (user_id,),
    ).fetchone()
    if row is None:
        return render_template("profile.html", profile=None), 404
    return render_template("profile.html", profile=row)


@app.get("/search")
def search():
    q = request.args.get("q", "")
    results = []
    if q:
        results = db().execute(
            "SELECT display_name, email FROM users WHERE display_name LIKE ?",
            (f"%{q}%",),
        ).fetchall()
    # V5 fixed: template renders {{ q }} with autoescaping (no |safe).
    return render_template("search.html", q=q, results=results)


@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.errorhandler(403)
def forbidden(_e):
    return render_template("error.html", code=403,
                           message="You don't have access to that."), 403


@app.errorhandler(404)
def not_found(_e):
    return render_template("error.html", code=404,
                           message="That page doesn't exist."), 404


if __name__ == "__main__":
    if not os.path.exists(DB):
        import seed
        seed.seed()
    # debug off in the fixed build — no tracebacks leak to the browser.
    app.run(host="127.0.0.1", port=5000, debug=False)
