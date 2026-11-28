"""Kestrel Freight employee portal — VULNERABLE build.

INTENTIONALLY INSECURE. For an authorized local security lab only.
Runs on 127.0.0.1:5000. Use synthetic data only. Do not expose to a network.

Five mandatory flaws, one per route, kept separate so each can be fixed
independently:
  V1 SQL injection .......... POST /login       (string-built SQL)
  V2 Auth bypass ............ POST /quick-login (username verified, password not)
  V3 Privilege escalation ... GET  /admin       (role taken from the URL)
  V4 IDOR ................... GET  /profile/<id> (no ownership check)
  V5 Reflected XSS .......... GET  /search       (query marked |safe)
"""
import os
import sqlite3

from flask import (
    Flask, g, redirect, render_template, request, session, url_for,
)

DB = os.path.join(os.path.dirname(__file__), "users.db")
BUILD = "vulnerable"

app = Flask(__name__)
# Weak, hard-coded key and debug on: part of the vulnerable build.
app.secret_key = "dev-key-123"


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


@app.after_request
def tag_build(resp):
    # Lets the testing tool label runs as "before" without guessing.
    resp.headers["X-Portal-Build"] = BUILD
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
        u = request.form.get("username", "")
        p = request.form.get("password", "")
        # V1 — SQL injection: user input is concatenated straight into SQL.
        query = (
            "SELECT id, username, role, display_name FROM users "
            f"WHERE username = '{u}' AND password = '{p}'"
        )
        try:
            row = db().execute(query).fetchone()
        except sqlite3.Error:
            row = None
        if row:
            session.clear()
            session["uid"] = row["id"]
            session["username"] = row["username"]
            session["role"] = row["role"]
            return redirect(url_for("dashboard"))
        error = "Those credentials did not match an account."
    return render_template("login.html", error=error)


@app.route("/quick-login", methods=["GET", "POST"])
def quick_login():
    error = None
    if request.method == "POST":
        u = request.form.get("username", "")
        # V2 — Authentication bypass: the username is looked up, but the
        # password is never checked. Any (or no) password logs the user in.
        row = db().execute(
            "SELECT id, username, role FROM users WHERE username = ?", (u,)
        ).fetchone()
        if row:
            session.clear()
            session["uid"] = row["id"]
            session["username"] = row["username"]
            session["role"] = row["role"]
            return redirect(url_for("dashboard"))
        error = "No account with that username."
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
    # V3 — Privilege escalation: a role supplied in the URL overrides the
    # session role, so ?role=admin lets any signed-in user in.
    role = request.args.get("role", session.get("role"))
    if role != "admin":
        return render_template("admin.html", granted=False), 403
    return render_template("admin.html", granted=True)


@app.get("/profile/<int:user_id>")
def profile(user_id):
    if "uid" not in session:
        return redirect(url_for("login"))
    # V4 — IDOR: any signed-in user can read any profile by its numeric id;
    # ownership is never checked.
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
    # V5 — Reflected XSS: the raw query is reflected via |safe in the template,
    # bypassing Jinja autoescaping. (Search itself is parameterized, so V1 is
    # the only SQL-injection point.)
    return render_template("search.html", q=q, results=results)


@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


if __name__ == "__main__":
    if not os.path.exists(DB):
        import seed
        seed.seed()
    # debug=True (verbose tracebacks) is part of the vulnerable build.
    app.run(host="127.0.0.1", port=5000, debug=True)
