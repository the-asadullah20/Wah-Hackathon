"""Seed / reset the Kestrel Freight portal database (FIXED build).

Passwords are stored as Werkzeug password hashes (V1 remediation).
Same synthetic accounts and same plaintext lab passwords as the vulnerable
build, so every legitimate-login regression check still passes.

Run:  python seed.py
"""
import os
import sqlite3

from werkzeug.security import generate_password_hash

DB = os.path.join(os.path.dirname(__file__), "users.db")

# id, username, password (lab-only, hashed at seed time), role, display_name, email
USERS = [
    (1, "morgan", "admin-lab-26", "admin", "Morgan Vale", "morgan@kestrel.test"),
    (2, "alice", "alice-lab-26", "staff", "Alice Okafor", "alice@kestrel.test"),
    (3, "bob", "bob-lab-26", "staff", "Bob Lindqvist", "bob@kestrel.test"),
]


def seed():
    if os.path.exists(DB):
        os.remove(DB)
    con = sqlite3.connect(DB)
    con.execute(
        """CREATE TABLE users (
            id           INTEGER PRIMARY KEY,
            username     TEXT UNIQUE NOT NULL,
            password     TEXT NOT NULL,
            role         TEXT NOT NULL,
            display_name TEXT NOT NULL,
            email        TEXT NOT NULL
        )"""
    )
    con.executemany(
        "INSERT INTO users (id, username, password, role, display_name, email) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        [(i, u, generate_password_hash(p), r, d, e) for (i, u, p, r, d, e) in USERS],
    )
    con.commit()
    con.close()
    print(f"Seeded {len(USERS)} users into {DB} (FIXED build, hashed passwords).")


if __name__ == "__main__":
    seed()
