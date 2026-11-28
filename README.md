# Build, Break & Secure — Kestrel Freight portal + Casefile testing tool

Visio Spark 2026 · Hands-on Web Application Security. A deliberately vulnerable
employee portal, a browser-based tool that *runs* security checks against it,
and a remediated version of the portal — with before/after evidence.

> ⚠️ The `vulnerable_app` is intentionally insecure. Run it only on
> `127.0.0.1`, with the synthetic data provided. Never expose it to a network.

## What's inside

| Folder | What it is | Port |
|---|---|---|
| `vulnerable_app/` | Employee portal with the five mandatory flaws (V1–V5) | 5000 |
| `fixed_app/` | Same portal, flaws remediated. A copy of `vulnerable_app` + minimal fixes | 5000 |
| `pentest_tool/` | "Casefile" — runs the five checks and shows a before/after dashboard | 5001 |
| `evidence/` | Exported results (JSON/CSV), printable report, screenshots |

`fixed_app` is a copy of `vulnerable_app` with only the security fixes applied,
so `diff -r vulnerable_app fixed_app` shows exactly what changed and why.

## Setup (3 commands)

```bash
python -m venv .venv && . .venv/Scripts/activate   # Windows; use .venv/bin/activate on macOS/Linux
pip install -r requirements.txt
python vulnerable_app/seed.py          # creates vulnerable_app/users.db
```

## Run order

Only one portal runs on port 5000 at a time. The testing tool reads the portal's
`X-Portal-Build` response header and labels each run **vulnerable** or **fixed**
automatically, so before/after results can't be mixed up.

```bash
# 1) Vulnerable portal + tool  → capture BEFORE
python vulnerable_app/app.py                 # http://127.0.0.1:5000
python pentest_tool/app.py                   # http://127.0.0.1:5001  (new terminal)
#    In the tool: "Run all five" → 5 × Vulnerable. Export JSON/report.

# 2) Stop the vulnerable portal. Seed + run the fixed one → capture AFTER
python fixed_app/seed.py
python fixed_app/app.py                      # http://127.0.0.1:5000
#    In the tool: "Run all five" → 5 × Not vulnerable. The matrix now shows before→after.
```

Reset the database at any time with `python <app>/seed.py`.

## Dummy accounts (synthetic, lab-only)

| Username | Password | Role | ID | Email |
|---|---|---|---|---|
| `morgan` | `admin-lab-26` | admin | 1 | morgan@kestrel.test |
| `alice` | `alice-lab-26` | staff | 2 | alice@kestrel.test |
| `bob` | `bob-lab-26` | staff | 3 | bob@kestrel.test |

`.test` is a reserved TLD, so the emails are provably fictional.

## The five vulnerabilities, test inputs, and fixes

| ID | Route | Demonstrate (vulnerable) | Test input | Fix (in `fixed_app`) |
|---|---|---|---|---|
| **V1** SQL injection | `POST /login` | Log in without valid creds | username `' OR '1'='1' -- `, any password → signed in as `morgan` | Parameterized query + `check_password_hash` (hashed passwords in seed) |
| **V2** Auth bypass | `POST /quick-login` | Log in with no password | username `alice`, password empty | Route uses the same `authenticate()` as `/login` |
| **V3** Privilege escalation | `GET /admin` | Staff reaches admin panel | sign in as `alice`, open `/admin?role=admin` | Role read from the server-side session only; URL role ignored |
| **V4** IDOR | `GET /profile/<id>` | Read another user's profile | sign in as `alice` (id 2), open `/profile/3` | Owner-or-admin check before returning a profile |
| **V5** Reflected XSS | `GET /search?q=` | Untrusted markup reflected raw | `q=<b id=vs-marker>VS-XSS-7731</b>` | `|safe` removed → Jinja autoescaping; CSP `script-src 'none'` as defence in depth |

**Manual XSS proof (harmless, local):** on the vulnerable build, open
`http://127.0.0.1:5000/search?q=<img src=x onerror="document.title='XSS-VS'">`
and watch the browser tab title change. On the fixed build the same input shows
as text and the title does not change. The tool confirms *reflection* only —
script execution is confirmed by hand, as the brief requires.

## How verdicts are decided

The tool never treats a timeout, a crash, or a bare HTTP 200 as a finding. Each
module reads a **unique text marker** from the response body:

- login/quick-login → the dashboard's `data-marker="identity"` (username + role)
- admin → the text `ADMIN-PANEL-GRANTED`
- profile → the other user's unique email (e.g. `bob@kestrel.test`)
- search → whether the marker is reflected **raw** vs **escaped**

Each module runs a **control** (what should fail), the **attack**, and a
**legitimate-use check**, so a `NOT VULNERABLE` verdict also proves normal use
still works. Scope is locked: `TARGET` is a constant, paths come from a fixed
allowlist, timeout 3 s, fresh session per module, no redirect-following
off-target, ≤ 25 requests for the full suite.

## Evidence (`evidence/`)

- `results_before.json` — 5 × VULNERABLE against the vulnerable build
- `results_after.json` — before + after for all five
- `results_all.csv` — same, flat CSV
- `report.html` — printable before/after report (open it, Print → Save as PDF)
- `screenshots/` — see `evidence/screenshots/README.md` for the shots to capture

## Known limitations

- Passing these five tests does **not** make the portal production-secure. It is
  a teaching exercise; many other controls (rate limiting, CSRF tokens on all
  state-changing forms, audit logging, TLS, password policy) are out of scope.
- The tool checks XSS **reflection**; it does not execute JavaScript. Confirm
  execution manually in the browser.
- Login/quick-login forms don't carry CSRF tokens (the optional CSRF extension
  is not implemented). Noted so it isn't mistaken for an oversight in the fix.
- No Cloudflare / Turnstile: the brief forbids network exposure and external
  callbacks, and a bot challenge would block the tool's own requests. The
  equivalent protections are applied locally in `fixed_app` (security headers,
  CSP, hardened session cookie, no debug).

## Explaining the fixes (one line each)

- **V1** — user input became SQL syntax; parameters keep it as data, and
  passwords are verified against a hash.
- **V2** — the route trusted that a username existed; it now runs the same
  password check as the normal login.
- **V3** — the role came from the URL, which the user controls; it now comes
  from the server-side session set at login.
- **V4** — the app checked *who you are* but not *whether this record is yours*;
  it now authorizes the object, allowing only the owner or an admin.
- **V5** — `|safe` told Jinja to trust user input; removing it restores
  autoescaping, so the value renders as text.
