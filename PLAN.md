# Build, Break & Secure — Development Plan

Visio Spark 2026 · 180 min · 100 marks · Python / Flask / SQLite

## 0. Ground rules that shape every decision

| Brief says | So we |
|---|---|
| Python 3 + Flask + sqlite3, "no advanced frontend framework required" | Jinja templates + one hand-written CSS file per app + near-zero JS. No Node, no build step. |
| Target on `127.0.0.1:5000`, tool on `127.0.0.1:5001`, never public | `app.run(host="127.0.0.1")` hard-coded. No Cloudflare, no tunnels, no CDN fonts/scripts (offline-safe; fonts self-hosted in `static/fonts/`). |
| "Never treat timeout, crash or HTTP 200 as a finding" | Every verdict is decided by a **unique text marker** in the response, never by status code. |
| Tie-break: remediation > tool > evidence | Polish order when time is short: fixes first, tool second, evidence third, looks last. |
| Judges ask you to explain your work (2 marks) | `fixed_app` = copy of `vulnerable_app` + minimal diffs. `diff -r vulnerable_app fixed_app` *is* the explanation. |

**Why no Cloudflare / Turnstile:** the brief forbids exposure and external callbacks; Turnstile needs a call to `challenges.cloudflare.com` and would block our own automated tester. The equivalent controls are applied locally in `fixed_app` (headers, CSP, session hardening). Say this in the README's "Known limitations".

## 1. Submission layout (replace `frontend/` + `backend/`)

```
TeamID_WebSecurity/
├── vulnerable_app/
│   ├── app.py            # all routes, ~150 lines
│   ├── seed.py           # drops + recreates users.db (plaintext pw: intentionally weak)
│   ├── templates/        # base, login, quick_login, dashboard, admin, profile, search, error
│   └── static/           # portal.css, fonts/
├── fixed_app/            # cp -r vulnerable_app, then ONLY the fixes below
│   ├── app.py
│   ├── seed.py           # stores werkzeug generate_password_hash()
│   └── ...
├── pentest_tool/
│   ├── app.py            # Flask UI on :5001
│   ├── checks.py         # V1–V5 modules, pure functions -> Result dict
│   ├── runs/             # results JSON per run (gitignored except evidence copies)
│   ├── templates/        # index, report (printable)
│   └── static/           # casefile.css, fonts/
├── evidence/
│   ├── report_before.html / report_after.html (exported from tool)
│   ├── results_before.json / results_after.json
│   └── screenshots/      # V1_before.png ... V5_after.png, devtools_network_V1.png
├── requirements.txt      # flask, requests  (werkzeug comes with flask)
└── README.md
```

## 2. Shared fiction & markers (decide once, used by portal AND tool)

Fictional company: **Kestrel Freight** — internal staff portal.

| id | username | password (lab only) | role | display_name | email | unique profile marker |
|---|---|---|---|---|---|---|
| 1 | `morgan` | `admin-lab-26` | admin | Morgan Vale | morgan@kestrel.test | `KF-STAFF-0001` |
| 2 | `alice` | `alice-lab-26` | staff | Alice Okafor | alice@kestrel.test | `KF-STAFF-0412` |
| 3 | `bob` | `bob-lab-26` | staff | Bob Lindqvist | bob@kestrel.test | `KF-STAFF-0733` |

`.test` TLD is reserved, so emails are provably fictional.

Machine-readable markers in templates (the tool greps these, humans see them):

- Dashboard: `<p data-marker="session">Signed in as <b>alice</b> (staff)</p>` → tool parses identity + role.
- Admin: `<h1 data-marker="admin-panel">Admin panel</h1>` + text `ADMIN-PANEL-GRANTED`.
- Profile: staff code `KF-STAFF-xxxx`.
- Every response header: `X-Portal-Build: vulnerable` or `fixed` → tool auto-labels runs as **before** / **after**, so they can't be mislabeled.

## 3. Task A — vulnerable portal (exact flaws)

| ID | Route | Vulnerable code (the one line that matters) | Demo input |
|---|---|---|---|
| V1 SQLi | `POST /login` | `f"SELECT * FROM users WHERE username='{u}' AND password='{p}'"` | user `' OR '1'='1' -- `, any password → signed in as `morgan` |
| V2 auth bypass | `POST /quick-login` | looks up user by username (parameterized), **never checks password** | `alice`, password empty |
| V3 priv-esc | `GET /admin?role=admin` | `role = request.args.get("role", session["role"])` | log in as alice, add `?role=admin` |
| V4 IDOR | `GET /profile/<int:id>` | checks logged-in, **not ownership** | alice opens `/profile/3` |
| V5 reflected XSS | `GET /search?q=` | `{{ q\|safe }}` in template | `<b id="vs-marker">VS-XSS-7731</b>` (tool); `<img src=x onerror="document.title='XSS-VS-7731'">` (manual browser proof, harmless) |

Other routes: `GET /` → redirect `/login`; `POST /logout` → `session.clear()` → `/login`; search searches display names (parameterized even in the vulnerable app, so V1 stays the only SQLi and they don't overlap).

## 4. Fixes (fixed_app) — keep each one a small, explainable diff

| ID | Fix | Regression check that must still pass |
|---|---|---|
| V1 | `SELECT ... WHERE username = ?` + `check_password_hash()`; seed stores hashes | `alice` / `alice-lab-26` logs in |
| V2 | `/quick-login` calls the **same** `authenticate(u, p)` as `/login` (route kept, so the tool gets a clear NOT VULNERABLE, not a 404) | quick-login with correct password works |
| V3 | role read only from `session` (set from DB at login); ignore `request.args["role"]`; 403 otherwise | `morgan` reaches `/admin` |
| V4 | `if id != session["uid"] and session["role"] != "admin": abort(403)` | alice sees `/profile/2`; morgan sees all |
| V5 | remove `\|safe`; Jinja autoescape does the rest; plus CSP `default-src 'self'` as defense in depth | search for `Alice` still shows results and the query as text |
| Also | `SECRET_KEY` from `os.environ` or `secrets.token_hex()`, `debug=False`, `session.clear()` before login (fixation), cookie `HttpOnly` + `SameSite=Lax`, `X-Content-Type-Options`, `X-Frame-Options: DENY`, generic 404/500 pages | — |

## 5. Task B — testing tool ("Casefile")

### Scope & safety (2 marks — make it visible)
- `TARGET = "http://127.0.0.1:5000"` constant; shown read-only. No URL input anywhere.
- Paths come from a fixed allowlist in code; user inputs are values only.
- `requests.Session()` fresh per module, `timeout=3`, `allow_redirects=False` (we follow redirects manually and only if `Location` stays on `127.0.0.1:5000`).
- At most 5 requests per module; total for Run All ≤ 25. Show the count on screen.
- Every module is wrapped in `try/except requests.RequestException` → `ERROR` with the message, never a crash.
- Input validation server-side: profile id `int 1–999`, role in `{"admin","staff"}`, strings ≤ 200 chars.

### Module logic: control → attack → regression
Each module runs a **control** (what should fail), the **attack**, then a **legit-use check**. This covers "compare" in §7 and the regression marks in §12 with one design.

| Module | Requests | VULNERABLE when | NOT VULNERABLE when |
|---|---|---|---|
| V1 | POST /login bad pw → GET /dashboard (expect no session); POST /login injected → GET /dashboard; POST /login valid → GET /dashboard | injected run's `data-marker="session"` shows an identity | injected run shows no identity **and** valid login works |
| V2 | POST /quick-login user + empty pw → GET /dashboard; same with wrong pw | identity marker = target user | no identity for both |
| V3 | login alice → GET /admin (control) → GET /admin?role=admin | `ADMIN-PANEL-GRANTED` present only with tampered role | marker absent with tampered role |
| V4 | login alice → GET /profile/2 (own marker) → GET /profile/3 | `KF-STAFF-0733` present | 403 or marker absent (and own profile still works) |
| V5 | GET /search?q=&lt;marker&gt; | raw `<b id="vs-marker">` in body | `&lt;b id=&quot;vs-marker&quot;&gt;` present (escaped) |

V5 note on the result: *"Reflection confirmed; execution must be confirmed manually in browser"* (the brief says this explicitly).
Status code non-2xx/3xx with no marker, or a connection error → `INCONCLUSIVE/ERROR`.

### Result record (one schema everywhere: UI, JSON, CSV, report)
```json
{"id":"V4","name":"IDOR","route":"GET /profile/<id>","build":"vulnerable",
 "time":"2026-11-28T11:42:05","expected":"User A gets 403 on User B's profile",
 "observed":"200; body contains KF-STAFF-0733 (Bob)","status":"VULNERABLE",
 "evidence":"<dd>KF-STAFF-0733</dd>","requests":3,"input":{"user":"alice","target_id":3}}
```
Evidence snippet: 120 chars around the marker, HTML-escaped when displayed (the tool must never itself be XSS-able by the target's response). Strip `Set-Cookie` and never store passwords in exports (mask as `•••`).

### Export
- `GET /export.json`, `GET /export.csv` (stdlib `csv`, `json`).
- `GET /report` printable HTML: **before vs after side-by-side**, with `@media print` CSS. Print to PDF → `evidence/`.

## 6. Design direction

Both apps are **Operate**-mode surfaces: precision and restraint, not a marketing page. The design goal is "a real internal tool built with care". The one bold move is spent on the **remediation matrix**.

### Defaults we're rejecting (named so we don't drift into them)
1. Black background + neon green "hacker terminal" → that's the stereotype every pentest-tool demo reaches for. **Instead:** a light forensic lab sheet.
2. A grid of identical rounded cards with soft shadows, one per vulnerability → **Instead:** a dense case **ledger** (table rows that expand), which is how evidence logs actually look.
3. Monospace for every label, ALL-CAPS eyebrows, `→` on buttons, `A · B · C` meta strings → **Instead:** sentence case everywhere; mono only for real HTTP/payload text.

### Casefile (pentest tool) — forensic evidence lab
Domain: case file, exhibit, chain of custody, evidence tape, specimen tag, ledger, seal.

| Token | Hex | Role |
|---|---|---|
| `--bench` | `#EEF1F3` | page (cool lab-bench gray) |
| `--sheet` | `#FBFCFD` | ledger surface |
| `--graphite` | `#1D2329` | primary text |
| `--pencil` | `#5B6670` | secondary text |
| `--ink` | `#1F4E8C` | actions, focus ring |
| `--tape` | `#C2281D` | VULNERABLE (evidence tape) |
| `--seal` | `#1F6B4A` | NOT VULNERABLE (sealed) |
| `--hold` | `#9A6A00` | INCONCLUSIVE / ERROR |

All verdict colors are ≥ 4.5:1 on `--sheet`. A verdict is always **color + word + shape** (filled tag / outline tag / dashed tag), never color alone.

Type: **Atkinson Hyperlegible Next** (UI; designed for legibility, which suits a tool whose job is reading evidence) + **JetBrains Mono** only inside request/response transcripts. Scale 1.2 from a 15px base: 12.5 / 15 / 18 / 21.6 / 26. Tabular numbers for times and counts.

Signature: **the remediation matrix**, a 5 × 2 grid (V1–V5 × before/after) at the top. Each cell is a tag stamped with its verdict and time. When every row reads *tape → seal*, that's the whole story of the competition on one screen and in one screenshot.

```
┌───────────────────────────────────────────────────────────────────────┐
│ Casefile        Target  http://127.0.0.1:5000  (locked)  ● reachable  │
│                 Detected build: vulnerable          [Run all 5]       │
├───────────────────────────────────────────────────────────────────────┤
│ Remediation matrix          Before (vulnerable)    After (fixed)      │
│ V1 SQL injection            [VULNERABLE 11:42]     [NOT VULN 14:10]   │
│ V2 Auth bypass              [VULNERABLE 11:42]     [—  not run ]      │
│ ...                                                                   │
├───────────────────────────────────────────────────────────────────────┤
│ Ledger                                                                │
│ ▸ V1  SQL injection   POST /login     user [________] pw [____] [Run] │
│ ▾ V4  IDOR            GET /profile/   as [alice▾] id [3]        [Run] │
│     Expected  User A receives 403 for User B's profile                │
│     Observed  200, body contains KF-STAFF-0733            VULNERABLE  │
│     ┌ transcript (mono) ─────────────────────────────────────────┐    │
│     │ GET /profile/3  → 200  · …<dd>KF-STAFF-0733</dd>…          │    │
│     └────────────────────────────────────────────────────────────┘    │
│ ...                                                                   │
├───────────────────────────────────────────────────────────────────────┤
│ Export  [JSON] [CSV] [Printable report]           3 requests · 0.2 s  │
└───────────────────────────────────────────────────────────────────────┘
```
Left-aligned, max content width ~1100px. Ledger rows use `<details>` (native expand, keyboard-accessible, no JS). Mobile: inputs stack under each row; the matrix stays as a 3-column table.

### Kestrel Freight (portal): sober and institutional
| Token | Hex | Role |
|---|---|---|
| `--harbor` | `#12324A` | top bar, primary buttons |
| `--hull` | `#F4F6F7` | page |
| `--manifest` | `#FFFFFF` | panels |
| `--slate` | `#4A5A66` | secondary text |
| `--signal` | `#F2B705` | admin band + focus outline fill only (never text on white) |

Type: **Public Sans** (an institutional government typeface, which fits an internal staff portal). One family, weights 400/600.

Signature: the **build stripe**, a 6px band under the top bar on every page. Vulnerable build: a diagonal hazard stripe with the text "Vulnerable build. Local lab use only." Fixed build: a solid `--seal` green band reading "Fixed build". Every screenshot labels itself, so judges never wonder which version they're looking at. The admin page gets a full-width `--signal` band so the admin marker is unmistakable in screenshots.

Login is a centered single column (the one place centering is right). Dashboard, profile, admin and search are left-aligned in a 720px column.

### Shared quality floor
Semantic HTML, `<label for>` on every input, visible `:focus-visible` rings (2px `--ink` / `--harbor`), 44px hit targets, `prefers-reduced-motion` respected, contrast AA. Motion: only `<details>` open and a 150ms tag fade when a result lands. Errors say what happened and what to do: "Target not reachable at 127.0.0.1:5000. Start the portal with `python app.py`, then run again."

## 7. Skill pipeline for the build (in this order)
1. `interface-design` for both apps (Operate mode); the tokens above are the system.md.
2. `frontend-design` checks against the 5 slop traits while writing CSS.
3. After first render: screenshots at 1440 and 390 via **Claude in Chrome** (the Playwright MCP failed to connect this session), then `impeccable polish` + `accessibility`.
4. `break-ui` on the ledger: long evidence snippets, ERROR rows, 0 runs, 50-char usernames.
5. `security-review` + `semgrep` on `fixed_app/` and `pentest_tool/` before zipping. The vulnerable app will fail them on purpose; note that in the README.

## 8. 180-minute schedule (mapped to the brief's own plan)

| Time | Do | Done when |
|---|---|---|
| 0–10 | venv, `pip install flask requests`, skeleton folders, fonts copied, `seed.py` | `python seed.py && python app.py` serves /login |
| 10–55 | vulnerable_app routes + templates + portal.css | V1–V5 reproduce manually in browser |
| 55–100 | pentest_tool: `checks.py` first (logic), then UI, then export | Run All gives 5 × VULNERABLE with evidence |
| 100–120 | Before-fix evidence: export JSON + report, 5 screenshots, 1 DevTools Network screenshot (V1 login POST) | `evidence/` has before set |
| 120–150 | `cp -r vulnerable_app fixed_app`, apply §4 fixes | Run All gives 5 × NOT VULNERABLE + regression checks pass |
| 150–170 | After evidence, README, `diff -r` sanity read | report shows tape → seal on all 5 |
| 170–180 | Zip `TeamID_WebSecurity.zip`, test unzip + run on a clean venv | judges can run it in 3 commands |

Optional extension (only if ahead): verbose-error check. The vulnerable build leaks a traceback (`debug=True` on a malformed `/profile/abc` handled via `<id>` string + `int()`), and the fixed build returns a generic page. It's cheap because our `debug=False` fix already covers it.

## 9. README must contain
Setup (3 commands), seed/reset (`python seed.py`), run order (vulnerable on 5000 → tool on 5001 → stop → fixed on 5000), dummy accounts table, exact test inputs per V, how verdicts are decided (markers, not status codes), evidence index, known limitations ("five tests passing ≠ production-secure"; no CSRF protection on login in scope; XSS execution is confirmed manually, the tool only checks reflection).

## 10. Explaining it (2 marks), one sentence per finding
- V1: user input became SQL syntax; parameters keep it as data.
- V2: the route trusted that a username existed; now it uses the same password check as /login.
- V3: the role came from the URL, which the user controls; now it comes from the server-side session.
- V4: the app checked *who you are* but not *whether this record is yours*.
- V5: `|safe` told Jinja to trust user input; removing it restores autoescaping.
