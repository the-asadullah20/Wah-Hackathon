# Screenshots to capture

The automated results and the printable report are already in `evidence/`.
These screenshots add the manual-confirmation evidence the brief asks for.
Capture them at the browser (the Chrome extension / Playwright weren't available
in the build session, so these are a quick manual step).

With the **vulnerable** portal on :5000 and the tool on :5001:

1. `tool_matrix.png` — tool dashboard at `http://127.0.0.1:5001/`, showing the
   remediation matrix with before→after (run the full after-cycle first so both
   columns are filled).
2. `V1_before.png` — portal dashboard after logging in with `' OR '1'='1' -- ` (signed in as morgan).
3. `V3_before.png` — `/admin?role=admin` as alice, admin band visible.
4. `V4_before.png` — `/profile/3` as alice, showing bob@kestrel.test.
5. `V5_before.png` — `/search?q=<img src=x onerror="document.title='XSS-VS'">`, tab title changed.
6. `devtools_network_V1.png` — DevTools → Network, the `POST /login` request/response for V1.

With the **fixed** portal on :5000:

7. `V1_after.png` — same injection rejected (login error).
8. `V4_after.png` — `/profile/3` as alice returns 403.
9. `V5_after.png` — same search input shown as text, tab title unchanged.
10. `report.png` — the tool's printable report (`/report`) showing all five tape→seal.

Keep images free of real credentials or cookies (the dummy lab passwords are fine).
