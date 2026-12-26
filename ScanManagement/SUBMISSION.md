# Submission instructions — Babar Riaz

**Confidential recruitment assessment.** This archive contains the implementation, supplied lab, tests, documentation and four example reports. It excludes virtual environments, caches and secrets. Test only the authorized local lab.

## 1. Fresh installation

Tested platform: Windows, Python 3.12.10. Python 3.10 or newer is required; the reference installation and tests used 3.12.10. An accessible Python package index is required. Exact tested installed package versions are pinned in `requirements.txt`.

Open PowerShell and change to the extracted directory containing `app.py`. Run:

```powershell
python --version
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pip check
```

Expected: `No broken requirements found.` Explicit interpreter paths avoid activation/execution-policy issues.

## 2. Automated testing

```powershell
.\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider
```

Expected: **88 passed, 154 subtests passed**. Disabling the cache provider avoids Windows cache-permission warnings. Alternatively, run `.\.venv\Scripts\python.exe -m unittest discover -q` (88 tests). Integration tests start and stop their own lab processes on disposable loopback ports, including a temporary equivalent lab with changed paths and login fields. No manually started labs are needed for the tests.

## 3. Start the lab and application

Open three PowerShell terminals in the extracted project directory. If ports 8081, 8082 or 5000 are already occupied by your lab/application instances, stop those instances before starting another.

**Terminal 1 — Mixed lab:**

```powershell
.\.venv\Scripts\python.exe lab.py
```

**Terminal 2 — Secure lab:**

```powershell
.\.venv\Scripts\python.exe lab.py --variant secure --port 8082
```

**Terminal 3 — Assessment application:**

```powershell
.\.venv\Scripts\python.exe app.py
```

Open `http://127.0.0.1:5000`. Flask binds to loopback with debug/reload disabled. The lab listens on 8081 and 8082. Stop the processes with Ctrl+C when finished. No public deployment is required or permitted.

## 4. Perform the four acceptance scans

Use the form, leave timeout at five seconds and resource paths at their defaults, confirm the authorized local lab checkbox, then click **Start scan**. Use **New scan** for subsequent scans. Public scans need no credentials; for full scans use the provided synthetic accounts:

| Role | Username | Password |
|---|---|---|
| Analyst | analyst | analyst-lab |
| Administrator | admin | admin-lab |

| Origin | Mode | Passed | Failed checks | Execution status |
|---|---|---:|---:|---|
| http://127.0.0.1:8081 | Public | 3 | 1 | completed |
| http://127.0.0.1:8082 | Public | 4 | 0 | completed |
| http://127.0.0.1:8081 | Full | 4 | 4 | completed |
| http://127.0.0.1:8082 | Full | 8 | 0 | completed |

The expected failed IDs in the full mixed lab are WEB-003, WEB-006, WEB-007 and WEB-008. All remaining IDs pass. Configure custom resource paths and form-login settings in the form; defaults follow `LAB_README.md`. The UI refreshes while running. There is one final result per requested check.

For a negative coverage case, select the mixed public mode and change only the catalog path to `/__missing_catalog__`. Expect WEB-001 and WEB-002 inconclusive, WEB-005 pass, WEB-008 fail and execution status `partial`.

## 5. Retrieve JSON, HTML and CSV

The results page displays the scan ID. Click **View JSON**, **Download HTML**, or **Download CSV**. Download buttons are available for final scans (`completed`, `partial`, `failed`). HTML, CSV and JSON share the same stored snapshot; CSV formula-like cells are prefixed with an apostrophe.

To retrieve outputs using PowerShell, replace the placeholder with the scan ID from the result page:

```powershell
$scanId = 'PASTE-SCAN-ID-HERE'
curl.exe -f -sS "http://127.0.0.1:5000/api/scans/$scanId"
curl.exe -f -sS "http://127.0.0.1:5000/scans/$scanId/report/html" -o downloaded-report.html
curl.exe -f -sS "http://127.0.0.1:5000/scans/$scanId/report/csv" -o downloaded-report.csv
```

Unknown scan IDs return HTTP 404. Requests for reports while scans are active return HTTP 409. The API reports `queued`/`running` during execution and `completed`/`partial`/`failed` when final.

The included `reports/mixed_report.html`, `reports/mixed_report.csv`, `reports/secure_report.html` and `reports/secure_report.csv` are actual full-scan examples. HTML is self-contained for offline viewing. CSV has scan metadata and one row per finding. Reports omit submitted passwords, session-token values and raw protected records.

## 6. Known limitations and scope

- Literal loopback IP origins only; hostname targets, off-origin redirects, query/fragment configuration paths and external origins are rejected. Only the supplied authorized lab is in scope.
- Authentication supports the configured form POST, JSON success field, session cookie and role verification contract; no MFA, SSO or general browser login automation. Protected data detection uses configurable top-level JSON fields.
- Framing, MIME, cookie, caching and diagnostics checks assess scoped evidence, not comprehensive penetration testing. Ambiguous policies or missing prerequisites are inconclusive. Arbitrary unrecognized header values are redacted rather than copied into reports.
- Suggested severity is contextual; generic HTTP errors alone do not establish diagnostic disclosure.
- Two background workers, eight active/queued scans and in-memory results. No persistence, history expiration or cross-process coordination. Restarting loses history; download reports first.
- Per-request timeouts and a redirect limit are enforced; no overall scan deadline or response-body size cap. The local development server is not a production multi-user service.
- The server-rendered results page refreshes every two seconds. Narrow findings tables scroll horizontally. CSV formula neutralization intentionally changes risky leading expressions; do not re-save untrusted spreadsheet data into executable formulas.

## 7. Verification and archive contents

Verified on Python 3.12.10: a clean environment dependency installation, 88 tests and 154 subtests, live mixed/secure scans, report/API row parity, browser configuration and results, CSV download, offline HTML report and fresh-copy test execution. Exact installed versions are pinned to that verified environment. All eight checks and both modes are implemented. No required functional item was intentionally omitted. See `README.md` for the tested decision and extension approach.

Archive contents: `app.py`, `scanner/`, `templates/`, `static/`, `tests/`, `lab.py`, `LAB_README.md`, `requirements.txt`, `README.md`, `SUBMISSION.md`, `.gitignore`, and `reports/`. The supplied recruitment PDF is not needed for execution and is intentionally excluded. Virtual environments, caches, credentials files, logs and recordings are excluded. Keep this ZIP and assessment materials private; submit only through the recruitment channel described in the brief.
