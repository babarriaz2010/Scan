# SecOps Backend Engineering Challenge

**Candidate: Babar Riaz. Confidential recruitment submission.**

A Python/Flask security assessment engine for the supplied synthetic loopback lab. It implements WEB-001 through WEB-008 directly, supports public and full scans, and exposes one shared result contract through a web interface, JSON, HTML and CSV.

## Run and test

Use Python 3.12.10 (tested on Windows). See `SUBMISSION.md` for exact installation, lab startup, scan, API, report and test instructions. `LAB_README.md` preserves the supplied lab instructions; `lab.py` is unchanged. Run `python -m pytest -q -p no:cacheprovider` in the installed environment. Integration tests manage their own loopback lab processes.

| Mode | Mixed lab | Secure lab |
|---|---|---|
| Public (001, 002, 005, 008) | 3 pass, 1 fail | 4 pass |
| Full (all eight) | 4 pass, 4 fail | 8 pass |

Both baselines are `completed` scans. Missing prerequisites or unexpected responses produce `inconclusive`; technical request failures produce `error`. Some assessed checks and incomplete coverage produce `partial`; no assessed checks produce `failed`. Failed security checks are not execution failures.

## Architecture and API

`app.py` validates the form and starts a `ScanManager` job. `scanner/engine.py` coordinates independent checks and preserves results despite failures. `http_client.py` validates the exact origin before every request and redirect; `auth.py` verifies independent analyst and administrator sessions. `checks/` evaluates evidence; `models.py` and `reporting.py` supply the shared result contract.

Start a scan at `http://127.0.0.1:5000`, then copy the scan ID. `GET /api/scans/<scan_id>` returns `scan_id`, `status`, `total_checks` and `results`. Each finding includes check ID, title, resource, authentication context, status, evidence, explanation and remediation; failed checks also include severity and rationale. `GET /scans/<scan_id>/report/html` and `/report/csv` download the final snapshot. Downloads require a final scan status.

## Engineering note: verify authentication before assessing session security

**Expectation:** HTTP 200 alone would be an unreliable login-success signal, because the supplied authentication contract distinguishes success in the JSON response.

**Observation:** The lab returns HTTP 200 with `authenticated=false` for invalid credentials. A live failed-login integration test produces inconclusive authenticated checks and preserves the four public findings.

**Decision:** Require `authenticated=true`, the configured session cookie and the expected role from the verification endpoint. Do not evaluate cookie security or protected resources using an unverified session.

**Reproduce:** `python -m pytest -q -p no:cacheprovider tests/test_auth.py::AuthTests::test_http_200_failed_login_never_verifies_role tests/test_integration.py::LabIntegrationTests::test_single_invalid_login_preserves_public_findings`.

**Limitation and concurrency:** The checks assess the configured HTTP/JSON contract, not overall application security or actual browser framing. Ambiguous evidence is inconclusive. The in-memory manager uses immutable snapshots, a lock, two workers and eight active/queued slots; restarting loses history. In production, use durable job storage, response size and overall execution limits, retention and deployment authentication. Add a check by registering its metadata, writing an independent evaluator, integrating it into the engine and adding regression tests.

**Sources:** Candidate brief and supplied `LAB_README.md`/`lab.py` contract. Suggested reference material from the brief: [OWASP Web Security Testing Guide](https://wstg.owasp.org/) and [OWASP HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html). Findings derive from the supplied lab and tests, not external scanning.

**Scope:** Test only the authorized supplied loopback lab or equivalent local configurations. Do not publish assessment materials, source or reports. Use synthetic accounts only.
