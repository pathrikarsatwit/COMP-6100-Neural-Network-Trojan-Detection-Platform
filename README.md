# Neural Network Trojan Detection Platform

The Neural Network Trojan Detection Platform is a three-tier coursework prototype for registering datasets and neural-network model artifacts, verifying provenance and file integrity, and controlling independent security review before deployment.

The platform demonstrates a security workflow rather than performing real Trojan or malware detection. Its static scanner checks artifact hashes, file extensions, file size, training-dataset provenance, and a limited set of suspicious byte indicators. It never deserializes or executes uploaded model files. Security Analysts make the final review and deployment decisions.

## Architecture

- **Client/UI:** React and Vite provide role-aware upload, review, and registry screens.
- **Application logic:** Flask validates sessions and roles, validates uploads, computes SHA-256 digests, runs non-executing static checks, applies review/deployment gates, and records security events.
- **Data layer:** SQLite stores users, sessions, datasets, model provenance, scan reports, approvals, registry records, and audit events. Artifact bytes are stored separately under `backend/uploads`.

Only the server makes authorization and lifecycle decisions. The browser session cookie is HTTP-only, short-lived, and SameSite Strict; mutating API requests also require a CSRF token. Accounts lock after five failed password attempts. Model artifacts are never imported, deserialized, unpickled, or executed.

## Run locally on Windows

Use two PowerShell terminals. In the first:

```powershell
Set-Location .\backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
$env:DEMO_PASSWORD = "Choose-A-Long-Unique-Password"
python app.py
```

`DEMO_PASSWORD` is applied when the demo accounts are first created. The local demo accounts are `curator` (Data Curator), `engineer` (ML Engineer), and `analyst` (Security Analyst). Set it before the first launch; if the database already exists, remove that specific local demo database to reseed it.

In a second terminal:

```powershell
Set-Location .\frontend
npm install
npm run dev
```

Open the local URL printed by Vite (normally `http://localhost:5173`). The Vite development server forwards `/api` requests to Flask on port 5000.

For HTTPS deployments, set `COOKIE_SECURE=1` and configure a strong `DEMO_PASSWORD`; the built-in demo users are for coursework demonstrations, not production identity management.

## Main workflow

1. Sign in as `curator` and register a CSV or JSON dataset. The service validates the basic schema and label column, stores a SHA-256 digest, and records the upload.
2. Sign in as `engineer` and submit a model with a registered dataset and training record. The service computes the artifact digest, creates a static scan report, and sends passing artifacts to `PendingReview`. Warning artifacts are placed in quarantine.
3. Sign in as `analyst` to inspect the report and approve, quarantine, or reject a pending model. Submitters cannot approve their own artifact.
4. An approved model can be promoted by an analyst. Promotion rechecks the artifact digest, matching passing scan, independent approval, and registered dataset before it creates a production-registry entry. Registry reads verify the stored bytes again.
5. The analyst-only audit view lists recent events. SQLite triggers reject ordinary update and delete statements against the audit table.
6. For a quarantined model, its submitting engineer can upload a corrected artifact from the model card. The digest must change. The server rescans it and returns passing corrections to `PendingReview`; three failed correction scans make the model terminally `Rejected`. Historical reports and approvals remain attached to their original digests. Corrections always require fresh review.
7. An analyst can record external runtime evidence on a deployed model's card. A confidence strictly above `0.8` removes it from the registry, records revocation, and quarantines it for investigation. This is a demonstration input for external monitoring, not an automatic inference detector.

Approval, deployment, and registry reads verify both the model bytes and the registered training dataset. A registry integrity failure removes the active entry and marks the model `Revoked`. Lifecycle mutations use SQLite write transactions to serialize competing decisions.

The service limits login requests and artifact submissions to 30 requests per minute per source IP, in separate buckets. Limits are shared through SQLite and return HTTP 429 with `Retry-After`. Behind a proxy, configure trusted client addressing at deployment; the app deliberately ignores caller-supplied forwarding headers. Artifact reads are bounded to 20 MiB, dataset rows to 250,000, and scans inspect bytes without invoking model code or an external scanner. There is no separate worker timeout because scanning has no unbounded model execution.

Audit records have SHA-256 hash-chain seals and immutable-table triggers. The analyst audit screen verifies the chain through `/api/audit/integrity`. Existing records receive initial seals during migration; their earlier history cannot be retrospectively authenticated. Copy the reported head hash to an independently protected store if protection against a database administrator rewriting the entire chain is needed. Attempts to modify audit entries through the API are denied and logged.

Existing databases are migrated automatically to add mitigation counters and audit seals. No database reset is needed for these changes.

Uploads are limited to 20 MiB. Dataset formats are CSV/JSON; model formats are ONNX, PyTorch (`.pt`/`.pth`), HDF5/Keras, and SafeTensors. The prototype does not deserialize any of these formats.

## Checks

Backend tests use temporary databases and upload directories. They cover upload validation, role authorization, CSRF protection, artifact and dataset tamper detection, quarantine and correction behavior, deployment gates, account locking, append-only audit records, and audit-chain verification.

Run the backend tests from `backend`:

```powershell
python -m unittest discover -s tests -v
```

Build the React application from `frontend`:

```powershell
npm run build
```

An optional browser smoke test is in `frontend/tests/browser-smoke.mjs`. It exercises all three roles through dataset registration, model quarantine, correction/rescan, approval, deployment, runtime revocation, and audit verification. Run it only against a disposable demo database. Start the backend and Vite as above, then launch a separate Chrome instance with a temporary profile and debugging enabled:

```powershell
$smokeProfile = Join-Path $env:TEMP ("neural-network-trojan-platform-browser-" + [guid]::NewGuid())
Start-Process -FilePath "C:\Program Files\Google\Chrome\Application\chrome.exe" -ArgumentList @("--headless=new", "--remote-debugging-port=9227", "--user-data-dir=`"$smokeProfile`"", "about:blank") -WindowStyle Hidden
$env:SMOKE_URL = "http://localhost:5173"
node tests/browser-smoke.mjs
```

Run the Node command from `frontend` using Node 22 or newer. The test closes the separate debugging browser when finished.

## Scope and security limitations

The static scan is deliberately basic: it checks the file digest, supported filename extension, non-empty content, registered training provenance, and a small set of suspicious byte-string indicators. It does not validate a model's internal tensor metadata, execute model code, or establish that a model is free of Trojans. A passing result is evidence for human review only. Warning artifacts are retained in quarantine rather than accepted into pending registration. Training records are engineer-provided identifiers, not attestations checked against an external training service.

This is a coursework prototype. It does not provide production user provisioning, MFA, a malware sandbox, external identity management, or an inference service. Deploy behind HTTPS and set `COOKIE_SECURE=1`; local HTTP mode is for demonstrations. SQLite and artifact storage are not encrypted by the application, so use OS disk encryption, restricted service-account permissions, and protected backups in any non-demo environment. The audit chain detects changes against retained seals, but an administrator controlling the entire database can rewrite it without an external checkpoint. Approval notifications appear in the authenticated UI; no email or messaging service is configured.
