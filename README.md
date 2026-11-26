# ModelGuard

ModelGuard is a small, three-tier prototype for securely registering datasets and neural-network models, checking artifact integrity and provenance, collecting independent Security Analyst decisions, and enforcing an approved-only production registry.

## Architecture

- **Client/UI:** React and Vite provide role-aware upload, review, and registry screens.
- **Application logic:** Flask validates sessions and roles, validates uploads, computes SHA-256 digests, runs non-executing static checks, applies review/deployment gates, and records security events.
- **Data layer:** SQLite stores users, sessions, datasets, model provenance, scan reports, approvals, registry records, and audit events. Artifact bytes are stored separately under `backend/uploads`.

Only the server makes authorization and lifecycle decisions. The browser session cookie is HTTP-only, short-lived, and SameSite Strict; mutating API requests also require a CSRF token. Accounts lock after five failed password attempts. Model artifacts are never imported, unpickled, or executed.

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

`DEMO_PASSWORD` is applied when the demo accounts are first created. The local demo accounts are `curator` (Data Curator), `engineer` (ML Engineer), and `analyst` (Security Analyst). They share the configured password. Set it before the first launch; if the database already exists, remove that specific local demo database to reseed it.

In a second terminal:

```powershell
Set-Location .\frontend
npm install
npm run dev
```

Open the local URL printed by Vite (normally `http://localhost:5173`). The Vite development server forwards `/api` requests to Flask on port 5000.

For HTTPS deployments, set `COOKIE_SECURE=1` and configure a strong `DEMO_PASSWORD`; the built-in demo users are for coursework demonstrations, not production identity management.

## Main workflow

1. Sign in as `curator` and upload a CSV or JSON dataset. The service validates its basic schema and label column, stores its SHA-256 digest, and records the upload.
2. Sign in as `engineer` and submit a model supported by the UI, with a registered dataset and training record. The service computes the digest, creates a scan report, and sends passing artifacts to `PendingReview`. A warning or failed check places the model in quarantine.
3. Sign in as `analyst` to inspect the report and approve, quarantine, or reject a pending model. Submitters cannot approve their own artifact.
4. An approved model can be promoted by an analyst. The service rechecks the current artifact digest, the matching passing scan, and the independent approval before adding it to the registry. Registry reads verify the stored bytes again.
5. The analyst-only audit view lists recent events. SQLite triggers reject ordinary update and delete statements against the audit table.
6. For a quarantined model, its submitting engineer can upload a corrected artifact from the model card. The digest must change. The server rescans it and returns passing corrections to `PendingReview`; three failed correction scans make the model terminally `Rejected`. Historical reports and approvals remain attached to their original digests. Corrections always require fresh review.
7. An analyst can record external runtime evidence on a deployed model's card. A confidence strictly above `0.8` removes it from the registry, records revocation, and quarantines it for investigation. This is a demonstration input for external monitoring, not an automatic inference detector.

Approval, deployment, and registry reads verify both the model bytes and the registered training dataset. A registry integrity failure removes the active entry and marks the model `Revoked`. Lifecycle mutations use SQLite write transactions to serialize competing decisions. Scanning is synchronous for these small artifacts; `Submitted`, `Scanning`, and `MitigationInProgress` are processing steps rather than externally persisted states.

The service limits login requests and artifact submissions to 30 requests per minute per source IP, in separate buckets. Limits are shared through SQLite and return HTTP 429 with `Retry-After`. Behind a proxy, configure trusted client addressing at deployment; the app deliberately ignores caller-supplied forwarding headers. Artifact reads are bounded to 20 MiB, dataset rows to 250,000, and scans inspect bytes without invoking model code or an external scanner. There is no separate worker timeout because scanning has no unbounded model execution.

Audit records have SHA-256 hash-chain seals and immutable-table triggers. The analyst audit screen verifies the chain through `/api/audit/integrity`. Existing records receive initial seals during migration; their earlier history cannot be retrospectively authenticated. Copy the reported head hash to an independently protected store if protection against a database administrator rewriting the entire chain is needed. Attempts to modify audit entries through the API are denied and logged.

Existing databases are migrated automatically to add mitigation counters and audit seals. No database reset is needed for these changes.

Uploads are limited to 20 MiB. Dataset formats are CSV/JSON; model formats are ONNX, PyTorch (`.pt`/`.pth`), HDF5/Keras, and SafeTensors. The prototype does not deserialize any of these formats.

## Checks

See [TEST_PLAN.md](TEST_PLAN.md) for misuse-case traceability, AI-assisted unit tests, API regression coverage, explicitly skipped regression stubs, mock designs, and acceptance criteria. Backend tests use temporary databases and uploads, including during application import.

Run the backend tests from `backend`:

```powershell
python -m unittest discover -s tests -v
```

Build the React application from `frontend`:

```powershell
npm run build
```

An optional browser smoke test is in `frontend/tests/browser-smoke.mjs`. It exercises all three roles through dataset registration, model quarantine, correction/rescan, approval, deployment, runtime revocation, and audit verification. Run it only against a disposable demo database with the default demo credentials. Start the backend and Vite as above, then launch a separate Chrome instance with a temporary profile and debugging enabled:

```powershell
$smokeProfile = Join-Path $env:TEMP ("modelguard-browser-" + [guid]::NewGuid())
Start-Process -FilePath "C:\Program Files\Google\Chrome\Application\chrome.exe" -ArgumentList @("--headless=new", "--remote-debugging-port=9227", "--user-data-dir=`"$smokeProfile`"", "about:blank") -WindowStyle Hidden
$env:SMOKE_URL = "http://localhost:5173"
node tests/browser-smoke.mjs
```

Run the Node command from `frontend` using Node 22 or newer. The test closes the separate debugging browser when finished.

## Scope and security limitations

The model scan is deliberately basic: it checks the file digest, supported filename extension and non-empty content, registered training provenance, and a small set of suspicious byte-string indicators. It does not validate a model's internal tensor metadata or establish that a model is safe. A passing result is evidence for human review only. Warning artifacts are retained in quarantine for the mitigation workflow rather than accepted into pending registration. Training records are required identifiers supplied by engineers, not attestations checked against an external training service.

The application is a small coursework prototype; it does not include production user provisioning, MFA, a malware sandbox, external identity management, or an inference service. Deploy behind HTTPS and set `COOKIE_SECURE=1`; local HTTP mode is for demonstrations. SQLite and artifact storage are not encrypted by the application: use OS disk encryption, service-account file permissions, and restricted backups for the PDF's sensitive-storage countermeasure. The audit chain detects changes against retained seals, but an administrator controlling the entire database can rewrite it without an external checkpoint. Approval notifications appear in the authenticated UI; no email or messaging service is configured.
