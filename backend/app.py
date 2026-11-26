import csv
import hashlib
import hmac
import io
import json
import os
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path
from uuid import uuid4

from flask import Flask, current_app, g, jsonify, request
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.utils import secure_filename


ROLES = {"Data Curator", "ML Engineer", "Security Analyst"}
MODEL_EXTENSIONS = {".onnx", ".pt", ".pth", ".h5", ".keras", ".safetensors"}
DATASET_EXTENSIONS = {".csv", ".json"}
MAX_UPLOAD_BYTES = 20 * 1024 * 1024
SESSION_HOURS = 8


SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('Data Curator', 'ML Engineer', 'Security Analyst')),
    password_hash TEXT NOT NULL,
    failed_login_attempts INTEGER NOT NULL DEFAULT 0,
    account_status TEXT NOT NULL DEFAULT 'Active' CHECK (account_status IN ('Active', 'Locked'))
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    csrf_hash TEXT NOT NULL,
    user_id TEXT NOT NULL REFERENCES users(id),
    expires_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS request_limits (
    bucket TEXT PRIMARY KEY,
    window_start TEXT NOT NULL,
    attempts INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS datasets (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    original_filename TEXT NOT NULL,
    storage_name TEXT NOT NULL UNIQUE,
    sha256 TEXT NOT NULL,
    schema_json TEXT NOT NULL,
    label_column TEXT,
    uploaded_by TEXT NOT NULL REFERENCES users(id),
    status TEXT NOT NULL DEFAULT 'Registered',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS models (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    original_filename TEXT NOT NULL,
    storage_name TEXT NOT NULL UNIQUE,
    sha256 TEXT NOT NULL,
    dataset_id TEXT NOT NULL REFERENCES datasets(id),
    training_record TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    uploaded_by TEXT NOT NULL REFERENCES users(id),
    status TEXT NOT NULL CHECK (status IN ('PendingReview', 'Approved', 'Quarantined', 'Rejected', 'Deployed', 'Revoked')),
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS scan_reports (
    id TEXT PRIMARY KEY,
    model_id TEXT NOT NULL REFERENCES models(id),
    artifact_sha256 TEXT NOT NULL,
    scan_status TEXT NOT NULL CHECK (scan_status IN ('Passed', 'Warning', 'Failed')),
    checks_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY,
    model_id TEXT NOT NULL REFERENCES models(id),
    analyst_id TEXT NOT NULL REFERENCES users(id),
    decision TEXT NOT NULL CHECK (decision IN ('Approved', 'Quarantined', 'Rejected')),
    notes TEXT NOT NULL DEFAULT '',
    artifact_sha256 TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS registry_entries (
    model_id TEXT PRIMARY KEY REFERENCES models(id),
    artifact_sha256 TEXT NOT NULL,
    deployed_by TEXT NOT NULL REFERENCES users(id),
    deployed_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id TEXT REFERENCES users(id),
    event_type TEXT NOT NULL,
    resource_type TEXT,
    resource_id TEXT,
    details TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_seals (
    audit_id INTEGER PRIMARY KEY REFERENCES audit_log(id),
    previous_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS audit_seals_no_update
BEFORE UPDATE ON audit_seals BEGIN
    SELECT RAISE(ABORT, 'audit seals are append-only');
END;
CREATE TRIGGER IF NOT EXISTS audit_seals_no_delete
BEFORE DELETE ON audit_seals BEGIN
    SELECT RAISE(ABORT, 'audit seals are append-only');
END;
CREATE TRIGGER IF NOT EXISTS audit_log_no_update
BEFORE UPDATE ON audit_log BEGIN
    SELECT RAISE(ABORT, 'audit log is append-only');
END;
CREATE TRIGGER IF NOT EXISTS audit_log_no_delete
BEFORE DELETE ON audit_log BEGIN
    SELECT RAISE(ABORT, 'audit log is append-only');
END;
"""


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def hash_bytes(value):
    return hashlib.sha256(value).hexdigest()


def hash_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as artifact:
        for chunk in iter(lambda: artifact.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def hash_password(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1)
    return f"scrypt${salt.hex()}${digest.hex()}"


def verify_password(password, encoded):
    try:
        algorithm, salt_hex, expected = encoded.split("$", 2)
        if algorithm != "scrypt":
            return False
        actual = hashlib.scrypt(
            password.encode("utf-8"), salt=bytes.fromhex(salt_hex), n=2**14, r=8, p=1
        ).hex()
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def json_error(message, status):
    return jsonify({"error": message}), status


def record_event(event_type, actor_id=None, resource_type=None, resource_id=None, details=None):
    connection = get_db()
    cursor = connection.execute(
        """
        INSERT INTO audit_log (actor_id, event_type, resource_type, resource_id, details, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            actor_id,
            event_type,
            resource_type,
            resource_id,
            json.dumps(details or {}, separators=(",", ":"), sort_keys=True),
            utc_now(),
        ),
    )
    seal_audit_entry(connection, cursor.lastrowid)


def seal_audit_entry(connection, entry_id):
    row = connection.execute("SELECT * FROM audit_log WHERE id = ?", (entry_id,)).fetchone()
    previous = connection.execute("SELECT entry_hash FROM audit_seals ORDER BY audit_id DESC LIMIT 1").fetchone()
    previous_hash = previous[0] if previous else "0" * 64
    # Positional values use the fixed audit_log schema, independent of row factory.
    digest = hash_bytes((previous_hash + json.dumps(list(row), separators=(",", ":"), ensure_ascii=True)).encode())
    connection.execute("INSERT INTO audit_seals (audit_id, previous_hash, entry_hash) VALUES (?, ?, ?)",
                       (entry_id, previous_hash, digest))


def verify_audit_chain(connection):
    previous = "0" * 64
    count = 0
    for row in connection.execute("SELECT * FROM audit_log ORDER BY id"):
        seal = connection.execute("SELECT previous_hash, entry_hash FROM audit_seals WHERE audit_id = ?", (row[0],)).fetchone()
        expected = hash_bytes((previous + json.dumps(list(row), separators=(",", ":"), ensure_ascii=True)).encode())
        if not seal or seal[0] != previous or not hmac.compare_digest(seal[1], expected):
            return {"valid": False, "checkedEntries": count, "firstInvalidId": row[0]}
        previous = seal[1]
        count += 1
    seals = connection.execute("SELECT COUNT(*) FROM audit_seals").fetchone()[0]
    return {"valid": seals == count, "checkedEntries": count, "headHash": previous}


def get_db():
    if "db" not in g:
        connection = sqlite3.connect(current_app.config["DATABASE"])
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        g.db = connection
    return g.db


def user_json(row):
    return {
        "id": row["id"],
        "username": row["username"],
        "displayName": row["display_name"],
        "role": row["role"],
    }


def audit_response(row):
    return {
        "id": row["id"],
        "actor": row["display_name"] or "Unauthenticated",
        "role": row["role"],
        "eventType": row["event_type"],
        "resourceType": row["resource_type"],
        "resourceId": row["resource_id"],
        "details": json.loads(row["details"]),
        "createdAt": row["created_at"],
    }


def require_auth(handler):
    @wraps(handler)
    def wrapped(*args, **kwargs):
        # Serialize lifecycle decisions so concurrent reviews cannot overwrite each other.
        if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            get_db().execute("BEGIN IMMEDIATE")
        token = request.cookies.get("session_token", "")
        session_row = None
        if token:
            session_row = get_db().execute(
                """
                SELECT s.csrf_hash, s.expires_at, u.*
                FROM sessions s JOIN users u ON u.id = s.user_id
                WHERE s.token_hash = ?
                """,
                (hash_bytes(token.encode("utf-8")),),
            ).fetchone()
        if not session_row or session_row["account_status"] != "Active":
            record_event("AUTHENTICATION_DENIED", details={"path": request.path})
            get_db().commit()
            return json_error("Authentication required.", 401)
        try:
            expired = datetime.fromisoformat(session_row["expires_at"]) <= datetime.now(timezone.utc)
        except ValueError:
            expired = True
        if expired:
            get_db().execute("DELETE FROM sessions WHERE token_hash = ?", (hash_bytes(token.encode("utf-8")),))
            record_event("SESSION_EXPIRED", session_row["id"], details={"path": request.path})
            get_db().commit()
            return json_error("Session expired. Please sign in again.", 401)
        g.user = session_row
        g.session_token_hash = hash_bytes(token.encode("utf-8"))
        if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            csrf_token = request.headers.get("X-CSRF-Token", "")
            csrf_cookie = request.cookies.get("csrf_token", "")
            if not csrf_token or not hmac.compare_digest(
                hash_bytes(csrf_token.encode("utf-8")), session_row["csrf_hash"]
            ) or not hmac.compare_digest(
                csrf_token.encode("utf-8"), csrf_cookie.encode("utf-8")
            ):
                record_event("CSRF_VALIDATION_DENIED", session_row["id"], details={"path": request.path})
                get_db().commit()
                return json_error("CSRF validation failed.", 403)
        return handler(*args, **kwargs)

    return wrapped


def require_role(*roles):
    def decorator(handler):
        @wraps(handler)
        @require_auth
        def wrapped(*args, **kwargs):
            if g.user["role"] not in roles:
                record_event(
                    "AUTHORIZATION_DENIED",
                    g.user["id"],
                    details={"path": request.path, "requiredRole": list(roles)},
                )
                get_db().commit()
                return json_error("Your role is not authorized to perform this action.", 403)
            return handler(*args, **kwargs)

        return wrapped

    return decorator


def parse_json_body():
    value = request.get_json(silent=True)
    if not isinstance(value, dict):
        return None
    return value


def save_upload(file_storage, allowed_extensions):
    original_name = secure_filename(file_storage.filename or "")
    suffix = Path(original_name).suffix.lower()
    if not original_name or suffix not in allowed_extensions:
        raise ValueError("Unsupported or missing file extension.")
    data = file_storage.stream.read(MAX_UPLOAD_BYTES + 1)
    if not data:
        raise ValueError("The uploaded file is empty.")
    if len(data) > MAX_UPLOAD_BYTES:
        raise RequestEntityTooLarge()
    return original_name, suffix, data


def validate_dataset(data, extension, label_column):
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as error:
        raise ValueError("Dataset must be valid UTF-8.") from error
    if extension == ".csv":
        try:
            reader = csv.reader(io.StringIO(text, newline=""), strict=True)
            header = next(reader, None)
        except csv.Error as error:
            raise ValueError("Invalid CSV dataset.") from error
        if not header or len(header) < 2 or any(not column.strip() for column in header):
            raise ValueError("CSV datasets need at least two non-empty column names.")
        if len(set(header)) != len(header):
            raise ValueError("CSV column names must be unique.")
        row_count = 0
        try:
            for row in reader:
                row_count += 1
                if len(row) != len(header):
                    raise ValueError("Every CSV row must match the header column count.")
                if row_count > 250_000:
                    raise ValueError("Dataset exceeds the 250,000 row limit.")
        except csv.Error as error:
            raise ValueError("Invalid CSV dataset.") from error
        if row_count == 0:
            raise ValueError("CSV datasets must include at least one data row.")
        if label_column and label_column not in header:
            raise ValueError("The selected label column is not present in the dataset.")
        return {"columns": header, "rowCount": row_count}
    try:
        document = json.loads(text)
    except json.JSONDecodeError as error:
        raise ValueError("Dataset must contain valid JSON.") from error
    if isinstance(document, list) and document:
        if len(document) > 250_000:
            raise ValueError("Dataset exceeds the 250,000 row limit.")
        if not all(isinstance(row, dict) for row in document):
            raise ValueError("JSON datasets must be a non-empty list of objects.")
        columns = list(document[0].keys())
        if not columns or any(not column.strip() for column in columns) or any(set(row.keys()) != set(columns) for row in document):
            raise ValueError("JSON dataset objects must share the same non-empty fields.")
        if label_column and label_column not in columns:
            raise ValueError("The selected label column is not present in the dataset.")
        return {"columns": columns, "rowCount": len(document)}
    raise ValueError("JSON datasets must be a non-empty list of objects.")


def scan_model(model_path, expected_hash, training_record, dataset):
    actual_hash = hash_file(model_path)
    checks = [
        {
            "name": "File integrity",
            "passed": hmac.compare_digest(actual_hash, expected_hash),
            "detail": "Current artifact digest matches the registered SHA-256."
            if actual_hash == expected_hash
            else "Artifact digest differs from the registered SHA-256.",
        },
        {
            "name": "Model metadata",
            "passed": model_path.stat().st_size > 0 and model_path.suffix.lower() in MODEL_EXTENSIONS,
            "detail": "Non-empty supported model artifact."
            if model_path.stat().st_size > 0 and model_path.suffix.lower() in MODEL_EXTENSIONS
            else "Model artifact is empty or has an unsupported format.",
        },
        {
            "name": "Training provenance",
            "passed": bool(training_record.strip()) and dataset is not None and dataset["status"] == "Registered",
            "detail": "Training record references a registered dataset."
            if training_record.strip() and dataset is not None and dataset["status"] == "Registered"
            else "Training record or registered dataset is missing.",
        },
    ]
    raw = model_path.read_bytes()
    suspicious_patterns = (b"os.system(", b"subprocess.", b"eval(", b"exec(")
    suspicious = [pattern.decode("ascii") for pattern in suspicious_patterns if pattern in raw.lower()]
    checks.append(
        {
            "name": "Static suspicious-content indicators",
            "passed": not suspicious,
            "detail": "No configured suspicious code indicators found."
            if not suspicious
            else "Potential code indicators found: " + ", ".join(suspicious),
        }
    )
    status = "Passed" if all(check["passed"] for check in checks) else "Warning"
    return actual_hash, status, checks


def dataset_integrity_ok(dataset, upload_folder):
    artifact_path = Path(upload_folder) / dataset["storage_name"]
    return artifact_path.is_file() and hmac.compare_digest(
        hash_file(artifact_path), dataset["sha256"]
    )


def provenance_ok(connection, model):
    dataset = connection.execute("SELECT * FROM datasets WHERE id = ?", (model["dataset_id"],)).fetchone()
    return bool(dataset and dataset["status"] == "Registered" and dataset_integrity_ok(
        dataset, current_app.config["UPLOAD_FOLDER"]
    ))


def model_response(connection, row):
    scan = connection.execute(
        """
        SELECT scan_status, artifact_sha256, checks_json, created_at
        FROM scan_reports WHERE model_id = ?
        ORDER BY created_at DESC, id DESC LIMIT 1
        """,
        (row["id"],),
    ).fetchone()
    dataset = connection.execute(
        "SELECT name FROM datasets WHERE id = ?", (row["dataset_id"],)
    ).fetchone()
    return {
        "id": row["id"],
        "name": row["name"],
        "filename": row["original_filename"],
        "sha256": row["sha256"],
        "datasetId": row["dataset_id"],
        "datasetName": dataset["name"] if dataset else "Unknown",
        "trainingRecord": row["training_record"],
        "description": row["description"],
        "status": row["status"],
        "mitigationAttempts": row["mitigation_attempts"],
        "uploadedBy": row["uploader_name"],
        "uploadedById": row["uploaded_by"],
        "createdAt": row["created_at"],
        "scan": (
            {
                "status": scan["scan_status"],
                "artifactSha256": scan["artifact_sha256"],
                "checks": json.loads(scan["checks_json"]),
                "createdAt": scan["created_at"],
            }
            if scan
            else None
        ),
    }


def get_model(connection, model_id):
    return connection.execute(
        """
        SELECT m.*, u.display_name AS uploader_name
        FROM models m JOIN users u ON u.id = m.uploaded_by
        WHERE m.id = ?
        """,
        (model_id,),
    ).fetchone()


def create_app(test_config=None):
    app = Flask(__name__)
    app.config.update(
        DATABASE=os.environ.get("APP_DATABASE", str(Path(__file__).parent / "app.sqlite3")),
        UPLOAD_FOLDER=os.environ.get("APP_UPLOAD_FOLDER", str(Path(__file__).parent / "uploads")),
        MAX_CONTENT_LENGTH=MAX_UPLOAD_BYTES + 1024 * 1024,
        COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
        RATE_LIMIT_REQUESTS=30,
    )
    if test_config:
        app.config.update(test_config)
    app.config["UPLOAD_FOLDER"] = str(Path(app.config["UPLOAD_FOLDER"]).resolve())
    Path(app.config["UPLOAD_FOLDER"]).mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(app.config["DATABASE"]) as connection:
        connection.execute("PRAGMA foreign_keys = ON")
        connection.executescript(SCHEMA)
        # Seal pre-existing coursework audit records once, on migration.
        if connection.execute("SELECT COUNT(*) FROM audit_seals").fetchone()[0] == 0:
            for entry in connection.execute("SELECT id FROM audit_log ORDER BY id").fetchall():
                seal_audit_entry(connection, entry[0])
        columns = {row[1] for row in connection.execute("PRAGMA table_info(models)")}
        if "mitigation_attempts" not in columns:
            connection.execute("ALTER TABLE models ADD COLUMN mitigation_attempts INTEGER NOT NULL DEFAULT 0")
        demo_users = (
            ("curator", "Maria Curator", "Data Curator"),
            ("engineer", "Devon Engineer", "ML Engineer"),
            ("analyst", "Kevin Analyst", "Security Analyst"),
        )
        for username, display_name, role in demo_users:
            connection.execute(
                """
                INSERT OR IGNORE INTO users (id, username, display_name, role, password_hash)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    username,
                    username,
                    display_name,
                    role,
                    hash_password(os.environ.get("DEMO_PASSWORD", "ChangeMe123!")),
                ),
            )
        connection.commit()

    @app.teardown_appcontext
    def close_db(_error):
        connection = g.pop("db", None)
        if connection is not None:
            if _error:
                connection.rollback()
            connection.close()

    @app.before_request
    def limit_expensive_requests():
        if request.method != "POST" or not (
            request.path in {"/api/auth/login", "/api/models", "/api/datasets"}
            or request.path.endswith("/mitigate")
        ):
            return None
        connection = get_db()
        connection.execute("BEGIN IMMEDIATE")
        now = datetime.now(timezone.utc)
        connection.execute("DELETE FROM request_limits WHERE window_start < ?", ((now - timedelta(minutes=1)).isoformat(),))
        # Do not trust forwarded IP headers supplied by callers.
        bucket = f"{request.remote_addr}:{'login' if request.path == '/api/auth/login' else 'upload'}"
        connection.execute(
            "INSERT INTO request_limits (bucket, window_start, attempts) VALUES (?, ?, 1) "
            "ON CONFLICT(bucket) DO UPDATE SET attempts = attempts + 1",
            (bucket, now.isoformat()),
        )
        count = connection.execute("SELECT attempts FROM request_limits WHERE bucket = ?", (bucket,)).fetchone()[0]
        if count > app.config["RATE_LIMIT_REQUESTS"]:
            # Log once per window so abusive traffic cannot amplify audit storage.
            if count == app.config["RATE_LIMIT_REQUESTS"] + 1:
                record_event("RATE_LIMIT_EXCEEDED", details={"path": request.path})
            connection.commit()
            response = jsonify({"error": "Too many requests. Try again in one minute."})
            response.status_code = 429
            response.headers["Retry-After"] = "60"
            return response
        connection.commit()
        return None

    @app.after_request
    def security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Referrer-Policy"] = "same-origin"
        if app.config["COOKIE_SECURE"]:
            response.headers["Strict-Transport-Security"] = "max-age=31536000"
        return response

    @app.errorhandler(RequestEntityTooLarge)
    def upload_too_large(_error):
        actor_id = g.user["id"] if hasattr(g, "user") else None
        record_event(
            "UPLOAD_REJECTED_TOO_LARGE",
            actor_id,
            details={"maximumBytes": MAX_UPLOAD_BYTES},
        )
        get_db().commit()
        return json_error("Uploads are limited to 20 MiB.", 413)

    @app.get("/api/health")
    def health():
        return jsonify({"status": "ok"})

    @app.post("/api/auth/login")
    def login():
        body = parse_json_body()
        username = str(body.get("username", "")).strip().lower() if body else ""
        password = body.get("password", "") if body else ""
        connection = get_db()
        connection.execute("BEGIN IMMEDIATE")
        user = connection.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        if (
            len(username) > 80
            or not user
            or user["account_status"] == "Locked"
            or not isinstance(password, str)
            or len(password) > 256
            or not verify_password(
            password, user["password_hash"] if user else ""
            )
        ):
            if user and user["account_status"] != "Locked":
                attempts = user["failed_login_attempts"] + 1
                status = "Locked" if attempts >= 5 else "Active"
                connection.execute(
                    "UPDATE users SET failed_login_attempts = ?, account_status = ? WHERE id = ?",
                    (attempts, status, user["id"]),
                )
            record_event(
                "LOGIN_FAILED",
                user["id"] if user else None,
                details={"username": username[:80], "accountLocked": bool(user and user["failed_login_attempts"] >= 4)},
            )
            connection.commit()
            return json_error("Invalid credentials or locked account.", 401)
        connection.execute(
            "UPDATE users SET failed_login_attempts = 0 WHERE id = ?", (user["id"],)
        )
        token = secrets.token_urlsafe(32)
        csrf_token = secrets.token_urlsafe(32)
        expires_at = (datetime.now(timezone.utc) + timedelta(hours=SESSION_HOURS)).isoformat()
        connection.execute(
            "INSERT INTO sessions (token_hash, csrf_hash, user_id, expires_at) VALUES (?, ?, ?, ?)",
            (hash_bytes(token.encode("utf-8")), hash_bytes(csrf_token.encode("utf-8")), user["id"], expires_at),
        )
        record_event("LOGIN_SUCCEEDED", user["id"])
        connection.commit()
        response = jsonify({"user": user_json(user), "csrfToken": csrf_token})
        response.set_cookie(
            "session_token",
            token,
            httponly=True,
            secure=app.config["COOKIE_SECURE"],
            samesite="Strict",
            max_age=SESSION_HOURS * 60 * 60,
            path="/",
        )
        response.set_cookie(
            "csrf_token",
            csrf_token,
            httponly=False,
            secure=app.config["COOKIE_SECURE"],
            samesite="Strict",
            max_age=SESSION_HOURS * 60 * 60,
            path="/",
        )
        return response

    @app.get("/api/auth/me")
    @require_auth
    def current_user():
        csrf_token = request.cookies.get("csrf_token", "")
        if not csrf_token or not hmac.compare_digest(
            hash_bytes(csrf_token.encode("utf-8")), g.user["csrf_hash"]
        ):
            return json_error("CSRF token is unavailable. Please sign in again.", 401)
        return jsonify({"user": user_json(g.user), "csrfToken": csrf_token})

    @app.post("/api/auth/logout")
    @require_auth
    def logout():
        get_db().execute("DELETE FROM sessions WHERE token_hash = ?", (g.session_token_hash,))
        record_event("LOGOUT", g.user["id"])
        get_db().commit()
        response = jsonify({"message": "Signed out."})
        response.delete_cookie("session_token", path="/", samesite="Strict")
        response.delete_cookie("csrf_token", path="/", samesite="Strict")
        return response

    @app.get("/api/dashboard")
    @require_auth
    def dashboard():
        connection = get_db()
        counts = {
            row["status"]: row["count"]
            for row in connection.execute("SELECT status, COUNT(*) AS count FROM models GROUP BY status")
        }
        datasets = connection.execute("SELECT COUNT(*) FROM datasets").fetchone()[0]
        return jsonify(
            {
                "models": counts,
                "datasets": datasets,
                "registry": connection.execute("SELECT COUNT(*) FROM registry_entries").fetchone()[0],
            }
        )

    @app.get("/api/datasets")
    @require_auth
    def list_datasets():
        connection = get_db()
        connection.execute("BEGIN IMMEDIATE")
        rows = connection.execute(
            """
            SELECT d.*, u.display_name AS uploader_name
            FROM datasets d JOIN users u ON u.id = d.uploaded_by
            ORDER BY d.created_at DESC
            """
        ).fetchall()
        response = []
        for row in rows:
            status = row["status"]
            if status == "Registered" and not dataset_integrity_ok(
                row, app.config["UPLOAD_FOLDER"]
            ):
                status = "Quarantined"
                connection.execute(
                    "UPDATE datasets SET status = 'Quarantined' WHERE id = ?", (row["id"],)
                )
                record_event(
                    "DATASET_INTEGRITY_MISMATCH",
                    g.user["id"],
                    "Dataset",
                    row["id"],
                    {"expectedSha256": row["sha256"]},
                )
            response.append(
                {
                    "id": row["id"],
                    "name": row["name"],
                    "filename": row["original_filename"],
                    "sha256": row["sha256"],
                    "schema": json.loads(row["schema_json"]),
                    "labelColumn": row["label_column"],
                    "uploadedBy": row["uploader_name"],
                    "status": status,
                    "createdAt": row["created_at"],
                }
            )
        connection.commit()
        return jsonify(response)

    @app.post("/api/datasets")
    @require_role("Data Curator")
    def upload_dataset():
        if "file" not in request.files:
            record_event("DATASET_UPLOAD_REJECTED", g.user["id"], details={"reason": "missing file"})
            get_db().commit()
            return json_error("A dataset file is required.", 400)
        try:
            original_name, extension, data = save_upload(request.files["file"], DATASET_EXTENSIONS)
            name = request.form.get("name", "").strip()[:120]
            label_column = request.form.get("labelColumn", "").strip()[:120] or None
            if not name:
                raise ValueError("Dataset name is required.")
            schema = validate_dataset(data, extension, label_column)
        except ValueError as error:
            record_event("DATASET_UPLOAD_REJECTED", g.user["id"])
            get_db().commit()
            return json_error(str(error), 400)
        dataset_id = str(uuid4())
        storage_name = f"{uuid4().hex}{extension}"
        destination = Path(app.config["UPLOAD_FOLDER"]) / storage_name
        destination.write_bytes(data)
        connection = get_db()
        connection.execute(
            """
            INSERT INTO datasets
                (id, name, original_filename, storage_name, sha256, schema_json, label_column, uploaded_by, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                dataset_id,
                name,
                original_name,
                storage_name,
                hash_bytes(data),
                json.dumps(schema),
                label_column,
                g.user["id"],
                utc_now(),
            ),
        )
        record_event("DATASET_UPLOADED", g.user["id"], "Dataset", dataset_id, {"sha256": hash_bytes(data)})
        connection.commit()
        return jsonify({"id": dataset_id, "name": name, "sha256": hash_bytes(data)}), 201

    @app.get("/api/models")
    @require_auth
    def list_models():
        connection = get_db()
        rows = connection.execute(
            """
            SELECT m.*, u.display_name AS uploader_name
            FROM models m JOIN users u ON u.id = m.uploaded_by
            ORDER BY m.created_at DESC
            """
        ).fetchall()
        return jsonify([model_response(connection, row) for row in rows])

    @app.post("/api/models")
    @require_role("ML Engineer")
    def upload_model():
        if "file" not in request.files:
            record_event("MODEL_UPLOAD_REJECTED", g.user["id"], details={"reason": "missing file"})
            get_db().commit()
            return json_error("A model file is required.", 400)
        connection = get_db()
        try:
            original_name, extension, data = save_upload(request.files["file"], MODEL_EXTENSIONS)
            name = request.form.get("name", "").strip()[:120]
            dataset_id = request.form.get("datasetId", "").strip()
            training_record = request.form.get("trainingRecord", "").strip()[:200]
            description = request.form.get("description", "").strip()[:1000]
            dataset = connection.execute(
                "SELECT * FROM datasets WHERE id = ?", (dataset_id,)
            ).fetchone()
            if dataset and dataset["status"] == "Registered" and not dataset_integrity_ok(
                dataset, app.config["UPLOAD_FOLDER"]
            ):
                connection.execute(
                    "UPDATE datasets SET status = 'Quarantined' WHERE id = ?", (dataset_id,)
                )
                record_event(
                    "DATASET_INTEGRITY_MISMATCH",
                    g.user["id"],
                    "Dataset",
                    dataset_id,
                    {"expectedSha256": dataset["sha256"]},
                )
                dataset = connection.execute(
                    "SELECT * FROM datasets WHERE id = ?", (dataset_id,)
                ).fetchone()
            if not name:
                raise ValueError("Model name is required.")
            if not training_record:
                raise ValueError("A training record is required.")
            if not dataset or dataset["status"] != "Registered":
                raise ValueError("Select a registered dataset for model provenance.")
        except ValueError as error:
            record_event("MODEL_UPLOAD_REJECTED", g.user["id"])
            connection.commit()
            return json_error(str(error), 400)

        model_id = str(uuid4())
        storage_name = f"{uuid4().hex}{extension}"
        destination = Path(app.config["UPLOAD_FOLDER"]) / storage_name
        destination.write_bytes(data)
        artifact_hash = hash_bytes(data)
        artifact_hash, scan_status, checks = scan_model(
            destination, artifact_hash, training_record, dataset
        )
        model_status = "PendingReview" if scan_status == "Passed" else "Quarantined"
        created_at = utc_now()
        connection.execute(
            """
            INSERT INTO models
                (id, name, original_filename, storage_name, sha256, dataset_id, training_record,
                 description, uploaded_by, status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                model_id,
                name,
                original_name,
                storage_name,
                artifact_hash,
                dataset_id,
                training_record,
                description,
                g.user["id"],
                model_status,
                created_at,
            ),
        )
        connection.execute(
            """
            INSERT INTO scan_reports (id, model_id, artifact_sha256, scan_status, checks_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                str(uuid4()),
                model_id,
                artifact_hash,
                scan_status,
                json.dumps(checks, separators=(",", ":")),
                created_at,
            ),
        )
        record_event(
            "MODEL_SUBMITTED",
            g.user["id"],
            "Model",
            model_id,
            {"sha256": artifact_hash, "scanStatus": scan_status, "status": model_status},
        )
        record_event("MODEL_SCANNED", g.user["id"], "Model", model_id,
                     {"sha256": artifact_hash, "scanStatus": scan_status})
        connection.commit()
        row = get_model(connection, model_id)
        return jsonify(model_response(connection, row)), 201

    @app.post("/api/models/<model_id>/mitigate")
    @require_role("ML Engineer")
    def mitigate_model(model_id):
        connection = get_db()
        model = get_model(connection, model_id)
        def deny(message, status):
            record_event("MITIGATION_REJECTED", g.user["id"], "Model", model_id, {"reason": message})
            connection.commit()
            return json_error(message, status)
        if not model:
            return deny("Model not found.", 404)
        if model["uploaded_by"] != g.user["id"]:
            return deny("Only the submitting engineer can replace this artifact.", 403)
        if model["status"] != "Quarantined" or model["mitigation_attempts"] >= 3:
            return deny("Mitigation requires a quarantined model with fewer than three failed attempts.", 409)
        if not provenance_ok(connection, model):
            return deny("Restore valid dataset provenance before mitigation.", 409)
        try:
            if "file" not in request.files:
                raise ValueError("A corrected model artifact is required.")
            filename, extension, data = save_upload(request.files["file"], MODEL_EXTENSIONS)
            digest = hash_bytes(data)
            if hmac.compare_digest(digest, model["sha256"]):
                raise ValueError("Mitigation must change the artifact digest.")
        except ValueError as error:
            return deny(str(error), 400)
        storage_name = f"{uuid4().hex}{extension}"
        destination = Path(app.config["UPLOAD_FOLDER"]) / storage_name
        destination.write_bytes(data)
        dataset = connection.execute("SELECT * FROM datasets WHERE id = ?", (model["dataset_id"],)).fetchone()
        _, scan_status, checks = scan_model(destination, digest, model["training_record"], dataset)
        attempts = model["mitigation_attempts"] + (scan_status != "Passed")
        status = "PendingReview" if scan_status == "Passed" else ("Rejected" if attempts >= 3 else "Quarantined")
        connection.execute(
            """UPDATE models SET original_filename = ?, storage_name = ?, sha256 = ?,
               status = ?, mitigation_attempts = ? WHERE id = ?""",
            (filename, storage_name, digest, status, attempts, model_id),
        )
        connection.execute(
            "INSERT INTO scan_reports (id, model_id, artifact_sha256, scan_status, checks_json, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (str(uuid4()), model_id, digest, scan_status, json.dumps(checks), utc_now()),
        )
        record_event("MODEL_MITIGATED", g.user["id"], "Model", model_id,
                     {"previousSha256": model["sha256"], "sha256": digest, "failedAttempts": attempts, "status": status})
        record_event("MODEL_SCANNED", g.user["id"], "Model", model_id, {"sha256": digest, "scanStatus": scan_status})
        connection.commit()
        return jsonify(model_response(connection, get_model(connection, model_id)))

    @app.post("/api/models/<model_id>/runtime-alert")
    @require_role("Security Analyst")
    def runtime_alert(model_id):
        # Analyst submits evidence from an external monitor; no inference engine is bundled.
        connection = get_db()
        model = get_model(connection, model_id)
        body = parse_json_body() or {}
        score = body.get("confidence")
        reason = body.get("reason", "")
        if not model or model["status"] != "Deployed":
            record_event("RUNTIME_ALERT_REJECTED", g.user["id"], "Model", model_id)
            connection.commit()
            return json_error("Runtime alerts require a deployed model.", 409)
        if type(score) not in (int, float) or not 0 <= score <= 1 or not isinstance(reason, str) or not reason.strip():
            record_event("RUNTIME_ALERT_REJECTED", g.user["id"], "Model", model_id)
            connection.commit()
            return json_error("Provide a confidence between 0 and 1 and an evidence description.", 400)
        record_event("RUNTIME_ALERT", g.user["id"], "Model", model_id, {"confidence": score, "reason": reason[:1000]})
        if score > 0.8:
            connection.execute("DELETE FROM registry_entries WHERE model_id = ?", (model_id,))
            record_event("MODEL_REVOKED_RUNTIME_ALERT", g.user["id"], "Model", model_id)
            connection.execute("UPDATE models SET status = 'Quarantined' WHERE id = ?", (model_id,))
            record_event("MODEL_QUARANTINED", g.user["id"], "Model", model_id, {"reason": "runtime alert"})
        connection.commit()
        return jsonify(model_response(connection, get_model(connection, model_id)))

    @app.post("/api/models/<model_id>/review")
    @require_role("Security Analyst")
    def review_model(model_id):
        body = parse_json_body()
        decision = body.get("decision") if body else None
        notes = body.get("notes", "") if body else ""
        if decision not in {"Approved", "Quarantined", "Rejected"} or not isinstance(notes, str):
            record_event("MODEL_REVIEW_REJECTED", g.user["id"], "Model", model_id, {"reason": "invalid decision"})
            get_db().commit()
            return json_error("Choose Approved, Quarantined, or Rejected and provide valid notes.", 400)
        connection = get_db()
        model = get_model(connection, model_id)
        if not model:
            record_event("MODEL_REVIEW_REJECTED", g.user["id"], "Model", model_id, {"reason": "model not found"})
            connection.commit()
            return json_error("Model not found.", 404)
        if model["uploaded_by"] == g.user["id"]:
            record_event("SELF_APPROVAL_DENIED", g.user["id"], "Model", model_id)
            connection.commit()
            return json_error("Submitters cannot review their own models.", 403)
        if model["status"] != "PendingReview":
            record_event(
                "MODEL_REVIEW_REJECTED",
                g.user["id"],
                "Model",
                model_id,
                {"reason": "model is not awaiting review"},
            )
            connection.commit()
            return json_error("Only models awaiting review can receive a decision.", 409)
        latest_scan = connection.execute(
            """
            SELECT artifact_sha256, scan_status FROM scan_reports
            WHERE model_id = ? ORDER BY created_at DESC, id DESC LIMIT 1
            """,
            (model_id,),
        ).fetchone()
        artifact_path = Path(app.config["UPLOAD_FOLDER"]) / model["storage_name"]
        integrity_ok = artifact_path.is_file() and hmac.compare_digest(
            hash_file(artifact_path), model["sha256"]
        )
        if decision == "Approved" and (
            not integrity_ok
            or not provenance_ok(connection, model)
            or not latest_scan
            or latest_scan["scan_status"] != "Passed"
            or latest_scan["artifact_sha256"] != model["sha256"]
        ):
            connection.execute(
                "UPDATE models SET status = 'Quarantined' WHERE id = ?", (model_id,)
            )
            if not integrity_ok:
                record_event("MODEL_INTEGRITY_MISMATCH", g.user["id"], "Model", model_id)
            record_event(
                "MODEL_APPROVAL_BLOCKED",
                g.user["id"],
                "Model",
                model_id,
                {"reason": "integrity or passing scan requirement failed"},
            )
            connection.commit()
            return json_error("Approval requires intact model and dataset artifacts and a passing scan of the current model digest. The model has been quarantined.", 409)
        connection.execute(
            "UPDATE models SET status = ? WHERE id = ?", (decision, model_id)
        )
        connection.execute(
            """
            INSERT INTO approvals (id, model_id, analyst_id, decision, notes, artifact_sha256, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(uuid4()),
                model_id,
                g.user["id"],
                decision,
                notes.strip()[:1000],
                model["sha256"],
                utc_now(),
            ),
        )
        record_event(
            "MODEL_REVIEWED",
            g.user["id"],
            "Model",
            model_id,
            {"decision": decision, "artifactSha256": model["sha256"]},
        )
        connection.commit()
        return jsonify(model_response(connection, get_model(connection, model_id)))

    @app.post("/api/models/<model_id>/deploy")
    @require_role("Security Analyst")
    def deploy_model(model_id):
        connection = get_db()
        model = get_model(connection, model_id)
        if not model:
            record_event("DEPLOYMENT_REJECTED", g.user["id"], "Model", model_id, {"reason": "not found"})
            connection.commit()
            return json_error("Model not found.", 404)
        if model["status"] != "Approved":
            record_event("DEPLOYMENT_REJECTED", g.user["id"], "Model", model_id, {"reason": "not approved"})
            connection.commit()
            return json_error("Only approved models can enter the production registry.", 409)
        latest_approval = connection.execute(
            """
            SELECT decision, artifact_sha256, analyst_id FROM approvals
            WHERE model_id = ? ORDER BY created_at DESC, id DESC LIMIT 1
            """,
            (model_id,),
        ).fetchone()
        latest_scan = connection.execute(
            """
            SELECT artifact_sha256, scan_status FROM scan_reports
            WHERE model_id = ? ORDER BY created_at DESC, id DESC LIMIT 1
            """,
            (model_id,),
        ).fetchone()
        artifact_path = Path(app.config["UPLOAD_FOLDER"]) / model["storage_name"]
        if (
            not artifact_path.is_file()
            or not provenance_ok(connection, model)
            or not hmac.compare_digest(hash_file(artifact_path), model["sha256"])
            or not latest_approval
            or latest_approval["decision"] != "Approved"
            or latest_approval["analyst_id"] == model["uploaded_by"]
            or latest_approval["artifact_sha256"] != model["sha256"]
            or not latest_scan
            or latest_scan["scan_status"] != "Passed"
            or latest_scan["artifact_sha256"] != model["sha256"]
        ):
            connection.execute(
                "UPDATE models SET status = 'Quarantined' WHERE id = ?", (model_id,)
            )
            record_event("DEPLOYMENT_BLOCKED_INTEGRITY_OR_APPROVAL", g.user["id"], "Model", model_id)
            connection.commit()
            return json_error("Deployment checks failed; the model has been quarantined.", 409)
        deployed_at = utc_now()
        connection.execute(
            """
            INSERT INTO registry_entries (model_id, artifact_sha256, deployed_by, deployed_at)
            VALUES (?, ?, ?, ?)
            """,
            (model_id, model["sha256"], g.user["id"], deployed_at),
        )
        connection.execute(
            "UPDATE models SET status = 'Deployed' WHERE id = ?", (model_id,)
        )
        record_event(
            "MODEL_DEPLOYED",
            g.user["id"],
            "Model",
            model_id,
            {"artifactSha256": model["sha256"]},
        )
        connection.commit()
        return jsonify({"modelId": model_id, "status": "Deployed", "deployedAt": deployed_at}), 201

    @app.get("/api/registry")
    @require_role("Security Analyst")
    def registry():
        connection = get_db()
        connection.execute("BEGIN IMMEDIATE")
        rows = connection.execute(
            """
            SELECT m.*, u.display_name AS uploader_name, r.artifact_sha256 AS registry_sha256,
                   r.deployed_at, r.deployed_by
            FROM registry_entries r
            JOIN models m ON m.id = r.model_id
            JOIN users u ON u.id = m.uploaded_by
            ORDER BY r.deployed_at DESC
            """
        ).fetchall()
        entries = []
        for row in rows:
            artifact_path = Path(app.config["UPLOAD_FOLDER"]) / row["storage_name"]
            if (
                row["status"] != "Deployed"
                or not provenance_ok(connection, row)
                or row["sha256"] != row["registry_sha256"]
                or not artifact_path.is_file()
                or not hmac.compare_digest(hash_file(artifact_path), row["registry_sha256"])
            ):
                connection.execute(
                    "UPDATE models SET status = 'Revoked' WHERE id = ?", (row["id"],)
                )
                connection.execute("DELETE FROM registry_entries WHERE model_id = ?", (row["id"],))
                record_event("MODEL_REVOKED_INTEGRITY_MISMATCH", g.user["id"], "Model", row["id"])
                continue
            entries.append(
                {
                    "id": row["id"],
                    "name": row["name"],
                    "sha256": row["registry_sha256"],
                    "deployedAt": row["deployed_at"],
                    "uploadedBy": row["uploader_name"],
                }
            )
        connection.commit()
        return jsonify(entries)

    @app.route("/api/audit", methods=["PUT", "PATCH", "DELETE"])
    @app.route("/api/audit/<entry_id>", methods=["PUT", "PATCH", "DELETE"])
    @require_auth
    def deny_audit_edit(entry_id=None):
        record_event("AUDIT_MODIFICATION_DENIED", g.user["id"], "AuditLog", entry_id)
        get_db().commit()
        return json_error("Audit events cannot be modified or deleted.", 403)

    @app.get("/api/audit/integrity")
    @require_role("Security Analyst")
    def audit_integrity():
        get_db().execute("BEGIN")
        return jsonify(verify_audit_chain(get_db()))

    @app.get("/api/audit")
    @require_role("Security Analyst")
    def audit_log():
        rows = get_db().execute(
            """
            SELECT a.*, u.display_name, u.role
            FROM audit_log a LEFT JOIN users u ON u.id = a.actor_id
            ORDER BY a.id DESC LIMIT 200
            """
        ).fetchall()
        return jsonify([audit_response(row) for row in rows])

    return app


app = create_app()


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "5000")), debug=False)
