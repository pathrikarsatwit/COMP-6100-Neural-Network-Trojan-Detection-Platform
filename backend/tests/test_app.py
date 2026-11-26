import gc
import io
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from contextlib import closing
from unittest.mock import patch

from werkzeug.datastructures import FileStorage
from werkzeug.exceptions import RequestEntityTooLarge

# Importing app initializes its default instance. Keep that initialization away
# from the developer's real database and uploads, even on a fresh checkout.
with tempfile.TemporaryDirectory() as import_root:
    with patch.dict(os.environ, {
        "APP_DATABASE": str(Path(import_root) / "import.sqlite3"),
        "APP_UPLOAD_FOLDER": str(Path(import_root) / "uploads"),
        "DEMO_PASSWORD": "ChangeMe123!",
    }):
        from app import (
            create_app, hash_bytes, hash_file, hash_password, save_upload,
            scan_model, validate_dataset, verify_password,
        )
    gc.collect()


class PlatformApiTests(unittest.TestCase):
    def setUp(self):
        environment = patch.dict(os.environ, {"DEMO_PASSWORD": "ChangeMe123!"})
        environment.start()
        self.addCleanup(environment.stop)
        self.temporary = tempfile.TemporaryDirectory()
        root = Path(self.temporary.name)
        self.app = create_app(
            {
                "TESTING": True,
                "DATABASE": str(root / "test.sqlite3"),
                "UPLOAD_FOLDER": str(root / "uploads"),
                "COOKIE_SECURE": False,
            }
        )
        self.client = self.app.test_client()
        self.database = root / "test.sqlite3"

    def tearDown(self):
        self.client = None
        gc.collect()
        self.temporary.cleanup()

    def login(self, username):
        response = self.client.post(
            "/api/auth/login",
            json={"username": username, "password": "ChangeMe123!"},
        )
        self.assertEqual(response.status_code, 200, response.get_json())
        return response.get_json()["csrfToken"]

    def post(self, path, csrf, **kwargs):
        headers = {"X-CSRF-Token": csrf}
        headers.update(kwargs.pop("headers", {}))
        return self.client.post(path, headers=headers, **kwargs)

    def upload_dataset(self):
        csrf = self.login("curator")
        response = self.post(
            "/api/datasets",
            csrf,
            data={
                "name": "Fraud training data",
                "labelColumn": "is_fraud",
                "file": (io.BytesIO(b"amount,is_fraud\n12.5,0\n99.0,1\n"), "fraud.csv"),
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 201, response.get_json())
        return response.get_json()["id"]

    def upload_model(self, dataset_id, payload=b"sample model weights"):
        csrf = self.login("engineer")
        response = self.post(
            "/api/models",
            csrf,
            data={
                "name": "Fraud classifier",
                "datasetId": dataset_id,
                "trainingRecord": "training-run-2026-01",
                "file": (io.BytesIO(payload), "fraud-model.onnx"),
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 201, response.get_json())
        return response.get_json()

    def review(self, model_id, csrf, decision="Approved"):
        return self.post(
            f"/api/models/{model_id}/review",
            csrf,
            json={"decision": decision, "notes": "Reviewed."},
        )

    def test_upload_review_and_deployment_gate(self):
        dataset_id = self.upload_dataset()
        model = self.upload_model(dataset_id)
        self.assertEqual(model["status"], "PendingReview")
        self.assertEqual(model["scan"]["status"], "Passed")
        self.assertEqual(model["scan"]["artifactSha256"], model["sha256"])

        analyst_csrf = self.login("analyst")
        deployed_early = self.post(
            f"/api/models/{model['id']}/deploy",
            analyst_csrf,
            json={},
        )
        self.assertEqual(deployed_early.status_code, 409)

        approved = self.post(
            f"/api/models/{model['id']}/review",
            analyst_csrf,
            json={"decision": "Approved", "notes": "Reviewed."},
        )
        self.assertEqual(approved.status_code, 200, approved.get_json())
        self.assertEqual(approved.get_json()["status"], "Approved")
        promoted = self.post(
            f"/api/models/{model['id']}/deploy",
            analyst_csrf,
            json={},
        )
        self.assertEqual(promoted.status_code, 201, promoted.get_json())
        self.assertEqual(promoted.get_json()["status"], "Deployed")
        self.assertEqual(len(self.client.get("/api/registry").get_json()), 1)

    def test_static_warning_is_quarantined_and_cannot_be_approved(self):
        dataset_id = self.upload_dataset()
        model = self.upload_model(dataset_id, b"weights os.system('not executed')")
        self.assertEqual(model["status"], "Quarantined")
        self.assertEqual(model["scan"]["status"], "Warning")
        response = self.review(model["id"], self.login("analyst"))
        self.assertEqual(response.status_code, 409)

    def test_artifact_tampering_blocks_approval(self):
        dataset_id = self.upload_dataset()
        model = self.upload_model(dataset_id)
        connection = sqlite3.connect(self.database)
        storage_name = connection.execute(
            "SELECT storage_name FROM models WHERE id = ?", (model["id"],)
        ).fetchone()[0]
        connection.close()
        artifact_path = Path(self.app.config["UPLOAD_FOLDER"]) / storage_name
        artifact_path.write_bytes(b"replaced artifact")

        response = self.review(model["id"], self.login("analyst"))
        self.assertEqual(response.status_code, 409)
        statuses = self.client.get("/api/models").get_json()
        self.assertEqual(statuses[0]["status"], "Quarantined")

    def test_dataset_tampering_blocks_model_provenance(self):
        dataset_id = self.upload_dataset()
        connection = sqlite3.connect(self.database)
        storage_name = connection.execute(
            "SELECT storage_name FROM datasets WHERE id = ?", (dataset_id,)
        ).fetchone()[0]
        connection.close()
        (Path(self.app.config["UPLOAD_FOLDER"]) / storage_name).write_bytes(
            b"changed dataset content"
        )

        csrf = self.login("engineer")
        response = self.post(
            "/api/models",
            csrf,
            data={
                "name": "Fraud classifier",
                "datasetId": dataset_id,
                "trainingRecord": "training-run-2026-01",
                "file": (io.BytesIO(b"sample model weights"), "fraud-model.onnx"),
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 400)
        dataset = self.client.get("/api/datasets").get_json()[0]
        self.assertEqual(dataset["status"], "Quarantined")

    def test_role_checks_and_csrf_protection(self):
        csrf = self.login("engineer")
        forbidden = self.post(
            "/api/datasets",
            csrf,
            data={"name": "Not allowed"},
            content_type="multipart/form-data",
        )
        self.assertEqual(forbidden.status_code, 403)
        missing_csrf = self.client.post("/api/auth/logout")
        self.assertEqual(missing_csrf.status_code, 403)

    def test_login_locks_account_after_five_failures(self):
        for _ in range(5):
            response = self.client.post(
                "/api/auth/login",
                json={"username": "engineer", "password": "incorrect"},
            )
            self.assertEqual(response.status_code, 401)
        response = self.client.post(
            "/api/auth/login",
            json={"username": "engineer", "password": "ChangeMe123!"},
        )
        self.assertEqual(response.status_code, 401)
        connection = sqlite3.connect(self.database)
        status = connection.execute(
            "SELECT account_status FROM users WHERE username = 'engineer'"
        ).fetchone()[0]
        connection.close()
        self.assertEqual(status, "Locked")

    def test_audit_entries_are_append_only(self):
        self.login("analyst")
        connection = sqlite3.connect(self.database)
        try:
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("UPDATE audit_log SET event_type = 'CHANGED' WHERE id = 1")
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("DELETE FROM audit_log WHERE id = 1")
        finally:
            connection.close()

    def test_current_session_returns_csrf_token_after_refresh(self):
        csrf = self.login("analyst")
        response = self.client.get("/api/auth/me")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["csrfToken"], csrf)

    def test_rate_limit_and_audit_edit_attempt(self):
        self.app.config["RATE_LIMIT_REQUESTS"] = 2
        for _ in range(2):
            self.client.post("/api/auth/login", json={"username": "nobody", "password": "bad"})
        limited = self.client.post("/api/auth/login", json={})
        self.assertEqual(limited.status_code, 429)
        self.assertEqual(limited.headers["Retry-After"], "60")
        self.app.config["RATE_LIMIT_REQUESTS"] = 30
        csrf = self.login("analyst")
        response = self.client.delete("/api/audit/1", headers={"X-CSRF-Token": csrf})
        self.assertEqual(response.status_code, 403)
        events = self.client.get("/api/audit").get_json()
        self.assertEqual(events[0]["eventType"], "AUDIT_MODIFICATION_DENIED")

    def test_audit_chain_detects_altered_event(self):
        self.login("analyst")
        result = self.client.get("/api/audit/integrity").get_json()
        self.assertTrue(result["valid"])
        # Simulate an administrator bypassing the append-only trigger.
        with sqlite3.connect(self.database) as connection:
            connection.execute("DROP TRIGGER audit_log_no_update")
            connection.execute("UPDATE audit_log SET details = '{}' WHERE id = 1")
            connection.execute("UPDATE audit_log SET event_type = 'FORGED' WHERE id = 1")
        self.assertFalse(self.client.get("/api/audit/integrity").get_json()["valid"])

    def test_expired_session_and_unauthorized_scan_access(self):
        self.login("engineer")
        self.assertEqual(self.client.get("/api/audit").status_code, 403)
        with sqlite3.connect(self.database) as connection:
            connection.execute("UPDATE sessions SET expires_at = '2000-01-01T00:00:00+00:00'")
        self.assertEqual(self.client.get("/api/models").status_code, 401)

    def test_malformed_csv_and_blank_json_fields_are_rejected(self):
        csrf = self.login("curator")
        for payload, filename in [(b'a,b\n"unterminated,1', 'bad.csv'), (b'[{"":1,"label":0}]', 'bad.json')]:
            response = self.post("/api/datasets", csrf,
                                 data={"name": "Malformed", "file": (io.BytesIO(payload), filename)},
                                 content_type="multipart/form-data")
            self.assertEqual(response.status_code, 400, response.get_json())

    def replace_artifact(self, model_id, csrf, payload):
        return self.post(f"/api/models/{model_id}/mitigate", csrf,
                         data={"file": (io.BytesIO(payload), "corrected.onnx")},
                         content_type="multipart/form-data")

    def test_mitigation_requires_new_digest_and_fresh_review(self):
        dataset_id = self.upload_dataset()
        model = self.upload_model(dataset_id, b"os.system('unsafe')")
        csrf = self.login("engineer")
        unchanged = self.replace_artifact(model["id"], csrf, b"os.system('unsafe')")
        self.assertEqual(unchanged.status_code, 400)
        fixed = self.replace_artifact(model["id"], csrf, b"corrected weights")
        self.assertEqual(fixed.status_code, 200, fixed.get_json())
        self.assertEqual(fixed.get_json()["status"], "PendingReview")
        self.assertNotEqual(fixed.get_json()["sha256"], model["sha256"])
        self.assertEqual(fixed.get_json()["sha256"], fixed.get_json()["scan"]["artifactSha256"])
        analyst = self.login("analyst")
        self.assertEqual(self.post(f"/api/models/{model['id']}/deploy", analyst, json={}).status_code, 409)
        self.assertEqual(self.review(model["id"], analyst).status_code, 200)

    def test_three_failed_mitigations_are_terminal(self):
        model = self.upload_model(self.upload_dataset(), b"os.system('unsafe')")
        csrf = self.login("engineer")
        for attempt in range(1, 4):
            response = self.replace_artifact(model["id"], csrf, f"os.system('unsafe {attempt}')".encode())
            self.assertEqual(response.status_code, 200, response.get_json())
            self.assertEqual(response.get_json()["mitigationAttempts"], attempt)
            self.assertEqual(response.get_json()["status"], "Rejected" if attempt == 3 else "Quarantined")
        self.assertEqual(self.replace_artifact(model["id"], csrf, b"clean weights").status_code, 409)

    def test_runtime_alert_revokes_registry_and_requires_new_approval(self):
        model = self.upload_model(self.upload_dataset())
        csrf = self.login("analyst")
        self.assertEqual(self.review(model["id"], csrf).status_code, 200)
        self.assertEqual(self.post(f"/api/models/{model['id']}/deploy", csrf, json={}).status_code, 201)
        endpoint = f"/api/models/{model['id']}/runtime-alert"
        self.assertEqual(self.post(endpoint, csrf, json={"confidence": True, "reason": "test"}).status_code, 400)
        low = self.post(endpoint, csrf, json={"confidence": 0.8, "reason": "Threshold test"})
        self.assertEqual(low.get_json()["status"], "Deployed")
        high = self.post(endpoint, csrf, json={"confidence": 0.95, "reason": "External monitor evidence"})
        self.assertEqual(high.get_json()["status"], "Quarantined")
        self.assertEqual(self.client.get("/api/registry").get_json(), [])
        self.assertEqual(self.post(f"/api/models/{model['id']}/deploy", csrf, json={}).status_code, 409)

    def test_changed_dataset_blocks_deployment_and_revokes_existing_entry(self):
        model = self.upload_model(self.upload_dataset())
        csrf = self.login("analyst")
        self.assertEqual(self.review(model["id"], csrf).status_code, 200)
        with sqlite3.connect(self.database) as connection:
            name = connection.execute("SELECT storage_name FROM datasets WHERE id = ?", (model["datasetId"],)).fetchone()[0]
        path = Path(self.app.config["UPLOAD_FOLDER"]) / name
        original = path.read_bytes()
        path.write_bytes(b"tampered")
        self.assertEqual(self.post(f"/api/models/{model['id']}/deploy", csrf, json={}).status_code, 409)
        path.write_bytes(original)
        engineer = self.login("engineer")
        self.assertEqual(self.replace_artifact(model["id"], engineer, b"new weights").status_code, 200)
        csrf = self.login("analyst")
        self.assertEqual(self.review(model["id"], csrf).status_code, 200)
        self.assertEqual(self.post(f"/api/models/{model['id']}/deploy", csrf, json={}).status_code, 201)
        path.write_bytes(b"tampered again")
        self.assertEqual(self.client.get("/api/registry").get_json(), [])
        self.assertEqual(self.client.get("/api/dashboard").get_json()["registry"], 0)

    def test_unauthorized_upload_never_reaches_scanner(self):
        # MUC-01/T1/T2: session and role gates must run before artifact inspection.
        with patch("app.scan_model", autospec=True) as scanner:
            response = self.client.post("/api/models", data={})
            self.assertEqual(response.status_code, 401)
            csrf = self.login("curator")
            response = self.post("/api/models", csrf, data={})
            self.assertEqual(response.status_code, 403)
            scanner.assert_not_called()
        with closing(sqlite3.connect(self.database)) as connection:
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM models").fetchone()[0], 0)
            events = {row[0] for row in connection.execute("SELECT event_type FROM audit_log")}
        self.assertTrue({"AUTHENTICATION_DENIED", "AUTHORIZATION_DENIED"}.issubset(events))

    def test_role_change_does_not_allow_self_approval(self):
        # MUC-03: prove separation of duties independently of the role decorator.
        model = self.upload_model(self.upload_dataset())
        with closing(sqlite3.connect(self.database)) as connection:
            connection.execute("UPDATE users SET role = 'Security Analyst' WHERE id = 'engineer'")
            connection.commit()
        response = self.review(model["id"], self.login("engineer"))
        self.assertEqual(response.status_code, 403)
        self.assertIn("own models", response.get_json()["error"])
        with closing(sqlite3.connect(self.database)) as connection:
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM approvals").fetchone()[0], 0)

    def test_stale_passing_scan_cannot_authorize_current_artifact(self):
        # MUC-04/T4: simulate corrupted scan persistence, not a valid public API.
        model = self.upload_model(self.upload_dataset())
        with closing(sqlite3.connect(self.database)) as connection:
            connection.execute("UPDATE scan_reports SET artifact_sha256 = ? WHERE model_id = ?", ("0" * 64, model["id"]))
            connection.commit()
        response = self.review(model["id"], self.login("analyst"))
        self.assertEqual(response.status_code, 409)
        self.assertEqual(self.client.get("/api/models").get_json()[0]["status"], "Quarantined")

    def test_model_status_alone_cannot_bypass_registry_gate(self):
        # MUC-05/T7/T11: a forged Approved status has no independent decision.
        model = self.upload_model(self.upload_dataset())
        with closing(sqlite3.connect(self.database)) as connection:
            connection.execute("UPDATE models SET status = 'Approved' WHERE id = ?", (model["id"],))
            connection.commit()
        response = self.post(f"/api/models/{model['id']}/deploy", self.login("analyst"), json={})
        self.assertEqual(response.status_code, 409)
        self.assertEqual(self.client.get("/api/registry").get_json(), [])

    def test_deleted_deployed_artifact_is_revoked_once(self):
        model = self.upload_model(self.upload_dataset())
        csrf = self.login("analyst")
        self.assertEqual(self.review(model["id"], csrf).status_code, 200)
        self.assertEqual(self.post(f"/api/models/{model['id']}/deploy", csrf, json={}).status_code, 201)
        with closing(sqlite3.connect(self.database)) as connection:
            storage = connection.execute("SELECT storage_name FROM models WHERE id = ?", (model["id"],)).fetchone()[0]
        (Path(self.app.config["UPLOAD_FOLDER"]) / storage).unlink()
        for _ in range(2):
            self.assertEqual(self.client.get("/api/registry").get_json(), [])
        with closing(sqlite3.connect(self.database)) as connection:
            self.assertEqual(connection.execute("SELECT status FROM models WHERE id = ?", (model["id"],)).fetchone()[0], "Revoked")
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM audit_log WHERE event_type = 'MODEL_REVOKED_INTEGRITY_MISMATCH'").fetchone()[0], 1)

    def test_logout_invalidates_server_session(self):
        csrf = self.login("engineer")
        token = self.client.get_cookie("session_token").value
        self.assertEqual(self.post("/api/auth/logout", csrf).status_code, 200)
        self.client.set_cookie("session_token", token)
        self.assertEqual(self.client.get("/api/models").status_code, 401)

    def test_request_size_limit_rejects_before_scanning(self):
        csrf = self.login("engineer")
        self.app.config["MAX_CONTENT_LENGTH"] = 64
        with patch("app.scan_model", autospec=True) as scanner:
            response = self.post("/api/models", csrf,
                                 data={"file": (io.BytesIO(b"x" * 128), "large.onnx")})
            self.assertEqual(response.status_code, 413)
            scanner.assert_not_called()

    def test_failed_scan_mock_never_enters_review_or_registry(self):
        dataset_id = self.upload_dataset()
        with patch("app.scan_model", autospec=True) as scanner:
            scanner.side_effect = lambda path, digest, record, dataset: (
                digest, "Failed", [{"name": "Mock scanner failure", "passed": False, "detail": "Controlled failure"}]
            )
            model = self.upload_model(dataset_id)
            scanner.assert_called_once()
        self.assertEqual(model["status"], "Quarantined")
        self.assertEqual(model["scan"]["status"], "Failed")
        csrf = self.login("analyst")
        self.assertEqual(self.review(model["id"], csrf).status_code, 409)
        self.assertEqual(self.client.get("/api/registry").get_json(), [])


class SecurityUnitTests(unittest.TestCase):
    """AI-assisted tests with explicit security outcomes; no model execution."""

    def test_sha256_known_vector(self):
        self.assertEqual(hash_bytes(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

    def test_hash_file_detects_single_byte_change(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "weights.onnx"
            path.write_bytes(b"weights-1")
            original = hash_file(path)
            path.write_bytes(b"weights-2")
            self.assertNotEqual(hash_file(path), original)

    def test_password_salts_differ_and_wrong_password_fails(self):
        first, second = hash_password("test-password"), hash_password("test-password")
        self.assertNotEqual(first, second)
        self.assertTrue(verify_password("test-password", first))
        self.assertFalse(verify_password("incorrect", first))

    def test_malformed_password_hashes_fail_closed(self):
        for encoded in ("", "plaintext", "unknown$00$00", "scrypt$zz$00"):
            with self.subTest(encoded=encoded):
                self.assertFalse(verify_password("test-password", encoded))

    def test_dataset_schema_and_label_validation(self):
        valid = validate_dataset(b"amount,label\n12,0\n", ".csv", "label")
        self.assertEqual(valid, {"columns": ["amount", "label"], "rowCount": 1})
        cases = [(b"a,a\n1,0\n", ".csv", "a"),
                 (b"a,b\n1\n", ".csv", "b"),
                 (b"a,b\n1,0\n", ".csv", "missing"),
                 (b"a,b\n", ".csv", "b"),
                 (b"\xff", ".csv", "b"),
                 (b'[{"a":1},{"b":2}]', ".json", None),
                 (b"[]", ".json", None)]
        for payload, extension, label in cases:
            with self.subTest(payload=payload):
                with self.assertRaises(ValueError):
                    validate_dataset(payload, extension, label)

    def test_upload_rejects_empty_unsupported_and_oversized_files(self):
        for name, data in (("empty.onnx", b""), ("script.exe", b"content")):
            with self.subTest(name=name), self.assertRaises(ValueError):
                save_upload(FileStorage(stream=io.BytesIO(data), filename=name), {".onnx"})
        with patch("app.MAX_UPLOAD_BYTES", 8), self.assertRaises(RequestEntityTooLarge):
            save_upload(FileStorage(stream=io.BytesIO(b"x" * 9), filename="large.onnx"), {".onnx"})

    def test_upload_sanitizes_path_and_accepts_exact_size_limit(self):
        with patch("app.MAX_UPLOAD_BYTES", 8):
            name, extension, data = save_upload(
                FileStorage(stream=io.BytesIO(b"x" * 8), filename="../../weights.onnx"), {".onnx"})
        self.assertEqual(name, "weights.onnx")
        self.assertEqual(extension, ".onnx")
        self.assertEqual(len(data), 8)

    def test_scanner_flags_inert_suspicious_content_without_execution(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "weights.onnx"
            path.write_bytes(b"weights OS.SYSTEM('inert test marker')")
            with patch("os.system") as execute:
                digest, status, checks = scan_model(path, hash_file(path), "run-1", {"status": "Registered"})
                execute.assert_not_called()
            self.assertEqual(status, "Warning")
            self.assertEqual(digest, hash_file(path))
            self.assertTrue(any(not check["passed"] and "suspicious" in check["name"].lower() for check in checks))

    def test_scanner_rejects_wrong_digest_and_missing_provenance(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "weights.onnx"
            path.write_bytes(b"demo weights")
            _, status, checks = scan_model(path, "0" * 64, "", None)
            self.assertEqual(status, "Warning")
            failures = {check["name"] for check in checks if not check["passed"]}
            self.assertTrue({"File integrity", "Training provenance"}.issubset(failures))


class PlannedRegressionTests(unittest.TestCase):
    """Visible TODOs, not evidence that these controls are verified."""

    @unittest.skip("R-STUB-01: needs a concurrent-request harness; acceptance contract is in TEST_PLAN.md")
    def test_competing_approval_and_rejection_commit_only_one_decision(self):
        self.fail("Replace this stub with the concurrent lifecycle test before enabling it.")

    @unittest.skip("R-STUB-02: needs an injectable clock for deterministic rate-limit window boundaries")
    def test_rate_limit_recovers_after_window_expires(self):
        self.fail("Replace this stub with deterministic clock-boundary assertions.")

    @unittest.skip("R-STUB-03: deployment HTTPS/proxy configuration is not available in the local unit harness")
    def test_deployed_https_and_storage_access_controls(self):
        self.fail("Replace this stub with deployment-environment checks.")


if __name__ == "__main__":
    unittest.main()
