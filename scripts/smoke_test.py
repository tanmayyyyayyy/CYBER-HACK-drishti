from __future__ import annotations

import json
from contextlib import closing
import base64
import hashlib
import os
import sqlite3
import sys
import tempfile
import time
import uuid
import zipfile
from pathlib import Path

import cv2
import numpy as np
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def make_synthetic_clip(path: Path) -> None:
    writer = cv2.VideoWriter(str(path), cv2.VideoWriter_fourcc(*"mp4v"), 8, (640, 360))
    if not writer.isOpened():
        raise RuntimeError("OpenCV could not create the synthetic MP4 fixture.")
    for frame_no in range(64):
        frame = np.full((360, 640, 3), (31, 42, 54), dtype=np.uint8)
        cv2.rectangle(frame, (380, 48), (585, 330), (100, 82, 58), -1)
        cv2.rectangle(frame, (420, 122), (545, 197), (29, 34, 40), -1)
        cv2.circle(frame, (150 + frame_no, 105), 25, (190, 205, 220), -1)
        cv2.line(frame, (150 + frame_no, 130), (150 + frame_no, 270), (190, 205, 220), 12)
        cv2.line(frame, (150 + frame_no, 165), (205 + frame_no, 205), (190, 205, 220), 9)
        cv2.line(frame, (150 + frame_no, 270), (118 + frame_no, 333), (190, 205, 220), 9)
        cv2.line(frame, (150 + frame_no, 270), (182 + frame_no, 333), (190, 205, 220), 9)
        cv2.putText(frame, "SYNTHETIC TEST CLIP", (18, 34), cv2.FONT_HERSHEY_SIMPLEX, 0.7, (228, 232, 236), 2)
        writer.write(frame)
    writer.release()


def run() -> None:
    with tempfile.TemporaryDirectory(prefix="drishti-smoke-") as temp:
        os.environ["DRISHTI_DATA_DIR"] = str(Path(temp) / "data")
        os.environ.setdefault("DRISHTI_DISABLE_AUTO_STREAMS", "1")
        os.environ.setdefault("DRISHTI_SECURITY_PORTAL_URL", "http://127.0.0.1:1/sec-api/bridge/event")
        fixture = Path(temp) / "synthetic-atm.mp4"
        make_synthetic_clip(fixture)

        from backend import store
        with store.connect() as db:
            db.execute("CREATE TABLE auth_attempts(email TEXT NOT NULL,attempted_at TEXT NOT NULL)")
            db.execute("CREATE INDEX idx_auth_attempts_time ON auth_attempts(email,attempted_at)")
            db.execute("INSERT INTO auth_attempts(email,attempted_at) VALUES(?,?)",
                       ("legacy@example.test", "2026-01-01T00:00:00+00:00"))
        from backend.main import app
        from backend.security import MAGIC, decrypt_snapshot
        from scripts.restore_database import restore_backup

        with TestClient(app) as client:
            health = client.get("/api/health").json()
            assert health["status"] == "local" and health["cloud"] == "disabled"
            assert health["models"]["face"] in {"InsightFace SCRFD-10GF", "YuNet local weights"}
            assert client.get("/api/auth/bootstrap").json()["needsAdministrator"] is True
            assert client.get("/api/clips").status_code == 401
            assert client.get("/api/health").headers["x-content-type-options"] == "nosniff"
            frontend = client.get("/")
            if frontend.status_code == 200:
                assert "frame-ancestors 'none'" in frontend.headers["content-security-policy"]
            with store.connect() as db:
                migrated = db.execute("SELECT COUNT(*) FROM auth_attempts WHERE identifier_hash=?",
                                      (hashlib.sha256(b"legacy@example.test").hexdigest(),)).fetchone()[0]
                assert migrated == 1
            created_admin = client.post("/api/auth/signup", json={"display_name": "Local Admin", "email": "admin@example.test", "password": "LocalStrongPassphrase2026"})
            assert created_admin.status_code == 201, created_admin.text
            admin_user = created_admin.json()["user"]
            assert admin_user["role"] == "administrator" and admin_user["status"] == "active"
            csrf = created_admin.json()["csrfToken"]
            assert client.get("/api/auth/me").json()["user"]["id"] == admin_user["id"]
            assert client.post("/api/auth/logout").status_code == 403
            client.post("/api/auth/login", json={"email": "admin@example.test", "password": "wrong"})
            with store.connect() as db:
                attempt = db.execute("SELECT * FROM auth_attempts ORDER BY attempted_at DESC LIMIT 1").fetchone()
                assert attempt and "identifier_hash" in attempt.keys() and "email" not in attempt.keys()
            pending = client.post("/api/auth/signup", json={"display_name": "Local Investigator", "email": "investigator@example.test", "password": "InvestigatorPassphrase2026"})
            assert pending.status_code == 202 and pending.json()["approvalRequired"] is True
            assert client.post("/api/auth/login", json={"email": "investigator@example.test", "password": "InvestigatorPassphrase2026"}).status_code == 403
            account = next(row for row in client.get("/api/auth/users").json() if row["email"] == "investigator@example.test")
            assert client.patch(f"/api/auth/users/{account['id']}", json={"status": "active"}, headers={"X-CSRF-Token": csrf}).status_code == 200
            signed_in = client.post("/api/auth/login", json={"email": "investigator@example.test", "password": "InvestigatorPassphrase2026"})
            assert signed_in.status_code == 200
            assert client.get("/api/clips").status_code == 200
            assert client.get("/api/auth/users").status_code == 403
            assert client.get("/api/security/overview").status_code == 403
            assert client.post("/api/security/evidence-check", headers={"X-CSRF-Token": signed_in.json()["csrfToken"]}, json={}).status_code == 403
            client.post("/api/auth/logout", headers={"X-CSRF-Token": signed_in.json()["csrfToken"]})
            admin_login = client.post("/api/auth/login", json={"email": "admin@example.test", "password": "LocalStrongPassphrase2026"})
            assert admin_login.status_code == 200
            csrf = admin_login.json()["csrfToken"]
            assert len(client.get("/api/cameras").json()) == 4
            posture = client.get("/api/security/overview")
            assert posture.status_code == 200, posture.text
            assert posture.json()["database"]["integrity"] == "ok"
            permissions = posture.json()["database"]["filePermissions"]
            if os.name == "nt":
                assert permissions == {"restricted": False, "mode": "Review Windows ACL"}
            else:
                assert permissions["restricted"] is True
            assert posture.json()["accounts"]["failedSignins24h"] >= 1

            headers = {"Content-Type": "application/octet-stream", "X-CSRF-Token": csrf}
            rejected = client.post("/api/clips?filename=notes.txt", content=b"not video", headers=headers)
            assert rejected.status_code == 415

            uploaded = client.post(
                "/api/clips?filename=synthetic-atm.mp4&camera_id=ATM-02",
                content=fixture.read_bytes(),
                headers=headers,
            )
            assert uploaded.status_code == 201, uploaded.text
            clip = uploaded.json()
            upload_audit = next(row for row in client.get("/api/audit").json() if row["action"] == "clip.uploaded")
            assert f"operator={admin_user['id']}" in upload_audit["note"]
            assert clip["cameraId"] == "ATM-02" and clip["duration"] >= 7.5
            assert clip["normalized"] is True and clip["previewReady"] is True
            assert clip["playbackCodec"].lower() in {"avc1", "h264"}
            assert client.get(clip["videoUrl"]).headers["content-type"].startswith("video/mp4")
            assert client.get(clip["videoUrl"]).headers["cache-control"] == "no-store"
            assert clip["sha256"] == hashlib.sha256(fixture.read_bytes()).hexdigest()
            original_download = client.get(clip["originalUrl"])
            assert original_download.status_code == 200 and original_download.content == fixture.read_bytes()
            assert client.get(clip["posterUrl"]).status_code == 200
            with store.connect() as db:
                media_row = db.execute("SELECT path,source_path FROM clips WHERE id=?", (clip["id"],)).fetchone()
                playable_path, source_path = Path(media_row["path"]), Path(media_row["source_path"])
            original_bytes = playable_path.read_bytes()
            original_source_bytes = source_path.read_bytes()
            assert client.get(f"/api/clips/{clip['id']}/integrity").json()["verified"] is True
            playable_path.write_bytes(original_bytes + b"tamper")
            assert client.get(f"/api/clips/{clip['id']}/integrity").json()["verified"] is False
            sweep = client.post("/api/security/evidence-check", headers={"X-CSRF-Token": csrf}, json={"clip_ids": [clip["id"]]})
            assert sweep.status_code == 200 and sweep.json()["mismatches"][0]["analysisMatches"] is False
            playable_path.write_bytes(original_bytes)
            assert client.get(f"/api/clips/{clip['id']}/integrity").json()["verified"] is True
            assert client.get("/api/clips").json()[0]["cameraId"] == "ATM-02"
            sweep = client.post("/api/security/evidence-check", headers={"X-CSRF-Token": csrf}, json={})
            assert sweep.status_code == 200 and sweep.json()["checked"] == 1 and sweep.json()["verified"] == 1

            unverified_block = client.post("/api/analyses", headers={"X-CSRF-Token": csrf}, json={"clip_id": clip["id"], "transaction_time": "00:00:04"})
            assert unverified_block.status_code == 409
            unverified_record = client.post(f"/api/clips/{clip['id']}/bank-fingerprint", headers={"X-CSRF-Token": csrf}, json={"sha256": ""})
            assert unverified_record.status_code == 200 and unverified_record.json()["bankFingerprint"]["status"] == "unverified"
            invalid_unverified_scan = client.post("/api/analyses", headers={"X-CSRF-Token": csrf}, json={"clip_id": clip["id"], "transaction_time": "99:99:99", "allow_unverified": True})
            assert invalid_unverified_scan.status_code == 422
            mismatch = client.post(f"/api/clips/{clip['id']}/bank-fingerprint", headers={"X-CSRF-Token": csrf}, json={"sha256": "0" * 64})
            assert mismatch.status_code == 200 and mismatch.json()["bankFingerprint"]["status"] == "mismatch"
            mismatch_block = client.post("/api/analyses", headers={"X-CSRF-Token": csrf}, json={"clip_id": clip["id"], "transaction_time": "00:00:04", "allow_unverified": True})
            assert mismatch_block.status_code == 409
            verified = client.post(f"/api/clips/{clip['id']}/bank-fingerprint", headers={"X-CSRF-Token": csrf}, json={"sha256": clip["sha256"]})
            assert verified.status_code == 200 and verified.json()["bankFingerprint"]["status"] == "match"
            source_path.write_bytes(original_source_bytes + b"source tamper")
            source_tamper_block = client.post("/api/analyses", headers={"X-CSRF-Token": csrf}, json={"clip_id": clip["id"], "transaction_time": "00:00:04"})
            assert source_tamper_block.status_code == 409
            source_path.write_bytes(original_source_bytes)
            bad_time = client.post("/api/analyses", headers={"X-CSRF-Token": csrf}, json={"clip_id": clip["id"], "transaction_time": "99:99:99"})
            assert bad_time.status_code == 422
            created = client.post("/api/analyses", headers={"X-CSRF-Token": csrf}, json={
                "clip_id": clip["id"], "transaction_time": "00:00:04", "window_seconds": 5,
                "transaction_ref": "SYNTH-TXN-0042",
            })
            assert created.status_code == 202, created.text
            analysis_id = created.json()["id"]
            deadline = time.time() + 90
            analysis_result = None
            while time.time() < deadline:
                analysis_result = client.get(f"/api/analyses/{analysis_id}").json()
                if analysis_result["status"] in {"completed", "failed"}:
                    break
                time.sleep(0.25)
            assert analysis_result and analysis_result["status"] == "completed", analysis_result
            assert analysis_result["result"]["sampledFrames"] > 0
            assert analysis_result["result"]["windowStart"] == 0
            completed_audit = next(row for row in client.get("/api/audit").json() if row["action"] == "analysis.completed")
            assert f"operator={admin_user['id']}" in completed_audit["note"]

            # Synthetic fixture rows exercise the review/search/export routes without real identities.
            second = client.post(
                "/api/clips?filename=synthetic-atm-2.mp4&camera_id=ATM-03",
                # A valid MP4 free box gives this synthetic source a distinct hash.
                content=fixture.read_bytes() + bytes.fromhex("0000000866726565"),
                headers=headers,
            ).json()
            assert second["sha256"] != clip["sha256"]
            second_analysis = uuid.uuid4().hex
            stamp = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())
            image_path = Path(temp) / "synthetic-crop.jpg"
            cap = cv2.VideoCapture(str(fixture))
            ok, frame = cap.read()
            cap.release()
            assert ok and cv2.imwrite(str(image_path), frame)
            descriptor = [0.08838835] * 128
            candidate_ids = [uuid.uuid4().hex, uuid.uuid4().hex]
            with store.connect() as db:
                db.execute("""INSERT INTO analyses(id,clip_id,transaction_time,time_mode,clip_start_time,transaction_ref,
                              case_ref,window_seconds,status,result_json,error,created_at,updated_at)
                              VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                           (second_analysis, second["id"], "00:00:04", "clip", "", "SYNTH-2", "FIR-TEST-01", 5,
                            "completed", "{}", "", stamp, stamp))
                for candidate_id, clip_id, analysis_fk in [
                    (candidate_ids[0], clip["id"], analysis_id),
                    (candidate_ids[1], second["id"], second_analysis),
                ]:
                    db.execute("""INSERT INTO candidates(id,analysis_id,clip_id,frame_seconds,track_id,score,
                        sharpness,illumination,face_size,pose,confidence,flags_json,image_path,descriptor_json)
                        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                        (candidate_id, analysis_fk, clip_id, 3.5, 1, 82.0, 82, 91, 77, 88, .93,
                         json.dumps([]), str(image_path), json.dumps(descriptor)))

            geometry = client.get(f"/api/analyses/{analysis_id}/geometry")
            assert geometry.status_code == 200, geometry.text
            geometry_payload = geometry.json()
            assert geometry_payload["sourceEvidence"]["sha256"] == clip["sha256"]
            assert geometry_payload["frames"]
            legacy_frame = next(item for item in geometry_payload["frames"] if item["candidateId"] == candidate_ids[0])
            assert {region["region"] for region in legacy_frame["regions"]} == {
                "forehead", "eyes", "nose", "cheeks", "mouth", "chin", "jawline",
            }
            assert all(region["status"] == "unavailable" for region in legacy_frame["regions"])

            reviewed = client.patch(f"/api/candidates/{candidate_ids[0]}/review", headers={"X-CSRF-Token": csrf},
                                    json={"status": "selected", "note": "Synthetic review check"})
            assert reviewed.status_code == 200
            search = client.post("/api/search", headers={"X-CSRF-Token": csrf}, json={"candidate_id": candidate_ids[0]})
            assert search.status_code == 200 and search.json()["matches"][0]["similarity"] > 99
            assert "not identity verification" in search.json()["notice"]
            with store.connect() as db:
                db.execute("UPDATE clips SET sha256=? WHERE id=?", (clip["sha256"], second["id"]))
            duplicate_search = client.post("/api/search", headers={"X-CSRF-Token": csrf}, json={"candidate_id": candidate_ids[0]})
            assert duplicate_search.status_code == 200
            assert any(hit["clipId"] == second["id"] and hit["sameSourceVideo"] for hit in duplicate_search.json()["matches"])
            assert all(hit["clipId"] != clip["id"] for hit in duplicate_search.json()["matches"])
            with store.connect() as db:
                db.execute("UPDATE clips SET sha256=? WHERE id=?", (second["sha256"], second["id"]))
            pdf = client.get(f"/api/evidence/{analysis_id}.pdf")
            assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF"), (pdf.status_code, pdf.text[:500])
            if os.environ.get("DRISHTI_SMOKE_PDF_OUT"):
                Path(os.environ["DRISHTI_SMOKE_PDF_OUT"]).write_bytes(pdf.content)
            assert "forensic-evidence-sheet-" in pdf.headers.get("content-disposition", "")
            assert client.get(f"/api/evidence/{analysis_id}.pdf").content.startswith(b"%PDF")
            assert client.get(f"/api/evidence/{analysis_id}/bsa63.pdf").status_code == 404
            assert client.get(f"/api/evidence/{analysis_id}/bundle.zip").status_code == 404
            import csv, io
            manifest_csv = client.get(f"/api/evidence/{analysis_id}/manifest.csv")
            assert manifest_csv.status_code == 200
            actual_header = next(csv.reader(io.StringIO(manifest_csv.text)))
            actual_header[0] = actual_header[0].removeprefix("\ufeff")
            with (ROOT / "PS04_demo_data/00_format_samples/clip_manifest_TEMPLATE.csv").open(encoding="utf-8", newline="") as template:
                template_header = next(csv.reader(template))
                assert actual_header == template_header, (actual_header, template_header)
            assert client.get("/api/journal/sample.txt").status_code == 200
            from backend.main import _parse_journal_entries
            sample_ej = (ROOT / "PS04_demo_data/00_format_samples/ej_journal_FORMAT_SAMPLE.txt").read_text(encoding="utf-8")
            ej_rows = _parse_journal_entries(sample_ej, "ATM-01")
            assert len(ej_rows) == 4, ej_rows
            assert ej_rows[1]["txn_ref"] == "628713004512" and "CASH TAKEN" in ej_rows[1]["status"]
            assert ej_rows[2]["txn_ref"] == "628713004513" and "RESP 55 FAIL" in ej_rows[2]["status"]
            assert client.get("/api/dossier").status_code == 200
            assert client.put("/api/dossier", headers={"X-CSRF-Token": csrf}, json={"fir_number": "FIR-01/2026", "ncrp_ack": "1930-998811", "loss_inr": 45000}).status_code == 200
            assert client.get("/api/security/compliance-report.json").status_code == 200
            enhanced_res = client.get(f"/api/candidates/{candidate_ids[0]}/enhanced")
            assert enhanced_res.status_code == 200 and enhanced_res.headers.get("x-forensic-enhancement")
            # Exercise the same local enhancement API called by the Drishti UI.
            # Use a deterministic detector row so the synthetic non-face video
            # fixture can validate the full decode/rank/upscale/label/encode path.
            from unittest.mock import patch
            fake_face = np.array([[320, 190, 180, 170, 365, 240, 455, 240,
                                   410, 275, 375, 320, 445, 320, .99]], dtype=np.float32)
            with patch("backend.analysis.new_face_detector", return_value=lambda _image: fake_face):
                review_image = client.post("/api/face-enhancement", headers={"X-CSRF-Token": csrf}, json={
                    "candidate_ids": [candidate_ids[0]], "same_person_confirmed": True, "single_track": True,
                })
            assert review_image.status_code == 200, review_image.text
            review_payload = review_image.json()
            assert review_payload["fused"] is False and review_payload["bestOriginal"]["id"] == candidate_ids[0]
            assert review_payload["imageUrl"].startswith("data:image/png;base64,")
            enhanced_png = base64.b64decode(review_payload["imageUrl"].split(",", 1)[1])
            decoded_review = cv2.imdecode(np.frombuffer(enhanced_png, dtype=np.uint8), cv2.IMREAD_COLOR)
            assert decoded_review is not None and decoded_review.shape[1] == 1280
            # A valid locally processed image is returned even if optional FSRCNN weights are unavailable.
            assert decoded_review.shape[0] > 0
            full_analysis = client.get(f"/api/analyses/{analysis_id}").json()
            assert len(full_analysis["persons"]) >= 1
            person_export = client.get(
                f"/api/analyses/{analysis_id}/persons/{full_analysis['persons'][0]['id']}/frames.zip"
            )
            assert person_export.status_code == 200
            with zipfile.ZipFile(io.BytesIO(person_export.content)) as archive:
                exported_files = set(archive.namelist())
                assert "frame-manifest.json" in exported_files
                assert any(name.startswith("review-frames/") for name in exported_files)
                assert any(name.startswith("face-crops/") for name in exported_files)
            redacted_res = client.get(f"/api/candidates/{candidate_ids[0]}/frame-redacted")
            assert redacted_res.status_code == 200 and redacted_res.content[:2] == b"\xff\xd8"

            manifest_res = client.get(f"/api/evidence/{analysis_id}/manifest.json")
            assert manifest_res.status_code == 200
            manifest_json = manifest_res.json()
            assert manifest_json["seal"]["algorithm"] == "HMAC-SHA256"
            assert client.post("/api/security/verify-manifest", headers={"X-CSRF-Token": csrf}, json={"manifest": manifest_json}).json()["verified"] is True
            tampered_manifest = json.loads(json.dumps(manifest_json))
            tampered_manifest["caseRef"] = "TAMPERED"
            assert client.post("/api/security/verify-manifest", headers={"X-CSRF-Token": csrf}, json={"manifest": tampered_manifest}).json()["verified"] is False

            assert client.get("/api/dvr-guidance").status_code == 200
            streams_res = client.get("/api/streams")
            assert streams_res.status_code == 200 and len(streams_res.json()["streams"]) == 4
            assert client.get("/api/streams/CAM-01/frame.jpg").status_code == 200
            assert client.post("/api/streams/CAM-01/source", headers={"X-CSRF-Token": csrf}, json={"source": "bad://url"}).status_code == 422
            assert client.post("/api/streams/CAM-01/source", headers={"X-CSRF-Token": csrf}, json={"source": "http://127.0.0.1:8080/video"}).status_code == 200
            assert client.post("/api/streams/CAM-01/source", headers={"X-CSRF-Token": csrf}, json={"source": "default"}).status_code == 200
            assert client.post("/api/streams/toggle", headers={"X-CSRF-Token": csrf}, json={"running": True}).json()["running"] is True
            assert client.post("/api/streams/toggle", headers={"X-CSRF-Token": csrf}, json={"running": False}).json()["running"] is False

            # Live auto-evidence capture into SQLite DB & repeat-appearance SFace alert verification
            from backend import streams as stream_mod

            stream_mod.manager.invalidate_evidence_cache()
            test_emb = [round(1.0 / (128 ** 0.5), 6)] * 128
            ev1 = stream_mod.manager.record_live_face(
                "CAM-01", frame, None, frame, test_emb, "sface_128d", 84.0, [], occurred_at="2026-11-27T04:00:00+00:00"
            )
            assert ev1 and ev1["isNew"] is True and ev1["appearanceCount"] == 1
            ev2 = stream_mod.manager.record_live_face(
                "CAM-02", frame, None, frame, test_emb, "sface_128d", 88.0, [], occurred_at="2026-11-27T04:00:10+00:00"
            )
            assert ev2 and ev2["isRepeatAlert"] is True and ev2["appearanceCount"] == 2
            live_list = client.get("/api/live-evidence")
            assert live_list.status_code == 200
            assert live_list.json()["summary"]["totalSubjects"] == 1
            assert live_list.json()["summary"]["repeatSubjects"] == 1
            live_id = ev1["identityId"]
            assert client.get(f"/api/live-evidence/{live_id}/image").status_code == 200
            assert client.patch(f"/api/live-evidence/{live_id}", headers={"X-CSRF-Token": csrf}, json={"label": "Repeat Visitor A"}).status_code == 200
            promoted = client.post(f"/api/live-evidence/{live_id}/watchlist", headers={"X-CSRF-Token": csrf}, json={"label": "Promoted Suspect"})
            assert promoted.status_code == 201
            assert client.delete(f"/api/watchlist/{promoted.json()['id']}", headers={"X-CSRF-Token": csrf}).status_code == 200
            assert client.get("/api/live-incidents").status_code == 200
            assert client.delete(f"/api/live-evidence/{live_id}", headers={"X-CSRF-Token": csrf}).status_code == 200
            assert client.post("/api/live-evidence/clear", headers={"X-CSRF-Token": csrf}).status_code == 200

            # Separate Security Portal & Two-Stage Escalation verification (Rule 1 Silent -> Rule 2 Breach -> P1->P2->P3)
            from security_portal import store as portal_store
            assert client.get("/sec-api/health").status_code == 200
            pre_me = client.get("/sec-api/auth/me")
            assert pre_me.status_code == 200 and pre_me.json()["authenticated"] is False
            seed_res = client.post("/sec-api/auth/demo-seed")
            assert seed_res.status_code == 200
            # Bridge authentication check
            assert client.post("/sec-api/bridge/event", json={
                "camera_id": "CAM-01", "atm_id": "ATM-01", "stage": "observe",
                "rule_code": "RULE_1_CONCEALMENT", "incident_kind": "rule1.helmet_entry", "summary": "Test",
            }).status_code == 401
            svc_headers = {"X-Drishti-Service-Key": portal_store.bridge_service_key()}
            obs_res = client.post("/sec-api/bridge/event", headers=svc_headers, json={
                "camera_id": "CAM-01", "atm_id": "ATM-01", "stage": "observe",
                "rule_code": "RULE_1_CONCEALMENT", "incident_kind": "rule1.helmet_entry",
                "summary": "Person wearing helmet entered ATM-01",
            })
            assert obs_res.status_code == 200 and obs_res.json()["siren"] is False
            esc_res = client.post("/sec-api/bridge/event", headers=svc_headers, json={
                "camera_id": "CAM-01", "atm_id": "ATM-01", "stage": "escalate",
                "rule_code": "RULE_2_ATM_TAMPER_OR_FORCE", "incident_kind": "stream.atm_breach_alert",
                "severity": "critical", "summary": "Suspicious machine shaking/tampering at ATM-01",
            })
            assert esc_res.status_code == 200 and esc_res.json()["priority"] == 1 and esc_res.json()["siren"] is True
            alert_id = esc_res.json()["alertId"]
            # Guard OTP login + RBAC + Aadhaar sandbox verification
            otp_req = client.post("/sec-api/auth/otp/request", json={"identifier": "EMP-GRD-101"}).json()
            guard_login = client.post("/sec-api/auth/otp/verify", json={"challenge_id": otp_req["challengeId"], "otp": otp_req["demoOtpHint"]})
            assert guard_login.status_code == 200
            p_csrf = guard_login.json()["csrfToken"]
            assert len(client.get("/sec-api/guards").json()) == 1  # Guard sees only own profile
            assert client.post("/sec-api/rules/rule-1-concealment", headers={"X-Portal-CSRF": p_csrf}, json={"enabled": False}).status_code in (403, 405)
            ekyc_req = client.post("/sec-api/guards/guard-101/aadhaar-otp/request", headers={"X-Portal-CSRF": p_csrf}, json={"aadhaar_input": "999988884821"}).json()
            assert ekyc_req["aadhaarMasked"] == "XXXX-XXXX-4821"
            ekyc_ver = client.post("/sec-api/guards/guard-101/aadhaar-otp/verify", headers={"X-Portal-CSRF": p_csrf}, json={"challenge_id": ekyc_req["challengeId"], "otp": ekyc_req["demoOtpHint"]})
            assert ekyc_ver.status_code == 200 and ekyc_ver.json()["aadhaarVerified"] is True
            assert client.post(f"/sec-api/alerts/{alert_id}/escalate", headers={"X-Portal-CSRF": p_csrf}).json()["priority"] == 2
            assert client.post(f"/sec-api/alerts/{alert_id}/acknowledge", headers={"X-Portal-CSRF": p_csrf}).json()["status"] == "acknowledged"
            assert client.post(f"/sec-api/alerts/{alert_id}/resolve", headers={"X-Portal-CSRF": p_csrf}).json()["status"] == "resolved"
            assert client.post(f"/sec-api/alerts/{alert_id}/acknowledge", headers={"X-Portal-CSRF": p_csrf}).status_code == 409
            assert client.post(f"/sec-api/alerts/{alert_id}/escalate", headers={"X-Portal-CSRF": p_csrf}).status_code == 409

            journal_res = client.post(
                "/api/journal/match",
                headers={"X-CSRF-Token": csrf},
                json={
                    "clip_id": clip["id"],
                    "clip_start_time": "2026-11-26T14:20:00+00:00",
                    "csv_text": "timestamp,txn_ref,atm_id,status\n2026-11-26T14:20:03+00:00,TXN-1,ATM-02,DISPUTED\n",
                    "window_seconds": 5,
                    "auto_queue": False,
                },
            )
            assert journal_res.status_code == 200 and journal_res.json()["inClipCount"] == 1
            assert client.get("/api/audit/export?format=csv").status_code == 200
            assert client.get("/api/audit/export?format=json").status_code == 200
            wl = client.post("/api/watchlist", headers={"X-CSRF-Token": csrf}, json={"candidate_id": candidate_ids[0], "label": "Suspect-Demo", "case_ref": "FIR-1"})
            assert wl.status_code == 201
            wl_id = wl.json()["id"]
            assert len(client.get("/api/watchlist").json()) == 1
            assert client.get(f"/api/watchlist/{wl_id}/image").status_code == 200
            journey = client.get("/api/cases/journey")
            assert journey.status_code == 200 and "readinessScore" in journey.json()
            assert client.delete(f"/api/watchlist/{wl_id}", headers={"X-CSRF-Token": csrf}).status_code == 200
            assert client.post("/api/events/clear-stream-alerts", headers={"X-CSRF-Token": csrf}).status_code == 200
            backup = client.post("/api/security/database-backups", headers={"X-CSRF-Token": csrf}, json={"passphrase": "SecureBackupPassphrase2026"})
            assert backup.status_code == 201, backup.text
            encrypted_copy = client.get(backup.json()["downloadUrl"])
            assert encrypted_copy.status_code == 200 and encrypted_copy.content.startswith(MAGIC)
            plaintext = decrypt_snapshot(encrypted_copy.content, "SecureBackupPassphrase2026")
            restored = sqlite3.connect(":memory:")
            restored.deserialize(plaintext)
            assert restored.execute("PRAGMA quick_check").fetchone()[0] == "ok"
            restored.close()
            try:
                decrypt_snapshot(encrypted_copy.content, "wrong backup passphrase")
                raise AssertionError("Wrong backup passphrase was accepted.")
            except ValueError:
                pass
            restore_target = Path(temp) / "restore-target" / "drishti.sqlite3"
            restore_target.parent.mkdir(parents=True)
            restore_target.write_bytes(b"prior database placeholder")
            with store.connect() as db:
                backup_filename = db.execute("SELECT filename FROM security_backups WHERE id=?", (backup.json()["id"],)).fetchone()[0]
            backup_path = store.BACKUPS / backup_filename
            restore_backup(backup_path, "SecureBackupPassphrase2026", restore_target)
            with closing(sqlite3.connect(restore_target)) as checked_restore:
                assert checked_restore.execute("PRAGMA quick_check").fetchone()[0] == "ok"
            assert restore_target.with_name("drishti.sqlite3.pre-restore").read_bytes() == b"prior database placeholder"
            restored_digest = hashlib.sha256(restore_target.read_bytes()).hexdigest()
            try:
                restore_backup(backup_path, "incorrect passphrase", restore_target)
                raise AssertionError("Restore accepted an incorrect passphrase.")
            except ValueError:
                pass
            assert hashlib.sha256(restore_target.read_bytes()).hexdigest() == restored_digest
            assert client.get("/api/security/overview").json()["backup"]["id"] == backup.json()["id"]
            assert client.get("/api/events").status_code == 200
            assert any(row["action"] == "candidate.selected" for row in client.get("/api/audit").json())
            assert client.get("/api/audit/integrity").json()["verified"] is True
            with store.connect() as db:
                changed = db.execute("SELECT id,note FROM audit_log ORDER BY rowid LIMIT 1").fetchone()
                db.execute("UPDATE audit_log SET note='tampered test record' WHERE id=?", (changed["id"],))
            assert client.get("/api/audit/integrity").json()["verified"] is False
            with store.connect() as db:
                db.execute("UPDATE audit_log SET note=? WHERE id=?", (changed["note"], changed["id"]))
            assert client.get("/api/audit/integrity").json()["verified"] is True
            assert client.get("/api/reports").status_code == 200
            assert client.delete(f"/api/clips/{clip['id']}", headers={"X-CSRF-Token": csrf}).status_code == 200
            assert client.get(f"/api/clips/{clip['id']}/video").status_code == 404

        print("PASS: account bootstrap, approval, login/RBAC/CSRF, redacted auth throttling, SQLite checks,")
        print("      evidence integrity sweep, encrypted DB backup/restore and passphrase validation, upload, 4 channels, metadata,")
        print("      SHA-256/tamper check, timestamp validation,")
        print("      person/face analysis, geometry source observations, candidate review/search, local best-frame enhancement, person frame ZIP export,")
        print("      audit tamper check, report, PDF export, and delete.")


if __name__ == "__main__":
    run()
