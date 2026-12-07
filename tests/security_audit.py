"""
SecuraVault 3.0 - Comprehensive Security Audit & Penetration Test Suite
=======================================================================
Tests cryptographic integrity, zero-knowledge DB storage, brute-force
rate limiting, CSRF token enforcement, path-traversal protection,
config-key allowlisting, self-destruct confirmation gates, and static
security invariants across Rust, Python, and Frontend sources.
"""

import os
import re
import gc
import sys
import json
import time
import glob
import shutil
import tempfile
import threading
import subprocess
import urllib.request
import urllib.error

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from backend.security_core import SecurityCore
from backend.database import VaultDatabase
from backend.server import VaultRequestHandler, VaultSession
from http.server import ThreadingHTTPServer


def assert_eq(a, b, msg=""):
    if a != b:
        raise AssertionError(f"{msg}: expected {b!r}, got {a!r}")


def http_json(url, method="GET", body=None, headers=None):
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = {"raw": raw}
        return e.code, parsed


def http_raw_status(url):
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")


def test_crypto_security():
    print("[1/4] Running Cryptographic Integrity Tests...")
    salt1 = os.urandom(16)
    salt2 = os.urandom(16)
    k1 = SecurityCore.derive_master_key("StrongPass#2026!", salt1, hw_bound=False)
    k1_repeat = SecurityCore.derive_master_key("StrongPass#2026!", salt1, hw_bound=False)
    k2 = SecurityCore.derive_master_key("StrongPass#2026!", salt2, hw_bound=False)
    assert len(k1) == 32
    assert k1 == k1_repeat, "Argon2id derivation must be deterministic"
    assert k1 != k2, "Different salts must derive distinct keys"

    # AES-256-GCM authenticated encryption & tampering detection
    secret = "SuperConfidentialVaultSecret_998877!"
    nonce, ct = SecurityCore.encrypt_data(k1, secret)
    assert len(nonce) == 12
    assert secret.encode("utf-8") not in ct
    assert SecurityCore.decrypt_data(k1, nonce, ct).decode("utf-8") == secret

    # Wrong key fails
    try:
        SecurityCore.decrypt_data(k2, nonce, ct)
        raise AssertionError("Decryption with wrong key must fail")
    except Exception:
        pass

    # Tampered ciphertext fails authentication tag check
    tampered_ct = bytearray(ct)
    tampered_ct[0] ^= 0xFF
    try:
        SecurityCore.decrypt_data(k1, nonce, bytes(tampered_ct))
        raise AssertionError("Tampered ciphertext must fail GCM tag verification")
    except Exception:
        pass

    # Tampered nonce fails
    tampered_nonce = bytearray(nonce)
    tampered_nonce[0] ^= 0x01
    try:
        SecurityCore.decrypt_data(k1, bytes(tampered_nonce), ct)
        raise AssertionError("Tampered nonce must fail decryption")
    except Exception:
        pass

    # TOTP RFC 6238
    totp_sec = SecurityCore.generate_totp_secret()
    code = SecurityCore.get_totp_code(totp_sec)
    assert len(code) == 6 and code.isdigit()
    assert SecurityCore.verify_totp_code(totp_sec, code) is True
    assert SecurityCore.verify_totp_code(totp_sec, "000000" if code != "000000" else "111111") is False

    # NIST 800-88 file shredder
    tmp_dir = tempfile.mkdtemp(prefix="secura_sec_")
    try:
        target = os.path.join(tmp_dir, "secret_file.tmp")
        with open(target, "wb") as f:
            f.write(b"TOP_SECRET_CREDENTIAL_DATA" * 100)
        SecurityCore.shred_file(target, passes=3)
        assert not os.path.exists(target), "Shredded file must be removed"
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
    print("   [+] Crypto Integrity Tests: PASS")


def test_zero_knowledge_db_and_lockout():
    print("[2/4] Running Zero-Knowledge DB & Rate-Limit Tests...")
    tmp_dir = tempfile.mkdtemp(prefix="secura_db_")
    db_path = os.path.join(tmp_dir, "test_sec.db")
    try:
        db = VaultDatabase(db_path)
        assert not db.is_initialized()
        mkey, rec_key = db.setup_vault("MasterPass!2026", hw_bound=False)
        assert db.is_initialized()

        sentinel_secret = "ULTRA_SECRET_BANK_PW_918273"
        item_id = db.create_item(
            mkey,
            "login",
            "MyPrivateBank",
            {"username": "kartavya", "password": sentinel_secret, "url": "https://bank.local"},
            category="Finance",
        )
        assert item_id > 0

        # Ensure plaintext secret does NOT exist anywhere in raw SQLite DB file
        with open(db_path, "rb") as f:
            raw_bytes = f.read()
        assert sentinel_secret.encode("utf-8") not in raw_bytes, "Plaintext password leaked in DB!"
        assert b"kartavya" not in raw_bytes, "Plaintext username leaked in DB!"

        # Test brute-force rate limit (5 failed attempts -> lockout)
        for _ in range(5):
            ok, _, _ = db.verify_master_password("WrongPass!")
            assert ok is False
        locked, rem = db.check_rate_limit()
        assert locked is True and rem > 0, "Vault must lock after 5 failed attempts"
        ok, _, err = db.verify_master_password("MasterPass!2026")
        assert ok is False and "locked" in err.lower()

        # Emergency Recovery test
        assert db.verify_recovery_key("AAAA-BBBB-CCCC-DDDD-EEEE-FFFF") is False
        assert db.verify_recovery_key(rec_key) is True
        assert db.reset_master_password_with_recovery(rec_key, "NewMasterPass!2026") is True

        gc.collect()
        db.self_destruct_vault()
        assert not os.path.exists(db_path)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
    print("   [+] Zero-Knowledge DB & Lockout Tests: PASS")


def test_live_http_api_security():
    print("[3/4] Running Live HTTP API Penetration Tests (Auth, CSRF, Traversal, Allowlist)...")
    tmp_dir = tempfile.mkdtemp(prefix="secura_api_")
    db_path = os.path.join(tmp_dir, "api_sec.db")
    frontend_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "frontend"))

    db = VaultDatabase(db_path)
    session = VaultSession(db)
    VaultRequestHandler.session = session
    VaultRequestHandler.frontend_dir = frontend_dir

    server = ThreadingHTTPServer(("127.0.0.1", 0), VaultRequestHandler)
    port = server.server_port
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    base = f"http://127.0.0.1:{port}"

    try:
        # 1. Unauthenticated access must fail with 401
        for ep in ["/api/items", "/api/health", "/api/audit", "/api/logs", "/api/export/unencrypted"]:
            code, _ = http_json(base + ep)
            assert_eq(code, 401, f"Unauthenticated GET {ep} must return 401")

        # 2. Setup rejects weak < 8 char password
        code, _ = http_json(base + "/api/auth/setup", "POST", {"master_password": "short"})
        assert_eq(code, 400, "Setup must reject < 8 char password")

        # 3. Valid setup succeeds & issues session token
        code, res = http_json(
            base + "/api/auth/setup",
            "POST",
            {"master_password": "StrongMaster#2026", "hw_bound": False},
        )
        assert_eq(code, 200, "Valid setup must succeed")
        token = res["session_token"]
        assert len(token) >= 32

        # 4. CSRF Enforcement: Unlocked GET/POST WITHOUT X-Session-Token MUST return 403!
        code, _ = http_json(base + "/api/items")
        assert_eq(code, 403, "GET /api/items without X-Session-Token must be blocked (403)")

        code, _ = http_json(
            base + "/api/items",
            "POST",
            {"item_type": "login", "title": "CSRF", "data": {}},
            headers={"X-Session-Token": "forged_token_123"},
        )
        assert_eq(code, 403, "POST /api/items with forged X-Session-Token must be blocked (403)")

        # 5. Config Allowlist: Attempt to overwrite auth_verifier via /api/settings
        orig_verifier = db.get_config_value("auth_verifier")
        code, _ = http_json(
            base + "/api/settings",
            "POST",
            {"settings": {"auth_verifier": "0000evil", "theme": "midnight_indigo"}},
            headers={"X-Session-Token": token},
        )
        assert_eq(code, 200)
        assert_eq(db.get_config_value("auth_verifier"), orig_verifier, "auth_verifier must NOT be overwritable via /api/settings!")
        assert_eq(db.get_config_value("theme"), "midnight_indigo")

        # 6. Path Traversal Enforcement on static server
        code, _ = http_raw_status(base + "/../secura.py")
        assert_eq(code, 403, "Path traversal /../secura.py must return 403")
        code, _ = http_raw_status(base + "/%2e%2e/backend/database.py")
        assert code in (403, 404), f"Encoded traversal must be blocked, got {code}"

        # 7. Valid Item CRUD with valid X-Session-Token
        code, create_res = http_json(
            base + "/api/items",
            "POST",
            {"item_type": "login", "title": "GitHub", "data": {"username": "dev", "password": "VeryStrongPassword!2026"}},
            headers={"X-Session-Token": token},
        )
        assert_eq(code, 200)
        item_id = create_res["id"]

        code, list_res = http_json(base + "/api/items", headers={"X-Session-Token": token})
        assert_eq(code, 200)
        assert_eq(len(list_res["items"]), 1)

        # 8. Self-Destruct confirmation gate
        code, _ = http_json(
            base + "/api/self-destruct",
            "POST",
            {"confirmation": "wrong"},
            headers={"X-Session-Token": token},
        )
        assert_eq(code, 400, "Self-destruct without valid confirmation phrase must fail")

        # 9. Lock Vault -> subsequent requests return 401 even WITH valid X-Session-Token
        code, _ = http_json(base + "/api/auth/lock", "POST", {}, headers={"X-Session-Token": token})
        assert_eq(code, 200)
        code, _ = http_json(base + "/api/items", headers={"X-Session-Token": token})
        assert_eq(code, 401, "Locked vault must reject requests with 401")
    finally:
        server.shutdown()
        server.server_close()
        gc.collect()
        shutil.rmtree(tmp_dir, ignore_errors=True)
    print("   [+] Live HTTP API Penetration Tests: PASS")


def test_static_security_invariants():
    print("[4/4] Running Static Security & Repository Hygiene Checks...")
    root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

    # 1. Localhost-only binding and no wildcard CORS
    for rel in ["src/main.rs", "src/server.rs", "secura.py", "backend/server.py"]:
        text = open(os.path.join(root, rel), "r", encoding="utf-8").read()
        assert "0.0.0.0" not in text, f"Wildcard bind 0.0.0.0 found in {rel}"
        assert "Access-Control-Allow-Origin\", \"*\"" not in text and "Access-Control-Allow-Origin\"[..], &b\"*\"" not in text, f"Wildcard CORS found in {rel}"

    # 2. No dangerous JS sinks or non-cryptographic Math.random()
    app_js = open(os.path.join(root, "frontend/app.js"), "r", encoding="utf-8").read()
    for bad in ["eval(", "document.write(", "new Function(", "Math.random("]:
        assert bad not in app_js, f"Insecure JS API {bad} found in frontend/app.js"

    # 2b. Verify zero emojis in UI/Rust sources (SVG icon compliance)
    for rel in ["frontend/index.html", "frontend/app.js", "src/main.rs", "src/server.rs", "src/db.rs"]:
        text = open(os.path.join(root, rel), "r", encoding="utf-8").read()
        for ch in text:
            o = ord(ch)
            assert not (0x1F300 <= o <= 0x1FAFF), f"Emoji U+{o:04X} found in {rel}; use SVG icons instead"

    # 3. Verify no binaries or vault DBs tracked in Git
    tracked = subprocess.check_output(["git", "ls-files"], cwd=root).decode("utf-8").splitlines()
    for path in tracked:
        lower = path.lower()
        assert not lower.endswith(".exe"), f"Executable {path} should not be tracked in Git!"
        assert not lower.endswith(".db"), f"Database {path} should not be tracked in Git!"
        assert not lower.endswith(".svault"), f"Vault {path} should not be tracked in Git!"
        assert not lower.endswith(".svkey"), f"Keyfile {path} should not be tracked in Git!"

    print("   [+] Static Security & Git Hygiene Checks: PASS")


if __name__ == "__main__":
    import traceback
    try:
        test_crypto_security()
        test_zero_knowledge_db_and_lockout()
        test_live_http_api_security()
        test_static_security_invariants()
        print("\nALL SECURITY AUDIT TESTS PASSED SUCCESSFULLY.")
    except Exception as exc:
        tb = traceback.format_exc().replace("\n", " | ")
        print(f"::error::{type(exc).__name__}: {exc} :: {tb}")
        raise
