"""
SecuraVault 2.0 - Local Secure API & Static File Server
======================================================
- Lightweight, ultra-fast Python ThreadingHTTPServer
- REST API bound strictly to 127.0.0.1
- Local Session Token Auth & Anti-CSRF Protection
- Serves modern cyber-ui static assets
- Safe Memory zeroization on lock/exit
"""

import os
import sys
import hmac
import json
import time
import secrets
import mimetypes
from urllib.parse import urlparse, parse_qs, unquote
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from typing import Optional, Dict, Any, Tuple

from backend.security_core import SecurityCore
from backend.database import VaultDatabase, DB_PATH


class VaultSession:
    """In-memory active session state manager."""
    def __init__(self, db: VaultDatabase):
        self.db = db
        self.master_key: Optional[bytes] = None
        self.session_token: str = secrets.token_hex(24)
        self.last_activity: float = time.time()
        self.pending_mfa: bool = False
        self.mfa_temp_key: Optional[bytes] = None

    def is_unlocked(self) -> bool:
        if self.master_key is None:
            return False
        # Check auto-lock timeout
        auto_lock_mins = int(self.db.get_config_value("auto_lock_minutes", "10"))
        if auto_lock_mins > 0:
            if (time.time() - self.last_activity) > (auto_lock_mins * 60):
                self.lock()
                return False
        return True

    def touch(self):
        self.last_activity = time.time()

    def unlock(self, key: bytes):
        self.master_key = key
        self.last_activity = time.time()
        self.pending_mfa = False
        self.mfa_temp_key = None

    def lock(self):
        if self.master_key:
            SecurityCore.zero_memory(self.master_key)
        if self.mfa_temp_key:
            SecurityCore.zero_memory(self.mfa_temp_key)
        self.master_key = None
        self.mfa_temp_key = None
        self.pending_mfa = False
        self.db.log_event("VAULT_LOCKED", "Vault locked & memory wiped", "INFO")


class VaultRequestHandler(BaseHTTPRequestHandler):
    """Handles REST API and serves static frontend assets."""

    server_version = "SecuraVault/2.0"
    session: VaultSession = None
    frontend_dir: str = ""

    def log_message(self, format, *args):
        # Suppress noisy HTTP request logging to console
        pass

    def _send_json(self, status_code: int, data: Dict[str, Any]):
        response_bytes = json.dumps(data).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(response_bytes)))
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Access-Control-Allow-Origin", f"http://127.0.0.1:{self.server.server_port}")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-Session-Token")
        self.end_headers()
        self.wfile.write(response_bytes)

    def _read_json_body(self) -> Dict[str, Any]:
        try:
            length = int(self.headers.get("Content-Length", 0))
            if length == 0:
                return {}
            raw = self.rfile.read(length).decode("utf-8")
            return json.loads(raw)
        except Exception:
            return {}

    def _verify_csrf_token(self) -> bool:
        token = (self.headers.get("X-Session-Token") or "").strip()
        if not token or not hmac.compare_digest(token, self.session.session_token):
            self._send_json(403, {"error": "Invalid or missing session token."})
            return False
        return True

    def _check_auth(self) -> bool:
        if not self.session.is_unlocked():
            self._send_json(401, {"error": "Vault is locked. Please authenticate."})
            return False
        if not self._verify_csrf_token():
            return False
        self.session.touch()
        return True

    def do_OPTIONS(self):
        self.send_response(200)
        self.send_header("Access-Control-Allow-Origin", f"http://127.0.0.1:{self.server.server_port}")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-Session-Token")
        self.end_headers()

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path

        # API Routes
        if path == "/api/status":
            is_init = self.session.db.is_initialized()
            is_locked = not self.session.is_unlocked()
            is_rate_locked, rate_secs = self.session.db.check_rate_limit()
            theme = self.session.db.get_config_value("theme", "obsidian")
            auto_lock = int(self.session.db.get_config_value("auto_lock_minutes", "10"))
            clip_timeout = int(self.session.db.get_config_value("clipboard_timeout_secs", "30"))
            screen_prot = self.session.db.get_config_value("screen_protection", "1") == "1"
            hw_bound = self.session.db.get_config_value("hw_bound", "0") == "1"
            mfa_enabled = self.session.db.get_config_value("mfa_enabled", "0") == "1"

            self._send_json(200, {
                "initialized": is_init,
                "locked": is_locked,
                "pending_mfa": self.session.pending_mfa,
                "mfa_enabled": mfa_enabled,
                "hw_bound": hw_bound,
                "theme": theme,
                "auto_lock_minutes": auto_lock,
                "clipboard_timeout_secs": clip_timeout,
                "screen_protection": screen_prot,
                "rate_limit": {
                    "locked": is_rate_locked,
                    "remaining_seconds": rate_secs
                },
                "session_token": self.session.session_token
            })
            return

        elif path == "/api/items":
            if not self._check_auth(): return
            items = self.session.db.get_all_items(self.session.master_key)
            self._send_json(200, {"items": items})
            return

        elif path in ("/api/audit", "/api/health"):
            if not self._check_auth(): return
            health = self.session.db.analyze_vault_health(self.session.master_key)
            self._send_json(200, health)
            return

        elif path == "/api/logs":
            if not self._check_auth(): return
            logs = self.session.db.get_audit_logs(limit=150)
            self._send_json(200, {"logs": logs})
            return

        elif path == "/api/tools/totp-secret":
            self._send_json(200, {"secret": SecurityCore.generate_totp_secret()})
            return

        elif path == "/api/export/unencrypted":
            if not self._check_auth(): return
            data_str = self.session.db.export_vault(self.session.master_key, export_format="json")
            self._send_json(200, {"json": data_str, "filename": f"secura_vault_export_{int(time.time())}.json"})
            return

        # Serve Frontend Static Assets
        self._serve_static(path)

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        body = self._read_json_body()

        # ====================
        # AUTHENTICATION
        # ====================
        if path == "/api/auth/setup":
            if self.session.db.is_initialized():
                self._send_json(400, {"error": "Vault is already initialized."})
                return

            password = body.get("master_password", "")
            if len(password) < 8:
                self._send_json(400, {"error": "Password must be at least 8 characters."})
                return

            hw_bound = bool(body.get("hw_bound", False))
            mfa_enabled = bool(body.get("mfa_enabled", False))
            mfa_secret = body.get("mfa_secret", "")

            # If user wants MFA, verify the first code
            if mfa_enabled:
                test_code = body.get("test_code", "")
                if not SecurityCore.verify_totp_code(mfa_secret, test_code):
                    self._send_json(400, {"error": "Invalid 2FA code. Please verify setup."})
                    return

            mkey, rec_key = self.session.db.setup_vault(
                master_password=password,
                hw_bound=hw_bound,
                mfa_enabled=mfa_enabled,
                mfa_secret=mfa_secret
            )
            self.session.unlock(mkey)

            self._send_json(200, {
                "success": True,
                "recovery_key": rec_key,
                "session_token": self.session.session_token
            })
            return

        elif path == "/api/auth/login":
            password = body.get("master_password", "")
            ok, mkey, err = self.session.db.verify_master_password(password)

            if not ok:
                self._send_json(401, {"error": err})
                return

            # Check if 2FA is required
            mfa_enabled = self.session.db.get_config_value("mfa_enabled", "0") == "1"
            mfa_secret = self.session.db.get_config_value("mfa_secret", "")

            if mfa_enabled and mfa_secret:
                totp_code = body.get("totp_code", "").strip()
                if not totp_code:
                    # Require second factor
                    self.session.pending_mfa = True
                    self.session.mfa_temp_key = mkey
                    self._send_json(200, {
                        "success": False,
                        "mfa_required": True,
                        "message": "Enter your 6-digit Authenticator code."
                    })
                    return
                else:
                    if not SecurityCore.verify_totp_code(mfa_secret, totp_code):
                        self._send_json(401, {"error": "Invalid 2FA Authenticator code."})
                        return

            self.session.unlock(mkey)
            self._send_json(200, {
                "success": True,
                "mfa_required": False,
                "session_token": self.session.session_token
            })
            return

        elif path == "/api/auth/totp-verify":
            if not self.session.pending_mfa or not self.session.mfa_temp_key:
                self._send_json(400, {"error": "No pending MFA login."})
                return

            totp_code = body.get("totp_code", "").strip()
            mfa_secret = self.session.db.get_config_value("mfa_secret", "")

            if SecurityCore.verify_totp_code(mfa_secret, totp_code):
                self.session.unlock(self.session.mfa_temp_key)
                self._send_json(200, {"success": True})
            else:
                self._send_json(401, {"error": "Invalid 2FA code."})
            return

        elif path == "/api/auth/recover":
            rec_key = body.get("recovery_key", "")
            new_password = body.get("new_master_password") or body.get("new_password", "")
            if len(new_password) < 8:
                self._send_json(400, {"error": "New password must be at least 8 characters."})
                return

            ok = self.session.db.reset_master_password_with_recovery(rec_key, new_password)
            if ok:
                self._send_json(200, {"success": True, "message": "Master password reset successfully. You can now login."})
            else:
                self._send_json(400, {"error": "Invalid Emergency Recovery Key."})
            return

        elif path == "/api/auth/lock":
            self.session.lock()
            self._send_json(200, {"success": True})
            return

        # ====================
        # VAULT ITEMS CRUD
        # ====================
        elif path in ("/api/items", "/api/items/create"):
            if not self._check_auth(): return
            item_type = body.get("item_type", "login")
            title = body.get("title", "").strip()
            data = body.get("data", {})
            category = body.get("category", "General")
            tags = body.get("tags", "")
            is_fav = bool(body.get("is_favorite", False))

            if not title:
                self._send_json(400, {"error": "Title cannot be empty."})
                return

            new_id = self.session.db.create_item(
                self.session.master_key, item_type, title, data, category, tags, is_fav
            )
            self._send_json(200, {"success": True, "id": new_id})
            return

        elif path == "/api/items/update":
            if not self._check_auth(): return
            item_id = int(body.get("id", 0))
            title = body.get("title", "").strip()
            data = body.get("data", {})
            category = body.get("category", "General")
            tags = body.get("tags", "")
            is_fav = body.get("is_favorite")

            if not title:
                self._send_json(400, {"error": "Title cannot be empty."})
                return

            ok = self.session.db.update_item(
                self.session.master_key, item_id, title, data, category, tags, is_fav
            )
            self._send_json(200, {"success": ok})
            return

        elif path == "/api/items/delete":
            if not self._check_auth(): return
            item_id = int(body.get("id", 0))
            ok = self.session.db.delete_item(item_id)
            self._send_json(200, {"success": ok})
            return

        elif path == "/api/items/favorite":
            if not self._check_auth(): return
            item_id = int(body.get("id", 0))
            fav_state = self.session.db.toggle_favorite(item_id)
            self._send_json(200, {"is_favorite": fav_state})
            return

        # ====================
        # GENERATORS & TOOLS
        # ====================
        elif path == "/api/generate":
            gen_type = body.get("type", "password")
            if gen_type == "passphrase":
                words = int(body.get("num_words", 5))
                sep = body.get("separator", "-")
                cap = bool(body.get("capitalize", True))
                num = bool(body.get("include_number", True))
                result = SecurityCore.generate_passphrase(words, sep, cap, num)
            elif gen_type == "pin":
                pin_len = int(body.get("length", 6))
                result = "".join(secrets.choice("0123456789") for _ in range(pin_len))
            else:
                # Password
                length = int(body.get("length", 18))
                u = bool(body.get("use_upper", True))
                l = bool(body.get("use_lower", True))
                d = bool(body.get("use_digits", True))
                s = bool(body.get("use_symbols", True))
                amb = bool(body.get("exclude_ambiguous", True))
                result = SecurityCore.generate_password(length, u, l, d, s, amb)

            ent = SecurityCore.calculate_entropy(result)
            self._send_json(200, {"result": result, "entropy": ent})
            return

        elif path == "/api/totp/now":
            secret = body.get("secret", "").strip()
            if not secret:
                self._send_json(400, {"error": "Missing secret."})
                return
            code = SecurityCore.get_totp_code(secret)
            remaining = SecurityCore.get_totp_remaining_seconds()
            self._send_json(200, {"code": code, "remaining_seconds": remaining})
            return

        elif path == "/api/totp/new-secret":
            new_sec = SecurityCore.generate_totp_secret()
            self._send_json(200, {"secret": new_sec})
            return

        # ====================
        # SETTINGS & DATA
        # ====================
        elif path == "/api/settings":
            if not self._check_auth(): return
            settings = body.get("settings", {})
            allowed = {"theme", "auto_lock_minutes", "clipboard_timeout_secs", "screen_protection"}
            for k, v in settings.items():
                if k in allowed:
                    self.session.db.set_config_value(k, str(v))
            self._send_json(200, {"success": True})
            return

        elif path == "/api/change-password":
            if not self._check_auth(): return
            new_pwd = body.get("new_password", "")
            hw_bound = bool(body.get("hw_bound", False))
            if len(new_pwd) < 8:
                self._send_json(400, {"error": "New password must be at least 8 characters."})
                return
            new_mkey = self.session.db.change_master_password(self.session.master_key, new_pwd, hw_bound)
            self.session.unlock(new_mkey)
            self._send_json(200, {"success": True})
            return

        elif path == "/api/export":
            if not self._check_auth(): return
            fmt = body.get("format", "json")
            bk_pwd = body.get("password")
            try:
                data_str = self.session.db.export_vault(self.session.master_key, export_format=fmt, backup_password=bk_pwd)
                filename = f"secura_vault_export_{int(time.time())}.{'json' if 'json' in fmt else 'csv'}"
                self._send_json(200, {"data": data_str, "filename": filename})
            except Exception as e:
                self._send_json(400, {"error": str(e)})
            return

        elif path == "/api/import":
            if not self._check_auth(): return
            content = body.get("content", "")
            fmt = body.get("format", "json")
            try:
                count = self.session.db.import_vault(self.session.master_key, content, file_type=fmt)
                self._send_json(200, {"success": True, "count": count})
            except Exception as e:
                self._send_json(400, {"error": str(e)})
            return

        elif path == "/api/settings/theme":
            if not self._check_auth(): return
            theme = body.get("theme", "obsidian")
            self.session.db.set_config_value("theme", str(theme))
            self._send_json(200, {"success": True})
            return

        elif path in ("/api/nuke", "/api/self-destruct"):
            if not self._check_auth(): return
            confirm = body.get("confirmation", "")
            if confirm not in ("DESTROY", "DELETE MY VAULT FOREVER"):
                self._send_json(400, {"error": "Missing destruction confirmation phrase."})
                return
            self.session.lock()
            self.session.db.self_destruct_vault()
            self._send_json(200, {"success": True, "message": "Vault has been permanently shredded."})
            return

        elif path.startswith("/api/items/"):
            if not self._check_auth(): return
            parts = path[len("/api/items/"):].split("/")
            try:
                item_id = int(parts[0])
            except ValueError:
                self._send_json(404, {"error": "Endpoint not found."})
                return
            if len(parts) == 1:
                title = body.get("title", "").strip()
                data = body.get("data", {})
                category = body.get("category", "General")
                tags = body.get("tags", "")
                is_fav = body.get("is_favorite")
                ok = self.session.db.update_item(self.session.master_key, item_id, title, data, category, tags, is_fav)
                self._send_json(200, {"success": ok})
            elif len(parts) == 2 and parts[1] == "delete":
                ok = self.session.db.delete_item(item_id)
                self._send_json(200, {"success": ok})
            elif len(parts) == 2 and parts[1] == "favorite":
                fav_state = self.session.db.toggle_favorite(item_id)
                self._send_json(200, {"is_favorite": fav_state})
            else:
                self._send_json(404, {"error": "Endpoint not found."})
            return

        else:
            self._send_json(404, {"error": "Endpoint not found."})

    def _serve_static(self, path: str):
        """Serves UI files from the frontend directory with correct MIME types."""
        decoded_path = unquote(path)
        if ".." in decoded_path or "\\" in decoded_path:
            self.send_error(403, "Forbidden")
            return
        clean_path = decoded_path.lstrip("/")
        if not clean_path or clean_path == "":
            clean_path = "index.html"

        file_path = os.path.join(self.frontend_dir, clean_path)

        # Prevent directory traversal
        try:
            real_frontend = os.path.realpath(self.frontend_dir)
            resolved = os.path.realpath(file_path)
            if os.path.commonpath([resolved, real_frontend]) != real_frontend:
                self.send_error(403, "Forbidden")
                return
        except Exception:
            self.send_error(404, "Not Found")
            return

        if not os.path.isfile(resolved):
            # Fallback to index.html for SPA routing
            resolved = os.path.join(self.frontend_dir, "index.html")

        if not os.path.isfile(resolved):
            self.send_error(404, "File Not Found")
            return

        mime_type, _ = mimetypes.guess_type(resolved)
        if mime_type is None:
            mime_type = "application/octet-stream"

        try:
            with open(resolved, "rb") as f:
                content = f.read()

            self.send_response(200)
            self.send_header("Content-Type", mime_type)
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            self.wfile.write(content)
        except Exception as e:
            self.send_error(500, f"Error reading file: {e}")


def run_server(host: str = "127.0.0.1", port: int = 5000, frontend_dir: str = "frontend") -> Tuple[ThreadingHTTPServer, VaultSession, int]:
    """Starts the ThreadingHTTPServer on 127.0.0.1."""
    db = VaultDatabase(DB_PATH)
    session = VaultSession(db)

    abs_frontend = os.path.abspath(frontend_dir)
    VaultRequestHandler.session = session
    VaultRequestHandler.frontend_dir = abs_frontend

    # Auto find open port if 5000 is occupied
    actual_port = port
    server = None
    for p in range(port, port + 20):
        try:
            server = ThreadingHTTPServer((host, p), VaultRequestHandler)
            actual_port = p
            break
        except OSError:
            continue

    if server is None:
        raise RuntimeError("Could not bind to any local port.")

    return server, session, actual_port
