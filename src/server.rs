use crate::crypto::SecurityCore;
use crate::db::VaultDatabase;
use crate::win_native;
use serde_json::json;
use std::fs::File;
use std::io::Read;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tiny_http::{Header, Method, Request, Response, Server, StatusCode};
use zeroize::Zeroize;

// Embedded frontend assets for 100% standalone single-binary portability
static EMBED_INDEX_HTML: &[u8] = include_bytes!("../frontend/index.html");
static EMBED_STYLE_CSS: &[u8] = include_bytes!("../frontend/style.css");
static EMBED_APP_JS: &[u8] = include_bytes!("../frontend/app.js");
static EMBED_LOGO_PNG: &[u8] = include_bytes!("../frontend/secura_logo.png");
static EMBED_ICON_ICO: &[u8] = include_bytes!("../frontend/secura.ico");

pub struct VaultSession {
    pub db: VaultDatabase,
    pub master_key: Option<[u8; 32]>,
    pub session_token: String,
    pub last_activity: u64,
    pub pending_mfa: bool,
    pub mfa_temp_key: Option<[u8; 32]>,
    pub mfa_temp_secret: String,
}

impl VaultSession {
    fn fresh_token() -> String {
        let mut token_bytes = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut token_bytes);
        hex::encode(token_bytes)
    }

    pub fn new(db: VaultDatabase) -> Self {
        Self {
            db,
            master_key: None,
            session_token: Self::fresh_token(),
            last_activity: get_now(),
            pending_mfa: false,
            mfa_temp_key: None,
            mfa_temp_secret: String::new(),
        }
    }

    pub fn is_unlocked(&mut self) -> bool {
        if self.master_key.is_none() || !self.db.is_unlocked() {
            return false;
        }
        let auto_mins: u64 = self
            .db
            .get_config_value("auto_lock_minutes", "10")
            .parse()
            .unwrap_or(10);
        if auto_mins > 0 {
            let elapsed = get_now().saturating_sub(self.last_activity);
            if elapsed > auto_mins * 60 {
                self.lock();
                return false;
            }
        }
        true
    }

    pub fn touch(&mut self) {
        self.last_activity = get_now();
    }

    pub fn unlock(&mut self, key: [u8; 32]) {
        // Rotate token on every privilege change (prevents session fixation / stale-token replay).
        self.session_token = Self::fresh_token();
        self.master_key = Some(key);
        self.last_activity = get_now();
        self.pending_mfa = false;
        self.mfa_temp_key = None;
        self.mfa_temp_secret.zeroize();
    }

    pub fn lock(&mut self) {
        self.session_token = Self::fresh_token();
        if let Some(mut k) = self.master_key.take() {
            k.zeroize();
        }
        if let Some(mut tk) = self.mfa_temp_key.take() {
            tk.zeroize();
        }
        self.mfa_temp_secret.zeroize();
        self.pending_mfa = false;
        self.db.lock_and_wipe();
    }
}

pub fn run_api_server(
    host: &str,
    start_port: u16,
    vault_path: &str,
    frontend_dir: Option<PathBuf>,
) -> Result<(Arc<Server>, Arc<Mutex<VaultSession>>, u16), String> {
    let mut actual_port = start_port;
    let mut server = None;

    for p in start_port..(start_port + 20) {
        let addr = format!("{}:{}", host, p);
        if let Ok(s) = Server::http(&addr) {
            actual_port = p;
            server = Some(s);
            break;
        }
    }

    let server = server.ok_or_else(|| "Could not bind to any port in range.".to_string())?;
    let arc_server = Arc::new(server);

    let db = VaultDatabase::new(vault_path)?;
    let session = Arc::new(Mutex::new(VaultSession::new(db)));

    // Multi-threaded worker pool for responsive concurrent UI & crypto handling
    for _ in 0..8 {
        let srv = Arc::clone(&arc_server);
        let sess = Arc::clone(&session);
        let fdir = frontend_dir.clone();
        std::thread::spawn(move || {
            for request in srv.incoming_requests() {
                handle_request(request, &sess, fdir.as_deref(), actual_port);
            }
        });
    }

    Ok((arc_server, session, actual_port))
}

/// Allowed Host values are strictly loopback on our own port; Origin (when sent) must match too.
fn origin_allowed(req: &Request, port: u16) -> bool {
    let ok_hosts = [format!("127.0.0.1:{}", port), format!("localhost:{}", port)];
    let ok_origins = [format!("http://127.0.0.1:{}", port), format!("http://localhost:{}", port)];
    let mut host_ok = false;
    for h in req.headers() {
        if h.field.equiv("Host") {
            host_ok = ok_hosts.iter().any(|x| x.eq_ignore_ascii_case(h.value.as_str().trim()));
        }
        if h.field.equiv("Origin") {
            let v = h.value.as_str().trim();
            if !ok_origins.iter().any(|x| x.eq_ignore_ascii_case(v)) {
                return false;
            }
        }
        if h.field.equiv("Sec-Fetch-Site") {
            let v = h.value.as_str().trim();
            if v == "cross-site" {
                return false;
            }
        }
    }
    host_ok
}

fn security_headers() -> Vec<Header> {
    let pairs: [(&str, &str); 9] = [
        ("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"),
        ("X-Frame-Options", "DENY"),
        ("X-Content-Type-Options", "nosniff"),
        ("Referrer-Policy", "no-referrer"),
        ("Cross-Origin-Opener-Policy", "same-origin"),
        ("Cross-Origin-Resource-Policy", "same-origin"),
        ("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()"),
        ("Cache-Control", "no-store"),
        ("Pragma", "no-cache"),
    ];
    pairs
        .iter()
        .filter_map(|(k, v)| Header::from_bytes(k.as_bytes(), v.as_bytes()).ok())
        .collect()
}

fn with_security_headers<R: Read>(mut resp: Response<R>) -> Response<R> {
    for h in security_headers() {
        resp.add_header(h);
    }
    resp
}

#[allow(dead_code)]
fn unused_map() -> HashMap<String, String> {
    HashMap::new()
}

fn verify_session_token(req: &Request, expected_token: &str) -> bool {
    for h in req.headers() {
        if h.field.equiv("X-Session-Token") {
            return SecurityCore::constant_time_eq(h.value.as_str().trim(), expected_token);
        }
    }
    false
}

fn parse_keyfile_b64(body: &serde_json::Value) -> Option<Vec<u8>> {
    let b64 = body.get("keyfile_b64").and_then(|v| v.as_str()).unwrap_or("");
    if b64.trim().is_empty() {
        return None;
    }
    SecurityCore::from_base64(b64).ok().filter(|v| !v.is_empty())
}

fn handle_request(
    mut req: Request,
    sess_arc: &Arc<Mutex<VaultSession>>,
    frontend_dir: Option<&Path>,
    port: u16,
) {
    let url = req.url().to_string();
    let (path, query) = url.split_once('?').unwrap_or((&url, ""));

    // ---- Local-origin guard: defeats DNS-rebinding and cross-site request forgery ----
    if !origin_allowed(&req, port) {
        let _ = req.respond(
            with_security_headers(Response::from_string("403 Forbidden: untrusted origin").with_status_code(StatusCode(403))),
        );
        return;
    }

    if req.method() == &Method::Options {
        let resp = Response::empty(200)
            .with_header(
                Header::from_bytes(
                    &b"Access-Control-Allow-Origin"[..],
                    format!("http://127.0.0.1:{}", port).as_bytes(),
                )
                .unwrap(),
            )
            .with_header(
                Header::from_bytes(&b"Access-Control-Allow-Methods"[..], &b"GET, POST, OPTIONS"[..])
                    .unwrap(),
            )
            .with_header(
                Header::from_bytes(
                    &b"Access-Control-Allow-Headers"[..],
                    &b"Content-Type, X-Session-Token"[..],
                )
                .unwrap(),
            );
        let _ = req.respond(resp);
        return;
    }

    // ====================
    // GET API ROUTES
    // ====================
    if req.method() == &Method::Get {
        if path == "/api/status" {
            let mut sess = sess_arc.lock().unwrap();
            let is_init = sess.db.is_initialized();
            let is_locked = !sess.is_unlocked();
            let (rate_locked, rate_secs) = sess.db.check_rate_limit();
            let theme = sess.db.get_config_value("theme", "obsidian");
            let auto_lock: u64 = sess
                .db
                .get_config_value("auto_lock_minutes", "10")
                .parse()
                .unwrap_or(10);
            let clip_timeout: u64 = sess
                .db
                .get_config_value("clipboard_timeout_secs", "30")
                .parse()
                .unwrap_or(30);
            let screen_prot = sess.db.get_config_value("screen_protection", "1") == "1";
            let hw_bound = sess.db.get_config_value("hw_bound", "0") == "1";
            let keyfile_required = sess.db.get_config_value("keyfile_required", "0") == "1";
            let mfa_enabled = sess.db.get_config_value("mfa_enabled", "0") == "1";
            let vault_path = sess.db.get_path();

            let resp_json = json!({
                "initialized": is_init,
                "locked": is_locked,
                "pending_mfa": sess.pending_mfa,
                "mfa_enabled": mfa_enabled,
                "hw_bound": hw_bound,
                "keyfile_required": keyfile_required,
                "vault_path": vault_path,
                "rust_edition": true,
                "native_os": std::env::consts::OS,
                "theme": theme,
                "auto_lock_minutes": auto_lock,
                "clipboard_timeout_secs": clip_timeout,
                "screen_protection": screen_prot,
                "rate_limit": {
                    "locked": rate_locked,
                    "remaining_seconds": rate_secs
                },
                "session_token": if is_locked { json!(sess.session_token) } else { json!(null) },
                "crypto_suite": sess.db.get_config_value("crypto_suite", "v3-legacy"),
                "pqc_enabled": sess.db.get_config_value("pqc", "0") == "1",
                "pqc_algorithm": sess.db.get_config_value("pqc_alg", ""),
                "kdf": {
                    "algorithm": "Argon2id",
                    "memory_kib": sess.db.get_config_value("kdf_m_kib", "65536"),
                    "iterations": sess.db.get_config_value("kdf_t", "4"),
                    "parallelism": sess.db.get_config_value("kdf_p", "4")
                },
                "version": env!("CARGO_PKG_VERSION")
            });
            send_json(req, 200, &resp_json, port);
            return;
        }

        if path == "/api/items" {
            let mut sess = sess_arc.lock().unwrap();
            if !sess.is_unlocked() {
                send_json(req, 401, &json!({"error": "Vault is locked"}), port);
                return;
            }
            if !verify_session_token(&req, &sess.session_token) {
                send_json(req, 403, &json!({"error": "Invalid session token"}), port);
                return;
            }
            sess.touch();
            let include_trashed = query.contains("trashed=1") || query.contains("include_trashed=true");
            let items: Vec<serde_json::Value> = sess
                .db
                .get_all_items(include_trashed)
                .unwrap_or_default()
                .into_iter()
                .map(|i| i.to_json())
                .collect();
            send_json(req, 200, &json!({ "items": items }), port);
            return;
        }

        if path == "/api/health" || path == "/api/audit" {
            let mut sess = sess_arc.lock().unwrap();
            if !sess.is_unlocked() {
                send_json(req, 401, &json!({"error": "Vault is locked"}), port);
                return;
            }
            if !verify_session_token(&req, &sess.session_token) {
                send_json(req, 403, &json!({"error": "Invalid session token"}), port);
                return;
            }
            sess.touch();
            match sess.db.analyze_vault_health() {
                Ok(h) => send_json(req, 200, &h.to_json(), port),
                Err(e) => send_json(req, 500, &json!({"error": e}), port),
            }
            return;
        }

        if path == "/api/logs" {
            let mut sess = sess_arc.lock().unwrap();
            if !sess.is_unlocked() {
                send_json(req, 401, &json!({"error": "Vault is locked"}), port);
                return;
            }
            if !verify_session_token(&req, &sess.session_token) {
                send_json(req, 403, &json!({"error": "Invalid session token"}), port);
                return;
            }
            sess.touch();
            let logs: Vec<serde_json::Value> = sess
                .db
                .get_audit_logs(150)
                .unwrap_or_default()
                .into_iter()
                .map(|l| l.to_json())
                .collect();
            send_json(req, 200, &json!({ "logs": logs }), port);
            return;
        }

        if path == "/api/tools/totp-secret" {
            let secret = SecurityCore::generate_totp_secret();
            send_json(req, 200, &json!({"secret": secret}), port);
            return;
        }

        if path == "/api/tools/keyfile" {
            let xml = SecurityCore::generate_keyfile_xml();
            send_json(
                req,
                200,
                &json!({
                    "filename": "SecuraVault.svkey",
                    "content": xml
                }),
                port,
            );
            return;
        }

        if path == "/api/export/unencrypted" {
            let mut sess = sess_arc.lock().unwrap();
            if !sess.is_unlocked() {
                send_json(req, 401, &json!({"error": "Vault is locked"}), port);
                return;
            }
            if !verify_session_token(&req, &sess.session_token) {
                send_json(req, 403, &json!({"error": "Invalid session token"}), port);
                return;
            }
            sess.touch();
            match sess.db.export_vault("json", None) {
                Ok((data, filename)) => {
                    send_json(req, 200, &json!({"json": data, "filename": filename}), port)
                }
                Err(e) => send_json(req, 500, &json!({"error": e}), port),
            }
            return;
        }

        if path == "/api/vault/list" {
            let sess = sess_arc.lock().unwrap();
            let current = sess.db.get_path();
            let mut vaults: Vec<String> = Vec::new();
            if let Ok(entries) = std::fs::read_dir(".") {
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().to_string();
                    if name.ends_with(".db") || name.ends_with(".svault") {
                        vaults.push(name);
                    }
                }
            }
            if !vaults.contains(&current) {
                vaults.push(current.clone());
            }
            vaults.sort();
            send_json(
                req,
                200,
                &json!({ "current": current, "vaults": vaults }),
                port,
            );
            return;
        }
    }

    // ====================
    // POST API ROUTES
    // ====================
    if req.method() == &Method::Post {
        // Cap request bodies (64 MiB, enough for large imports) to prevent memory-exhaustion DoS.
        let mut body_str = String::new();
        let _ = req.as_reader().take(64 * 1024 * 1024).read_to_string(&mut body_str);
        let body: serde_json::Value = serde_json::from_str(&body_str).unwrap_or(json!({}));

        if path == "/api/auth/setup" {
            let mut sess = sess_arc.lock().unwrap();
            if sess.db.is_initialized() {
                send_json(req, 400, &json!({"error": "Vault already initialized"}), port);
                return;
            }
            let pwd = body
                .get("master_password")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if let Err(msg) = SecurityCore::validate_master_password(pwd) {
                send_json(
                    req,
                    400,
                    &json!({"error": msg}),
                    port,
                );
                return;
            }
            let hw = body.get("hw_bound").and_then(|v| v.as_bool()).unwrap_or(false);
            let mfa = body
                .get("mfa_enabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let mfa_sec = body
                .get("mfa_secret")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let keyfile_opt = parse_keyfile_b64(&body);

            if mfa {
                let code = body.get("test_code").and_then(|v| v.as_str()).unwrap_or("");
                if !SecurityCore::verify_totp_code(mfa_sec, code, 1) {
                    send_json(req, 400, &json!({"error": "Invalid 2FA test code"}), port);
                    return;
                }
            }

            let pqc_on = body.get("pqc").and_then(|v| v.as_bool()).unwrap_or(false);
            match sess.db.setup_vault(
                pwd,
                hw,
                keyfile_opt.as_deref(),
                mfa,
                mfa_sec,
                pqc_on,
            ) {
                Ok(res) => {
                    sess.unlock(res.master_key);
                    let tok = sess.session_token.clone();
                    send_json(
                        req,
                        200,
                        &json!({
                            "success": true,
                            "recovery_key": res.recovery_key,
                            "pqc_keyfile": res.pqc_keyfile,
                            "session_token": tok
                        }),
                        port,
                    );
                }
                Err(e) => send_json(req, 500, &json!({"error": e}), port),
            }
            return;
        }

        if path == "/api/auth/login" {
            let mut sess = sess_arc.lock().unwrap();
            let pwd = body
                .get("master_password")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let keyfile_opt = parse_keyfile_b64(&body);

            match sess.db.authenticate_and_decrypt(pwd, keyfile_opt.as_deref()) {
                Ok((mut key, needs_mfa, mut mfa_sec)) => {
                    if needs_mfa {
                        let code = body
                            .get("totp_code")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .trim();
                        if code.is_empty() {
                            sess.pending_mfa = true;
                            sess.mfa_temp_key = Some(key);
                            sess.mfa_temp_secret = mfa_sec;
                            send_json(
                                req,
                                200,
                                &json!({"success": false, "mfa_required": true}),
                                port,
                            );
                            return;
                        } else if !SecurityCore::verify_totp_code(&mfa_sec, code, 1) {
                            key.zeroize();
                            mfa_sec.zeroize();
                            sess.db.record_mfa_login_result(false);
                            send_json(
                                req,
                                401,
                                &json!({"error": "Invalid 2FA Authenticator code"}),
                                port,
                            );
                            return;
                        } else {
                            mfa_sec.zeroize();
                            sess.db.record_mfa_login_result(true);
                        }
                    }

                    sess.unlock(key);
                    key.zeroize();
                    let tok = sess.session_token.clone();
                    send_json(
                        req,
                        200,
                        &json!({"success": true, "mfa_required": false, "session_token": tok}),
                        port,
                    );
                }
                Err(e) => send_json(req, 401, &json!({"error": e}), port),
            }
            return;
        }

        if path == "/api/auth/totp-verify" {
            let mut sess = sess_arc.lock().unwrap();
            if !verify_session_token(&req, &sess.session_token) {
                send_json(req, 403, &json!({"error": "Invalid session token"}), port);
                return;
            }
            let (rate_locked, rem) = sess.db.check_rate_limit();
            if rate_locked {
                send_json(
                    req,
                    429,
                    &json!({"error": format!("Vault locked due to repeated failed attempts. Retry in {}s.", rem)}),
                    port,
                );
                return;
            }
            if !sess.pending_mfa || sess.mfa_temp_key.is_none() {
                send_json(req, 400, &json!({"error": "No pending MFA login"}), port);
                return;
            }
            let code = body
                .get("totp_code")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            if SecurityCore::verify_totp_code(&sess.mfa_temp_secret, code, 1) {
                let mut key = sess.mfa_temp_key.unwrap();
                sess.db.record_mfa_login_result(true);
                sess.unlock(key);
                key.zeroize();
                let tok = sess.session_token.clone();
                send_json(
                    req,
                    200,
                    &json!({"success": true, "session_token": tok}),
                    port,
                );
            } else {
                sess.db.record_mfa_login_result(false);
                if let Some(mut tk) = sess.mfa_temp_key.take() {
                    tk.zeroize();
                }
                sess.mfa_temp_secret.zeroize();
                sess.pending_mfa = false;
                send_json(req, 401, &json!({"error": "Invalid 2FA code"}), port);
            }
            return;
        }

        if path == "/api/auth/recover" {
            let sess = sess_arc.lock().unwrap();
            let key = body
                .get("recovery_key")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let new_pwd = body
                .get("new_master_password")
                .or_else(|| body.get("new_password"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if let Err(msg) = SecurityCore::validate_master_password(new_pwd) {
                send_json(
                    req,
                    400,
                    &json!({"error": msg}),
                    port,
                );
                return;
            }
            match sess.db.reset_master_password_with_recovery(key, new_pwd) {
                Ok(new_rec) => send_json(
                    req,
                    200,
                    &json!({"success": true, "new_recovery_key": new_rec}),
                    port,
                ),
                Err(e) => send_json(req, 400, &json!({"error": e}), port),
            }
            return;
        }

        if path == "/api/auth/change-password" || path == "/api/change-password" {
            let mut sess = sess_arc.lock().unwrap();
            if !sess.is_unlocked() {
                send_json(req, 401, &json!({"error": "Vault is locked"}), port);
                return;
            }
            if !verify_session_token(&req, &sess.session_token) {
                send_json(req, 403, &json!({"error": "Invalid session token"}), port);
                return;
            }
            let new_pwd = body
                .get("new_password")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if let Err(msg) = SecurityCore::validate_master_password(new_pwd) {
                send_json(
                    req,
                    400,
                    &json!({"error": msg}),
                    port,
                );
                return;
            }
            let hw = body.get("hw_bound").and_then(|v| v.as_bool()).unwrap_or(false);
            let keyfile_opt = parse_keyfile_b64(&body);
            match sess
                .db
                .change_master_credentials(new_pwd, hw, keyfile_opt.as_deref())
            {
                Ok(mut new_k) => {
                    sess.unlock(new_k);
                    new_k.zeroize();
                    let tok = sess.session_token.clone();
                    send_json(req, 200, &json!({"success": true, "session_token": tok}), port);
                }
                Err(e) => send_json(req, 400, &json!({"error": e}), port),
            }
            return;
        }

        if path == "/api/auth/lock" {
            let mut sess = sess_arc.lock().unwrap();
            if !verify_session_token(&req, &sess.session_token) {
                send_json(req, 403, &json!({"error": "Invalid session token"}), port);
                return;
            }
            sess.lock();
            send_json(req, 200, &json!({"success": true}), port);
            return;
        }

        if path == "/api/vault/switch" {
            let mut sess = sess_arc.lock().unwrap();
            if !verify_session_token(&req, &sess.session_token) {
                send_json(req, 403, &json!({"error": "Invalid session token"}), port);
                return;
            }
            let raw_path = body
                .get("path")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let valid_filename = !raw_path.is_empty()
                && !raw_path.contains("..")
                && !raw_path.contains('/')
                && !raw_path.contains('\\')
                && !raw_path.contains(':')
                && (raw_path.ends_with(".db") || raw_path.ends_with(".svault"));
            if !valid_filename {
                send_json(
                    req,
                    400,
                    &json!({"error": "Invalid vault filename (must be a local .db or .svault filename)"}),
                    port,
                );
                return;
            }
            sess.lock();
            match sess.db.switch_vault(raw_path) {
                Ok(_) => send_json(req, 200, &json!({"success": true, "vault_path": raw_path}), port),
                Err(e) => send_json(req, 500, &json!({"error": e}), port),
            }
            return;
        }

        // ====================
        // ITEMS CRUD + RECYCLE BIN
        // ====================
        if path == "/api/items" || path == "/api/items/create" {
            let mut sess = sess_arc.lock().unwrap();
            if !sess.is_unlocked() {
                send_json(req, 401, &json!({"error": "Vault is locked"}), port);
                return;
            }
            if !verify_session_token(&req, &sess.session_token) {
                send_json(req, 403, &json!({"error": "Invalid session token"}), port);
                return;
            }
            sess.touch();
            let itype = body
                .get("item_type")
                .and_then(|v| v.as_str())
                .unwrap_or("login");
            let title = body.get("title").and_then(|v| v.as_str()).unwrap_or("");
            let data = body.get("data").cloned().unwrap_or(json!({}));
            let cat = body
                .get("category")
                .and_then(|v| v.as_str())
                .unwrap_or("General");
            let tags = body.get("tags").and_then(|v| v.as_str()).unwrap_or("");
            let fav = body
                .get("is_favorite")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let exp = body.get("expires_at").and_then(|v| v.as_u64());

            match sess.db.create_item(itype, title, &data, cat, tags, fav, exp) {
                Ok(id) => send_json(req, 200, &json!({"success": true, "id": id}), port),
                Err(e) => send_json(req, 500, &json!({"error": e}), port),
            }
            return;
        }

        if path == "/api/items/empty-trash" {
            let mut sess = sess_arc.lock().unwrap();
            if !sess.is_unlocked() {
                send_json(req, 401, &json!({"error": "Vault is locked"}), port);
                return;
            }
            if !verify_session_token(&req, &sess.session_token) {
                send_json(req, 403, &json!({"error": "Invalid session token"}), port);
                return;
            }
            sess.touch();
            match sess.db.empty_trash() {
                Ok(count) => send_json(req, 200, &json!({"success": true, "removed": count}), port),
                Err(e) => send_json(req, 500, &json!({"error": e}), port),
            }
            return;
        }

        if path == "/api/items/update" {
            let mut sess = sess_arc.lock().unwrap();
            if !sess.is_unlocked() {
                send_json(req, 401, &json!({"error": "Vault is locked"}), port);
                return;
            }
            if !verify_session_token(&req, &sess.session_token) {
                send_json(req, 403, &json!({"error": "Invalid session token"}), port);
                return;
            }
            sess.touch();
            let id = body.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
            let title = body.get("title").and_then(|v| v.as_str()).unwrap_or("");
            let data = body.get("data").cloned().unwrap_or(json!({}));
            let cat = body
                .get("category")
                .and_then(|v| v.as_str())
                .unwrap_or("General");
            let tags = body.get("tags").and_then(|v| v.as_str()).unwrap_or("");
            let fav = body.get("is_favorite").and_then(|v| v.as_bool());
            let exp = body.get("expires_at").map(|v| v.as_u64());

            match sess.db.update_item(id, title, &data, cat, tags, fav, exp) {
                Ok(_) => send_json(req, 200, &json!({"success": true}), port),
                Err(e) => send_json(req, 500, &json!({"error": e}), port),
            }
            return;
        }

        if path == "/api/items/delete" {
            let mut sess = sess_arc.lock().unwrap();
            if !sess.is_unlocked() {
                send_json(req, 401, &json!({"error": "Vault is locked"}), port);
                return;
            }
            if !verify_session_token(&req, &sess.session_token) {
                send_json(req, 403, &json!({"error": "Invalid session token"}), port);
                return;
            }
            sess.touch();
            let id = body.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
            let perm = body
                .get("permanent")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let res = if perm {
                sess.db.delete_item_permanently(id)
            } else {
                sess.db.trash_item(id)
            };
            match res {
                Ok(_) => send_json(req, 200, &json!({"success": true}), port),
                Err(e) => send_json(req, 500, &json!({"error": e}), port),
            }
            return;
        }

        if path == "/api/items/favorite" {
            let mut sess = sess_arc.lock().unwrap();
            if !sess.is_unlocked() {
                send_json(req, 401, &json!({"error": "Vault is locked"}), port);
                return;
            }
            if !verify_session_token(&req, &sess.session_token) {
                send_json(req, 403, &json!({"error": "Invalid session token"}), port);
                return;
            }
            sess.touch();
            let id = body.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
            match sess.db.toggle_favorite(id) {
                Ok(fav) => send_json(req, 200, &json!({"is_favorite": fav}), port),
                Err(e) => send_json(req, 500, &json!({"error": e}), port),
            }
            return;
        }

        // Dynamic REST paths: /api/items/{id}, /api/items/{id}/delete, /api/items/{id}/restore, /api/items/{id}/favorite
        if let Some(rest) = path.strip_prefix("/api/items/") {
            let parts: Vec<&str> = rest.split('/').collect();
            if let Ok(item_id) = parts[0].parse::<i64>() {
                let mut sess = sess_arc.lock().unwrap();
                if !sess.is_unlocked() {
                    send_json(req, 401, &json!({"error": "Vault is locked"}), port);
                    return;
                }
                if !verify_session_token(&req, &sess.session_token) {
                    send_json(req, 403, &json!({"error": "Invalid session token"}), port);
                    return;
                }
                sess.touch();

                if parts.len() == 1 {
                    let title = body.get("title").and_then(|v| v.as_str()).unwrap_or("");
                    let data = body.get("data").cloned().unwrap_or(json!({}));
                    let cat = body
                        .get("category")
                        .and_then(|v| v.as_str())
                        .unwrap_or("General");
                    let tags = body.get("tags").and_then(|v| v.as_str()).unwrap_or("");
                    let fav = body.get("is_favorite").and_then(|v| v.as_bool());
                    let exp = body.get("expires_at").map(|v| v.as_u64());

                    match sess
                        .db
                        .update_item(item_id, title, &data, cat, tags, fav, exp)
                    {
                        Ok(_) => send_json(req, 200, &json!({"success": true}), port),
                        Err(e) => send_json(req, 500, &json!({"error": e}), port),
                    }
                    return;
                } else if parts.len() == 2 && parts[1] == "delete" {
                    let perm = body
                        .get("permanent")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let res = if perm {
                        sess.db.delete_item_permanently(item_id)
                    } else {
                        sess.db.trash_item(item_id)
                    };
                    match res {
                        Ok(_) => send_json(req, 200, &json!({"success": true}), port),
                        Err(e) => send_json(req, 500, &json!({"error": e}), port),
                    }
                    return;
                } else if parts.len() == 2 && parts[1] == "restore" {
                    match sess.db.restore_item(item_id) {
                        Ok(_) => send_json(req, 200, &json!({"success": true}), port),
                        Err(e) => send_json(req, 500, &json!({"error": e}), port),
                    }
                    return;
                } else if parts.len() == 2 && parts[1] == "favorite" {
                    match sess.db.toggle_favorite(item_id) {
                        Ok(fav) => send_json(req, 200, &json!({"is_favorite": fav}), port),
                        Err(e) => send_json(req, 500, &json!({"error": e}), port),
                    }
                    return;
                }
            }
        }

        // ====================
        // NATIVE WIN32 OS ACTIONS (BEATS KEEPASS!)
        // ====================
        if path == "/api/native/copy" {
            let mut sess = sess_arc.lock().unwrap();
            if !sess.is_unlocked() {
                send_json(req, 401, &json!({"error": "Vault is locked"}), port);
                return;
            }
            if !verify_session_token(&req, &sess.session_token) {
                send_json(req, 403, &json!({"error": "Invalid session token"}), port);
                return;
            }
            sess.touch();
            let timeout_secs: u64 = sess
                .db
                .get_config_value("clipboard_timeout_secs", "30")
                .parse()
                .unwrap_or(30);

            let mut text = if let Some(raw) = body.get("text").and_then(|v| v.as_str()) {
                raw.to_string()
            } else if let Some(item_id) = body.get("item_id").and_then(|v| v.as_i64()) {
                let field = body.get("field").and_then(|v| v.as_str()).unwrap_or("password");
                match sess.db.get_item_by_id(item_id) {
                    Ok(itm) => itm
                        .data
                        .get(field)
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                    Err(e) => {
                        send_json(req, 404, &json!({"error": e}), port);
                        return;
                    }
                }
            } else {
                String::new()
            };

            let res = win_native::copy_and_schedule_clear(&text, timeout_secs);
            text.zeroize();
            match res {
                Ok(_) => send_json(
                    req,
                    200,
                    &json!({"success": true, "clear_after_secs": timeout_secs}),
                    port,
                ),
                Err(e) => send_json(req, 500, &json!({"error": e}), port),
            }
            return;
        }

        if path == "/api/native/autotype" {
            let mut sess = sess_arc.lock().unwrap();
            if !sess.is_unlocked() {
                send_json(req, 401, &json!({"error": "Vault is locked"}), port);
                return;
            }
            if !verify_session_token(&req, &sess.session_token) {
                send_json(req, 403, &json!({"error": "Invalid session token"}), port);
                return;
            }
            sess.touch();

            let item_id = body.get("item_id").and_then(|v| v.as_i64()).unwrap_or(0);
            let press_enter = body
                .get("press_enter")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);

            let item = match sess.db.get_item_by_id(item_id) {
                Ok(i) => i,
                Err(e) => {
                    send_json(req, 404, &json!({"error": e}), port);
                    return;
                }
            };
            let mut user = item
                .data
                .get("username")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let mut pwd = item
                .data
                .get("password")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            drop(sess); // Release mutex before SendInput sleep

            let res = win_native::perform_auto_type(&user, &pwd, press_enter);
            user.zeroize();
            pwd.zeroize();
            match res {
                Ok(_) => send_json(req, 200, &json!({"success": true}), port),
                Err(e) => send_json(req, 500, &json!({"error": e}), port),
            }
            return;
        }

        // ====================
        // GENERATORS & SETTINGS & IMPORT/EXPORT
        // ====================
        if path == "/api/generate" {
            let gtype = body
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or("password");
            if gtype == "passphrase" {
                let w = body.get("num_words").and_then(|v| v.as_u64()).unwrap_or(5) as usize;
                let sep = body
                    .get("separator")
                    .and_then(|v| v.as_str())
                    .unwrap_or("-");
                let cap = body
                    .get("capitalize")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let num = body
                    .get("include_number")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let res = SecurityCore::generate_passphrase(w, sep, cap, num);
                let ent = SecurityCore::calculate_entropy(&res).to_json();
                send_json(req, 200, &json!({"result": res, "entropy": ent}), port);
            } else if gtype == "pin" {
                let pin = SecurityCore::generate_password(6, false, false, true, false, false);
                let ent = SecurityCore::calculate_entropy(&pin).to_json();
                send_json(req, 200, &json!({"result": pin, "entropy": ent}), port);
            } else {
                let len = body.get("length").and_then(|v| v.as_u64()).unwrap_or(20) as usize;
                let u = body
                    .get("use_upper")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let l = body
                    .get("use_lower")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let d = body
                    .get("use_digits")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let s = body
                    .get("use_symbols")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let amb = body
                    .get("exclude_ambiguous")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let res = SecurityCore::generate_password(len, u, l, d, s, amb);
                let ent = SecurityCore::calculate_entropy(&res).to_json();
                send_json(req, 200, &json!({"result": res, "entropy": ent}), port);
            }
            return;
        }

        if path == "/api/totp/new-secret" {
            let secret = SecurityCore::generate_totp_secret();
            send_json(req, 200, &json!({"secret": secret}), port);
            return;
        }

        if path == "/api/settings/theme" {
            let sess = sess_arc.lock().unwrap();
            if !verify_session_token(&req, &sess.session_token) {
                send_json(req, 403, &json!({"error": "Invalid session token"}), port);
                return;
            }
            if let Some(theme) = body.get("theme").and_then(|v| v.as_str()) {
                sess.db.set_config_value("theme", theme);
            }
            send_json(req, 200, &json!({"success": true}), port);
            return;
        }

        if path == "/api/settings" {
            let mut sess = sess_arc.lock().unwrap();
            if !sess.is_unlocked() {
                send_json(req, 401, &json!({"error": "Vault is locked"}), port);
                return;
            }
            if !verify_session_token(&req, &sess.session_token) {
                send_json(req, 403, &json!({"error": "Invalid session token"}), port);
                return;
            }
            if let Some(map) = body.get("settings").and_then(|v| v.as_object()) {
                for (k, v) in map {
                    if matches!(
                        k.as_str(),
                        "theme" | "auto_lock_minutes" | "clipboard_timeout_secs" | "screen_protection"
                    ) {
                        let val_str = v
                            .as_str()
                            .map(|s| s.to_string())
                            .unwrap_or_else(|| v.to_string());
                        let valid = match k.as_str() {
                            "auto_lock_minutes" => val_str.parse::<u32>().map(|n| n <= 1440).unwrap_or(false),
                            "clipboard_timeout_secs" => val_str.parse::<u32>().map(|n| (5..=300).contains(&n)).unwrap_or(false),
                            "screen_protection" => val_str == "0" || val_str == "1",
                            "theme" => val_str.len() <= 32 && val_str.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
                            _ => false,
                        };
                        if valid {
                            sess.db.set_config_value(k, &val_str);
                            if k == "screen_protection" {
                                win_native::apply_screen_protection(val_str == "1");
                            }
                        }
                    }
                }
            }
            send_json(req, 200, &json!({"success": true}), port);
            return;
        }

        if path == "/api/export" {
            let mut sess = sess_arc.lock().unwrap();
            if !sess.is_unlocked() {
                send_json(req, 401, &json!({"error": "Vault is locked"}), port);
                return;
            }
            if !verify_session_token(&req, &sess.session_token) {
                send_json(req, 403, &json!({"error": "Invalid session token"}), port);
                return;
            }
            sess.touch();
            let fmt = body
                .get("format")
                .and_then(|v| v.as_str())
                .unwrap_or("json");
            let pwd = body.get("password").and_then(|v| v.as_str());

            match sess.db.export_vault(fmt, pwd) {
                Ok((data, filename)) => {
                    send_json(req, 200, &json!({"data": data, "filename": filename}), port)
                }
                Err(e) => send_json(req, 400, &json!({"error": e}), port),
            }
            return;
        }

        if path == "/api/import" {
            let mut sess = sess_arc.lock().unwrap();
            if !sess.is_unlocked() {
                send_json(req, 401, &json!({"error": "Vault is locked"}), port);
                return;
            }
            if !verify_session_token(&req, &sess.session_token) {
                send_json(req, 403, &json!({"error": "Invalid session token"}), port);
                return;
            }
            sess.touch();
            let content = body
                .get("content")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let fmt = body
                .get("format")
                .and_then(|v| v.as_str())
                .unwrap_or("auto");
            let pwd = body.get("password").and_then(|v| v.as_str());

            let kf = parse_keyfile_b64(&body);
            match sess.db.import_vault(content, fmt, pwd, kf.as_deref()) {
                Ok(count) => send_json(req, 200, &json!({"success": true, "count": count}), port),
                Err(e) => send_json(req, 400, &json!({"error": e}), port),
            }
            return;
        }

        if path == "/api/self-destruct" || path == "/api/nuke" {
            let mut sess = sess_arc.lock().unwrap();
            if !sess.is_unlocked() {
                send_json(req, 401, &json!({"error": "Vault must be unlocked to destroy"}), port);
                return;
            }
            if !verify_session_token(&req, &sess.session_token) {
                send_json(req, 403, &json!({"error": "Invalid session token"}), port);
                return;
            }
            let conf = body.get("confirmation").and_then(|v| v.as_str()).unwrap_or("");
            if conf != "DESTROY" && conf != "DELETE MY VAULT FOREVER" {
                send_json(req, 400, &json!({"error": "Missing destruction confirmation phrase"}), port);
                return;
            }
            sess.lock();
            let _ = sess.db.self_destruct_vault();
            send_json(req, 200, &json!({"success": true}), port);
            return;
        }
    }

    serve_static_file(req, path, frontend_dir);
}

fn serve_static_file(req: Request, url_path: &str, dev_dir: Option<&Path>) {
    let clean = url_path.trim_start_matches('/');
    let target_name = if clean.is_empty() { "index.html" } else { clean };

    // Prevent path traversal in static asset lookup (including URL-encoded sequences)
    let lower = target_name.to_ascii_lowercase();
    if target_name.contains("..")
        || target_name.contains('\\')
        || target_name.contains('/')
        || lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
    {
        let _ = req.respond(Response::from_string("403 Forbidden").with_status_code(StatusCode(403)));
        return;
    }

    // If running in --dev mode with local frontend/, read live from disk
    if let Some(base_dir) = dev_dir {
        let file_path = base_dir.join(target_name);
        if file_path.exists() && file_path.is_file() {
            serve_disk_file(req, &file_path);
            return;
        }
    }

    // Serve embedded assets directly from binary (100% standalone single-file executable!)
    let (bytes, mime): (&[u8], &str) = match target_name {
        "index.html" => (EMBED_INDEX_HTML, "text/html; charset=utf-8"),
        "style.css" => (EMBED_STYLE_CSS, "text/css; charset=utf-8"),
        "app.js" => (EMBED_APP_JS, "application/javascript; charset=utf-8"),
        "secura_logo.png" => (EMBED_LOGO_PNG, "image/png"),
        "secura.ico" => (EMBED_ICON_ICO, "image/x-icon"),
        _ => (EMBED_INDEX_HTML, "text/html; charset=utf-8"),
    };

    let resp = with_security_headers(Response::from_data(bytes.to_vec()))
        .with_header(Header::from_bytes(&b"Content-Type"[..], mime.as_bytes()).unwrap());
    let _ = req.respond(resp);
}

fn serve_disk_file(req: Request, path: &Path) {
    let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
    let mime = match ext {
        "html" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" => "application/javascript; charset=utf-8",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "svg" => "image/svg+xml",
        "json" => "application/json",
        _ => "application/octet-stream",
    };

    if let Ok(mut f) = File::open(path) {
        let mut buf = Vec::new();
        if f.read_to_end(&mut buf).is_ok() {
            let resp = with_security_headers(Response::from_data(buf))
                .with_header(Header::from_bytes(&b"Content-Type"[..], mime.as_bytes()).unwrap());
            let _ = req.respond(resp);
            return;
        }
    }
    let _ = req.respond(Response::empty(500));
}

fn send_json(req: Request, status: u16, val: &serde_json::Value, port: u16) {
    let json_bytes = serde_json::to_vec(val).unwrap_or_default();
    let resp = with_security_headers(Response::from_data(json_bytes))
        .with_status_code(StatusCode(status))
        .with_header(
            Header::from_bytes(&b"Content-Type"[..], &b"application/json; charset=utf-8"[..])
                .unwrap(),
        )
        .with_header(
            Header::from_bytes(
                &b"Access-Control-Allow-Origin"[..],
                format!("http://127.0.0.1:{}", port).as_bytes(),
            )
            .unwrap(),
        )
        .with_header(
            Header::from_bytes(
                &b"Access-Control-Allow-Headers"[..],
                &b"Content-Type, X-Session-Token"[..],
            )
            .unwrap(),
        );
    let _ = req.respond(resp);
}

fn get_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
