use crate::crypto::{KdfParams, SecurityCore};
use crate::pqc;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use rand::Rng;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroize;

pub const DEFAULT_DB_PATH: &str = "vault.db";
pub const MAX_FAILED_ATTEMPTS: usize = 5;
pub const LOCKOUT_DURATION_SECS: u64 = 300;
const MAX_HISTORY_PER_ITEM: usize = 20;

#[derive(Debug, Clone)]
pub struct PasswordRevision {
    pub saved_at: u64,
    pub title: String,
    pub username: String,
    pub password: String,
}

impl PasswordRevision {
    pub fn to_json(&self) -> Value {
        json!({
            "saved_at": self.saved_at,
            "title": self.title,
            "username": self.username,
            "password": self.password,
        })
    }

    pub fn from_json(v: &Value) -> Self {
        Self {
            saved_at: v.get("saved_at").and_then(|x| x.as_u64()).unwrap_or(0),
            title: v.get("title").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            username: v.get("username").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            password: v.get("password").and_then(|x| x.as_str()).unwrap_or("").to_string(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct VaultItem {
    pub id: i64,
    pub item_type: String,
    pub title: String,
    pub category: String,
    pub tags: String,
    pub is_favorite: bool,
    pub is_trashed: bool,
    pub trashed_at: Option<u64>,
    pub expires_at: Option<u64>,
    pub created_at: u64,
    pub updated_at: u64,
    pub data: Value,
    pub history: Vec<PasswordRevision>,
}

impl VaultItem {
    pub fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "item_type": self.item_type,
            "title": self.title,
            "category": self.category,
            "tags": self.tags,
            "is_favorite": self.is_favorite,
            "is_trashed": self.is_trashed,
            "trashed_at": self.trashed_at,
            "expires_at": self.expires_at,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "data": self.data,
            "history": self.history.iter().map(|h| h.to_json()).collect::<Vec<_>>(),
        })
    }

    pub fn from_json(v: &Value) -> Self {
        let hist = v
            .get("history")
            .and_then(|x| x.as_array())
            .map(|arr| arr.iter().map(PasswordRevision::from_json).collect())
            .unwrap_or_default();
        Self {
            id: v.get("id").and_then(|x| x.as_i64()).unwrap_or(0),
            item_type: v.get("item_type").and_then(|x| x.as_str()).unwrap_or("login").to_string(),
            title: v.get("title").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            category: v.get("category").and_then(|x| x.as_str()).unwrap_or("General").to_string(),
            tags: v.get("tags").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            is_favorite: v.get("is_favorite").and_then(|x| x.as_bool()).unwrap_or(false),
            is_trashed: v.get("is_trashed").and_then(|x| x.as_bool()).unwrap_or(false),
            trashed_at: v.get("trashed_at").and_then(|x| x.as_u64()),
            expires_at: v.get("expires_at").and_then(|x| x.as_u64()),
            created_at: v.get("created_at").and_then(|x| x.as_u64()).unwrap_or(0),
            updated_at: v.get("updated_at").and_then(|x| x.as_u64()).unwrap_or(0),
            data: v.get("data").cloned().unwrap_or_else(|| json!({})),
            history: hist,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AuditLogEntry {
    pub id: i64,
    pub timestamp: u64,
    pub formatted_time: String,
    pub event_type: String,
    pub details: String,
    pub status: String,
}

impl AuditLogEntry {
    pub fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "timestamp": self.timestamp,
            "formatted_time": self.formatted_time,
            "event_type": self.event_type,
            "details": self.details,
            "status": self.status,
        })
    }

    pub fn from_json(v: &Value) -> Self {
        Self {
            id: v.get("id").and_then(|x| x.as_i64()).unwrap_or(0),
            timestamp: v.get("timestamp").and_then(|x| x.as_u64()).unwrap_or(0),
            formatted_time: v.get("formatted_time").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            event_type: v.get("event_type").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            details: v.get("details").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            status: v.get("status").and_then(|x| x.as_str()).unwrap_or("INFO").to_string(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct LoginAttempt {
    pub timestamp: u64,
    pub success: bool,
}

impl LoginAttempt {
    pub fn to_json(&self) -> Value {
        json!({ "timestamp": self.timestamp, "success": self.success })
    }

    pub fn from_json(v: &Value) -> Self {
        Self {
            timestamp: v.get("timestamp").and_then(|x| x.as_u64()).unwrap_or(0),
            success: v.get("success").and_then(|x| x.as_bool()).unwrap_or(false),
        }
    }
}

#[derive(Debug, Clone)]
pub struct EncryptedBlob {
    pub nonce_hex: String,
    pub ciphertext_hex: String,
}

impl EncryptedBlob {
    pub fn to_json(&self) -> Value {
        json!({ "nonce_hex": self.nonce_hex, "ciphertext_hex": self.ciphertext_hex })
    }

    pub fn from_json(v: &Value) -> Option<Self> {
        if v.is_null() {
            return None;
        }
        Some(Self {
            nonce_hex: v.get("nonce_hex")?.as_str()?.to_string(),
            ciphertext_hex: v.get("ciphertext_hex")?.as_str()?.to_string(),
        })
    }
}

/// Inner decrypted payload: zero metadata is exposed on disk!
#[derive(Debug, Clone, Default)]
struct VaultInnerPayload {
    pub mfa_secret: String,
    pub items: Vec<VaultItem>,
    pub logs: Vec<AuditLogEntry>,
    pub next_item_id: i64,
    pub next_log_id: i64,
}

impl VaultInnerPayload {
    pub fn to_json(&self) -> Value {
        json!({
            "mfa_secret": self.mfa_secret,
            "items": self.items.iter().map(|i| i.to_json()).collect::<Vec<_>>(),
            "logs": self.logs.iter().map(|l| l.to_json()).collect::<Vec<_>>(),
            "next_item_id": self.next_item_id,
            "next_log_id": self.next_log_id,
        })
    }

    pub fn from_json(v: &Value) -> Self {
        let items = v
            .get("items")
            .and_then(|x| x.as_array())
            .map(|a| a.iter().map(VaultItem::from_json).collect())
            .unwrap_or_default();
        let logs = v
            .get("logs")
            .and_then(|x| x.as_array())
            .map(|a| a.iter().map(AuditLogEntry::from_json).collect())
            .unwrap_or_default();
        Self {
            mfa_secret: v.get("mfa_secret").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            items,
            logs,
            next_item_id: v.get("next_item_id").and_then(|x| x.as_i64()).unwrap_or(1),
            next_log_id: v.get("next_log_id").and_then(|x| x.as_i64()).unwrap_or(1),
        }
    }
}

/// Outer disk container: only public KDF params, wrapped keys, and encrypted payload blob.
#[derive(Debug, Clone, Default)]
struct VaultContainer {
    pub format: String,
    pub config: HashMap<String, String>,
    pub wrapped_key_master: Option<EncryptedBlob>,
    pub wrapped_key_recovery: Option<EncryptedBlob>,
    pub encrypted_payload: Option<EncryptedBlob>,
    pub attempts: Vec<LoginAttempt>,
}

impl VaultContainer {
    pub fn to_json(&self) -> Value {
        json!({
            "format": self.format,
            "config": self.config,
            "wrapped_key_master": self.wrapped_key_master.as_ref().map(|b| b.to_json()),
            "wrapped_key_recovery": self.wrapped_key_recovery.as_ref().map(|b| b.to_json()),
            "encrypted_payload": self.encrypted_payload.as_ref().map(|b| b.to_json()),
            "attempts": self.attempts.iter().map(|a| a.to_json()).collect::<Vec<_>>(),
        })
    }

    pub fn from_json(v: &Value) -> Self {
        let mut config = HashMap::new();
        if let Some(obj) = v.get("config").and_then(|x| x.as_object()) {
            for (k, val) in obj {
                if let Some(s) = val.as_str() {
                    config.insert(k.clone(), s.to_string());
                }
            }
        }
        let attempts = v
            .get("attempts")
            .and_then(|x| x.as_array())
            .map(|a| a.iter().map(LoginAttempt::from_json).collect())
            .unwrap_or_default();

        Self {
            format: v.get("format").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            config,
            wrapped_key_master: v.get("wrapped_key_master").and_then(EncryptedBlob::from_json),
            wrapped_key_recovery: v.get("wrapped_key_recovery").and_then(EncryptedBlob::from_json),
            encrypted_payload: v.get("encrypted_payload").and_then(EncryptedBlob::from_json),
            attempts,
        }
    }
}

#[derive(Debug, Clone)]
pub struct HealthAuditResult {
    pub total_items: usize,
    pub total_logins: usize,
    pub trashed_count: usize,
    pub health_score: u32,
    pub weak_count: usize,
    pub weak_items: Vec<Value>,
    pub reused_count: usize,
    pub reused_groups: Vec<Vec<Value>>,
    pub stale_count: usize,
    pub stale_items: Vec<Value>,
    pub expired_count: usize,
    pub expired_items: Vec<Value>,
    pub missing_2fa_count: usize,
    pub missing_2fa_items: Vec<Value>,
}

impl HealthAuditResult {
    pub fn to_json(&self) -> Value {
        json!({
            "total_items": self.total_items,
            "total_logins": self.total_logins,
            "trashed_count": self.trashed_count,
            "health_score": self.health_score,
            "weak_count": self.weak_count,
            "weak_items": self.weak_items,
            "reused_count": self.reused_count,
            "reused_groups": self.reused_groups,
            "stale_count": self.stale_count,
            "stale_items": self.stale_items,
            "expired_count": self.expired_count,
            "expired_items": self.expired_items,
            "missing_2fa_count": self.missing_2fa_count,
            "missing_2fa_items": self.missing_2fa_items,
        })
    }
}

struct DbState {
    container: VaultContainer,
    /// Present in memory ONLY while the vault is unlocked. Zeroized on lock!
    unlocked_payload: Option<VaultInnerPayload>,
    vault_key: Option<[u8; 32]>,
    /// Hybrid PQC secret (only in RAM while unlocked, needed to re-wrap on password change).
    pqc_secret: Option<[u8; 32]>,
    /// In-memory failed-attempt log: deleting/rolling back the vault file cannot reset lockouts.
    mem_fail: Vec<u64>,
}

/// Outcome of creating a vault.
pub struct SetupResult {
    pub master_key: [u8; 32],
    pub recovery_key: String,
    /// Present when the Quantum (ML-KEM-768 + X25519) keyfile was generated. Shown to the user ONCE.
    pub pqc_keyfile: Option<String>,
}

pub const SUITE_V4: &str = "v4-aes256gcm-argon2id-hkdf-mlkem768-x25519";
const AAD_WRAP_MASTER: &[u8] = b"securavault/v4/wrap-master";
const AAD_WRAP_RECOVERY: &[u8] = b"securavault/v4/wrap-recovery";

fn payload_aad(salt_hex: &str) -> Vec<u8> {
    let mut a = b"securavault/v4/payload|".to_vec();
    a.extend_from_slice(salt_hex.as_bytes());
    a
}

pub struct VaultDatabase {
    pub db_path: Mutex<String>,
    state: Mutex<DbState>,
}

impl VaultDatabase {
    pub fn new(path: &str) -> Result<Self, String> {
        let container = Self::load_from_disk(path)?;
        Ok(Self {
            db_path: Mutex::new(path.to_string()),
            state: Mutex::new(DbState {
                container,
                unlocked_payload: None,
                vault_key: None,
                pqc_secret: None,
                mem_fail: Vec::new(),
            }),
        })
    }

    pub fn get_path(&self) -> String {
        self.db_path.lock().unwrap().clone()
    }

    /// Switches active vault file cleanly, wiping any in-memory decrypted payload.
    pub fn switch_vault(&self, new_path: &str) -> Result<(), String> {
        let container = Self::load_from_disk(new_path)?;
        {
            let mut p = self.db_path.lock().unwrap();
            *p = new_path.to_string();
        }
        let mut st = self.state.lock().unwrap();
        Self::wipe_unlocked_state(&mut st);
        st.container = container;
        Ok(())
    }

    fn zeroize_json_value(v: &mut Value) {
        match v {
            Value::String(s) => s.zeroize(),
            Value::Array(arr) => {
                for item in arr.iter_mut() {
                    Self::zeroize_json_value(item);
                }
            }
            Value::Object(map) => {
                for (_, val) in map.iter_mut() {
                    Self::zeroize_json_value(val);
                }
            }
            _ => {}
        }
    }

    fn wipe_unlocked_state(st: &mut DbState) {
        if let Some(mut vk) = st.vault_key.take() {
            vk.zeroize();
        }
        if let Some(mut q) = st.pqc_secret.take() {
            q.zeroize();
        }
        if let Some(mut payload) = st.unlocked_payload.take() {
            payload.mfa_secret.zeroize();
            for item in &mut payload.items {
                item.title.zeroize();
                item.category.zeroize();
                item.tags.zeroize();
                item.item_type.zeroize();
                Self::zeroize_json_value(&mut item.data);
                for h in &mut item.history {
                    h.title.zeroize();
                    h.username.zeroize();
                    h.password.zeroize();
                }
            }
            for log in &mut payload.logs {
                log.details.zeroize();
                log.event_type.zeroize();
                log.formatted_time.zeroize();
            }
            payload.items.clear();
            payload.logs.clear();
        }
    }

    pub fn lock_and_wipe(&self) {
        let mut st = self.state.lock().unwrap();
        if st.unlocked_payload.is_some() && st.vault_key.is_some() {
            let _ = Self::push_log_locked(&mut st, "VAULT_LOCKED", "Vault locked & memory wiped", "INFO");
            let _ = Self::encrypt_and_persist_locked(&self.get_path(), &mut st);
        }
        Self::wipe_unlocked_state(&mut st);
    }

    fn load_from_disk(path: &str) -> Result<VaultContainer, String> {
        if !Path::new(path).exists() {
            return Ok(VaultContainer {
                format: "securavault_v3".to_string(),
                ..Default::default()
            });
        }

        let mut file = File::open(path).map_err(|e| e.to_string())?;
        let mut content = String::new();
        file.read_to_string(&mut content)
            .map_err(|e| format!("Cannot read vault file: {}", e))?;
        if content.trim().is_empty() {
            return Ok(VaultContainer {
                format: "securavault_v3".to_string(),
                ..Default::default()
            });
        }
        // SECURITY: a corrupt/unparsable file must be an error. Previously it silently became an
        // empty vault, and the next "setup" would overwrite (destroy) the user's real data.
        let val = serde_json::from_str::<Value>(&content).map_err(|e| {
            format!(
                "Vault file '{}' is corrupted or not a SecuraVault file ({}). It was NOT modified; restore from '{}.bak' if present.",
                path, e, path
            )
        })?;
        Ok(VaultContainer::from_json(&val))
    }

    fn persist_container(path: &str, container: &VaultContainer) -> Result<(), String> {
        let json_str = serde_json::to_string_pretty(&container.to_json()).map_err(|e| e.to_string())?;
        let temp_path = format!("{}.tmp.{}", path, rand::thread_rng().gen::<u32>());

        if let Some(parent) = Path::new(path).parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
        }

        {
            let mut file = File::create(&temp_path).map_err(|e| e.to_string())?;
            file.write_all(json_str.as_bytes())
                .map_err(|e| e.to_string())?;
            file.flush().map_err(|e| e.to_string())?;
            file.sync_all().map_err(|e| e.to_string())?; // durable before replace
        }

        // Keep one rolling backup of the last good ciphertext container, then atomically replace.
        if Path::new(path).exists() {
            let _ = fs::copy(path, format!("{}.bak", path));
        }
        fs::rename(&temp_path, path).map_err(|e| {
            let _ = fs::remove_file(&temp_path);
            e.to_string()
        })?;
        Ok(())
    }

    fn encrypt_and_persist_locked(path: &str, st: &mut DbState) -> Result<(), String> {
        if let (Some(vk), Some(payload)) = (&st.vault_key, &st.unlocked_payload) {
            let mut json_bytes = serde_json::to_vec(&payload.to_json()).map_err(|e| e.to_string())?;
            let is_v4 = st.container.config.get("crypto_suite").map(|s| s == SUITE_V4).unwrap_or(false);
            let enc_res = if is_v4 {
                let aad = payload_aad(st.container.config.get("salt_hex").map(|s| s.as_str()).unwrap_or(""));
                SecurityCore::encrypt_bytes_aad(vk, &json_bytes, &aad)
            } else {
                SecurityCore::encrypt_bytes(vk, &json_bytes)
            };
            json_bytes.zeroize();
            let (nonce, ciphertext) = enc_res?;
            st.container.format = if is_v4 { "securavault_v4" } else { "securavault_v3" }.to_string();
            st.container.encrypted_payload = Some(EncryptedBlob {
                nonce_hex: hex::encode(nonce),
                ciphertext_hex: hex::encode(ciphertext),
            });
        }
        Self::persist_container(path, &st.container)
    }

    fn push_log_locked(
        st: &mut DbState,
        event_type: &str,
        details: &str,
        status: &str,
    ) -> Result<(), String> {
        if let Some(payload) = st.unlocked_payload.as_mut() {
            let now = now_secs();
            let id = payload.next_log_id.max(1);
            payload.next_log_id = id + 1;
            payload.logs.push(AuditLogEntry {
                id,
                timestamp: now,
                formatted_time: format_timestamp(now),
                event_type: event_type.to_string(),
                details: details.to_string(),
                status: status.to_string(),
            });
            if payload.logs.len() > 400 {
                payload.logs.remove(0);
            }
        }
        Ok(())
    }

    pub fn is_initialized(&self) -> bool {
        let st = self.state.lock().unwrap();
        st.container.config.contains_key("auth_verifier")
    }

    pub fn is_unlocked(&self) -> bool {
        let st = self.state.lock().unwrap();
        st.vault_key.is_some() && st.unlocked_payload.is_some()
    }

    pub fn get_config_value(&self, key: &str, default: &str) -> String {
        let st = self.state.lock().unwrap();
        if key == "mfa_secret" {
            if let Some(p) = &st.unlocked_payload {
                if !p.mfa_secret.is_empty() {
                    return p.mfa_secret.clone();
                }
            }
        }
        st.container
            .config
            .get(key)
            .cloned()
            .unwrap_or_else(|| default.to_string())
    }

    pub fn set_config_value(&self, key: &str, value: &str) {
        let path = self.get_path();
        let mut st = self.state.lock().unwrap();
        st.container
            .config
            .insert(key.to_string(), value.to_string());
        let _ = Self::encrypt_and_persist_locked(&path, &mut st);
    }

    /// Builds all v4 master-key material and writes it into the container.
    /// Shared by setup, credential rotation, recovery reset and legacy-vault upgrade.
    fn install_master_v4(
        st: &mut DbState,
        vault_key: &[u8; 32],
        password: &str,
        hw_bound: bool,
        keyfile_bytes: Option<&[u8]>,
        pqc_secret: Option<&[u8; 32]>,
    ) -> Result<[u8; 32], String> {
        let mut salt = [0u8; 32];
        rand::thread_rng().fill(&mut salt);
        let params = KdfParams::V4;
        let keys = SecurityCore::derive_master_keys_v4(password, &salt, hw_bound, keyfile_bytes, pqc_secret, params)?;
        let (m_nonce, m_ct) = SecurityCore::encrypt_bytes_aad(&keys.wrap, vault_key, AAD_WRAP_MASTER)?;
        let keyfile_required = pqc_secret.is_some() || keyfile_bytes.map(|b| !b.is_empty()).unwrap_or(false);

        let c = &mut st.container.config;
        c.insert("crypto_suite".into(), SUITE_V4.into());
        c.insert("salt_hex".into(), hex::encode(salt));
        salt.zeroize();
        c.insert("auth_verifier".into(), hex::encode(keys.verifier));
        c.insert("kdf_m_kib".into(), params.m_kib.to_string());
        c.insert("kdf_t".into(), params.t.to_string());
        c.insert("kdf_p".into(), params.p.to_string());
        c.insert("hw_bound".into(), if hw_bound { "1" } else { "0" }.into());
        c.insert("keyfile_required".into(), if keyfile_required { "1" } else { "0" }.into());
        st.container.wrapped_key_master = Some(EncryptedBlob {
            nonce_hex: hex::encode(m_nonce),
            ciphertext_hex: hex::encode(m_ct),
        });
        st.container.format = "securavault_v4".to_string();
        Ok(keys.wrap)
    }

    /// Generates a fresh recovery key and wraps the vault key with it (v4 / HKDF + AAD).
    fn install_recovery_v4(st: &mut DbState, vault_key: &[u8; 32]) -> Result<String, String> {
        let recovery_key = SecurityCore::generate_recovery_key();
        let mut rsalt = [0u8; 16];
        rand::thread_rng().fill(&mut rsalt);
        let mut wrap = SecurityCore::derive_recovery_wrap_key_v4(&recovery_key, &rsalt);
        let (n, ct) = SecurityCore::encrypt_bytes_aad(&wrap, vault_key, AAD_WRAP_RECOVERY)?;
        wrap.zeroize();
        st.container.config.insert("recovery_suite".into(), "v4".into());
        st.container.config.insert("recovery_salt_hex".into(), hex::encode(rsalt));
        // v4 stores NO recovery-key hash (it would be an offline guessing oracle).
        st.container.config.remove("recovery_key_hash");
        st.container.wrapped_key_recovery = Some(EncryptedBlob {
            nonce_hex: hex::encode(n),
            ciphertext_hex: hex::encode(ct),
        });
        Ok(recovery_key)
    }

    fn blob_parts(b: &EncryptedBlob) -> Result<(Vec<u8>, Vec<u8>), String> {
        Ok((
            hex::decode(&b.nonce_hex).map_err(|e| e.to_string())?,
            hex::decode(&b.ciphertext_hex).map_err(|e| e.to_string())?,
        ))
    }

    pub fn setup_vault(
        &self,
        master_password: &str,
        hw_bound: bool,
        keyfile_bytes: Option<&[u8]>,
        mfa_enabled: bool,
        mfa_secret: &str,
        pqc: bool,
    ) -> Result<SetupResult, String> {
        SecurityCore::validate_master_password(master_password)?;
        let path = self.get_path();
        let mut st = self.state.lock().unwrap();
        if st.container.config.contains_key("auth_verifier") {
            return Err("Vault already initialized".to_string());
        }

        let mut vault_key = [0u8; 32];
        rand::thread_rng().fill(&mut vault_key);

        // Optional hybrid post-quantum factor (ML-KEM-768 + X25519)
        let mut pqc_keyfile: Option<String> = None;
        let mut pqc_secret: Option<[u8; 32]> = None;
        st.container.config.clear();
        if pqc {
            let (kf_json, public) = pqc::generate_keypair()?;
            let enc = pqc::encapsulate(&public, b"unlock")?;
            let c = &mut st.container.config;
            c.insert("pqc".into(), "1".into());
            c.insert("pqc_alg".into(), pqc::ALG_NAME.into());
            c.insert("pqc_ek_b64".into(), B64.encode(&public.mlkem_ek));
            c.insert("pqc_x25519_pk_hex".into(), hex::encode(public.x25519_pk));
            c.insert("pqc_ct_b64".into(), B64.encode(&enc.mlkem_ct));
            c.insert("pqc_eph_hex".into(), hex::encode(enc.x25519_eph_pk));
            pqc_secret = Some(enc.secret);
            pqc_keyfile = Some(kf_json);
        } else {
            st.container.config.insert("pqc".into(), "0".into());
        }

        // A PQC keyfile supersedes a classic keyfile (it is itself the keyfile factor).
        let classic_kf = if pqc { None } else { keyfile_bytes };
        let master_key = Self::install_master_v4(
            &mut st,
            &vault_key,
            master_password,
            hw_bound,
            classic_kf,
            pqc_secret.as_ref(),
        )?;
        let recovery_key = Self::install_recovery_v4(&mut st, &vault_key)?;

        let now = now_secs();
        let c = &mut st.container.config;
        c.insert("mfa_enabled".into(), if mfa_enabled { "1" } else { "0" }.into());
        c.insert("created_at".into(), now.to_string());
        c.insert("theme".into(), "obsidian".into());
        c.insert("auto_lock_minutes".into(), "5".into());
        c.insert("clipboard_timeout_secs".into(), "20".into());
        c.insert("screen_protection".into(), "1".into());
        st.container.attempts.clear();

        st.vault_key = Some(vault_key);
        st.pqc_secret = pqc_secret;
        st.unlocked_payload = Some(VaultInnerPayload {
            mfa_secret: SecurityCore::extract_totp_secret(mfa_secret),
            items: Vec::new(),
            logs: Vec::new(),
            next_item_id: 1,
            next_log_id: 1,
        });
        vault_key.zeroize();

        Self::push_log_locked(
            &mut st,
            "VAULT_SETUP",
            if pqc {
                "SecuraVault v4 initialized (AES-256-GCM + Argon2id-256MiB + hybrid ML-KEM-768/X25519)"
            } else {
                "SecuraVault v4 initialized (AES-256-GCM + Argon2id-256MiB + HKDF)"
            },
            "SUCCESS",
        )?;
        Self::encrypt_and_persist_locked(&path, &mut st)?;

        Ok(SetupResult { master_key, recovery_key, pqc_keyfile })
    }

    pub fn check_rate_limit(&self) -> (bool, u64) {
        let now = now_secs();
        let cutoff = now.saturating_sub(LOCKOUT_DURATION_SECS);

        let st = self.state.lock().unwrap();
        // Union of persisted and in-memory failures (memory copy survives file deletion/rollback).
        let mut fails: Vec<u64> = st
            .container
            .attempts
            .iter()
            .filter(|a| !a.success && a.timestamp > cutoff)
            .map(|a| a.timestamp)
            .collect();
        let mem: Vec<u64> = st.mem_fail.iter().cloned().filter(|t| *t > cutoff).collect();
        if mem.len() > fails.len() {
            fails = mem;
        }

        if fails.len() >= MAX_FAILED_ATTEMPTS {
            let last_fail = fails.iter().cloned().max().unwrap_or(now);
            let elapsed = now.saturating_sub(last_fail);
            let remaining = LOCKOUT_DURATION_SECS.saturating_sub(elapsed);
            return (true, remaining);
        }
        (false, 0)
    }

    fn note_failure(&self, st: &mut DbState, path: &str) {
        let now = now_secs();
        st.mem_fail.push(now);
        let cutoff = now.saturating_sub(LOCKOUT_DURATION_SECS);
        st.mem_fail.retain(|t| *t > cutoff);
        st.container.attempts.push(LoginAttempt { timestamp: now, success: false });
        if st.container.attempts.len() > 200 {
            let drop = st.container.attempts.len() - 200;
            st.container.attempts.drain(0..drop);
        }
        let _ = Self::persist_container(path, &st.container);
    }

    /// Verifies password (+ optional keyfile / PQC keyfile) and unwraps the inner Vault Payload into RAM.
    /// Does NOT finalize session unlock if 2FA is enabled—caller checks `get_mfa_secret_if_pending`.
    pub fn authenticate_and_decrypt(
        &self,
        password: &str,
        keyfile_bytes: Option<&[u8]>,
    ) -> Result<([u8; 32], bool, String), String> {
        let (is_locked, remaining) = self.check_rate_limit();
        if is_locked {
            return Err(format!(
                "Vault locked due to repeated failed attempts. Retry in {}s.",
                remaining
            ));
        }

        let cfg = { self.state.lock().unwrap().container.config.clone() };
        let salt_hex = cfg.get("salt_hex").cloned().unwrap_or_default();
        let expected_verifier = cfg.get("auth_verifier").cloned().unwrap_or_default();
        let hw_bound = cfg.get("hw_bound").map(|s| s == "1").unwrap_or(false);
        let keyfile_required = cfg.get("keyfile_required").map(|s| s == "1").unwrap_or(false);
        let mfa_enabled = cfg.get("mfa_enabled").map(|s| s == "1").unwrap_or(false);
        let is_v4 = cfg.get("crypto_suite").map(|s| s == SUITE_V4).unwrap_or(false);
        let pqc_on = cfg.get("pqc").map(|s| s == "1").unwrap_or(false);

        if salt_hex.is_empty() || expected_verifier.is_empty() {
            return Err("Vault is not initialized.".to_string());
        }
        if keyfile_required && keyfile_bytes.map(|b| b.is_empty()).unwrap_or(true) {
            return Err("This vault requires your Keyfile (.svkey) to unlock.".to_string());
        }

        let salt = hex::decode(&salt_hex).map_err(|e| e.to_string())?;
        let path = self.get_path();
        let wrong = "Incorrect master password or keyfile.".to_string();

        // ---- derive master key material -------------------------------------------------
        let mut pqc_secret: Option<[u8; 32]> = None;
        if is_v4 && pqc_on {
            let ct = B64.decode(cfg.get("pqc_ct_b64").cloned().unwrap_or_default()).map_err(|e| e.to_string())?;
            let eph = hex::decode(cfg.get("pqc_eph_hex").cloned().unwrap_or_default()).map_err(|e| e.to_string())?;
            match pqc::decapsulate(keyfile_bytes.unwrap_or(&[]), &ct, &eph, b"unlock") {
                Ok(s) => pqc_secret = Some(s),
                Err(_) => {
                    // A wrong/foreign keyfile counts as a failed attempt.
                    let mut st = self.state.lock().unwrap();
                    self.note_failure(&mut st, &path);
                    return Err(wrong);
                }
            }
        }

        let (master_wrap, verifier_ok): ([u8; 32], bool) = if is_v4 {
            let params = KdfParams::from_config(
                cfg.get("kdf_m_kib").map(|s| s.as_str()),
                cfg.get("kdf_t").map(|s| s.as_str()),
                cfg.get("kdf_p").map(|s| s.as_str()),
            );
            let classic = if pqc_on { None } else { keyfile_bytes };
            let keys = SecurityCore::derive_master_keys_v4(password, &salt, hw_bound, classic, pqc_secret.as_ref(), params)?;
            let ok = SecurityCore::constant_time_eq(&hex::encode(keys.verifier), &expected_verifier);
            (keys.wrap, ok)
        } else {
            let mk = SecurityCore::derive_master_key_v3(password, &salt, hw_bound, keyfile_bytes)?;
            let calc = SecurityCore::hash_password_for_verification(&mk, &salt);
            (mk, SecurityCore::constant_time_eq(&calc, &expected_verifier))
        };

        let now = now_secs();
        if !verifier_ok {
            let mut st = self.state.lock().unwrap();
            self.note_failure(&mut st, &path);
            return Err(wrong);
        }

        // ---- unwrap vault key + decrypt payload -----------------------------------------
        let mut st = self.state.lock().unwrap();
        let wrapped = st
            .container
            .wrapped_key_master
            .clone()
            .ok_or_else(|| "Corrupted vault: missing wrapped key".to_string())?;
        let (w_nonce, w_ct) = Self::blob_parts(&wrapped)?;
        let mut vk_vec = if is_v4 {
            SecurityCore::decrypt_bytes_aad(&master_wrap, &w_nonce, &w_ct, AAD_WRAP_MASTER)?
        } else {
            SecurityCore::decrypt_bytes(&master_wrap, &w_nonce, &w_ct)?
        };
        if vk_vec.len() != 32 {
            vk_vec.zeroize();
            return Err("Invalid vault key length".to_string());
        }
        let mut vault_key = [0u8; 32];
        vault_key.copy_from_slice(&vk_vec);
        vk_vec.zeroize();

        let enc_payload = st
            .container
            .encrypted_payload
            .clone()
            .ok_or_else(|| "Corrupted vault: missing encrypted payload".to_string())?;
        let (p_nonce, p_ct) = Self::blob_parts(&enc_payload)?;
        let mut plain_bytes = if is_v4 {
            SecurityCore::decrypt_bytes_aad(&vault_key, &p_nonce, &p_ct, &payload_aad(&salt_hex))?
        } else {
            SecurityCore::decrypt_bytes(&vault_key, &p_nonce, &p_ct)?
        };
        let payload_res = serde_json::from_slice::<Value>(&plain_bytes).map_err(|e| e.to_string());
        plain_bytes.zeroize();
        let payload_val: Value = payload_res?;
        let payload = VaultInnerPayload::from_json(&payload_val);
        let mfa_secret = payload.mfa_secret.clone();

        st.container.attempts.push(LoginAttempt { timestamp: now, success: true });
        st.mem_fail.clear();
        st.vault_key = Some(vault_key);
        st.pqc_secret = pqc_secret;
        st.unlocked_payload = Some(payload);

        // Transparent upgrade: v3 vault -> v4 (stronger KDF, HKDF split, AAD). We hold every input
        // right now (password, keyfile, hw binding) so no user action is needed.
        let mut master_ret = master_wrap;
        if !is_v4 {
            let classic = keyfile_bytes;
            if let Ok(newk) = Self::install_master_v4(&mut st, &vault_key, password, hw_bound, classic, None) {
                st.container.config.insert("pqc".into(), "0".into());
                master_ret = newk;
                let _ = Self::push_log_locked(
                    &mut st,
                    "VAULT_UPGRADED",
                    "Vault upgraded v3 -> v4 (Argon2id 256 MiB, HKDF key split, AAD-bound AES-256-GCM)",
                    "SUCCESS",
                );
                let _ = Self::encrypt_and_persist_locked(&path, &mut st);
            }
        }

        if !mfa_enabled || mfa_secret.is_empty() {
            Self::push_log_locked(
                &mut st,
                "LOGIN_SUCCESS",
                "Master key + Argon2id authentication successful",
                "SUCCESS",
            )?;
            Self::encrypt_and_persist_locked(&path, &mut st)?;
        }

        Ok((master_ret, mfa_enabled && !mfa_secret.is_empty(), mfa_secret))
    }

    /// Called after 2FA verification succeeds, or wipes memory if aborted.
    pub fn record_mfa_login_result(&self, ok: bool) {
        let path = self.get_path();
        let mut st = self.state.lock().unwrap();
        if ok {
            let _ = Self::push_log_locked(
                &mut st,
                "LOGIN_SUCCESS",
                "2FA + Master authentication successful",
                "SUCCESS",
            );
            let _ = Self::encrypt_and_persist_locked(&path, &mut st);
        } else {
            // Wrong TOTP counts toward the lockout so 2FA cannot be brute-forced.
            self.note_failure(&mut st, &path);
            Self::wipe_unlocked_state(&mut st);
        }
    }

    pub fn change_master_credentials(
        &self,
        new_password: &str,
        hw_bound: bool,
        new_keyfile_bytes: Option<&[u8]>,
    ) -> Result<[u8; 32], String> {
        SecurityCore::validate_master_password(new_password)?;
        let path = self.get_path();
        let mut st = self.state.lock().unwrap();
        let mut vault_key = st
            .vault_key
            .ok_or_else(|| "Vault must be unlocked to change credentials".to_string())?;

        // PQC vaults keep their hybrid factor (secret is held in RAM while unlocked).
        let pqc_secret = st.pqc_secret;
        let classic = if pqc_secret.is_some() { None } else { new_keyfile_bytes };
        let new_master = Self::install_master_v4(&mut st, &vault_key, new_password, hw_bound, classic, pqc_secret.as_ref())?;
        vault_key.zeroize();

        Self::push_log_locked(
            &mut st,
            "CREDENTIALS_ROTATED",
            "Master password / keyfile binding rotated (fresh salt, v4 KDF)",
            "SUCCESS",
        )?;
        Self::encrypt_and_persist_locked(&path, &mut st)?;
        Ok(new_master)
    }

    pub fn reset_master_password_with_recovery(
        &self,
        recovery_key: &str,
        new_password: &str,
    ) -> Result<String, String> {
        SecurityCore::validate_master_password(new_password)?;
        let (locked, remaining) = self.check_rate_limit();
        if locked {
            return Err(format!("Too many failed attempts. Retry in {}s.", remaining));
        }
        let path = self.get_path();
        let mut st = self.state.lock().unwrap();

        let wrapped_rec = st
            .container
            .wrapped_key_recovery
            .clone()
            .ok_or_else(|| "Recovery key not configured.".to_string())?;
        let (r_nonce, r_ct) = Self::blob_parts(&wrapped_rec)?;
        let rec_v4 = st.container.config.get("recovery_suite").map(|s| s == "v4").unwrap_or(false);

        let unwrap_res: Result<Vec<u8>, String> = if rec_v4 {
            let rsalt = hex::decode(st.container.config.get("recovery_salt_hex").cloned().unwrap_or_default())
                .map_err(|e| e.to_string())?;
            let mut w = SecurityCore::derive_recovery_wrap_key_v4(recovery_key, &rsalt);
            let r = SecurityCore::decrypt_bytes_aad(&w, &r_nonce, &r_ct, AAD_WRAP_RECOVERY);
            w.zeroize();
            r
        } else {
            let stored_hash = st.container.config.get("recovery_key_hash").cloned().unwrap_or_default();
            if stored_hash.is_empty()
                || !SecurityCore::constant_time_eq(&SecurityCore::hash_recovery_key(recovery_key), &stored_hash)
            {
                Err("bad".to_string())
            } else {
                let mut w = SecurityCore::derive_recovery_wrap_key(recovery_key);
                let r = SecurityCore::decrypt_bytes(&w, &r_nonce, &r_ct);
                w.zeroize();
                r
            }
        };
        let mut vk_vec = match unwrap_res {
            Ok(v) if v.len() == 32 => v,
            _ => {
                self.note_failure(&mut st, &path);
                return Err("Invalid emergency recovery key.".to_string());
            }
        };
        let mut vault_key = [0u8; 32];
        vault_key.copy_from_slice(&vk_vec);
        vk_vec.zeroize();

        // Decrypt payload temporarily so we can log the recovery event
        let enc_payload = st
            .container
            .encrypted_payload
            .clone()
            .ok_or_else(|| "Missing encrypted payload".to_string())?;
        let (p_nonce, p_ct) = Self::blob_parts(&enc_payload)?;
        let is_v4 = st.container.config.get("crypto_suite").map(|s| s == SUITE_V4).unwrap_or(false);
        let salt_hex = st.container.config.get("salt_hex").cloned().unwrap_or_default();
        let mut plain = if is_v4 {
            SecurityCore::decrypt_bytes_aad(&vault_key, &p_nonce, &p_ct, &payload_aad(&salt_hex))?
        } else {
            SecurityCore::decrypt_bytes(&vault_key, &p_nonce, &p_ct)?
        };
        let payload_res = serde_json::from_slice::<Value>(&plain).map_err(|e| e.to_string());
        plain.zeroize();
        let payload_val: Value = payload_res?;
        let payload = VaultInnerPayload::from_json(&payload_val);

        // Re-wrap under the new password. The recovery key is a break-glass for ALL factors:
        // classic/PQC keyfile requirements are dropped (documented behavior), hardware binding stays.
        let hw_bound = st.container.config.get("hw_bound").map(|s| s == "1").unwrap_or(false);
        for k in ["pqc_ek_b64", "pqc_x25519_pk_hex", "pqc_ct_b64", "pqc_eph_hex", "pqc_alg"] {
            st.container.config.remove(k);
        }
        st.container.config.insert("pqc".into(), "0".into());
        let mut new_master = Self::install_master_v4(&mut st, &vault_key, new_password, hw_bound, None, None)?;
        new_master.zeroize();
        let new_recovery = Self::install_recovery_v4(&mut st, &vault_key)?;
        st.container.attempts.clear();
        st.mem_fail.clear();

        st.vault_key = Some(vault_key);
        st.unlocked_payload = Some(payload);
        vault_key.zeroize();
        Self::push_log_locked(
            &mut st,
            "RECOVERY_SUCCESS",
            "Master password reset via Emergency Recovery Key (keyfile factors cleared, entries preserved)",
            "WARNING",
        )?;
        Self::encrypt_and_persist_locked(&path, &mut st)?;
        Self::wipe_unlocked_state(&mut st);

        Ok(new_recovery)
    }

    pub fn create_item(
        &self,
        item_type: &str,
        title: &str,
        data: &serde_json::Value,
        category: &str,
        tags: &str,
        is_favorite: bool,
        expires_at: Option<u64>,
    ) -> Result<i64, String> {
        let path = self.get_path();
        let mut st = self.state.lock().unwrap();
        let now = now_secs();

        let new_id = {
            let payload = st
                .unlocked_payload
                .as_mut()
                .ok_or_else(|| "Vault is locked".to_string())?;
            let id = payload.next_item_id.max(1);
            payload.next_item_id = id + 1;

            payload.items.push(VaultItem {
                id,
                item_type: item_type.to_string(),
                title: title.trim().to_string(),
                category: if category.trim().is_empty() {
                    "General".to_string()
                } else {
                    category.trim().to_string()
                },
                tags: tags.trim().to_string(),
                is_favorite,
                is_trashed: false,
                trashed_at: None,
                expires_at,
                created_at: now,
                updated_at: now,
                data: data.clone(),
                history: Vec::new(),
            });
            id
        };

        Self::push_log_locked(
            &mut st,
            "ITEM_CREATED",
            &format!("Created {} item: '{}'", item_type, title.trim()),
            "SUCCESS",
        )?;
        Self::encrypt_and_persist_locked(&path, &mut st)?;
        Ok(new_id)
    }

    pub fn update_item(
        &self,
        id: i64,
        title: &str,
        data: &serde_json::Value,
        category: &str,
        tags: &str,
        is_favorite: Option<bool>,
        expires_at: Option<Option<u64>>,
    ) -> Result<bool, String> {
        let path = self.get_path();
        let mut st = self.state.lock().unwrap();
        let now = now_secs();

        {
            let payload = st
                .unlocked_payload
                .as_mut()
                .ok_or_else(|| "Vault is locked".to_string())?;
            let item = payload
                .items
                .iter_mut()
                .find(|i| i.id == id)
                .ok_or_else(|| "Item not found".to_string())?;

            // Archive password revision if password or username changed
            let old_pwd = item
                .data
                .get("password")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let new_pwd = data
                .get("password")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let old_user = item
                .data
                .get("username")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();

            if !old_pwd.is_empty() && old_pwd != new_pwd {
                item.history.insert(
                    0,
                    PasswordRevision {
                        saved_at: item.updated_at,
                        title: item.title.clone(),
                        username: old_user,
                        password: old_pwd,
                    },
                );
                if item.history.len() > MAX_HISTORY_PER_ITEM {
                    item.history.truncate(MAX_HISTORY_PER_ITEM);
                }
            }

            item.title = title.trim().to_string();
            item.category = if category.trim().is_empty() {
                "General".to_string()
            } else {
                category.trim().to_string()
            };
            item.tags = tags.trim().to_string();
            if let Some(fav) = is_favorite {
                item.is_favorite = fav;
            }
            if let Some(exp) = expires_at {
                item.expires_at = exp;
            }
            item.data = data.clone();
            item.updated_at = now;
        }

        Self::push_log_locked(
            &mut st,
            "ITEM_UPDATED",
            &format!("Updated item #{}: '{}'", id, title.trim()),
            "SUCCESS",
        )?;
        Self::encrypt_and_persist_locked(&path, &mut st)?;
        Ok(true)
    }

    pub fn trash_item(&self, id: i64) -> Result<bool, String> {
        let path = self.get_path();
        let mut st = self.state.lock().unwrap();
        let title_copy;
        {
            let payload = st
                .unlocked_payload
                .as_mut()
                .ok_or_else(|| "Vault is locked".to_string())?;
            let item = payload
                .items
                .iter_mut()
                .find(|i| i.id == id)
                .ok_or_else(|| "Item not found".to_string())?;
            item.is_trashed = true;
            item.trashed_at = Some(now_secs());
            title_copy = item.title.clone();
        }
        Self::push_log_locked(
            &mut st,
            "ITEM_TRASHED",
            &format!("Moved '{}' (#{}) to Recycle Bin", title_copy, id),
            "INFO",
        )?;
        Self::encrypt_and_persist_locked(&path, &mut st)?;
        Ok(true)
    }

    pub fn restore_item(&self, id: i64) -> Result<bool, String> {
        let path = self.get_path();
        let mut st = self.state.lock().unwrap();
        let title_copy;
        {
            let payload = st
                .unlocked_payload
                .as_mut()
                .ok_or_else(|| "Vault is locked".to_string())?;
            let item = payload
                .items
                .iter_mut()
                .find(|i| i.id == id)
                .ok_or_else(|| "Item not found".to_string())?;
            item.is_trashed = false;
            item.trashed_at = None;
            title_copy = item.title.clone();
        }
        Self::push_log_locked(
            &mut st,
            "ITEM_RESTORED",
            &format!("Restored '{}' (#{}) from Recycle Bin", title_copy, id),
            "SUCCESS",
        )?;
        Self::encrypt_and_persist_locked(&path, &mut st)?;
        Ok(true)
    }

    pub fn delete_item_permanently(&self, id: i64) -> Result<bool, String> {
        let path = self.get_path();
        let mut st = self.state.lock().unwrap();
        {
            let payload = st
                .unlocked_payload
                .as_mut()
                .ok_or_else(|| "Vault is locked".to_string())?;
            let len_before = payload.items.len();
            payload.items.retain(|i| i.id != id);
            if payload.items.len() == len_before {
                return Err("Item not found".to_string());
            }
        }
        Self::push_log_locked(
            &mut st,
            "ITEM_DELETED",
            &format!("Permanently purged item #{}", id),
            "INFO",
        )?;
        Self::encrypt_and_persist_locked(&path, &mut st)?;
        Ok(true)
    }

    pub fn empty_trash(&self) -> Result<usize, String> {
        let path = self.get_path();
        let mut st = self.state.lock().unwrap();
        let removed;
        {
            let payload = st
                .unlocked_payload
                .as_mut()
                .ok_or_else(|| "Vault is locked".to_string())?;
            let before = payload.items.len();
            payload.items.retain(|i| !i.is_trashed);
            removed = before - payload.items.len();
        }
        Self::push_log_locked(
            &mut st,
            "TRASH_EMPTIED",
            &format!("Permanently shredded {} trashed items", removed),
            "WARNING",
        )?;
        Self::encrypt_and_persist_locked(&path, &mut st)?;
        Ok(removed)
    }

    pub fn toggle_favorite(&self, id: i64) -> Result<bool, String> {
        let path = self.get_path();
        let mut st = self.state.lock().unwrap();
        let new_state = {
            let payload = st
                .unlocked_payload
                .as_mut()
                .ok_or_else(|| "Vault is locked".to_string())?;
            let item = payload
                .items
                .iter_mut()
                .find(|i| i.id == id)
                .ok_or_else(|| "Item not found".to_string())?;
            item.is_favorite = !item.is_favorite;
            item.is_favorite
        };
        Self::encrypt_and_persist_locked(&path, &mut st)?;
        Ok(new_state)
    }

    pub fn get_all_items(&self, include_trashed: bool) -> Result<Vec<VaultItem>, String> {
        let st = self.state.lock().unwrap();
        let payload = st
            .unlocked_payload
            .as_ref()
            .ok_or_else(|| "Vault is locked".to_string())?;
        let mut items: Vec<VaultItem> = payload
            .items
            .iter()
            .filter(|i| include_trashed || !i.is_trashed)
            .cloned()
            .collect();

        items.sort_by(|a, b| {
            b.is_favorite
                .cmp(&a.is_favorite)
                .then_with(|| a.title.to_lowercase().cmp(&b.title.to_lowercase()))
        });
        Ok(items)
    }

    pub fn get_item_by_id(&self, id: i64) -> Result<VaultItem, String> {
        let st = self.state.lock().unwrap();
        let payload = st
            .unlocked_payload
            .as_ref()
            .ok_or_else(|| "Vault is locked".to_string())?;
        payload
            .items
            .iter()
            .find(|i| i.id == id)
            .cloned()
            .ok_or_else(|| "Item not found".to_string())
    }

    pub fn analyze_vault_health(&self) -> Result<HealthAuditResult, String> {
        let all_items = self.get_all_items(true)?;
        let trashed_count = all_items.iter().filter(|i| i.is_trashed).count();
        let active: Vec<&VaultItem> = all_items.iter().filter(|i| !i.is_trashed).collect();
        let logins: Vec<&&VaultItem> = active.iter().filter(|i| i.item_type == "login").collect();
        let total_logins = logins.len();

        let mut weak_items = Vec::new();
        let mut reused_map: HashMap<String, Vec<serde_json::Value>> = HashMap::new();
        let mut stale_items = Vec::new();
        let mut expired_items = Vec::new();
        let mut missing_2fa_items = Vec::new();

        let now = now_secs();
        let ninety_days = 90 * 86400;

        for item in &active {
            if let Some(exp) = item.expires_at {
                if exp > 0 && exp <= now {
                    expired_items.push(serde_json::json!({
                        "id": item.id,
                        "title": item.title,
                        "expires_at": exp
                    }));
                }
            }
        }

        for item in &logins {
            let pwd = item
                .data
                .get("password")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let user = item
                .data
                .get("username")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let totp = item
                .data
                .get("totp_secret")
                .and_then(|v| v.as_str())
                .unwrap_or("");

            let ent = SecurityCore::calculate_entropy(pwd);
            if pwd.len() < 12 || ent.score <= 2 {
                weak_items.push(serde_json::json!({
                    "id": item.id,
                    "title": item.title,
                    "username": user,
                    "reason": format!("Weak: {} ({} chars)", ent.rating, pwd.len())
                }));
            }

            if !pwd.is_empty() {
                let hash = SecurityCore::sha256_hex(pwd);
                reused_map.entry(hash).or_default().push(serde_json::json!({
                    "id": item.id,
                    "title": item.title,
                    "username": user
                }));
            }

            if now.saturating_sub(item.updated_at) > ninety_days {
                stale_items.push(serde_json::json!({
                    "id": item.id,
                    "title": item.title,
                    "username": user
                }));
            }

            if totp.trim().is_empty() {
                missing_2fa_items.push(serde_json::json!({
                    "id": item.id,
                    "title": item.title,
                    "username": user
                }));
            }
        }

        let mut reused_groups = Vec::new();
        let mut reused_count = 0;
        for (_, group) in reused_map {
            if group.len() > 1 {
                reused_count += group.len();
                reused_groups.push(group);
            }
        }

        let health_score = if total_logins == 0 {
            100
        } else {
            let deductions = (weak_items.len() * 20)
                + (reused_count * 15)
                + (stale_items.len() * 5)
                + (expired_items.len() * 15);
            let score = 100i32 - ((deductions as i32) / std::cmp::max(1, total_logins as i32));
            score.clamp(0, 100) as u32
        };

        Ok(HealthAuditResult {
            total_items: active.len(),
            total_logins,
            trashed_count,
            health_score,
            weak_count: weak_items.len(),
            weak_items,
            reused_count,
            reused_groups,
            stale_count: stale_items.len(),
            stale_items,
            expired_count: expired_items.len(),
            expired_items,
            missing_2fa_count: missing_2fa_items.len(),
            missing_2fa_items,
        })
    }

    pub fn get_audit_logs(&self, limit: usize) -> Result<Vec<AuditLogEntry>, String> {
        let st = self.state.lock().unwrap();
        let payload = st
            .unlocked_payload
            .as_ref()
            .ok_or_else(|| "Vault is locked".to_string())?;
        let mut logs = payload.logs.clone();
        logs.reverse();
        if logs.len() > limit {
            logs.truncate(limit);
        }
        Ok(logs)
    }

    pub fn export_vault(
        &self,
        format: &str,
        backup_password: Option<&str>,
    ) -> Result<(String, String), String> {
        let items = self.get_all_items(false)?;
        let now = now_secs();
        let path = self.get_path();

        if format == "pqc_sealed" {
            // Sealed to the vault's PUBLIC hybrid key: no password needed to create, only the
            // Quantum Keyfile can open it. Safe against harvest-now-decrypt-later.
            let cfg = { self.state.lock().unwrap().container.config.clone() };
            if cfg.get("pqc").map(|s| s != "1").unwrap_or(true) {
                return Err("This vault was not created with the Quantum (PQC) keyfile.".to_string());
            }
            let public = pqc::PqcPublic {
                mlkem_ek: B64.decode(cfg.get("pqc_ek_b64").cloned().unwrap_or_default()).map_err(|e| e.to_string())?,
                x25519_pk: {
                    let v = hex::decode(cfg.get("pqc_x25519_pk_hex").cloned().unwrap_or_default()).map_err(|e| e.to_string())?;
                    let mut a = [0u8; 32];
                    if v.len() != 32 { return Err("bad stored public key".into()); }
                    a.copy_from_slice(&v);
                    a
                },
            };
            let enc = pqc::encapsulate(&public, b"backup")?;
            let items_json: Vec<Value> = items.iter().map(|i| i.to_json()).collect();
            let mut raw = serde_json::to_vec(&serde_json::json!({
                "version": "4.0-rust", "exported_at": now, "items": items_json
            })).map_err(|e| e.to_string())?;
            let mut key = enc.secret;
            let enc_res = SecurityCore::encrypt_bytes_aad(&key, &raw, b"securavault/v4/sealed-backup");
            raw.zeroize();
            key.zeroize();
            let (nonce, ct) = enc_res?;
            let container = serde_json::json!({
                "format": "securavault_pqc_sealed_backup_v4",
                "algorithm": pqc::ALG_NAME,
                "mlkem_ct_b64": B64.encode(&enc.mlkem_ct),
                "x25519_eph_hex": hex::encode(enc.x25519_eph_pk),
                "nonce_hex": hex::encode(nonce),
                "ciphertext_hex": hex::encode(ct)
            });
            let filename = format!("secura_pqc_sealed_backup_{}.svault", now);
            {
                let mut st = self.state.lock().unwrap();
                let _ = Self::push_log_locked(
                    &mut st, "VAULT_EXPORTED",
                    &format!("Exported {} items (PQC-sealed ML-KEM-768+X25519 backup)", items.len()),
                    "SUCCESS",
                );
                let _ = Self::encrypt_and_persist_locked(&path, &mut st);
            }
            return Ok((serde_json::to_string_pretty(&container).unwrap(), filename));
        }

        if format == "encrypted_json" || format == "svault" {
            let pwd = backup_password.ok_or("Backup password required for encrypted export.")?;
            if pwd.chars().count() < 10 {
                return Err("Backup password must be at least 10 characters.".to_string());
            }
            let mut salt = [0u8; 32];
            rand::thread_rng().fill(&mut salt);
            let params = KdfParams::V4;
            let keys = SecurityCore::derive_master_keys_v4(pwd, &salt, false, None, None, params)?;
            let items_json: Vec<Value> = items.iter().map(|i| i.to_json()).collect();
            let mut raw_json = serde_json::to_string_pretty(&serde_json::json!({
                "version": "4.0-rust",
                "exported_at": now,
                "items": items_json
            }))
            .map_err(|e| e.to_string())?;

            let enc_res =
                SecurityCore::encrypt_bytes_aad(&keys.wrap, raw_json.as_bytes(), b"securavault/v4/password-backup");
            raw_json.zeroize();
            salt.zeroize();
            let (nonce, ciphertext) = enc_res?;
            let container = serde_json::json!({
                "format": "securavault_encrypted_backup_v4",
                "kdf": "argon2id+hkdf-sha256",
                "kdf_m_kib": params.m_kib, "kdf_t": params.t, "kdf_p": params.p,
                "salt_hex": hex::encode(salt),
                "nonce_hex": hex::encode(nonce),
                "ciphertext_hex": hex::encode(ciphertext)
            });
            let filename = format!("secura_vault_backup_{}.svault", now);
            {
                let mut st = self.state.lock().unwrap();
                let _ = Self::push_log_locked(
                    &mut st,
                    "VAULT_EXPORTED",
                    &format!("Exported {} items (Encrypted .svault)", items.len()),
                    "SUCCESS",
                );
                let _ = Self::encrypt_and_persist_locked(&path, &mut st);
            }
            Ok((serde_json::to_string_pretty(&container).unwrap(), filename))
        } else if format == "keepass_xml" || format == "xml" {
            let mut xml = String::from("<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>\n<KeePassFile>\n  <Meta>\n    <Generator>SecuraVault 4.0</Generator>\n    <DatabaseName>SecuraVault Export</DatabaseName>\n  </Meta>\n  <Root>\n    <Group>\n      <Name>SecuraVault</Name>\n");
            let mut by_group: HashMap<String, Vec<&VaultItem>> = HashMap::new();
            for itm in &items {
                let grp = if itm.category.trim().is_empty() { "General" } else { itm.category.trim() };
                by_group.entry(grp.to_string()).or_default().push(itm);
            }
            let mut groups: Vec<String> = by_group.keys().cloned().collect();
            groups.sort();
            for grp in groups {
                xml.push_str(&format!("      <Group>\n        <Name>{}</Name>\n", encode_xml_entities(&grp)));
                if let Some(entries) = by_group.get(&grp) {
                    for itm in entries {
                        let u = itm.data.get("username").and_then(|v| v.as_str()).unwrap_or("");
                        let p = itm.data.get("password").and_then(|v| v.as_str()).unwrap_or("");
                        let url = itm.data.get("url").and_then(|v| v.as_str()).unwrap_or("");
                        let notes = itm.data.get("notes").and_then(|v| v.as_str()).unwrap_or("");
                        let totp = itm.data.get("totp_secret").and_then(|v| v.as_str()).unwrap_or("");
                        xml.push_str("        <Entry>\n");
                        xml.push_str(&format!("          <String><Key>Title</Key><Value>{}</Value></String>\n", encode_xml_entities(&itm.title)));
                        xml.push_str(&format!("          <String><Key>UserName</Key><Value>{}</Value></String>\n", encode_xml_entities(u)));
                        xml.push_str(&format!("          <String><Key>Password</Key><Value ProtectInMemory=\"True\" Protected=\"True\">{}</Value></String>\n", encode_xml_entities(p)));
                        xml.push_str(&format!("          <String><Key>URL</Key><Value>{}</Value></String>\n", encode_xml_entities(url)));
                        xml.push_str(&format!("          <String><Key>Notes</Key><Value>{}</Value></String>\n", encode_xml_entities(notes)));
                        if !totp.is_empty() {
                            xml.push_str(&format!("          <String><Key>otp</Key><Value ProtectInMemory=\"True\">{}</Value></String>\n", encode_xml_entities(totp)));
                        }
                        if let Some(cfs) = itm.data.get("custom_fields").and_then(|v| v.as_array()) {
                            for cf in cfs {
                                let label = cf.get("label").and_then(|v| v.as_str()).unwrap_or("").trim();
                                let val = cf.get("value").and_then(|v| v.as_str()).unwrap_or("");
                                let prot = cf.get("protected").and_then(|v| v.as_bool()).unwrap_or(false);
                                if !label.is_empty() {
                                    let attr = if prot { " ProtectInMemory=\"True\" Protected=\"True\"" } else { "" };
                                    xml.push_str(&format!("          <String><Key>{}</Key><Value{}>{}</Value></String>\n", encode_xml_entities(label), attr, encode_xml_entities(val)));
                                }
                            }
                        }
                        xml.push_str("        </Entry>\n");
                    }
                }
                xml.push_str("      </Group>\n");
            }
            xml.push_str("    </Group>\n  </Root>\n</KeePassFile>\n");
            let filename = format!("secura_keepass_export_{}.xml", now);
            {
                let mut st = self.state.lock().unwrap();
                let _ = Self::push_log_locked(
                    &mut st,
                    "VAULT_EXPORTED",
                    &format!("Exported {} items (KeePass 2.x XML)", items.len()),
                    "WARNING",
                );
                let _ = Self::encrypt_and_persist_locked(&path, &mut st);
            }
            Ok((xml, filename))
        } else if format == "csv" || format == "keepass_csv" {
            let mut csv_str =
                String::from("Title,Username,Password,URL,Notes,Group,TOTP_Secret\n");
            for itm in &items {
                let u = itm.data.get("username").and_then(|v| v.as_str()).unwrap_or("");
                let p = itm.data.get("password").and_then(|v| v.as_str()).unwrap_or("");
                let url = itm.data.get("url").and_then(|v| v.as_str()).unwrap_or("");
                let notes = itm.data.get("notes").and_then(|v| v.as_str()).unwrap_or("");
                let totp = itm
                    .data
                    .get("totp_secret")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                csv_str.push_str(&format!(
                    "\"{}\",\"{}\",\"{}\",\"{}\",\"{}\",\"{}\",\"{}\"\n",
                    itm.title.replace('"', "\"\""),
                    u.replace('"', "\"\""),
                    p.replace('"', "\"\""),
                    url.replace('"', "\"\""),
                    notes.replace('"', "\"\""),
                    itm.category.replace('"', "\"\""),
                    totp.replace('"', "\"\"")
                ));
            }
            let filename = format!("secura_keepass_export_{}.csv", now);
            {
                let mut st = self.state.lock().unwrap();
                let _ = Self::push_log_locked(
                    &mut st,
                    "VAULT_EXPORTED",
                    &format!("Exported {} items (KeePass CSV)", items.len()),
                    "WARNING",
                );
                let _ = Self::encrypt_and_persist_locked(&path, &mut st);
            }
            Ok((csv_str, filename))
        } else {
            let items_json: Vec<Value> = items.iter().map(|i| i.to_json()).collect();
            let json_str = serde_json::to_string_pretty(&serde_json::json!({
                "version": "3.0-rust",
                "exported_at": now,
                "items": items_json
            }))
            .map_err(|e| e.to_string())?;
            let filename = format!("secura_vault_export_{}.json", now);
            {
                let mut st = self.state.lock().unwrap();
                let _ = Self::push_log_locked(
                    &mut st,
                    "VAULT_EXPORTED",
                    &format!("Exported {} items (Plain JSON)", items.len()),
                    "WARNING",
                );
                let _ = Self::encrypt_and_persist_locked(&path, &mut st);
            }
            Ok((json_str, filename))
        }
    }

    /// Supports importing: SecuraVault JSON, Encrypted .svault JSON, KeePass 2.x XML, and KeePass/Chrome/Bitwarden CSV!
    pub fn import_vault(
        &self,
        content: &str,
        file_type: &str,
        backup_password: Option<&str>,
        keyfile_bytes: Option<&[u8]>,
    ) -> Result<usize, String> {
        let mut count = 0;
        let trimmed = content.trim();

        let detected = if file_type == "auto" {
            if trimmed.starts_with('<') && trimmed.contains("<KeePassFile") {
                "keepass_xml"
            } else if trimmed.starts_with('{') || trimmed.starts_with('[') {
                "json"
            } else {
                "csv"
            }
        } else {
            file_type
        };

        if detected == "keepass_xml" {
            let entries = parse_keepass_xml(trimmed);
            let mut st = self.state.lock().unwrap();
            let now = now_secs();
            let payload = st
                .unlocked_payload
                .as_mut()
                .ok_or_else(|| "Vault is locked".to_string())?;
            for entry in entries {
                let mut data = serde_json::json!({
                    "username": entry.username,
                    "password": entry.password,
                    "url": entry.url,
                    "notes": entry.notes,
                    "totp_secret": entry.totp_secret,
                });
                if !entry.custom_fields.is_empty() {
                    data["custom_fields"] = serde_json::json!(entry.custom_fields);
                }
                let id = payload.next_item_id.max(1);
                payload.next_item_id = id + 1;
                payload.items.push(VaultItem {
                    id,
                    item_type: "login".to_string(),
                    title: entry.title.trim().to_string(),
                    category: if entry.group.trim().is_empty() { "General".to_string() } else { entry.group.trim().to_string() },
                    tags: "keepass".to_string(),
                    is_favorite: false,
                    is_trashed: false,
                    trashed_at: None,
                    expires_at: None,
                    created_at: now,
                    updated_at: now,
                    data,
                    history: Vec::new(),
                });
                count += 1;
            }
        } else if detected == "csv" {
            let rows = parse_csv_rows(trimmed);
            if rows.is_empty() {
                return Err("CSV file is empty".to_string());
            }
            let headers: Vec<String> = rows[0].iter().map(|h| h.trim().trim_start_matches('\u{FEFF}').to_lowercase()).collect();
            let idx_title = find_col(&headers, &["title", "name", "account"]);
            let idx_user = find_col(&headers, &["username", "user", "login_username", "email"]);
            let idx_pwd = find_col(&headers, &["password", "pass", "login_password"]);
            let idx_url = find_col(&headers, &["url", "website", "login_uri", "web site", "uri"]);
            let idx_notes = find_col(&headers, &["notes", "note", "comments", "extra"]);
            let idx_group = find_col(&headers, &["group", "category", "folder"]);
            let idx_totp = find_col(&headers, &["totp", "totp_secret", "otp", "login_totp", "otpauth"]);
            let idx_fav = find_col(&headers, &["favorite", "is_favorite"]);

            let mut st = self.state.lock().unwrap();
            let now = now_secs();
            let payload = st
                .unlocked_payload
                .as_mut()
                .ok_or_else(|| "Vault is locked".to_string())?;

            for row in rows.iter().skip(1) {
                if row.iter().all(|c| c.trim().is_empty()) {
                    continue;
                }
                let user = idx_user.and_then(|i| row.get(i)).map(|s| s.trim()).unwrap_or("");
                let pwd = idx_pwd.and_then(|i| row.get(i)).map(|s| s.trim()).unwrap_or("");
                let url = idx_url.and_then(|i| row.get(i)).map(|s| s.trim()).unwrap_or("");
                let raw_title = idx_title.and_then(|i| row.get(i)).map(|s| s.trim()).unwrap_or("");
                let title = if !raw_title.is_empty() {
                    raw_title.to_string()
                } else if !url.is_empty() {
                    extract_host_from_url(url)
                } else {
                    "Imported Login".to_string()
                };
                let notes = idx_notes.and_then(|i| row.get(i)).map(|s| s.trim()).unwrap_or("");
                let group = idx_group
                    .and_then(|i| row.get(i))
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Imported");
                let totp = idx_totp
                    .and_then(|i| row.get(i))
                    .map(|s| SecurityCore::extract_totp_secret(s))
                    .unwrap_or_default();
                let fav = idx_fav
                    .and_then(|i| row.get(i))
                    .map(|s| matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
                    .unwrap_or(false);

                let data = serde_json::json!({
                    "username": user,
                    "password": pwd,
                    "url": url,
                    "notes": notes,
                    "totp_secret": totp
                });
                let id = payload.next_item_id.max(1);
                payload.next_item_id = id + 1;
                payload.items.push(VaultItem {
                    id,
                    item_type: "login".to_string(),
                    title,
                    category: group.to_string(),
                    tags: "csv-import".to_string(),
                    is_favorite: fav,
                    is_trashed: false,
                    trashed_at: None,
                    expires_at: None,
                    created_at: now,
                    updated_at: now,
                    data,
                    history: Vec::new(),
                });
                count += 1;
            }
        } else {
            let parsed: serde_json::Value =
                serde_json::from_str(trimmed).map_err(|e| format!("Invalid JSON: {}", e))?;

            // Support Encrypted SecuraVault Backup
            let fmt_name = parsed.get("format").and_then(|v| v.as_str()).unwrap_or("");
            let actual_json = if fmt_name == "securavault_pqc_sealed_backup_v4" {
                let kf = keyfile_bytes
                    .filter(|b| !b.is_empty())
                    .ok_or("This backup is PQC-sealed. Select your Quantum Keyfile (.svkey) to open it.")?;
                let g = |k: &str| parsed.get(k).and_then(|v| v.as_str()).ok_or(format!("Missing {}", k));
                let ct = B64.decode(g("mlkem_ct_b64")?).map_err(|e| e.to_string())?;
                let eph = hex::decode(g("x25519_eph_hex")?).map_err(|e| e.to_string())?;
                let nonce = hex::decode(g("nonce_hex")?).map_err(|e| e.to_string())?;
                let body = hex::decode(g("ciphertext_hex")?).map_err(|e| e.to_string())?;
                let mut key = pqc::decapsulate(kf, &ct, &eph, b"backup")?;
                let dec_res = SecurityCore::decrypt_bytes_aad(&key, &nonce, &body, b"securavault/v4/sealed-backup");
                key.zeroize();
                let mut plain = dec_res?;
                let json_res = serde_json::from_slice::<serde_json::Value>(&plain).map_err(|e| e.to_string());
                plain.zeroize();
                json_res?
            } else if fmt_name == "securavault_encrypted_backup_v4" {
                let pwd = backup_password
                    .filter(|s| !s.is_empty())
                    .ok_or("This backup is encrypted. Please enter the backup password.")?;
                let g = |k: &str| parsed.get(k).and_then(|v| v.as_str()).ok_or(format!("Missing {}", k));
                let salt = hex::decode(g("salt_hex")?).map_err(|e| e.to_string())?;
                let nonce = hex::decode(g("nonce_hex")?).map_err(|e| e.to_string())?;
                let body = hex::decode(g("ciphertext_hex")?).map_err(|e| e.to_string())?;
                let params = KdfParams::from_config(
                    parsed.get("kdf_m_kib").map(|v| v.to_string()).as_deref(),
                    parsed.get("kdf_t").map(|v| v.to_string()).as_deref(),
                    parsed.get("kdf_p").map(|v| v.to_string()).as_deref(),
                );
                let keys = SecurityCore::derive_master_keys_v4(pwd, &salt, false, None, None, params)?;
                let mut plain = SecurityCore::decrypt_bytes_aad(&keys.wrap, &nonce, &body, b"securavault/v4/password-backup")?;
                let json_res = serde_json::from_slice::<serde_json::Value>(&plain).map_err(|e| e.to_string());
                plain.zeroize();
                json_res?
            } else if parsed.get("format").and_then(|v| v.as_str())
                == Some("securavault_encrypted_backup_v3")
                || parsed.get("format").and_then(|v| v.as_str())
                    == Some("securavault_encrypted_backup_v2")
            {
                let pwd = backup_password
                    .filter(|s| !s.is_empty())
                    .ok_or("This backup is encrypted. Please enter the backup password.")?;
                let salt_hex = parsed
                    .get("salt_hex")
                    .and_then(|v| v.as_str())
                    .ok_or("Missing salt")?;
                let nonce_hex = parsed
                    .get("nonce_hex")
                    .and_then(|v| v.as_str())
                    .ok_or("Missing nonce")?;
                let ct_hex = parsed
                    .get("ciphertext_hex")
                    .and_then(|v| v.as_str())
                    .ok_or("Missing ciphertext")?;
                let salt = hex::decode(salt_hex).map_err(|e| e.to_string())?;
                let nonce = hex::decode(nonce_hex).map_err(|e| e.to_string())?;
                let ct = hex::decode(ct_hex).map_err(|e| e.to_string())?;
                let mut bk_key = SecurityCore::derive_master_key_v3(pwd, &salt, false, None)?;
                let dec_res = SecurityCore::decrypt_data(&bk_key, &nonce, &ct);
                bk_key.zeroize();
                let mut plain = dec_res?;
                let json_res = serde_json::from_str::<serde_json::Value>(&plain).map_err(|e| e.to_string());
                plain.zeroize();
                json_res?
            } else {
                parsed
            };

            let items_arr = if let Some(arr) = actual_json.get("items").and_then(|v| v.as_array()) {
                arr
            } else if let Some(arr) = actual_json.as_array() {
                arr
            } else {
                return Err("Invalid JSON vault structure".to_string());
            };

            for item in items_arr {
                let itype = item
                    .get("item_type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("login");
                let title = item
                    .get("title")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Imported Item");
                let cat = item
                    .get("category")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Imported");
                let tags = item.get("tags").and_then(|v| v.as_str()).unwrap_or("");
                let fav = item
                    .get("is_favorite")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let data = item.get("data").cloned().unwrap_or(serde_json::json!({}));

                self.create_item(itype, title, &data, cat, tags, fav, None)?;
                count += 1;
            }
        }

        let path = self.get_path();
        let mut st = self.state.lock().unwrap();
        let _ = Self::push_log_locked(
            &mut st,
            "VAULT_IMPORTED",
            &format!("Imported {} items ({})", count, detected),
            "SUCCESS",
        );
        let _ = Self::encrypt_and_persist_locked(&path, &mut st);
        Ok(count)
    }

    pub fn self_destruct_vault(&self) -> Result<(), String> {
        let path = self.get_path();
        {
            let mut st = self.state.lock().unwrap();
            Self::wipe_unlocked_state(&mut st);
            st.container = VaultContainer::default();
        }
        SecurityCore::shred_file(&path, 3)?;
        SecurityCore::shred_file(&format!("{}.bak", path), 3)?;
        SecurityCore::shred_file(&format!("{}.tmp", path), 3)?;
        if let Some(parent) = Path::new(&path).parent() {
            let dir = if parent.as_os_str().is_empty() { Path::new(".") } else { parent };
            let prefix = format!(
                "{}.tmp.",
                Path::new(&path)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("")
            );
            if let Ok(entries) = fs::read_dir(dir) {
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().to_string();
                    if !prefix.is_empty() && name.starts_with(&prefix) {
                        let _ = SecurityCore::shred_file(&entry.path().to_string_lossy(), 3);
                    }
                }
            }
        }
        Ok(())
    }
}

fn find_col(headers: &[String], candidates: &[&str]) -> Option<usize> {
    for c in candidates {
        if let Some(pos) = headers.iter().position(|h| h == c) {
            return Some(pos);
        }
    }
    None
}

/// RFC-4180 style CSV parser supporting UTF-8 BOM, quoted commas & escaped quotes.
fn parse_csv_rows(input: &str) -> Vec<Vec<String>> {
    let input = input.trim_start_matches('\u{FEFF}');
    let mut rows = Vec::new();
    let mut current_row = Vec::new();
    let mut current_field = String::new();
    let mut in_quotes = false;
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    current_field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                current_field.push(c);
            }
        } else {
            match c {
                '"' => in_quotes = true,
                ',' => {
                    current_row.push(current_field.clone());
                    current_field.clear();
                }
                '\r' => {}
                '\n' => {
                    current_row.push(current_field.clone());
                    current_field.clear();
                    rows.push(current_row.clone());
                    current_row.clear();
                }
                _ => current_field.push(c),
            }
        }
    }
    if !current_field.is_empty() || !current_row.is_empty() {
        current_row.push(current_field);
        rows.push(current_row);
    }
    rows
}

struct KeePassParsedEntry {
    title: String,
    username: String,
    password: String,
    url: String,
    notes: String,
    totp_secret: String,
    group: String,
    custom_fields: Vec<serde_json::Value>,
}

/// Lightweight zero-dependency KeePass 2.x XML importer (`<KeePassFile>`).
fn parse_keepass_xml(xml: &str) -> Vec<KeePassParsedEntry> {
    let mut results = Vec::new();
    let mut cursor = 0;

    while let Some(entry_start_rel) = xml[cursor..].find("<Entry>") {
        let entry_start = cursor + entry_start_rel;
        // Skip entries nested inside <History>
        let prefix = &xml[..entry_start];
        let last_hist_open = prefix.rfind("<History>");
        let last_hist_close = prefix.rfind("</History>");
        let inside_history = match (last_hist_open, last_hist_close) {
            (Some(o), Some(c)) => o > c,
            (Some(_), None) => true,
            _ => false,
        };

        let Some(entry_end_rel) = xml[entry_start..].find("</Entry>") else {
            break;
        };
        let entry_end = entry_start + entry_end_rel + "</Entry>".len();
        cursor = entry_end;

        if inside_history {
            continue;
        }

        let block = &xml[entry_start..entry_end];
        let mut entry = KeePassParsedEntry {
            title: "KeePass Entry".to_string(),
            username: String::new(),
            password: String::new(),
            url: String::new(),
            notes: String::new(),
            totp_secret: String::new(),
            group: "KeePass Import".to_string(),
            custom_fields: Vec::new(),
        };

        // Determine nearest enclosing group name if available
        if let Some(grp_pos) = prefix.rfind("<Group>") {
            if let Some(name) = extract_xml_tag(&xml[grp_pos..entry_start], "Name") {
                if !name.is_empty() {
                    entry.group = decode_xml_entities(&name);
                }
            }
        }

        // Parse <String><Key>...</Key><Value ...>...</Value></String>
        let mut s_pos = 0;
        while let Some(str_start_rel) = block[s_pos..].find("<String>") {
            let s_start = s_pos + str_start_rel;
            let Some(str_end_rel) = block[s_start..].find("</String>") else {
                break;
            };
            let s_end = s_start + str_end_rel + "</String>".len();
            s_pos = s_end;

            let pair = &block[s_start..s_end];
            let k = extract_xml_tag(pair, "Key")
                .map(|s| decode_xml_entities(&s))
                .unwrap_or_default();
            let v = extract_xml_tag(pair, "Value")
                .map(|s| decode_xml_entities(&s))
                .unwrap_or_default();

            match k.as_str() {
                "Title" => {
                    if !v.is_empty() {
                        entry.title = v;
                    }
                }
                "UserName" => entry.username = v,
                "Password" => entry.password = v,
                "URL" => entry.url = v,
                "Notes" => entry.notes = v,
                "otp" | "OTPAuth" | "TOTP" | "TOTP Seed" | "TimeOtp-Secret-Base32" | "TimeOtp-Secret" => {
                    entry.totp_secret = SecurityCore::extract_totp_secret(&v);
                }
                _ => {
                    if !k.is_empty() && !v.is_empty() {
                        let protected = pair.contains("Protected=\"True\"");
                        entry.custom_fields.push(serde_json::json!({
                            "label": k,
                            "value": v,
                            "protected": protected
                        }));
                    }
                }
            }
        }

        results.push(entry);
    }

    results
}

fn extract_xml_tag(src: &str, tag: &str) -> Option<String> {
    let open_prefix = format!("<{}", tag);
    let close_tag = format!("</{}>", tag);
    let start = src.find(&open_prefix)?;
    let after_open = &src[start..];
    let gt = after_open.find('>')?;
    // Handle self-closing tag like <Value />
    if after_open[..gt].ends_with('/') {
        return Some(String::new());
    }
    let content_start = start + gt + 1;
    let end = src[content_start..].find(&close_tag)? + content_start;
    Some(src[content_start..end].to_string())
}

fn decode_xml_entities(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

fn encode_xml_entities(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn extract_host_from_url(raw: &str) -> String {
    let trimmed = raw.trim();
    let without_scheme = trimmed
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(trimmed);
    let host = without_scheme.split('/').next().unwrap_or(trimmed).trim();
    if host.is_empty() {
        "Imported Login".to_string()
    } else {
        host.to_string()
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn format_timestamp(ts: u64) -> String {
    let secs = ts % 60;
    let mins = (ts / 60) % 60;
    let hours = (ts / 3600) % 24;
    format!("{:02}:{:02}:{:02} (UTC)", hours, mins, secs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_zero_metadata_vault_and_keepass_features() {
        let db_path = "test_vault_v3_keepass.db";
        let _ = fs::remove_file(db_path);

        let db = VaultDatabase::new(db_path).expect("DB init failed");
        assert!(!db.is_initialized());

        let keyfile = b"usb-drive-keyfile-material-123";
        let setup = db
            .setup_vault("MasterP@ssw0rd2026!", false, Some(keyfile), false, "", false)
            .expect("Setup failed");
        let rec_key = setup.recovery_key.clone();
        assert!(db.is_initialized());

        // Verify disk file leaks ZERO item titles
        let item_data = serde_json::json!({
            "username": "kartavya@example.com",
            "password": "FirstPassword123!",
            "url": "https://github.com",
            "custom_fields": [{"label": "API Token", "value": "tok_999", "protected": true}]
        });
        let id = db
            .create_item(
                "login",
                "TopSecretGitHubAccount",
                &item_data,
                "Work",
                "dev",
                true,
                None,
            )
            .unwrap();

        let raw_disk = fs::read_to_string(db_path).unwrap();
        assert!(!raw_disk.contains("TopSecretGitHubAccount"));
        assert!(!raw_disk.contains("kartavya@example.com"));

        // Lock and re-authenticate with wrong/missing keyfile -> must fail
        db.lock_and_wipe();
        assert!(!db.is_unlocked());
        assert!(db.authenticate_and_decrypt("MasterP@ssw0rd2026!", None).is_err());
        assert!(db
            .authenticate_and_decrypt("MasterP@ssw0rd2026!", Some(keyfile))
            .is_ok());

        // Update password -> verify Password History recorded
        let updated_data = serde_json::json!({
            "username": "kartavya@example.com",
            "password": "SecondRotatedPassword456!",
            "url": "https://github.com"
        });
        db.update_item(
            id,
            "TopSecretGitHubAccount",
            &updated_data,
            "Work",
            "dev",
            None,
            None,
        )
        .unwrap();
        let item = db.get_item_by_id(id).unwrap();
        assert_eq!(item.history.len(), 1);
        assert_eq!(item.history[0].password, "FirstPassword123!");

        // Soft Trash + Restore + Empty Trash
        db.trash_item(id).unwrap();
        assert_eq!(db.get_all_items(false).unwrap().len(), 0);
        assert_eq!(db.get_all_items(true).unwrap().len(), 1);
        db.restore_item(id).unwrap();
        assert_eq!(db.get_all_items(false).unwrap().len(), 1);

        // KeePass XML import test
        let kp_xml = r#"<?xml version="1.0" encoding="utf-8"?>
        <KeePassFile><Root><Group><Name>Banking</Name>
          <Entry>
            <String><Key>Title</Key><Value>Chase Portal</Value></String>
            <String><Key>UserName</Key><Value>alice</Value></String>
            <String><Key>Password</Key><Value Protected="True">S3cr3t!</Value></String>
            <String><Key>PIN</Key><Value Protected="True">4488</Value></String>
          </Entry>
        </Group></Root></KeePassFile>"#;
        let imported = db.import_vault(kp_xml, "auto", None, None).unwrap();
        assert_eq!(imported, 1);

        // Emergency Recovery resets password while preserving ALL items!
        db.lock_and_wipe();
        let _new_rec = db
            .reset_master_password_with_recovery(&rec_key, "BrandNewMaster2026!")
            .unwrap();
        db.authenticate_and_decrypt("BrandNewMaster2026!", None)
            .unwrap();
        assert_eq!(db.get_all_items(false).unwrap().len(), 2);

        db.self_destruct_vault().unwrap();
        assert!(!Path::new(db_path).exists());
        assert!(!Path::new(&format!("{}.bak", db_path)).exists());
    }

    #[test]
    fn test_compatibility_export_and_nist_policy() {
        let db_path = "test_vault_compat_policy.db";
        let _ = fs::remove_file(db_path);
        let _ = fs::remove_file(format!("{}.bak", db_path));

        let db = VaultDatabase::new(db_path).expect("DB init failed");
        // NIST SP 800-63B common/breached password rejection
        assert!(db.setup_vault("password123", false, None, false, "", false).is_err());
        assert!(db.setup_vault("aaaaaaaa", false, None, false, "", false).is_err());

        db.setup_vault("Compliance#2026Vault!", false, None, false, "", false).unwrap();

        // Bitwarden / Edge BOM CSV compatibility
        let bw_csv = "\u{FEFF}folder,favorite,name,login_uri,login_username,login_password,login_totp,notes\n\
            Cloud,true,AWS Console,https://console.aws.amazon.com,devops,StrongAws#99,JBSWY3DPEHPK3PXP,Prod root\n";
        assert_eq!(db.import_vault(bw_csv, "auto", None, None).unwrap(), 1);

        // KeePass 2.x XML roundtrip export & re-import
        let (xml_data, xml_name) = db.export_vault("keepass_xml", None).unwrap();
        assert!(xml_name.ends_with(".xml"));
        assert!(xml_data.contains("<KeePassFile>") && xml_data.contains("AWS Console"));
        assert_eq!(db.import_vault(&xml_data, "auto", None, None).unwrap(), 1);
        assert_eq!(db.get_all_items(false).unwrap().len(), 2);

        // Shred destroys both vault and rolling .bak
        db.self_destruct_vault().unwrap();
        assert!(!Path::new(db_path).exists());
        assert!(!Path::new(&format!("{}.bak", db_path)).exists());
    }
}
