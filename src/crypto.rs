use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::{seq::SliceRandom, Rng};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroize;

type HmacSha256 = Hmac<Sha256>;
type HmacSha1 = Hmac<Sha1>;

#[derive(Debug, Clone)]
pub struct EntropyResult {
    pub entropy: f64,
    pub rating: String,
    pub score: u8,
    pub color: String,
    pub crack_time: String,
    pub length: usize,
}

impl EntropyResult {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "entropy": self.entropy,
            "rating": self.rating,
            "score": self.score,
            "color": self.color,
            "crack_time": self.crack_time,
            "length": self.length,
        })
    }
}

/// Argon2id cost parameters. Persisted in the vault header so they can be raised over time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl KdfParams {
    /// Legacy (v3) parameters: 64 MiB, t=4, p=4.
    pub const LEGACY: KdfParams = KdfParams { m_kib: 64 * 1024, t: 4, p: 4 };
    /// v4 default: 256 MiB, t=3, p=4 (OWASP-high / RFC 9106 second recommended option class).
    pub const V4: KdfParams = KdfParams { m_kib: 256 * 1024, t: 3, p: 4 };

    /// Reads params from the (untrusted) vault header, clamping to sane bounds so a
    /// tampered file cannot trigger a memory-exhaustion denial of service.
    pub fn from_config(m: Option<&str>, t: Option<&str>, p: Option<&str>) -> KdfParams {
        let parse = |x: Option<&str>| x.and_then(|v| v.parse::<u32>().ok());
        match (parse(m), parse(t), parse(p)) {
            (Some(m), Some(t), Some(p)) => KdfParams {
                m_kib: m.clamp(8 * 1024, 1024 * 1024),
                t: t.clamp(1, 16),
                p: p.clamp(1, 16),
            },
            _ => KdfParams::LEGACY,
        }
    }
}

/// Keys derived from one Argon2id run via HKDF domain separation.
pub struct MasterKeys {
    /// Wraps the random vault data key.
    pub wrap: [u8; 32],
    /// Independent value stored as a fast "wrong password" check (never equals `wrap`).
    pub verifier: [u8; 32],
}

impl Drop for MasterKeys {
    fn drop(&mut self) {
        self.wrap.zeroize();
        self.verifier.zeroize();
    }
}

fn push_lp(buf: &mut Vec<u8>, tag: u8, data: &[u8]) {
    buf.push(tag);
    buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
    buf.extend_from_slice(data);
}

pub struct SecurityCore;

impl SecurityCore {
    /// Extracts a unique hardware fingerprint on Windows.
    pub fn get_hardware_fingerprint() -> [u8; 32] {
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            if let Ok(output) = std::process::Command::new("powershell")
                .creation_flags(CREATE_NO_WINDOW)
                .args([
                    "-NoProfile",
                    "-Command",
                    "(Get-CimInstance Win32_ComputerSystemProduct).UUID",
                ])
                .output()
            {
                let uuid = String::from_utf8_lossy(&output.stdout).trim().to_string();
                if !uuid.is_empty() && uuid != "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF" {
                    let mut hasher = Sha256::new();
                    hasher.update(uuid.as_bytes());
                    return hasher.finalize().into();
                }
            }
        }

        let comp = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "secura_host".to_string());
        let user = std::env::var("USERNAME").unwrap_or_else(|_| "secura_user".to_string());
        let mut hasher = Sha256::new();
        hasher.update(format!("{}:{}:secura_rust_hw_salt", comp, user).as_bytes());
        hasher.finalize().into()
    }

    /// Hashes any arbitrary keyfile bytes using SHA-256 (supports .svkey XML or any binary file).
    pub fn hash_keyfile(bytes: &[u8]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"securavault_keyfile_v3:");
        hasher.update(bytes);
        hasher.finalize().into()
    }

    /// Generates a cryptographically random KeePass-style XML keyfile (.svkey).
    pub fn generate_keyfile_xml() -> String {
        let mut key_bytes = [0u8; 32];
        rand::thread_rng().fill(&mut key_bytes);
        let hex_data = hex::encode(key_bytes);

        let mut hasher = Sha256::new();
        hasher.update(&key_bytes);
        let checksum = hex::encode(&hasher.finalize()[..8]);
        key_bytes.zeroize();

        format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
             <SecuraKeyFile>\n  \
               <Meta>\n    \
                 <Version>2.00</Version>\n    \
                 <Hash>{}</Hash>\n  \
               </Meta>\n  \
               <Key>\n    \
                 <Data>{}</Data>\n  \
               </Key>\n\
             </SecuraKeyFile>\n",
            checksum, hex_data
        )
    }

    /// Derives 256-bit key using Argon2id with optional Hardware Binding and Keyfile 2FA.
    pub fn derive_master_key_v3(
        password: &str,
        salt: &[u8],
        hw_bound: bool,
        keyfile_bytes: Option<&[u8]>,
    ) -> Result<[u8; 32], String> {
        let mut secret = password.as_bytes().to_vec();
        if hw_bound {
            let hw = Self::get_hardware_fingerprint();
            secret.push(0x01);
            secret.extend_from_slice(&hw);
        }
        if let Some(kf) = keyfile_bytes {
            if !kf.is_empty() {
                let kf_hash = Self::hash_keyfile(kf);
                secret.push(0x02);
                secret.extend_from_slice(&kf_hash);
            }
        }

        let params = Params::new(64 * 1024, 4, 4, Some(32)).map_err(|e| e.to_string())?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

        let mut output_key = [0u8; 32];
        let res = argon2
            .hash_password_into(&secret, salt, &mut output_key)
            .map_err(|e| format!("Argon2 derivation error: {}", e));
        secret.zeroize();
        res?;

        Ok(output_key)
    }

    /// Legacy v2 derivation wrapper (without keyfile).
    #[allow(dead_code)]
    pub fn derive_master_key(password: &str, salt: &[u8], hw_bound: bool) -> Result<[u8; 32], String> {
        Self::derive_master_key_v3(password, salt, hw_bound, None)
    }

    /// v4 derivation: length-prefixed (unambiguous) input encoding -> Argon2id -> HKDF-SHA256 split.
    /// `pqc_secret` is the hybrid ML-KEM-768 + X25519 secret recovered from the Quantum Keyfile.
    pub fn derive_master_keys_v4(
        password: &str,
        salt: &[u8],
        hw_bound: bool,
        keyfile_bytes: Option<&[u8]>,
        pqc_secret: Option<&[u8; 32]>,
        params: KdfParams,
    ) -> Result<MasterKeys, String> {
        let mut secret: Vec<u8> = Vec::new();
        push_lp(&mut secret, 0x00, password.as_bytes());
        if hw_bound {
            push_lp(&mut secret, 0x01, &Self::get_hardware_fingerprint());
        }
        if let Some(kf) = keyfile_bytes {
            if !kf.is_empty() {
                push_lp(&mut secret, 0x02, &Self::hash_keyfile(kf));
            }
        }
        if let Some(q) = pqc_secret {
            push_lp(&mut secret, 0x03, q);
        }

        let p = Params::new(params.m_kib, params.t, params.p, Some(32)).map_err(|e| e.to_string())?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, p);
        let mut ikm = [0u8; 32];
        let res = argon2
            .hash_password_into(&secret, salt, &mut ikm)
            .map_err(|e| format!("Argon2 derivation error: {}", e));
        secret.zeroize();
        res?;

        let hk = Hkdf::<Sha256>::new(Some(salt), &ikm);
        let mut wrap = [0u8; 32];
        let mut verifier = [0u8; 32];
        hk.expand(b"securavault/v4/master-wrap-key", &mut wrap).map_err(|e| e.to_string())?;
        hk.expand(b"securavault/v4/auth-verifier", &mut verifier).map_err(|e| e.to_string())?;
        ikm.zeroize();
        Ok(MasterKeys { wrap, verifier })
    }

    /// v4 recovery wrap key: HKDF over the normalised 120-bit recovery key.
    pub fn derive_recovery_wrap_key_v4(recovery_key: &str, salt: &[u8]) -> [u8; 32] {
        let clean: String = recovery_key.chars().filter(|c| c.is_alphanumeric()).collect();
        let upper = clean.to_uppercase();
        let hk = Hkdf::<Sha256>::new(Some(salt), upper.as_bytes());
        let mut out = [0u8; 32];
        hk.expand(b"securavault/v4/recovery-wrap-key", &mut out).expect("32 bytes is valid");
        out
    }

    /// AES-256-GCM with associated data (binds ciphertext to its role/format; blocks blob swapping).
    pub fn encrypt_bytes_aad(key: &[u8; 32], plaintext: &[u8], aad: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
        let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| e.to_string())?;
        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill(&mut nonce_bytes);
        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), Payload { msg: plaintext, aad })
            .map_err(|e| format!("AES-GCM encryption failed: {}", e))?;
        Ok((nonce_bytes.to_vec(), ct))
    }

    pub fn decrypt_bytes_aad(key: &[u8; 32], nonce: &[u8], ct: &[u8], aad: &[u8]) -> Result<Vec<u8>, String> {
        if nonce.len() != 12 {
            return Err("Invalid nonce length (must be 12 bytes)".to_string());
        }
        let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| e.to_string())?;
        cipher
            .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad })
            .map_err(|_| "Authentication failed: wrong key or tampered data".to_string())
    }

    /// Computes auth verifier HMAC to verify password without storing it.
    pub fn hash_password_for_verification(master_key: &[u8; 32], salt: &[u8]) -> String {
        let mut mac =
            <HmacSha256 as Mac>::new_from_slice(master_key).expect("HMAC can take key of any size");
        let mut payload = salt.to_vec();
        payload.extend_from_slice(b"_secura_auth_v2");
        mac.update(&payload);
        hex::encode(mac.finalize().into_bytes())
    }

    /// Encrypts raw bytes using AES-256-GCM with a random 12-byte nonce.
    pub fn encrypt_bytes(key: &[u8; 32], plaintext: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
        let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| e.to_string())?;
        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(nonce, plaintext)
            .map_err(|e| format!("AES-GCM encryption failed: {}", e))?;

        Ok((nonce_bytes.to_vec(), ciphertext))
    }

    /// Decrypts raw bytes using AES-256-GCM.
    pub fn decrypt_bytes(
        key: &[u8; 32],
        nonce_bytes: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, String> {
        if nonce_bytes.len() != 12 {
            return Err("Invalid nonce length (must be 12 bytes)".to_string());
        }
        let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| e.to_string())?;
        let nonce = Nonce::from_slice(nonce_bytes);

        cipher
            .decrypt(nonce, ciphertext)
            .map_err(|e| format!("AES-GCM decryption failed / invalid tag: {}", e))
    }

    /// Encrypts plaintext string using AES-256-GCM with a random 12-byte nonce.
    pub fn encrypt_data(master_key: &[u8; 32], plaintext: &str) -> Result<(Vec<u8>, Vec<u8>), String> {
        Self::encrypt_bytes(master_key, plaintext.as_bytes())
    }

    /// Decrypts ciphertext using AES-256-GCM and validates authentication tag.
    pub fn decrypt_data(
        master_key: &[u8; 32],
        nonce_bytes: &[u8],
        ciphertext: &[u8],
    ) -> Result<String, String> {
        let decrypted_bytes = Self::decrypt_bytes(master_key, nonce_bytes, ciphertext)?;
        String::from_utf8(decrypted_bytes).map_err(|e| format!("UTF-8 decode error: {}", e))
    }

    /// Generates high-entropy 24-character emergency recovery key.
    pub fn generate_recovery_key() -> String {
        let chars = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // No ambiguous chars
        let mut rng = rand::thread_rng();
        let mut groups = Vec::new();

        for _ in 0..6 {
            let part: String = (0..4)
                .map(|_| chars[rng.gen_range(0..chars.len())] as char)
                .collect();
            groups.push(part);
        }
        groups.join("-")
    }

    /// Normalizes and hashes recovery key into a 32-byte key / SHA-256 digest.
    pub fn derive_recovery_wrap_key(recovery_key: &str) -> [u8; 32] {
        let clean: String = recovery_key.chars().filter(|c| c.is_alphanumeric()).collect();
        let upper = clean.to_uppercase();
        let mut hasher = Sha256::new();
        hasher.update(b"secura_rec_wrap_v3:");
        hasher.update(upper.as_bytes());
        hasher.finalize().into()
    }

    /// Normalizes and hashes recovery key for verification.
    pub fn hash_recovery_key(key: &str) -> String {
        let clean: String = key.chars().filter(|c| c.is_alphanumeric()).collect();
        let upper = clean.to_uppercase();
        let mut hasher = Sha256::new();
        hasher.update(upper.as_bytes());
        hex::encode(hasher.finalize())
    }

    /// Exact-byte SHA-256 hex digest (for reused-password detection without case folding).
    pub fn sha256_hex(input: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(input.as_bytes());
        hex::encode(hasher.finalize())
    }

    /// Constant-time string comparison to prevent timing side-channels on verifiers/tokens.
    pub fn constant_time_eq(a: &str, b: &str) -> bool {
        use subtle::ConstantTimeEq;
        let ab = a.as_bytes();
        let bb = b.as_bytes();
        if ab.len() != bb.len() {
            return false;
        }
        ab.ct_eq(bb).into()
    }

    /// NIST SP 800-63B §5.1.1.2 master password validation (minimum length + breached/common list).
    pub fn validate_master_password(password: &str) -> Result<(), String> {
        let len = password.chars().count();
        if len < 8 {
            return Err("Master password must be at least 8 characters".to_string());
        }
        if len > 1024 {
            return Err("Master password exceeds maximum length (1024 characters)".to_string());
        }
        let lower = password.trim().to_ascii_lowercase();
        const BLOCKED_COMMON: &[&str] = &[
            "password", "password1", "password123", "passw0rd", "12345678",
            "123456789", "1234567890", "qwerty123", "qwertyuiop", "admin123",
            "administrator", "letmein1", "welcome1", "iloveyou", "changeme",
            "securavault", "trustno1", "sunshine1", "football1", "princess1",
        ];
        if BLOCKED_COMMON.iter().any(|b| lower == *b) {
            return Err("Password is on the known breached/common password list (NIST 800-63B)".to_string());
        }
        let mut chars = password.chars();
        if let Some(first) = chars.next() {
            if chars.all(|c| c == first) {
                return Err("Master password cannot consist of a single repeated character".to_string());
            }
        }
        Ok(())
    }

    /// Extracts raw Base32 secret from either an `otpauth://` URI or raw Base32 string.
    pub fn extract_totp_secret(input: &str) -> String {
        let trimmed = input.trim();
        if trimmed.to_lowercase().starts_with("otpauth://") {
            if let Some(query_idx) = trimmed.find('?') {
                let query = &trimmed[query_idx + 1..];
                for pair in query.split('&') {
                    if let Some((k, v)) = pair.split_once('=') {
                        if k.eq_ignore_ascii_case("secret") {
                            return v
                                .replace("%3d", "")
                                .replace("%3D", "")
                                .chars()
                                .filter(|c| c.is_ascii_alphanumeric())
                                .collect::<String>()
                                .to_uppercase();
                        }
                    }
                }
            }
        }
        trimmed
            .chars()
            .filter(|c| c.is_alphanumeric())
            .collect::<String>()
            .to_uppercase()
    }

    /// Generates a random Base32 TOTP secret.
    pub fn generate_totp_secret() -> String {
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        let mut rng = rand::thread_rng();
        (0..32)
            .map(|_| alphabet[rng.gen_range(0..alphabet.len())] as char)
            .collect()
    }

    /// Computes RFC 6238 6-digit TOTP code.
    pub fn get_totp_code(secret_input: &str, timestamp: Option<u64>) -> Result<String, String> {
        let now = match timestamp {
            Some(t) => t,
            None => SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        };

        let counter = now / 30;
        let clean = Self::extract_totp_secret(secret_input);
        let key_bytes = decode_base32(&clean)?;

        let mut mac = <HmacSha1 as Mac>::new_from_slice(&key_bytes).map_err(|e| e.to_string())?;
        mac.update(&counter.to_be_bytes());
        let result = mac.finalize().into_bytes();

        let offset = (result[result.len() - 1] & 0x0f) as usize;
        let code_int = (((result[offset] & 0x7f) as u32) << 24)
            | (((result[offset + 1] as u32) & 0xff) << 16)
            | (((result[offset + 2] as u32) & 0xff) << 8)
            | ((result[offset + 3] as u32) & 0xff);

        let code = code_int % 1_000_000;
        Ok(format!("{:06}", code))
    }

    /// Verifies 6-digit TOTP code with time drift window.
    pub fn verify_totp_code(secret_b32: &str, code: &str, window: i64) -> bool {
        let code_clean = code.trim();
        if code_clean.len() != 6 || !code_clean.chars().all(|c| c.is_ascii_digit()) {
            return false;
        }

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;

        for offset in -window..=window {
            let check_time = (now + offset * 30).max(0) as u64;
            if let Ok(expected) = Self::get_totp_code(secret_b32, Some(check_time)) {
                if Self::constant_time_eq(&expected, code_clean) {
                    return true;
                }
            }
        }
        false
    }

    /// Returns seconds remaining in current 30s interval.
    #[allow(dead_code)]
    pub fn get_totp_remaining_seconds() -> u64 {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        30 - (now % 30)
    }

    /// Base64 decode helper
    pub fn from_base64(s: &str) -> Result<Vec<u8>, String> {
        BASE64.decode(s.trim()).map_err(|e| e.to_string())
    }

    /// Generates high-entropy password.
    pub fn generate_password(
        length: usize,
        upper: bool,
        lower: bool,
        digits: bool,
        symbols: bool,
        exclude_ambiguous: bool,
    ) -> String {
        let length = length.clamp(4, 128);
        let mut pools: Vec<&'static [u8]> = Vec::new();
        if upper {
            pools.push(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ");
        }
        if lower {
            pools.push(b"abcdefghijklmnopqrstuvwxyz");
        }
        if digits {
            pools.push(b"0123456789");
        }
        if symbols {
            pools.push(b"!@#$%^&*()_+-=[]{}|;:,.<>?~");
        }
        if pools.is_empty() {
            pools.push(b"abcdefghijklmnopqrstuvwxyz0123456789");
        }

        let ambiguous = b"il1Lo0O|";
        let mut clean_pools: Vec<Vec<u8>> = Vec::new();
        for pool in &pools {
            let filtered: Vec<u8> = pool
                .iter()
                .cloned()
                .filter(|c| !exclude_ambiguous || !ambiguous.contains(c))
                .collect();
            if !filtered.is_empty() {
                clean_pools.push(filtered);
            } else {
                clean_pools.push(pool.to_vec());
            }
        }

        let mut rng = rand::thread_rng();
        let mut chars: Vec<u8> = Vec::new();

        for p in &clean_pools {
            if chars.len() < length {
                chars.push(*p.choose(&mut rng).unwrap());
            }
        }

        let mut combined: Vec<u8> = Vec::new();
        for p in &clean_pools {
            combined.extend_from_slice(p);
        }

        while chars.len() < length {
            chars.push(*combined.choose(&mut rng).unwrap());
        }

        chars.shuffle(&mut rng);
        String::from_utf8(chars).unwrap_or_else(|_| "SecuraPass123!".to_string())
    }

    /// Generates Diceware passphrase.
    pub fn generate_passphrase(
        num_words: usize,
        separator: &str,
        capitalize: bool,
        include_number: bool,
    ) -> String {
        let mut rng = rand::thread_rng();
        // Pronounceable words from 3 consonant-vowel syllables: (20*5)^3 = 10^6 (~19.9 bits/word).
        // The old 80-word list gave only ~6.3 bits/word (5 words = 31 bits), which was far too weak.
        let consonants = b"bcdfghjklmnprstvwxyz";
        let vowels = b"aeiou";
        let num_words = num_words.clamp(3, 16);
        let mut chosen: Vec<String> = (0..num_words)
            .map(|_| {
                let mut w = String::new();
                for _ in 0..3 {
                    w.push(consonants[rng.gen_range(0..consonants.len())] as char);
                    w.push(vowels[rng.gen_range(0..vowels.len())] as char);
                }
                if capitalize {
                    let mut c = w.chars();
                    match c.next() {
                        None => String::new(),
                        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
                    }
                } else {
                    w
                }
            })
            .collect();

        if include_number {
            chosen.push(format!("{:02}", rng.gen_range(10..99)));
        }

        chosen.join(separator)
    }

    /// Evaluates password entropy and calculates crack duration.
    pub fn calculate_entropy(password: &str) -> EntropyResult {
        if password.is_empty() {
            return EntropyResult {
                entropy: 0.0,
                rating: "Empty".to_string(),
                score: 0,
                color: "#64748B".to_string(),
                crack_time: "0s".to_string(),
                length: 0,
            };
        }

        let mut pool: f64 = 0.0;
        if password.chars().any(|c| c.is_ascii_lowercase()) {
            pool += 26.0;
        }
        if password.chars().any(|c| c.is_ascii_uppercase()) {
            pool += 26.0;
        }
        if password.chars().any(|c| c.is_ascii_digit()) {
            pool += 10.0;
        }
        if password
            .chars()
            .any(|c| "!@#$%^&*()_+-=[]{}|;:,.<>?~`'\"/\\".contains(c))
        {
            pool += 33.0;
        }
        if pool == 0.0 {
            pool = 10.0;
        }

        let len = password.chars().count();
        let mut entropy = (len as f64) * pool.log2();

        // Realistic penalties: naive charset*length overestimates patterned passwords.
        let lower = password.to_lowercase();
        const COMMON: &[&str] = &[
            "password", "passw0rd", "123456", "qwerty", "letmein", "admin", "welcome",
            "iloveyou", "monkey", "dragon", "abc123", "111111", "login", "football",
            "secret", "master", "shadow", "sunshine",
        ];
        let hits = COMMON.iter().filter(|c| lower.contains(**c)).count() as f64;
        entropy -= 25.0 * hits;
        let chars: Vec<char> = lower.chars().collect();
        let mut seq = 0usize;
        for w in chars.windows(2) {
            let d = (w[1] as i32) - (w[0] as i32);
            if d == 0 || d == 1 || d == -1 {
                seq += 1;
            }
        }
        entropy -= 2.5 * seq as f64;
        let unique: std::collections::HashSet<char> = chars.iter().cloned().collect();
        if len > 0 {
            entropy *= (unique.len() as f64 / len as f64).max(0.35);
        }
        let entropy = entropy.max(1.0);
        let rounded_entropy = (entropy * 10.0).round() / 10.0;

        let seconds_to_crack = (2f64.powf(rounded_entropy)) / (100.0 * 1e9 * 2.0);

        let crack_time = if seconds_to_crack < 1.0 {
            "Instant (< 1 sec)".to_string()
        } else if seconds_to_crack < 60.0 {
            format!("{} seconds", seconds_to_crack as u64)
        } else if seconds_to_crack < 3600.0 {
            format!("{} minutes", (seconds_to_crack / 60.0) as u64)
        } else if seconds_to_crack < 86400.0 {
            format!("{} hours", (seconds_to_crack / 3600.0) as u64)
        } else if seconds_to_crack < 31536000.0 {
            format!("{} days", (seconds_to_crack / 86400.0) as u64)
        } else if seconds_to_crack < 31536000.0 * 1000.0 {
            format!("{} years", (seconds_to_crack / 31536000.0) as u64)
        } else {
            "Millions of centuries (Unbreakable)".to_string()
        };

        let (rating, score, color) = if rounded_entropy < 40.0 {
            ("Very Weak", 1, "#EF4444")
        } else if rounded_entropy < 60.0 {
            ("Weak", 2, "#F59E0B")
        } else if rounded_entropy < 75.0 {
            ("Good", 3, "#10B981")
        } else if rounded_entropy < 90.0 {
            ("Strong", 4, "#06B6D4")
        } else {
            ("Very Strong", 5, "#8B5CF6")
        };

        EntropyResult {
            entropy: rounded_entropy,
            rating: rating.to_string(),
            score,
            color: color.to_string(),
            crack_time,
            length: len,
        }
    }

    /// Cryptographic file shredder (NIST 800-88 3-pass overwrite).
    pub fn shred_file(path_str: &str, passes: usize) -> Result<(), String> {
        let path = Path::new(path_str);
        if !path.exists() {
            return Ok(());
        }

        let metadata = std::fs::metadata(path).map_err(|e| e.to_string())?;
        let len = metadata.len();

        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e| e.to_string())?;

        let mut rng = rand::thread_rng();
        let chunk_size = 4096;
        let mut buffer = vec![0u8; chunk_size];

        for pass in 0..passes {
            file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
            let mut remaining = len;
            while remaining > 0 {
                let to_write = std::cmp::min(remaining as usize, chunk_size);
                match pass {
                    0 => buffer[..to_write].fill(0x00),
                    1 => buffer[..to_write].fill(0xFF),
                    _ => rng.fill(&mut buffer[..to_write]),
                }
                file.write_all(&buffer[..to_write])
                    .map_err(|e| e.to_string())?;
                remaining -= to_write as u64;
            }
            file.flush().map_err(|e| e.to_string())?;
            file.sync_all().map_err(|e| e.to_string())?;
        }

        drop(file);
        buffer.zeroize();

        // Scrub directory entry metadata before unlinking (NIST SP 800-88)
        let renamed_path = path.with_file_name(format!("~shred_{}.tmp", rng.gen::<u64>()));
        if std::fs::rename(path, &renamed_path).is_ok() {
            std::fs::remove_file(&renamed_path).map_err(|e| e.to_string())?;
        } else {
            std::fs::remove_file(path).map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}

/// Helper: Decodes standard Base32 string to bytes.
fn decode_base32(s: &str) -> Result<Vec<u8>, String> {
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut bits = String::new();

    for c in s.chars() {
        if c == '=' || c.is_whitespace() || c == '-' {
            continue;
        }
        let b = c as u8;
        if let Some(pos) = alphabet.iter().position(|&x| x == b) {
            bits.push_str(&format!("{:05b}", pos));
        } else {
            return Err(format!("Invalid base32 char: {}", c));
        }
    }

    let mut bytes = Vec::new();
    let num_bytes = bits.len() / 8;
    for i in 0..num_bytes {
        let chunk = &bits[i * 8..(i + 1) * 8];
        let val = u8::from_str_radix(chunk, 2).map_err(|e| e.to_string())?;
        bytes.push(val);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_argon2id_and_keyfile_derivation() {
        let salt = [42u8; 16];
        let key1 = SecurityCore::derive_master_key_v3("TestPass123!", &salt, false, None).unwrap();
        assert_eq!(key1.len(), 32);

        let key2 = SecurityCore::derive_master_key_v3("TestPass123!", &salt, false, None).unwrap();
        assert_eq!(key1, key2);

        // Keyfile changes derived key completely
        let kf = b"my-secret-hardware-usb-keyfile";
        let key_with_kf =
            SecurityCore::derive_master_key_v3("TestPass123!", &salt, false, Some(kf)).unwrap();
        assert_ne!(key1, key_with_kf);

        // XML Keyfile generation
        let xml = SecurityCore::generate_keyfile_xml();
        assert!(xml.contains("<SecuraKeyFile>"));
        assert!(xml.contains("<Data>"));
    }

    #[test]
    fn test_aes_gcm_encrypt_decrypt() {
        let key = [7u8; 32];
        let secret = "SecuraVault 2.0 Rust Fortress Secret!";

        let (nonce, ciphertext) = SecurityCore::encrypt_data(&key, secret).unwrap();
        assert_eq!(nonce.len(), 12);

        let decrypted = SecurityCore::decrypt_data(&key, &nonce, &ciphertext).unwrap();
        assert_eq!(decrypted, secret);

        let wrong_key = [8u8; 32];
        assert!(SecurityCore::decrypt_data(&wrong_key, &nonce, &ciphertext).is_err());

        let mut tampered = ciphertext.clone();
        tampered[0] ^= 0xFF;
        assert!(SecurityCore::decrypt_data(&key, &nonce, &tampered).is_err());
    }

    #[test]
    fn test_recovery_key_and_totp_uri() {
        let rec = SecurityCore::generate_recovery_key();
        assert_eq!(rec.split('-').count(), 6);
        assert_eq!(
            SecurityCore::hash_recovery_key(&rec),
            SecurityCore::hash_recovery_key(&rec.to_lowercase())
        );

        let uri = "otpauth://totp/GitHub:kartavya?secret=JBSWY3DPEHPK3PXP&issuer=GitHub";
        assert_eq!(SecurityCore::extract_totp_secret(uri), "JBSWY3DPEHPK3PXP");

        let code = SecurityCore::get_totp_code(uri, None).unwrap();
        assert_eq!(code.len(), 6);
        assert!(SecurityCore::verify_totp_code(uri, &code, 1));
    }

    #[test]
    fn test_password_and_entropy() {
        let pwd = SecurityCore::generate_password(24, true, true, true, true, false);
        assert_eq!(pwd.len(), 24);

        let phrase = SecurityCore::generate_passphrase(5, "-", true, true);
        assert_eq!(phrase.split('-').count(), 6); // 5 words + 1 number

        let weak = SecurityCore::calculate_entropy("123456");
        assert!(weak.entropy < 30.0);
        assert_eq!(weak.score, 1);

        let strong = SecurityCore::calculate_entropy("V3ry$Tr0ng&C0mpl3xP@ssw0rd!2026");
        assert!(strong.entropy > 80.0);
        assert_eq!(strong.score, 5);
    }

    #[test]
    fn test_file_shredder() {
        let path = "shred_test_target.tmp";
        std::fs::write(path, b"Super Secret Credentials To Be Shredded").unwrap();
        SecurityCore::shred_file(path, 3).unwrap();
        assert!(!std::path::Path::new(path).exists());
    }
}
