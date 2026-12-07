# <img src="secura_logo.png" width="45" height="45" valign="middle"> SecuraVault 4.0 (Post-Quantum Edition)

[![Build & Release (Windows)](https://github.com/Kartavyajoshi/Secura-Vault/actions/workflows/build.yml/badge.svg)](https://github.com/Kartavyajoshi/Secura-Vault/actions/workflows/build.yml)
[![Latest Release](https://img.shields.io/github/v/release/Kartavyajoshi/Secura-Vault?include_prereleases&label=Download%20EXE&style=flat-square&color=6366f1)](https://github.com/Kartavyajoshi/Secura-Vault/releases/latest/download/SecuraVault.exe)
[![Rust](https://img.shields.io/badge/Language-Rust%202021-orange.svg?style=flat-square&logo=rust)](https://www.rust-lang.org)
[![Security](https://img.shields.io/badge/Encryption-Zero--Metadata%20AES--256--GCM-blue.svg?style=flat-square)](https://csrc.nist.gov/publications/detail/sp/800-38d/final)
[![KDF](https://img.shields.io/badge/Key%20Derivation-Argon2id%20%2B%20Keyfile-green.svg?style=flat-square)](https://www.password-hashing.net/)
[![Platform](https://img.shields.io/badge/Platform-Windows%20Native%20Win32-lightgrey.svg?style=flat-square&logo=windows)](https://github.com/Kartavyajoshi/Secura-Vault)
[![Zero Knowledge](https://img.shields.io/badge/Architecture-100%25%20Offline%20Zero--Knowledge-red.svg?style=flat-square)](#cryptographic--security-architecture)

**SecuraVault 4.0** is a standalone, single-binary **Rust** password & secrets fortress designed to surpass **KeePass / KeePassXC** in both security and modern desktop UX — combining an **Obsidian Titanium 3-Pane UI** with **Post-Quantum Hybrid Cryptography (ML-KEM-768 + X25519)**, **Zero-Metadata AES-256-GCM disk encryption**, **Argon2id (256 MiB)**, **Keyfile 2FA (`.svkey`)**, a **Native WebView2 Desktop Window**, and **Win32 OS Auto-Type & Background Clipboard Scrubbing**.

<p align="center">
  <img src="docs/screenshots/02_vault_workspace.png" alt="SecuraVault Obsidian 3-Pane Workspace" width="100%" />
</p>

---

## Screenshots

| **Obsidian 3-Pane Vault Workspace** | **Watchtower Security Audit** |
| :---: | :---: |
| <img src="docs/screenshots/02_vault_workspace.png" alt="Vault Workspace" width="100%" /><br/><sub>Live RFC 6238 TOTP ring, custom fields, entropy score & Win32 Auto-Type</sub> | <img src="docs/screenshots/03_watchtower_audit.png" alt="Watchtower Security Audit" width="100%" /><br/><sub>Detects weak, reused, expired & stale passwords with 1-click remediation</sub> |

| **Zero-Knowledge Setup + `.svkey` Keyfile** | **Keyfile 2FA & Multi-Vault Unlock** |
| :---: | :---: |
| <img src="docs/screenshots/01_setup_wizard.png" alt="Setup Wizard" width="100%" /><br/><sub>Argon2id setup with Motherboard UUID binding & .svkey Keyfile generator</sub> | <img src="docs/screenshots/06_login_keyfile.png" alt="Unlock with Keyfile" width="100%" /><br/><sub>Master Password + Hardware Keyfile unlock & instant vault file switcher</sub> |

| **Cryptographic Password & Passphrase Generator** | **KeePass XML/CSV Migration & `.svault` Backup** |
| :---: | :---: |
| <img src="docs/screenshots/04_password_generator.png" alt="Password Generator" width="100%" /><br/><sub>CSPRNG character pool & Diceware passphrase generator with OS clipboard scrubber</sub> | <img src="docs/screenshots/05_keepass_migration.png" alt="KeePass Migration" width="100%" /><br/><sub>Bidirectional KeePass 2.x XML, Bitwarden/Chrome/Edge CSV, & encrypted .svault backups</sub> |

| **Settings & Compliance Posture** | **Compliance & Standards Matrix** |
| :---: | :--- |
| <img src="docs/screenshots/07_settings_compliance.png" alt="Settings and Compliance Posture" width="100%" /><br/><sub>Live crypto suite, KDF cost, PQC status, Win32 `WDA_EXCLUDEFROMCAPTURE` & compliance badges</sub> | - **AES-256-GCM AEAD** with length-prefixed AAD binding<br/>- **Argon2id (RFC 9106)** `256 MiB` + HKDF-SHA256 domain separation<br/>- **NIST FIPS 203 (ML-KEM-768)** + X25519 hybrid PQC keyfiles<br/>- **NIST SP 800-88** 3-pass disk + `.bak` cryptographic shredder<br/>- **NIST SP 800-63B** master password policy & breached list guard<br/>- **RFC 6238** constant-time TOTP + brute-force lockout<br/>- **WCAG 2.1 AA** vector SVG UI + Strict CSP & Loopback Origin Guard |

---

## What's new in 4.0

- **New v4 crypto suite** `v4-aes256gcm-argon2id-hkdf-mlkem768-x25519`: Argon2id (256 MiB, t=3, p=4, parameters stored in the header and clamped on read), length-prefixed KDF input, HKDF-SHA256 key separation, AAD-bound AES-256-GCM. No recovery-key hash is stored.
- **Hybrid post-quantum unlock factor** (optional "Quantum Keyfile"): ML-KEM-768 (FIPS 203) + X25519, combined via HKDF over both secrets and the transcript. The private half lives only in a `.svkey` file you hold; the vault stores public keys and KEM ciphertexts only.
- **PQC-sealed backups**: password-less backups encrypted to the vault's hybrid public keys; restore needs your Quantum Keyfile.
- **Native Desktop Window**: WebView2 desktop window via `wry` / `tao` instead of external browser window.
- **Silent v3 → v4 upgrade** at login, rolling `.bak` backup, corrupt-file protection.
- **Hardened local server**: Host/Origin checks, security headers, rotating session tokens, in-memory failure counter.
- **Security panel** in Settings showing suite, KDF cost and PQC status; backup passwords now require 10+ characters.
- **CI**: GitHub Actions builds, tests and publishes the Windows `.exe`.

### Honest PQC note
AES-256-GCM, Argon2id and HKDF-SHA256 are already considered quantum-resistant (Grover only halves symmetric strength). The post-quantum value here is the hybrid KEM factor (so recorded key-exchange material stays safe if either X25519 or ML-KEM falls) and the sealed backups. Not yet implemented: post-quantum signatures (ML-DSA) - on the roadmap. This project has not had an independent audit.

### Build & Automated Release Flow
Every push to `master` / `main` (and any `v*` version tag) triggers [`.github/workflows/build.yml`](.github/workflows/build.yml) on `windows-latest`:
1. Runs `node --check frontend/app.js` and `python -u tests/security_audit.py`.
2. Runs `cargo test --release --locked` and builds `cargo build --release --locked`.
3. Packages `SecuraVault.exe`, `SecuraVault.exe.sha256`, and `SecuraVault-windows-x64.zip` as build artifacts and automatically attaches them to **[GitHub Releases](https://github.com/Kartavyajoshi/Secura-Vault/releases/latest)**.

> **Direct Download (Windows x64):** [`SecuraVault.exe`](https://github.com/Kartavyajoshi/Secura-Vault/releases/latest/download/SecuraVault.exe) | [`SecuraVault-windows-x64.zip`](https://github.com/Kartavyajoshi/Secura-Vault/releases/latest/download/SecuraVault-windows-x64.zip) | [`SHA-256`](https://github.com/Kartavyajoshi/Secura-Vault/releases/latest/download/SecuraVault.exe.sha256)

---

## Why SecuraVault Rust Beats KeePass

| Feature | KeePass / KeePassXC | **SecuraVault 4.0 (Rust Fortress)** |
| :--- | :--- | :--- |
| **User Interface** | Legacy Qt / WinForms UI | **3-Pane Obsidian Titanium Desktop UI** (Sidebar, List, Inspector, vector SVG icons) |
| **Portable Single Binary** | Requires DLLs / Qt runtime | **100% Embedded Single `.exe`** (UI compiled inside binary via `include_bytes!`) |
| **Disk Encryption** | `.kdbx` AES/ChaCha20 | **Zero-Metadata `.svault` v4**: titles, categories, custom fields, history & audit logs 100% encrypted |
| **Key Derivation** | Password + Keyfile | **Quad-Factor KDF**: Master Password + Hardware UUID + `.svkey` Keyfile + optional ML-KEM-768/X25519 (Argon2id 256 MiB) |
| **Recovery Without Data Loss** | No built-in recovery key | **24-Char Emergency Recovery Key** unwraps Vault Data Key without losing any passwords |
| **Auto-Type** | Win32 keystroke typing | **Native Win32 `SendInput` Unicode Auto-Type** (`Auto-Type` button with buffer zeroization) |
| **Clipboard & Capture Guard** | In-process timer | **OS-Level Background Scrubber** (`GetClipboardSequenceNumber`) + Win32 `WDA_EXCLUDEFROMCAPTURE` |
| **Password History** | Revision list | **Automatic Revision Archiving** (up to 20 revisions/entry) with instant reveal & copy |
| **Migration & Compatibility** | Standard `.kdbx` / XML / CSV | **Bidirectional KeePass 2.x XML**, plus Bitwarden / Chrome / Edge / Firefox / Safari CSV (BOM-safe) |
| **2FA Authenticator** | Hidden in entry properties | **Live Per-Entry TOTP + Ticking SVG Ring** & `otpauth://` URI support |
| **Security Health** | Basic strength check | **Watchtower Audit**: Weak, Reused, Stale (>90d), Expired, & Missing 2FA + 1-Click Fix |

---

## Cryptographic & Security Architecture

SecuraVault uses a **Split Vault Data Key** architecture so your master password can be rotated or recovered without re-encrypting or losing vault data, while leaking **zero entry metadata** on disk:

```
[ Master Password ] + [ Hardware UUID ] + [ Keyfile (.svkey) ]
                        │
                        ▼  Argon2id (t=4, m=64MB, p=4)
               [ 256-bit Master Key ] ──► Unwraps ──► [ 256-bit Vault Data Key ]
                                                                │
[ Emergency Recovery Key ] ───────────► Unwraps ────────────────┘
                                                                ▼
                                                [ AES-256-GCM Encrypted Payload ]
                                      (All Items, Titles, Custom Fields, History & Audit Logs)
```

1. **Zero-Metadata at Rest:** Inspecting `vault.db` / `.svault` reveals zero account titles, usernames, URLs, or audit logs.
2. **Constant-Time Verification & CSRF Protection:** HMAC verifiers, recovery hashes, and `X-Session-Token` checks use constant-time equality across all unlocked and mutating endpoints.
3. **RAM Zeroization:** `zeroize` wipes master keys, vault keys, Auto-Type UTF-16 buffers, and decrypted payloads from memory immediately on lock.
4. **Rate-Limit Lockout:** Exponential lockout after 5 failed master password attempts.
5. **NIST 800-88 File Shredder:** Emergency Self-Destruct overwrites disk files across 3 passes (`0x00`, `0xFF`, CSPRNG) before unlinking.

---

## Quick Launch & Build

### Build & Run Native Rust Fortress (Recommended)
> **Windows Note:** Ensure Microsoft Visual Studio C++ Build Tools (`link.exe`) is installed or Smart App Control permits Cargo development binaries.
```powershell
cargo test
cargo build --release
.\target\release\securavault.exe
```
Supported CLI flags:
- `--vault work.svault` — Open or create a specific vault file
- `--port 5173` — Bind to a specific localhost port
- `--no-browser` — Start headless API server only
- `--dev` — Serve live assets from `frontend/` instead of embedded binary assets

### Python Hybrid Desktop / Web Fallback Runner
```powershell
python secura.py --web
```

### Run Security Audit & Penetration Test Suite
```powershell
python tests/security_audit.py
```

---

## Keyboard Shortcuts

| Shortcut | Action |
| :--- | :--- |
| **`Ctrl + K`** or **`/`** | Focus vault search |
| **`Ctrl + N`** | Create new encrypted item |
| **`Ctrl + L`** | Lock vault & wipe RAM immediately |
| **`Esc`** | Close active modal |

---

## Project Structure

```
Secura-Vault/
├── Cargo.toml                  # Pure-Rust dependency manifest
├── src/
│   ├── main.rs                 # Native entry point & standalone app window launcher
│   ├── crypto.rs               # Argon2id, AES-256-GCM, Keyfile XML, RFC 6238 TOTP, NIST shredder
│   ├── db.rs                   # Zero-metadata encrypted vault v3, Recycle Bin, History, KeePass XML/CSV
│   ├── win_native.rs           # Win32 SendInput Auto-Type & OS background clipboard scrubber
│   └── server.rs               # 8-thread HTTP API + embedded frontend asset server
├── frontend/                   # Obsidian Titanium 3-Pane Desktop UI (embedded into binary)
│   ├── index.html              # Application shell & modals
│   ├── style.css               # Obsidian Titanium theme & layout
│   ├── app.js                  # Client Web Crypto TOTP, KeePass migration, reactive state
│   ├── secura_logo.png         # Brand icon
│   └── secura.ico              # Application icon
├── backend/                    # Python parity backend
├── tests/
│   └── security_audit.py       # Crypto, DB, Live HTTP CSRF/Traversal & Static security audit suite
├── docs/
│   └── screenshots/            # UI & feature screenshots
├── secura.py                   # Python desktop/web runner
├── run_rust.bat                # 1-Click Rust launcher
└── build.bat                   # Rust compiler script
```

---

## Developed by
**Kartavya Joshi**

*Zero-Knowledge • Pure Rust • 100% Offline Privacy*
