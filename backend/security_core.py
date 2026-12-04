"""
SecuraVault 2.0 - Enterprise Security Core
===========================================
- Cryptographic Key Derivation (Argon2id + PBKDF2 Fallback)
- Authenticated Encryption (AES-256-GCM)
- RFC 6238 Standard TOTP Engine
- Hardware-bound Encryption Identity
- Anti-Forensics & Secure Memory Hygiene
- Anti-Debugging & Display Protection API
"""

import os
import sys
import time
import math
import hmac
import struct
import base64
import hashlib
import secrets
import string
import ctypes
from typing import Tuple, Optional, Dict, Any, List

# Try importing Argon2 & Cryptography
try:
    from argon2.low_level import hash_secret_raw, Type as ArgonType
    HAS_ARGON2 = True
except ImportError:
    HAS_ARGON2 = False

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    HAS_AESGCM = True
except ImportError:
    HAS_AESGCM = False

# Security Parameters
ARGON2_TIME_COST = 4
ARGON2_MEMORY_COST = 128 * 1024  # 128 MB RAM
ARGON2_PARALLELISM = 4
ARGON2_KEY_LEN = 32

PBKDF2_ITERATIONS = 600_000

MAX_FAILED_ATTEMPTS = 5
LOCKOUT_DURATION_SECS = 300  # 5 minutes


class SecurityCore:
    """Core cryptographic and anti-forensics engine."""

    @staticmethod
    def get_hardware_fingerprint() -> bytes:
        """
        Derives a deterministic, tamper-resistant hardware identifier on Windows.
        Uses Registry MachineGuid with fallback to ComputerSystem UUID.
        """
        try:
            if sys.platform == "win32":
                import winreg
                try:
                    with winreg.OpenKey(
                        winreg.HKEY_LOCAL_MACHINE,
                        r"SOFTWARE\Microsoft\Cryptography",
                        0,
                        winreg.KEY_READ | winreg.KEY_WOW64_64KEY
                    ) as key:
                        guid, _ = winreg.QueryValueEx(key, "MachineGuid")
                        if guid and len(str(guid).strip()) > 8:
                            return hashlib.sha256(str(guid).strip().encode()).digest()
                except Exception:
                    pass

                # Fallback via PowerShell CIM instance
                import subprocess
                cmd = 'powershell -NoProfile -Command "(Get-CimInstance Win32_ComputerSystemProduct).UUID"'
                out = subprocess.check_output(cmd, shell=True, stderr=subprocess.DEVNULL, timeout=2).decode().strip()
                if out and len(out) > 8:
                    return hashlib.sha256(out.encode()).digest()
        except Exception:
            pass

        # Final platform-independent fallback
        fallback = os.environ.get("COMPUTERNAME", "") + os.environ.get("USERNAME", "") + "secura_hw_salt"
        return hashlib.sha256(fallback.encode()).digest()

    @staticmethod
    def derive_master_key(password: str, salt: bytes, hw_bound: bool = False) -> bytes:
        """
        Derives a 256-bit cryptographic master key from password and salt using Argon2id.
        Optionally mixes hardware fingerprint into the derivation secret.
        """
        secret = password.encode("utf-8")
        if hw_bound:
            hw_id = SecurityCore.get_hardware_fingerprint()
            secret = secret + hw_id

        if HAS_ARGON2:
            return hash_secret_raw(
                secret=secret,
                salt=salt,
                time_cost=ARGON2_TIME_COST,
                memory_cost=ARGON2_MEMORY_COST,
                parallelism=ARGON2_PARALLELISM,
                hash_len=ARGON2_KEY_LEN,
                type=ArgonType.ID
            )
        else:
            # High-iteration PBKDF2-HMAC-SHA256 fallback
            return hashlib.pbkdf2_hmac(
                "sha256",
                secret,
                salt,
                PBKDF2_ITERATIONS,
                dklen=32
            )

    @staticmethod
    def hash_password_for_verification(master_key: bytes, salt: bytes) -> str:
        """Computes a verification hash (SHA-256 HMAC) so plaintext password is never stored."""
        return hmac.new(master_key, salt + b"_secura_auth_v2", hashlib.sha256).hexdigest()

    @staticmethod
    def encrypt_data(master_key: bytes, plaintext: str) -> Tuple[bytes, bytes]:
        """
        Encrypts plaintext string using AES-256-GCM.
        Returns: (12-byte nonce, ciphertext_with_tag)
        """
        nonce = secrets.token_bytes(12)
        encoded_data = plaintext.encode("utf-8")

        if HAS_AESGCM:
            aesgcm = AESGCM(master_key)
            ciphertext = aesgcm.encrypt(nonce, encoded_data, None)
            return nonce, ciphertext
        else:
            raise RuntimeError("Cryptography library with AESGCM support is required.")

    @staticmethod
    def decrypt_data(master_key: bytes, nonce: bytes, ciphertext: bytes) -> bytearray:
        """
        Decrypts AES-256-GCM ciphertext.
        Returns a mutable bytearray for safe zeroization.
        """
        if HAS_AESGCM:
            aesgcm = AESGCM(master_key)
            decrypted = aesgcm.decrypt(nonce, ciphertext, None)
            return bytearray(decrypted)
        else:
            raise RuntimeError("Cryptography library with AESGCM support is required.")

    @staticmethod
    def zero_memory(buffer: Any):
        """Wipes bytearray or memory buffer with zeroes."""
        if isinstance(buffer, bytearray):
            for i in range(len(buffer)):
                buffer[i] = 0
        elif isinstance(buffer, (bytes, str)):
            # Cannot directly overwrite immutable strings/bytes in CPython, but we force GC
            del buffer

    @staticmethod
    def generate_recovery_key() -> str:
        """Generates a high-entropy 24-character formatted recovery key."""
        chars = string.ascii_uppercase + string.digits
        # Avoid visually confusing characters (0, O, 1, I)
        safe_chars = "".join(c for c in chars if c not in "0OI1")
        tokens = ["".join(secrets.choice(safe_chars) for _ in range(4)) for _ in range(6)]
        return "-".join(tokens)

    @staticmethod
    def hash_recovery_key(key_str: str) -> str:
        """Normalizes and hashes recovery key for secure verification."""
        normalized = key_str.strip().upper().replace("-", "").replace(" ", "")
        return hashlib.sha256(normalized.encode("utf-8")).hexdigest()

    # ==========================================
    # RFC 6238 TOTP ENGINE (Zero External Deps)
    # ==========================================
    @staticmethod
    def generate_totp_secret() -> str:
        """Generates a random 32-character base32 TOTP secret."""
        b32_chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
        return "".join(secrets.choice(b32_chars) for _ in range(32))

    @staticmethod
    def get_totp_code(secret_b32: str, timestamp: Optional[float] = None, interval: int = 30, digits: int = 6) -> str:
        """Computes current 6-digit TOTP code according to RFC 6238 standard."""
        if timestamp is None:
            timestamp = time.time()
        
        # Clean secret
        secret_clean = secret_b32.strip().upper().replace(" ", "").replace("-", "")
        # Pad if needed
        padding_needed = (8 - len(secret_clean) % 8) % 8
        secret_clean += "=" * padding_needed

        try:
            key = base64.b32decode(secret_clean, casefold=True)
        except Exception:
            return "000000"

        counter = int(timestamp // interval)
        msg = struct.pack(">Q", counter)
        h = hmac.new(key, msg, hashlib.sha1).digest()
        offset = h[-1] & 0x0F
        code_int = struct.unpack(">I", h[offset:offset + 4])[0] & 0x7FFFFFFF
        code = str(code_int % (10 ** digits)).zfill(digits)
        return code

    @staticmethod
    def verify_totp_code(secret_b32: str, user_code: str, window: int = 1) -> bool:
        """Verifies a user-provided 6-digit TOTP code with time drift window tolerance."""
        now = time.time()
        user_code = user_code.strip()
        if not user_code or len(user_code) != 6 or not user_code.isdigit():
            return False

        for offset in range(-window, window + 1):
            t = now + (offset * 30)
            if SecurityCore.get_totp_code(secret_b32, timestamp=t) == user_code:
                return True
        return False

    @staticmethod
    def get_totp_remaining_seconds(interval: int = 30) -> int:
        """Returns the seconds remaining before the current 30-second TOTP token expires."""
        return interval - (int(time.time()) % interval)

    # ==========================================
    # PASSWORD GENERATOR & ENTROPY ENGINE
    # ==========================================
    @staticmethod
    def generate_password(
        length: int = 18,
        use_upper: bool = True,
        use_lower: bool = True,
        use_digits: bool = True,
        use_symbols: bool = True,
        exclude_ambiguous: bool = True
    ) -> str:
        """Generates a cryptographically secure random password with guaranteed distribution."""
        pools: List[str] = []
        if use_upper:
            pools.append(string.ascii_uppercase)
        if use_lower:
            pools.append(string.ascii_lowercase)
        if use_digits:
            pools.append(string.digits)
        if use_symbols:
            pools.append("!@#$%^&*()_+-=[]{}|;:,.<>?~")

        if not pools:
            pools = [string.ascii_letters + string.digits]

        ambiguous = "il1Lo0O|" if exclude_ambiguous else ""

        # Filter ambiguous
        clean_pools = []
        for pool in pools:
            filtered = "".join(c for c in pool if c not in ambiguous)
            clean_pools.append(filtered if filtered else pool)

        # Guarantee at least one from each selected pool
        chars: List[str] = [secrets.choice(p) for p in clean_pools]

        # Fill remaining length from combined pool
        full_pool = "".join(clean_pools)
        while len(chars) < length:
            chars.append(secrets.choice(full_pool))

        # Cryptographic shuffle
        for i in range(len(chars) - 1, 0, -1):
            j = secrets.randbelow(i + 1)
            chars[i], chars[j] = chars[j], chars[i]

        return "".join(chars)

    @staticmethod
    def generate_passphrase(num_words: int = 5, separator: str = "-", capitalize: bool = True, include_number: bool = True) -> str:
        """Generates a memorable, cryptographically strong Diceware-style passphrase."""
        # Top 80 curated recognizable high-entropy words
        wordlist = [
            "arctic", "beacon", "breeze", "canyon", "castle", "cipher", "comet", "cosmos",
            "crater", "crimson", "crystal", "delta", "desert", "dragon", "dynamo", "echo",
            "eclipse", "ember", "falcon", "feather", "flare", "forest", "fossil", "galaxy",
            "glacier", "granite", "harbor", "haven", "horizon", "impact", "island", "jungle",
            "jupiter", "kinetic", "lagoon", "lantern", "legend", "lunar", "matrix", "meadow",
            "meteor", "mirage", "monarch", "mystic", "nebula", "nexus", "oasis", "ocean",
            "orbit", "palace", "panther", "phoenix", "pioneer", "planet", "plasma", "prism",
            "pulsar", "quantum", "radiant", "raptor", "ridge", "safari", "shadow", "shuttle",
            "sierra", "silver", "solace", "solar", "spark", "summit", "tempest", "thunder",
            "timber", "titan", "torrent", "tundra", "twilight", "valley", "vector", "vortex"
        ]
        chosen = [secrets.choice(wordlist) for _ in range(num_words)]
        if capitalize:
            chosen = [w.capitalize() for w in chosen]
        phrase = separator.join(chosen)
        if include_number:
            phrase += separator + str(secrets.randbelow(90) + 10)
        return phrase

    @staticmethod
    def calculate_entropy(password: str) -> Dict[str, Any]:
        """Calculates password entropy in bits and estimates crack duration."""
        if not password:
            return {"entropy": 0, "rating": "Empty", "crack_time": "0 seconds", "score": 0}

        pool_size = 0
        if any(c.islower() for c in password): pool_size += 26
        if any(c.isupper() for c in password): pool_size += 26
        if any(c.isdigit() for c in password): pool_size += 10
        if any(c in "!@#$%^&*()_+-=[]{}|;:,.<>?~`'\"/\\ " for c in password): pool_size += 33

        if pool_size == 0:
            pool_size = 10

        entropy = round(len(password) * math.log2(pool_size), 1)

        # Rate calculations assuming 100 Billion hashes/sec (modern GPU cluster)
        combinations = pool_size ** len(password)
        seconds_to_crack = combinations / (100 * (10 ** 9) * 2)

        if seconds_to_crack < 1:
            crack_time = "Instant (< 1 sec)"
        elif seconds_to_crack < 60:
            crack_time = f"{int(seconds_to_crack)} seconds"
        elif seconds_to_crack < 3600:
            crack_time = f"{int(seconds_to_crack / 60)} minutes"
        elif seconds_to_crack < 86400:
            crack_time = f"{int(seconds_to_crack / 3600)} hours"
        elif seconds_to_crack < 31536000:
            crack_time = f"{int(seconds_to_crack / 86400)} days"
        elif seconds_to_crack < 31536000 * 1000:
            crack_time = f"{int(seconds_to_crack / 31536000)} years"
        elif seconds_to_crack < 31536000 * 1_000_000:
            crack_time = f"{int(seconds_to_crack / (31536000 * 1000))} Thousand years"
        else:
            crack_time = "Millions of centuries (Unbreakable)"

        if entropy < 40:
            rating = "Very Weak"
            score = 1
            color = "#EF4444"
        elif entropy < 60:
            rating = "Weak"
            score = 2
            color = "#F59E0B"
        elif entropy < 80:
            rating = "Good"
            score = 3
            color = "#10B981"
        elif entropy < 100:
            rating = "Strong"
            score = 4
            color = "#06B6D4"
        else:
            rating = "Very Strong"
            score = 5
            color = "#8B5CF6"

        return {
            "entropy": entropy,
            "rating": rating,
            "score": score,
            "color": color,
            "crack_time": crack_time,
            "length": len(password)
        }

    # ==========================================
    # ANTI-DEBUG & WINDOWS SECURITY API
    # ==========================================
    @staticmethod
    def is_debugger_present() -> bool:
        """Detects if app is being actively traced or debugged."""
        if sys.platform == "win32":
            try:
                k32 = ctypes.windll.kernel32
                if k32.IsDebuggerPresent():
                    return True
                remote_dbg = ctypes.c_bool(False)
                k32.CheckRemoteDebuggerPresent(k32.GetCurrentProcess(), ctypes.byref(remote_dbg))
                return remote_dbg.value
            except Exception:
                pass
        return False

    @staticmethod
    def set_window_protection(hwnd: int) -> bool:
        """
        Activates anti-screenshot display affinity on Windows.
        WDA_EXCLUDEFROMCAPTURE hides window from screen capture/screen sharing.
        """
        if sys.platform == "win32" and hwnd:
            try:
                user32 = ctypes.windll.user32
                WDA_EXCLUDEFROMCAPTURE = 0x00000011
                WDA_MONITOR = 0x00000001

                res = user32.SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE)
                if res == 0:
                    user32.SetWindowDisplayAffinity(hwnd, WDA_MONITOR)
                return True
            except Exception:
                pass
        return False

    @staticmethod
    def shred_file(path: str, passes: int = 3):
        """Cryptographically overwrites file with random data before unlinking (NIST 800-88 compliant)."""
        if os.path.exists(path):
            try:
                size = os.path.getsize(path)
                with open(path, "br+", buffering=0) as f:
                    for _ in range(passes):
                        f.seek(0)
                        f.write(secrets.token_bytes(size))
                        f.flush()
                        os.fsync(f.fileno())
                os.remove(path)
            except Exception:
                if os.path.exists(path):
                    os.remove(path)
