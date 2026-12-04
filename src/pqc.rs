//! Post-quantum hybrid key encapsulation for SecuraVault 4.0.
//!
//! Hybrid construction: ML-KEM-768 (NIST FIPS 203) **and** X25519, combined with
//! HKDF-SHA256 over both shared secrets *and* the full transcript (ciphertexts +
//! public keys). An attacker must break BOTH the lattice KEM and classical ECDH
//! to recover the secret ("harvest-now-decrypt-later" resistant).
//!
//! The private half lives in a user-held `.svkey` v4 file (the "Quantum Keyfile").
//! The vault stores only the PUBLIC keys plus the KEM ciphertexts. This enables:
//!   * a post-quantum unlock factor (keyfile -> decapsulate -> secret mixed into Argon2id input)
//!   * password-less *sealed backups*: anyone holding the vault can seal a backup
//!     to the public key; only the keyfile owner can open it.

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use hkdf::Hkdf;
use ml_kem::kem::{Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey};
use ml_kem::{Ciphertext, Encoded, EncodedSizeUser, KemCore, MlKem768, MlKem768Params};
use serde_json::{json, Value};
use sha2::Sha256;
use x25519_dalek::{PublicKey as XPublic, StaticSecret as XSecret};
use zeroize::Zeroize;

pub const KEYFILE_FORMAT: &str = "securavault_pqc_keyfile_v4";
pub const ALG_NAME: &str = "ML-KEM-768+X25519";

type Dk = DecapsulationKey<MlKem768Params>;
type Ek = EncapsulationKey<MlKem768Params>;

/// Public material that is safe to store inside the vault file.
#[derive(Clone, Debug)]
pub struct PqcPublic {
    pub mlkem_ek: Vec<u8>,
    pub x25519_pk: [u8; 32],
}

/// Result of encapsulating to a [`PqcPublic`].
pub struct Encapsulated {
    pub mlkem_ct: Vec<u8>,
    pub x25519_eph_pk: [u8; 32],
    pub secret: [u8; 32],
}

fn combine(
    ss_kem: &[u8],
    ss_x: &[u8],
    ct: &[u8],
    eph_pk: &[u8],
    pubk: &PqcPublic,
    context: &[u8],
) -> Result<[u8; 32], String> {
    let mut ikm = Vec::with_capacity(64);
    ikm.extend_from_slice(ss_kem);
    ikm.extend_from_slice(ss_x);
    let mut info = Vec::new();
    info.extend_from_slice(b"securavault/v4/hybrid-kem|");
    info.extend_from_slice(context);
    info.push(b'|');
    info.extend_from_slice(ct);
    info.extend_from_slice(eph_pk);
    info.extend_from_slice(&pubk.mlkem_ek);
    info.extend_from_slice(&pubk.x25519_pk);
    let hk = Hkdf::<Sha256>::new(None, &ikm);
    let mut out = [0u8; 32];
    hk.expand(&info, &mut out).map_err(|e| e.to_string())?;
    ikm.zeroize();
    Ok(out)
}

/// Generates a fresh hybrid keypair. Returns `(keyfile_json, public)`.
pub fn generate_keypair() -> Result<(String, PqcPublic), String> {
    let mut rng = rand::thread_rng();
    let (dk, ek) = MlKem768::generate(&mut rng);
    let xs = XSecret::random_from_rng(&mut rng);
    let xp = XPublic::from(&xs);

    let public = PqcPublic {
        mlkem_ek: ek.as_bytes().to_vec(),
        x25519_pk: xp.to_bytes(),
    };
    let mut dk_bytes = dk.as_bytes().to_vec();
    let mut xs_bytes = xs.to_bytes();
    let keyfile = json!({
        "format": KEYFILE_FORMAT,
        "algorithm": ALG_NAME,
        "mlkem_dk_b64": B64.encode(&dk_bytes),
        "mlkem_ek_b64": B64.encode(&public.mlkem_ek),
        "x25519_sk_hex": hex::encode(xs_bytes),
        "x25519_pk_hex": hex::encode(public.x25519_pk),
    });
    dk_bytes.zeroize();
    xs_bytes.zeroize();
    serde_json::to_string_pretty(&keyfile)
        .map(|s| (s, public))
        .map_err(|e| e.to_string())
}

pub fn public_from_json(v: &Value) -> Result<PqcPublic, String> {
    let ek = B64
        .decode(v.get("mlkem_ek_b64").and_then(|x| x.as_str()).ok_or("missing ML-KEM public key")?)
        .map_err(|e| e.to_string())?;
    let pk_hex = v.get("x25519_pk_hex").and_then(|x| x.as_str()).ok_or("missing X25519 public key")?;
    let pk = hex::decode(pk_hex).map_err(|e| e.to_string())?;
    if pk.len() != 32 {
        return Err("bad X25519 public key".into());
    }
    let mut a = [0u8; 32];
    a.copy_from_slice(&pk);
    Ok(PqcPublic { mlkem_ek: ek, x25519_pk: a })
}

pub fn public_to_json(p: &PqcPublic) -> Value {
    json!({
        "mlkem_ek_b64": B64.encode(&p.mlkem_ek),
        "x25519_pk_hex": hex::encode(p.x25519_pk),
    })
}

/// Encapsulates a fresh hybrid secret to `public`. `context` domain-separates uses.
pub fn encapsulate(public: &PqcPublic, context: &[u8]) -> Result<Encapsulated, String> {
    let mut rng = rand::thread_rng();
    let ek_enc = Encoded::<Ek>::try_from(public.mlkem_ek.as_slice())
        .map_err(|_| "invalid ML-KEM public key length".to_string())?;
    let ek = Ek::from_bytes(&ek_enc);
    let (ct, ss_kem) = ek.encapsulate(&mut rng).map_err(|_| "ML-KEM encapsulation failed".to_string())?;

    let eph = XSecret::random_from_rng(&mut rng);
    let eph_pk = XPublic::from(&eph).to_bytes();
    let ss_x = eph.diffie_hellman(&XPublic::from(public.x25519_pk));

    let ct_bytes = ct.to_vec();
    let secret = combine(ss_kem.as_slice(), ss_x.as_bytes(), &ct_bytes, &eph_pk, public, context)?;
    Ok(Encapsulated { mlkem_ct: ct_bytes, x25519_eph_pk: eph_pk, secret })
}

/// Recovers the hybrid secret using the private keyfile.
pub fn decapsulate(
    keyfile_bytes: &[u8],
    mlkem_ct: &[u8],
    x25519_eph_pk: &[u8],
    context: &[u8],
) -> Result<[u8; 32], String> {
    let text = std::str::from_utf8(keyfile_bytes).map_err(|_| "Not a SecuraVault PQC keyfile".to_string())?;
    let v: Value = serde_json::from_str(text).map_err(|_| "Not a SecuraVault PQC keyfile".to_string())?;
    if v.get("format").and_then(|x| x.as_str()) != Some(KEYFILE_FORMAT) {
        return Err("Not a SecuraVault PQC keyfile".into());
    }
    let public = public_from_json(&v)?;
    let mut dk_raw = B64
        .decode(v.get("mlkem_dk_b64").and_then(|x| x.as_str()).ok_or("missing ML-KEM private key")?)
        .map_err(|e| e.to_string())?;
    let dk_enc = Encoded::<Dk>::try_from(dk_raw.as_slice()).map_err(|_| "invalid ML-KEM private key".to_string())?;
    let dk = Dk::from_bytes(&dk_enc);
    dk_raw.zeroize();

    let ct = Ciphertext::<MlKem768>::try_from(mlkem_ct).map_err(|_| "invalid ML-KEM ciphertext".to_string())?;
    let ss_kem = dk.decapsulate(&ct).map_err(|_| "ML-KEM decapsulation failed".to_string())?;

    let mut xs_hex = v.get("x25519_sk_hex").and_then(|x| x.as_str()).ok_or("missing X25519 private key")?.to_string();
    let mut xs_raw = hex::decode(&xs_hex).map_err(|e| e.to_string())?;
    xs_hex.zeroize();
    if xs_raw.len() != 32 || x25519_eph_pk.len() != 32 {
        return Err("invalid X25519 key length".into());
    }
    let mut sk = [0u8; 32];
    sk.copy_from_slice(&xs_raw);
    xs_raw.zeroize();
    let mut epk = [0u8; 32];
    epk.copy_from_slice(x25519_eph_pk);
    let xs = XSecret::from(sk);
    sk.zeroize();
    let ss_x = xs.diffie_hellman(&XPublic::from(epk));

    combine(ss_kem.as_slice(), ss_x.as_bytes(), mlkem_ct, x25519_eph_pk, &public, context)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_roundtrip_and_wrong_key() {
        let (kf, public) = generate_keypair().unwrap();
        let enc = encapsulate(&public, b"test").unwrap();
        assert_eq!(enc.mlkem_ct.len(), 1088); // ML-KEM-768 ciphertext size
        let dec = decapsulate(kf.as_bytes(), &enc.mlkem_ct, &enc.x25519_eph_pk, b"test").unwrap();
        assert_eq!(dec, enc.secret);

        // Domain separation
        let other = decapsulate(kf.as_bytes(), &enc.mlkem_ct, &enc.x25519_eph_pk, b"other").unwrap();
        assert_ne!(other, enc.secret);

        // A different keyfile must not recover the secret
        let (kf2, _) = generate_keypair().unwrap();
        let wrong = decapsulate(kf2.as_bytes(), &enc.mlkem_ct, &enc.x25519_eph_pk, b"test").unwrap();
        assert_ne!(wrong, enc.secret);
        assert!(decapsulate(b"garbage", &enc.mlkem_ct, &enc.x25519_eph_pk, b"test").is_err());
    }
}
