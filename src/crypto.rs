use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm,
    Nonce as AesNonce,
};
use sha2::{Digest, Sha256};
use signature::hazmat::{PrehashSigner, PrehashVerifier};

use elliptic_curve::{
    ecdh::diffie_hellman,
    rand_core::{OsRng, RngCore}, // <- use the re-export to avoid rand_core(0.9) vs (0.6) conflicts
};

// Curves we support (clean interop with current crates)
use k256::{PublicKey as Secp256k1PublicKey, SecretKey as Secp256k1SecretKey};
use p256::{PublicKey as P256PublicKey,       SecretKey as P256SecretKey};
use p384::{PublicKey as P384PublicKey,       SecretKey as P384SecretKey};

/// Error type for all crypto operations.
#[derive(Debug)]
pub enum CryptoError {
    InvalidPrivateKey(String),
    EncryptionError(String),
    DecryptionError(String),
    SigningError(String),
}

impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use CryptoError::*;
        match self {
            InvalidPrivateKey(m) => write!(f, "invalid private key: {m}"),
            EncryptionError(m) => write!(f, "encryption error: {m}"),
            DecryptionError(m) => write!(f, "decryption error: {m}"),
            SigningError(m)    => write!(f, "signing error: {m}"),
        }
    }
}
impl std::error::Error for CryptoError {}

/// Public keys for supported curves.
#[derive(Clone)]
pub enum PublicKey {
    Secp256k1(Secp256k1PublicKey),
    P256(P256PublicKey),
    P384(P384PublicKey),
}

/// Private key holder for a single curve.
enum EcdsaKey {
    Secp256k1 { secret: Secp256k1SecretKey },
    P256      { secret: P256SecretKey },
    P384      { secret: P384SecretKey },
}

/// High-level API mirroring original Go interface.
pub struct Cryptic {
    key: EcdsaKey,
}

impl Cryptic {
    pub fn new(hex_priv_key: &str) -> Result<Self, CryptoError> {
        let bytes = hex::decode(hex_priv_key.trim())
            .map_err(|e| CryptoError::InvalidPrivateKey(format!("hex decode failed: {e}")))?;

        let key = match bytes.len() {
            32 => {
                if let Ok(sk) = Secp256k1SecretKey::from_slice(&bytes) {
                    EcdsaKey::Secp256k1 { secret: sk }
                } else if let Ok(sk) = P256SecretKey::from_slice(&bytes) {
                    EcdsaKey::P256 { secret: sk }
                } else {
                    return Err(CryptoError::InvalidPrivateKey(
                        "32-byte key not valid for secp256k1 or P-256".into(),
                    ));
                }
            }
            48 => {
                let sk = P384SecretKey::from_slice(&bytes)
                    .map_err(|e| CryptoError::InvalidPrivateKey(format!("P-384 key error: {e}")))?;
                EcdsaKey::P384 { secret: sk }
            }
            n => {
                return Err(CryptoError::InvalidPrivateKey(format!(
                    "unsupported key length: {n} bytes"
                )))
            }
        };

        Ok(Self { key })
    }

    /// Generate a new **secp256k1** private key (Ethereum-compatible) and return it as hex.
    pub fn new_key() -> Result<String, CryptoError> {
        let sk = Secp256k1SecretKey::random(&mut OsRng);
        Ok(hex::encode(sk.to_bytes()))
    }

    /// Get the public key corresponding to this instance's private key.
    pub fn get_public_key(&self) -> PublicKey {
        match &self.key {
            EcdsaKey::Secp256k1 { secret } => PublicKey::Secp256k1(secret.public_key()),
            EcdsaKey::P256      { secret } => PublicKey::P256(secret.public_key()),
            EcdsaKey::P384      { secret } => PublicKey::P384(secret.public_key()),
        }
    }

    /// ECDH: derive a shared secret using our private key and their public key,
    /// then **SHA-256** it to a fixed 32-byte key for AES-256-GCM.
    pub fn get_shared_key(&self, their_public: PublicKey) -> Result<[u8; 32], CryptoError> {
        // Compute the *hash* in each arm so all arms return the same concrete type: [u8; 32]
        let hashed: [u8; 32] = match (&self.key, their_public) {
            (EcdsaKey::Secp256k1 { secret }, PublicKey::Secp256k1(peer)) => {
                let shared = diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine());
                Sha256::digest(shared.raw_secret_bytes()).into()
            }
            (EcdsaKey::P256 { secret }, PublicKey::P256(peer)) => {
                let shared = diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine());
                Sha256::digest(shared.raw_secret_bytes()).into()
            }
            (EcdsaKey::P384 { secret }, PublicKey::P384(peer)) => {
                let shared = diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine());
                Sha256::digest(shared.raw_secret_bytes()).into()
            }
            _ => return Err(CryptoError::InvalidPrivateKey("curve mismatch in ECDH".into())),
        };
        Ok(hashed)
    }

    /// Generate a random 96-bit AES-GCM nonce.
    pub fn gen_nonce(&self) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut nonce);
        nonce
    }

    /// Encrypt and return (SHA-256(ciphertext), ciphertext).
    pub fn encrypt_and_get_hash(
        &self,
        key: [u8; 32],
        nonce: [u8; 12],
        message: &[u8],
    ) -> Result<([u8; 32], Vec<u8>), CryptoError> {
        let cipher = Aes256Gcm::new_from_slice(&key)
            .map_err(|e| CryptoError::EncryptionError(format!("AES-GCM key error: {e}")))?;
        let n = AesNonce::from_slice(&nonce);

        let ct = cipher
            .encrypt(n, message)
            .map_err(|e| CryptoError::EncryptionError(format!("AES-GCM encrypt failed: {e}")))?;
        let h = Sha256::digest(&ct);
        Ok((h.into(), ct))
    }

    /// Decrypt AES-GCM ciphertext (returns UTF-8 string).
    pub fn decrypt_message(
        &self,
        key: [u8; 32],
        ciphertext: &[u8],
        nonce: [u8; 12],
    ) -> Result<String, CryptoError> {
        let cipher = Aes256Gcm::new_from_slice(&key)
            .map_err(|e| CryptoError::DecryptionError(format!("AES-GCM key error: {e}")))?;
        let n = AesNonce::from_slice(&nonce);

        let pt = cipher
            .decrypt(n, ciphertext)
            .map_err(|e| CryptoError::DecryptionError(format!("AES-GCM decrypt failed: {e}")))?;
        String::from_utf8(pt)
            .map_err(|e| CryptoError::DecryptionError(format!("plaintext not UTF-8: {e}")))
    }

    /// ECDSA sign a 32-byte **hash** (prehashed) and return **DER** bytes.
    pub fn sign(&self, message_hash: [u8; 32]) -> Result<Vec<u8>, CryptoError> {
        match &self.key {
            EcdsaKey::Secp256k1 { secret } => {
                let sk = k256::ecdsa::SigningKey::from_bytes(&secret.to_bytes())
                    .map_err(|e| CryptoError::SigningError(format!("secp256k1 signing key: {e}")))?;
                // Explicit types remove E0282 ambiguity:
                let sig: k256::ecdsa::Signature = sk
                    .sign_prehash(&message_hash)
                    .map_err(|e| CryptoError::SigningError(format!("secp256k1 sign: {e}")))?;
                Ok(sig.to_der().as_bytes().to_vec())
            }
            EcdsaKey::P256 { secret } => {
                let sk = p256::ecdsa::SigningKey::from_bytes(&secret.to_bytes())
                    .map_err(|e| CryptoError::SigningError(format!("P-256 signing key: {e}")))?;
                let sig: p256::ecdsa::Signature = sk
                    .sign_prehash(&message_hash)
                    .map_err(|e| CryptoError::SigningError(format!("P-256 sign: {e}")))?;
                Ok(sig.to_der().as_bytes().to_vec())
            }
            EcdsaKey::P384 { secret } => {
                let sk = p384::ecdsa::SigningKey::from_bytes(&secret.to_bytes())
                    .map_err(|e| CryptoError::SigningError(format!("P-384 signing key: {e}")))?;
                let sig: p384::ecdsa::Signature = sk
                    .sign_prehash(&message_hash)
                    .map_err(|e| CryptoError::SigningError(format!("P-384 sign: {e}")))?;
                Ok(sig.to_der().as_bytes().to_vec())
            }
        }
    }

    /// Verify a **DER** ECDSA signature against a public key and 32-byte hash.
    pub fn verify_signature(
        &self,
        public_key: PublicKey,
        signature_der: &[u8],
        message_hash: &[u8],
    ) -> bool {
        match public_key {
            PublicKey::Secp256k1(pk) => {
                let sig = match k256::ecdsa::Signature::from_der(signature_der) {
                    Ok(s) => s,
                    Err(_) => return false,
                };
                // Build verifying key directly from the affine point (no ToEncodedPoint needed)
                let vk = match k256::ecdsa::VerifyingKey::from_affine(*pk.as_affine()) {
                    Ok(v) => v,
                    Err(_) => return false,
                };
                vk.verify_prehash(message_hash, &sig).is_ok()
            }
            PublicKey::P256(pk) => {
                let sig = match p256::ecdsa::Signature::from_der(signature_der) {
                    Ok(s) => s,
                    Err(_) => return false,
                };
                let vk = match p256::ecdsa::VerifyingKey::from_affine(*pk.as_affine()) {
                    Ok(v) => v,
                    Err(_) => return false,
                };
                vk.verify_prehash(message_hash, &sig).is_ok()
            }
            PublicKey::P384(pk) => {
                let sig = match p384::ecdsa::Signature::from_der(signature_der) {
                    Ok(s) => s,
                    Err(_) => return false,
                };
                let vk = match p384::ecdsa::VerifyingKey::from_affine(*pk.as_affine()) {
                    Ok(v) => v,
                    Err(_) => return false,
                };
                vk.verify_prehash(message_hash, &sig).is_ok()
            }
        }
    }
}
