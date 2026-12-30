//! Cordelia Crypto -- Ed25519/X25519 identity, ECIES envelope encryption,
//! AES-256-GCM item encryption, Bech32 encoding, CBOR signing.
//!
//! Spec: seed-drill/specs/ecies-envelope-encryption.md
//! Port source: cordelia-core/crates/cordelia-crypto (adapted for new spec)
//!
//! Also here, and not yet used by the node, is a channel from its secret
//! (decision 2026-10-04): what is derived from a channel's secret and where
//! each kind's secret comes from ([`derive`]), the recovery phrase
//! ([`phrase`]), the statement of a person's devices ([`statement`]), and
//! the entry that carries a statement to a device ([`change_entry`]). Each
//! is pure functions, with vectors in
//! `docs/reference/step4-test-vectors.json`, and the change entry's layout
//! with its lineage in `docs/reference/change-entry-test-vectors.json`. Beside them are an entry in
//! the form such a channel has, with its seal, its two signatures and its
//! chain ([`entry`]), the one place that builds a chain ([`chain`]), and
//! how a slot's current version is read ([`version`]); and, for a device that is added, the record of its
//! addition ([`addition`]) and what it is handed ([`hand_over`]). An entry
//! travels in one form ([`wire`]), and a connection proves that it holds a
//! channel's key with a signature of its own ([`proof`]). A key is shown
//! to a person beside the first words of its fingerprint ([`fingerprint`]).
//! The value of a message between a person's own agents, and its place in
//! the messages channel, are in [`message`] (decision 2026-10-09). The
//! value of a device's word that it has sent what it carried to the relays
//! it reaches is in [`reached`] (decision 2026-10-19).
//!
//! A shared channel, for messages between people (decision 2026-10-10), is
//! not yet used by the node either: its card and the share that hands it on
//! ([`share`]), the entries it holds and the seal of a new seed when it is
//! made anew ([`shared`]), and a device's list of the person's shared
//! channels in the personal channel, each act signed by its maker
//! ([`acts`]).
//!
//! The hybrid seal, X25519 and ML-KEM-768 together, is not yet used either
//! (decision 2026-12-16 (post-quantum seals)): the seal and its opening
//! ([`hybrid`]), and each device's ML-KEM key, derived from its seed and
//! signed ([`identity`]).
//!
//! The leak check of a text that is about to be sealed, against what is kept
//! of each value of the person's secrets, is in [`leak`] (decision
//! 2026-12-22 (secrets)).
//!
//! The records of a secret's value that Cordelia keeps itself, and of the
//! openers that it is sealed to, are in [`native_lock`], with the one function
//! that judges them (decision 2026-12-22 (native lock)). They have vectors in
//! `docs/reference/native-lock-test-vectors.json`.
//!
//! What two implementations exchange, whole, has vectors in
//! `docs/reference/entry-test-vectors.json`: an entry, the proof on a
//! connection, a hand-over, a share and an offer.

pub mod acts;
pub mod addition;
pub mod aes_gcm;
pub mod bech32;
pub mod chain;
pub mod change_entry;
pub mod derive;
pub mod ecies;
pub mod entry;
pub mod fingerprint;
pub mod hand_over;
pub mod hybrid;
pub mod identity;
pub mod key_channel;
pub mod leak;
pub mod message;
pub mod native_lock;
pub mod phrase;
pub mod proof;
pub mod reached;
mod remembered;
pub mod share;
pub mod shared;
pub mod slots;
pub mod statement;
pub mod version;
pub mod wire;

#[cfg(test)]
mod vectors;

#[cfg(test)]
mod change_entry_vectors;

#[cfg(test)]
mod entry_vectors;

#[cfg(test)]
mod native_lock_vectors;

pub use aes_gcm::{item_decrypt, item_encrypt};
pub use bech32::{bech32_decode, bech32_encode};
#[cfg(test)]
pub use ecies::ecies_encrypt;
pub use ecies::{EciesEnvelope, ecies_decrypt, hkdf_sha256, hkdf_sha256_of};
pub use identity::{NodeIdentity, x25519_from_ed25519_seed};

use ring::rand::{SecureRandom, SystemRandom};
use sha2::{Digest, Sha512};

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("encryption failed: {0}")]
    EncryptionFailed(String),

    #[error("decryption failed: authentication tag mismatch")]
    DecryptionFailed,

    #[error("key derivation failed: {0}")]
    KeyDerivationFailed(String),

    #[error("identity error: {0}")]
    IdentityError(String),

    /// The device's key file could not be made, or is not whole: said as a
    /// person reads it.
    #[error("{0}")]
    KeyFile(String),

    #[error("signing error: {0}")]
    SigningError(String),

    #[error("bech32 error: {0}")]
    Bech32Error(String),

    #[error("invalid message: {0}")]
    InvalidMessage(String),

    #[error("io error: {0}")]
    IoError(#[from] std::io::Error),
}

/// Generate a random 32-byte PSK using CSPRNG.
pub fn generate_psk() -> Result<[u8; 32], CryptoError> {
    let rng = SystemRandom::new();
    let mut psk = [0u8; 32];
    rng.fill(&mut psk)
        .map_err(|_| CryptoError::EncryptionFailed("RNG failure".into()))?;
    Ok(psk)
}

/// SHA-256 hash, returned as raw bytes. By ring, which uses the processor's
/// own instructions for it on each platform. The sha2 crate, as it is built
/// here, hashes in plain code on Apple's processors, and a device hashes its
/// change entry at each request.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    sha256_parts(&[data])
}

/// SHA-256 of `parts`, one after another.
pub(crate) fn sha256_parts(parts: &[&[u8]]) -> [u8; 32] {
    use ring::digest::{Context, SHA256};
    let mut hash = Context::new(&SHA256);
    for part in parts {
        hash.update(part);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(hash.finish().as_ref());
    out
}

/// SHA-512 hash, returned as raw bytes.
pub fn sha512(data: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    out.copy_from_slice(&Sha512::digest(data));
    out
}

/// SHA-256 hash, returned as hex string.
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha256(data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha256_hex() {
        let hash = sha256_hex(b"hello");
        assert_eq!(hash.len(), 64);
        assert_eq!(
            hash,
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }

    #[test]
    fn test_sha256_raw() {
        let hash = sha256(b"hello");
        assert_eq!(hash.len(), 32);
        assert_eq!(
            hex::encode(hash),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }

    // T4-1 (HIGH): Full PSK distribution flow -- identity -> ECIES -> item encrypt/decrypt
    #[test]
    fn test_full_psk_distribution_flow() {
        // Sender creates a channel with a PSK
        let _sender = NodeIdentity::generate().unwrap();
        let recipient = NodeIdentity::generate().unwrap();
        let psk = generate_psk().unwrap();

        // Sender encrypts PSK for recipient using ECIES
        let recipient_xpk = recipient.x25519_public_key();
        let envelope = ecies_encrypt(&recipient_xpk, &psk).unwrap();

        // Simulate wire transfer: serialize to bytes and back
        let wire_bytes = envelope.to_bytes();
        let received = EciesEnvelope::from_bytes(&wire_bytes, 32).unwrap();

        // Recipient decrypts PSK
        let recipient_xsk = recipient.x25519_private_key();
        let recovered_psk_vec = ecies_decrypt(&recipient_xsk, &received).unwrap();
        let recovered_psk: [u8; 32] = recovered_psk_vec[..].try_into().unwrap();
        assert_eq!(recovered_psk, psk);

        // Both sides can now encrypt/decrypt items with the shared PSK
        let plaintext = b"hello from sender";
        let aad = b"test_channel_abc";
        let ciphertext = item_encrypt(&psk, plaintext, aad).unwrap();
        let decrypted = item_decrypt(&recovered_psk, &ciphertext, aad).unwrap();
        assert_eq!(decrypted[..], plaintext[..]);
    }
}
