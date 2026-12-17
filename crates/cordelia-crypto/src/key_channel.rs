//! A device's key channel, and its signed ML-KEM key in it (decision
//! 2026-12-16 (post-quantum seals), rules 6 to 8).
//!
//! Every seal to a device is hybrid (rule 1), so whoever seals to a device
//! needs its ML-KEM key. A device publishes it, signed, in two places:
//!
//! - **Its key channel**, whose secret is HKDF-SHA256 of its public key,
//!   salt empty, under `cordelia v2 key channel` ([`secret`]). Anyone can
//!   derive it: a device not yet added, and other people's devices, read
//!   the key there. The channel holds one entry of the device's, `kem`,
//!   at revision 1, whose value is the signed key ([`entry`]). A reader
//!   keeps only that key's own entries there ([`read`]), and a relay keeps
//!   no other key's (rule 8): so a stranger can neither fill the channel
//!   nor bury the key.
//! - **The personal channel**, under `kem/` and the device's key as it is
//!   written ([`personal_name`]), for the person's own devices.
//!
//! Either way the value is the key's form byte and the key, then the
//! device's signature over `cordelia v2 kem key`, its Ed25519 key and that
//! value ([`crate::identity::SignedKemKey`]): a key of another signer or
//! form is no key, wherever it is found.

use cordelia_core::protocol::{KEM_ENTRY_NAME, LABEL_KEY_CHANNEL, PERSONAL_KEM_PREFIX};

use crate::CryptoError;
use crate::bech32::encode_public_key;
use crate::derive;
use crate::ecies::hkdf_sha256;
use crate::entry::{CheckedEntry, Entry, Inside, Value};
use crate::identity::{NodeIdentity, SignedKemKey};

/// The secret of the key channel of the device whose key is `key`:
/// HKDF-SHA256 of the key, salt empty, under `cordelia v2 key channel`.
/// Anyone who knows the key derives it.
pub fn secret(key: &[u8; 32]) -> Result<[u8; 32], CryptoError> {
    hkdf_sha256(key, &[], LABEL_KEY_CHANNEL)
}

/// The ID of the key channel of the device whose key is `key`.
pub fn id(key: &[u8; 32]) -> Result<[u8; 32], CryptoError> {
    derive::channel_id(&secret(key)?)
}

/// Whether `channel` is the key channel of `key` (rule 8): what a relay
/// asks of each entry it takes, with the entry's author.
pub fn is_key_channel_of(channel: &[u8; 32], key: &[u8; 32]) -> bool {
    id(key).is_ok_and(|id| id == *channel)
}

/// The entry `kem` that `identity` writes in its own key channel, at
/// revision 1: its ML-KEM key, signed (rule 7). The key is derived from
/// the device's seed, so every entry it makes says the same.
pub fn entry(identity: &NodeIdentity) -> Result<CheckedEntry, CryptoError> {
    let signed = identity.signed_kem_key()?;
    let inside = Inside {
        name: KEM_ENTRY_NAME.to_string(),
        value: Value::Other(signed.to_bytes()),
        chain: Some(Vec::new()),
    };
    let secret = secret(&identity.public_key())?;
    Entry::seal(&secret, identity, 1, &inside)
        .and_then(Entry::check)
        .map_err(|e| CryptoError::EncryptionFailed(e.to_string()))
}

/// The signed ML-KEM key of the device whose key is `key`, from an entry
/// of that device's key channel: only an entry of that channel, that the
/// key itself wrote, named `kem`, no delete, whose value is a key that
/// key signed. Anything else is no key.
pub fn read(entry: &CheckedEntry, key: &[u8; 32]) -> Option<SignedKemKey> {
    if entry.author != *key || entry.delete || !is_key_channel_of(&entry.channel, key) {
        return None;
    }
    let inside = entry.open(&secret(key).ok()?).ok()?;
    if inside.name != KEM_ENTRY_NAME {
        return None;
    }
    signed_by(&inside.value, key)
}

/// The name, in the personal channel, of the signed ML-KEM key of the
/// device whose key is `key` (rule 7): `kem/` and the key as it is
/// written.
pub fn personal_name(key: &[u8; 32]) -> Result<String, CryptoError> {
    Ok(format!("{PERSONAL_KEM_PREFIX}{}", encode_public_key(key)?))
}

/// The signed key in `value`, where it is one that `key` signed: a value
/// of the entry `kem` of its key channel, or of its name in the personal
/// channel.
pub fn signed_by(value: &Value, key: &[u8; 32]) -> Option<SignedKemKey> {
    let Value::Other(bytes) = value else {
        return None;
    };
    let signed = SignedKemKey::from_bytes(bytes)?;
    signed.key_of(key)?;
    Some(signed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cordelia_core::protocol::{KEM_ENTRY_CONTENT_BYTES, SIGNED_KEM_KEY_BYTES};

    fn device(n: u8) -> NodeIdentity {
        NodeIdentity::from_seed([n; 32]).unwrap()
    }

    /// Rule 7: a device's key channel is derived from its public key alone,
    /// under its own label, and is another for another key; its one entry
    /// `kem` is 2 KB, at revision 1, and holds the key its seed gives,
    /// signed.
    #[test]
    fn a_devices_key_channel_holds_its_signed_kem_key() {
        let a = device(1);
        let key = a.public_key();
        assert_eq!(
            secret(&key).unwrap(),
            crate::hkdf_sha256(&key, &[], b"cordelia v2 key channel").unwrap()
        );
        assert_ne!(id(&key).unwrap(), id(&device(2).public_key()).unwrap());
        let made = entry(&a).unwrap();
        assert_eq!(made.channel, id(&key).unwrap());
        assert!(is_key_channel_of(&made.channel, &key));
        assert!(!is_key_channel_of(&made.channel, &device(2).public_key()));
        assert_eq!((made.author, made.rev), (key, 1));
        assert_eq!(made.content.len(), KEM_ENTRY_CONTENT_BYTES);
        let signed = read(&made, &key).unwrap();
        assert_eq!(signed.to_bytes().len(), SIGNED_KEM_KEY_BYTES);
        assert_eq!(signed.key_of(&key), Some(a.kem_public_key().unwrap()));
        assert_eq!(
            personal_name(&key).unwrap(),
            format!("kem/{}", encode_public_key(&key).unwrap())
        );
    }

    /// Rule 7: a reader takes from a key channel only the key's own `kem`:
    /// an entry another key wrote there, with that key's own signed key or
    /// with the owner's copied, is no key; nor is the owner's entry read
    /// as another key's, or under another name.
    #[test]
    fn a_reader_takes_only_the_keys_own_kem_entry() {
        let (a, b) = (device(1), device(2));
        let key = a.public_key();
        let secret = secret(&key).unwrap();
        // A stranger writes in a's key channel, with its own key and with
        // a's copied.
        for value in [
            b.signed_kem_key().unwrap().to_bytes(),
            a.signed_kem_key().unwrap().to_bytes(),
        ] {
            let inside = Inside {
                name: KEM_ENTRY_NAME.into(),
                value: Value::Other(value),
                chain: Some(Vec::new()),
            };
            let by_b = Entry::seal(&secret, &b, 1, &inside)
                .unwrap()
                .check()
                .unwrap();
            assert!(read(&by_b, &key).is_none());
            assert!(read(&by_b, &b.public_key()).is_none());
        }
        // a's own entry under another name.
        let inside = Inside {
            name: "kem2".into(),
            value: Value::Other(a.signed_kem_key().unwrap().to_bytes()),
            chain: Some(Vec::new()),
        };
        let renamed = Entry::seal(&secret, &a, 1, &inside)
            .unwrap()
            .check()
            .unwrap();
        assert!(read(&renamed, &key).is_none());
        // Its control: a's own entry is a's key, and no one else's.
        let own = entry(&a).unwrap();
        assert!(read(&own, &key).is_some());
        assert!(read(&own, &b.public_key()).is_none());
    }
}
