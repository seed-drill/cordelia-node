//! The hybrid seal: a secret sealed to a device under X25519 and
//! ML-KEM-768 together (decision 2026-12-16 (post-quantum seals), rules 1
//! to 3).
//!
//! A fresh X25519 key and an ML-KEM encapsulation to the device's key give
//! two secrets. HKDF-SHA256 combines them, salt empty: key material the
//! ML-KEM secret, then the X25519 one; info the label
//! `cordelia v2 hybrid seal`, the purpose's length (2 bytes) and the
//! purpose, then the transcript: the ephemeral X25519 key, the device's
//! X25519 key, the ML-KEM ciphertext and the device's ML-KEM key, each of
//! its fixed width. The 32 bytes it gives key AES-256-GCM, as in
//! `ecies.rs`. The seal stays shut while either half holds: a quantum
//! computer opens the X25519 half, and the ML-KEM half stands.
//!
//! Envelope: ephemeral X25519 key (32) || ML-KEM ciphertext (1,088) ||
//! nonce (12) || ciphertext (N) || tag (16). For a 32-byte secret, 1,180
//! bytes.
//!
//! Every seal to a device is made here (rule 4): a change entry's secret
//! for each device (`change_entry.rs`), a hand-over (`hand_over.rs`), a
//! share (`share.rs`), an offer's seed for each key that stays
//! (`shared.rs`), and the key of a secret's value for each
//! opener (`native_lock.rs`). A device's ML-KEM key, derived from its seed and signed,
//! is in `identity.rs` (rules 5 and 6), and travels in its key channel and
//! the personal channel (`key_channel.rs`, rule 7).

use std::fmt;

use cordelia_core::protocol::{
    HYBRID_SEAL_OVERHEAD_BYTES, LABEL_ANEW_SEAL, LABEL_CHANGE_SECRET, LABEL_HAND_OVER_SEAL,
    LABEL_HYBRID_SEAL, LABEL_SECRET_KEY, LABEL_SHARE_SEAL, ML_KEM_768_CIPHERTEXT_BYTES,
    ML_KEM_768_KEY_BYTES, ML_KEM_SEED_BYTES,
};
use ml_kem::array::typenum::Unsigned;
use ml_kem::ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey};
use ml_kem::{B32, Decapsulate, Kem, KeyExport, KeyInit, KeySizeUser, MlKem768, Seed};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::CryptoError;
use crate::ecies::hkdf_sha256_parts_wiped;

const NONCE_BYTES: usize = 12;
const TAG_BYTES: usize = 16;

// The sizes in protocol.rs are the crate's own (rule 3): checked when this
// is compiled, so another version of the crate cannot change one unseen.
const _: () = assert!(<EncapsulationKey as KeySizeUser>::KeySize::USIZE == ML_KEM_768_KEY_BYTES);
const _: () = assert!(<MlKem768 as Kem>::CiphertextSize::USIZE == ML_KEM_768_CIPHERTEXT_BYTES);
const _: () = assert!(<DecapsulationKey as KeySizeUser>::KeySize::USIZE == ML_KEM_SEED_BYTES);
const _: () = assert!(<MlKem768 as Kem>::SharedKeySize::USIZE == 32);
const _: () = assert!(
    HYBRID_SEAL_OVERHEAD_BYTES == 32 + ML_KEM_768_CIPHERTEXT_BYTES + NONCE_BYTES + TAG_BYTES
);
// Every purpose's length fits its two bytes (rule 1): the longest is a
// share's, its label and three keys.
const _: () = assert!(LABEL_SHARE_SEAL.len() + 3 * 32 <= u16::MAX as usize);

/// A device's ML-KEM-768 public key, which passed FIPS 203's check of an
/// encapsulation key (§7.2): 1,184 bytes, every coefficient below q.
#[derive(Clone, PartialEq, Eq)]
pub struct KemPublicKey(EncapsulationKey);

impl KemPublicKey {
    /// The key in `bytes`, or `None` where they are not 1,184 bytes or fail
    /// FIPS 203's check.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let key: [u8; ML_KEM_768_KEY_BYTES] = bytes.try_into().ok()?;
        EncapsulationKey::new(&key.into()).ok().map(Self)
    }

    pub fn to_bytes(&self) -> [u8; ML_KEM_768_KEY_BYTES] {
        self.0.to_bytes().into()
    }
}

impl fmt::Debug for KemPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KemPublicKey({}..)", hex::encode(&self.to_bytes()[..8]))
    }
}

/// The ML-KEM keys that whoever seals is given, by each device's Ed25519
/// key: each checked as its device's own ([`crate::identity::SignedKemKey`]).
/// A device that is not here has nothing sealed to it (decision 2026-12-16
/// (post-quantum seals), rule 9).
pub type KemKeys = std::collections::BTreeMap<[u8; 32], KemPublicKey>;

/// A device's ML-KEM-768 key pair, made from its 64-byte seed, d then z
/// (decision 2026-12-16 (post-quantum seals), rule 5). It is overwritten
/// when it is dropped.
pub struct KemSecretKey(DecapsulationKey);

impl KemSecretKey {
    /// The key pair FIPS 203's key generation makes from `seed`.
    pub(crate) fn from_seed(seed: &Zeroizing<[u8; ML_KEM_SEED_BYTES]>) -> Self {
        let mut seed = Seed::from(**seed);
        let key = DecapsulationKey::new(&seed);
        seed.zeroize();
        Self(key)
    }

    pub fn public_key(&self) -> KemPublicKey {
        KemPublicKey(self.0.encapsulation_key().clone())
    }
}

impl fmt::Debug for KemSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KemSecretKey(public {:?})", self.public_key())
    }
}

/// What a seal is for (decision 2026-12-16 (post-quantum seals), rule 2): a
/// label and what it names. A seal made for one purpose opens for no
/// other. Made only here, so every purpose is a label that begins no
/// other, then fields of fixed widths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Purpose(Vec<u8>);

impl Purpose {
    /// A person secret sealed to a device in a change entry: the
    /// statement's number and the phrase's key, as today
    /// (`change_entry.rs`).
    pub fn change_secret(number: u64, phrase_key: &[u8; 32]) -> Self {
        Self(crate::change_entry::bound_to(
            LABEL_CHANGE_SECRET,
            number,
            phrase_key,
        ))
    }

    /// A new seed sealed to a key that stays, when a shared channel is made
    /// anew: the old channel's ID and the new one's, as today
    /// (`shared.rs`). It does not name the offer's maker
    /// ([`crate::shared::seal_info`]).
    pub fn anew(old_channel: &[u8; 32], new_channel: &[u8; 32]) -> Self {
        let purpose = crate::shared::seal_info(old_channel, new_channel);
        debug_assert!(purpose.starts_with(LABEL_ANEW_SEAL));
        Self(purpose)
    }

    /// What a device hands a device it adds: the adder's key and the new
    /// device's.
    pub fn hand_over(adder: &[u8; 32], new_device: &[u8; 32]) -> Self {
        Self([LABEL_HAND_OVER_SEAL, adder, new_device].concat())
    }

    /// A card handed in a share: the sharer's key, the taker's and the
    /// channel's ID.
    pub fn share(sharer: &[u8; 32], taker: &[u8; 32], channel: &[u8; 32]) -> Self {
        Self([LABEL_SHARE_SEAL, sharer, taker, channel].concat())
    }

    /// The key of a secret's value sealed to one opener (decision 2026-12-22
    /// (native lock), rule 1): the opener's key, and the hash of the name of the
    /// entry that holds it.
    pub fn secret_key(opener: &[u8; 32], name_hash: &[u8; 32]) -> Self {
        Self([LABEL_SECRET_KEY, opener, name_hash].concat())
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Any bytes as a purpose: for the tests that seal for a purpose that
    /// no seal of the node's has.
    #[cfg(test)]
    pub(crate) fn of_bytes(bytes: &[u8]) -> Self {
        Self(bytes.to_vec())
    }
}

/// Seal `plaintext` to a device's X25519 key and ML-KEM key, for
/// `purpose`: a fresh X25519 key, a fresh encapsulation and a fresh nonce
/// each time.
pub fn seal(
    to_x25519: &[u8; 32],
    to_kem: &KemPublicKey,
    purpose: &Purpose,
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let rng = SystemRandom::new();
    let mut ephemeral = Zeroizing::new([0u8; 32]);
    let mut encapsulated = Zeroizing::new([0u8; 32]);
    let mut nonce = [0u8; NONCE_BYTES];
    for bytes in [&mut ephemeral[..], &mut encapsulated[..], &mut nonce[..]] {
        rng.fill(bytes)
            .map_err(|_| CryptoError::EncryptionFailed("RNG failure".into()))?;
    }
    seal_with(
        &ephemeral,
        &encapsulated,
        &nonce,
        to_x25519,
        to_kem,
        purpose,
        plaintext,
    )
}

/// Open a hybrid seal with the device's X25519 secret and its ML-KEM key
/// pair, for `purpose`. The transcript is read with the device's own
/// public keys, never with keys the envelope names.
pub fn open(
    x25519_secret: &[u8; 32],
    kem: &KemSecretKey,
    purpose: &Purpose,
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let envelope = Envelope::read(sealed)?;
    let own = StaticSecret::from(*x25519_secret);
    let own_x25519 = PublicKey::from(&own);
    let x25519_shared = own.diffie_hellman(&PublicKey::from(*envelope.ephemeral));
    // As in ecies.rs: an ephemeral key of small order gives every device
    // the same secret, all zero.
    if !x25519_shared.was_contributory() {
        return Err(CryptoError::InvalidMessage(
            "the seal was made under a secret that anyone can work out".into(),
        ));
    }
    let kem_shared = decapsulate(kem, envelope.kem_ciphertext);
    let own_kem = kem.public_key().to_bytes();
    open_under(
        &kem_shared,
        x25519_shared.as_bytes(),
        purpose,
        &Transcript {
            ephemeral: envelope.ephemeral,
            x25519: own_x25519.as_bytes(),
            kem_ciphertext: envelope.kem_ciphertext,
            kem: &own_kem,
        },
        envelope.nonce,
        envelope.sealed,
    )
}

/// What the two halves agree on in the clear, each of its fixed width, in
/// the record's order (rule 1).
struct Transcript<'a> {
    ephemeral: &'a [u8; 32],
    x25519: &'a [u8; 32],
    kem_ciphertext: &'a [u8; ML_KEM_768_CIPHERTEXT_BYTES],
    kem: &'a [u8; ML_KEM_768_KEY_BYTES],
}

/// The key a hybrid seal is made under (decision 2026-12-16 (post-quantum
/// seals), rule 1): HKDF-SHA256, salt empty, of the ML-KEM secret then the
/// X25519 one, under the label, the purpose's length and the purpose, and
/// the transcript.
fn seal_key(
    kem_shared: &[u8; 32],
    x25519_shared: &[u8; 32],
    purpose: &Purpose,
    transcript: &Transcript<'_>,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let mut key_material = Zeroizing::new([0u8; 64]);
    key_material[..32].copy_from_slice(kem_shared);
    key_material[32..].copy_from_slice(x25519_shared);
    let purpose_length = u16::try_from(purpose.0.len())
        .map_err(|_| CryptoError::KeyDerivationFailed("a purpose over 2 bytes' length".into()))?
        .to_be_bytes();
    hkdf_sha256_parts_wiped(
        &key_material[..],
        &[],
        &[
            LABEL_HYBRID_SEAL,
            &purpose_length,
            &purpose.0,
            transcript.ephemeral,
            transcript.x25519,
            transcript.kem_ciphertext,
            transcript.kem,
        ],
    )
}

/// [`seal`] with the randomness given: the ephemeral X25519 secret, the
/// randomness of the encapsulation and the nonce. The vectors give them.
fn seal_with(
    ephemeral: &[u8; 32],
    encapsulated: &[u8; 32],
    nonce: &[u8; NONCE_BYTES],
    to_x25519: &[u8; 32],
    to_kem: &KemPublicKey,
    purpose: &Purpose,
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let ephemeral = StaticSecret::from(*ephemeral);
    let ephemeral_public = PublicKey::from(&ephemeral);
    let x25519_shared = ephemeral.diffie_hellman(&PublicKey::from(*to_x25519));
    // A key of small order (all zero among them) gives the same secret to
    // everyone: that half would seal to nobody in particular.
    if !x25519_shared.was_contributory() {
        return Err(CryptoError::EncryptionFailed(
            "the recipient's key gives no secret of its own".into(),
        ));
    }
    let mut randomness = B32::from(*encapsulated);
    let (kem_ciphertext, kem_shared) = to_kem.0.encapsulate_deterministic(&randomness);
    randomness.zeroize();
    let kem_shared = wiped(kem_shared);
    let kem_ciphertext: [u8; ML_KEM_768_CIPHERTEXT_BYTES] = kem_ciphertext.into();
    let key = seal_key(
        &kem_shared,
        x25519_shared.as_bytes(),
        purpose,
        &Transcript {
            ephemeral: ephemeral_public.as_bytes(),
            x25519: to_x25519,
            kem_ciphertext: &kem_ciphertext,
            kem: &to_kem.to_bytes(),
        },
    )?;

    let key = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, &key[..])
            .map_err(|_| CryptoError::EncryptionFailed("invalid sealing key".into()))?,
    );
    let mut in_out = plaintext.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(*nonce),
        Aad::empty(),
        &mut in_out,
    )
    .map_err(|_| CryptoError::EncryptionFailed("AES-GCM seal failed".into()))?;

    let mut out = Vec::with_capacity(HYBRID_SEAL_OVERHEAD_BYTES + plaintext.len());
    out.extend_from_slice(ephemeral_public.as_bytes());
    out.extend_from_slice(&kem_ciphertext);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&in_out);
    Ok(out)
}

/// Open the AEAD of a seal under the key that the two secrets and the
/// transcript give.
fn open_under(
    kem_shared: &[u8; 32],
    x25519_shared: &[u8; 32],
    purpose: &Purpose,
    transcript: &Transcript<'_>,
    nonce: &[u8; NONCE_BYTES],
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let key = seal_key(kem_shared, x25519_shared, purpose, transcript)?;
    let key = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, &key[..]).map_err(|_| CryptoError::DecryptionFailed)?,
    );
    let mut in_out = Zeroizing::new(sealed.to_vec());
    let opened = key
        .open_in_place(
            Nonce::assume_unique_for_key(*nonce),
            Aad::empty(),
            &mut in_out,
        )
        .map_err(|_| CryptoError::DecryptionFailed)?
        .len();
    in_out.truncate(opened);
    Ok(in_out)
}

/// The ML-KEM secret that `kem` takes out of a ciphertext. One that was not
/// made for it gives a secret of no use, as FIPS 203 rejects: never an
/// error, so no one learns which half failed.
fn decapsulate(
    kem: &KemSecretKey,
    ciphertext: &[u8; ML_KEM_768_CIPHERTEXT_BYTES],
) -> Zeroizing<[u8; 32]> {
    wiped(kem.0.decapsulate(&Ciphertext::from(*ciphertext)))
}

/// An ML-KEM secret, moved into memory that is overwritten when dropped.
fn wiped(mut shared: ml_kem::SharedKey) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&shared);
    shared.zeroize();
    out
}

/// A seal's parts, read where they lie.
struct Envelope<'a> {
    ephemeral: &'a [u8; 32],
    kem_ciphertext: &'a [u8; ML_KEM_768_CIPHERTEXT_BYTES],
    nonce: &'a [u8; NONCE_BYTES],
    /// The ciphertext and its tag.
    sealed: &'a [u8],
}

impl<'a> Envelope<'a> {
    fn read(bytes: &'a [u8]) -> Result<Self, CryptoError> {
        let too_short = || {
            CryptoError::InvalidMessage(format!(
                "a hybrid seal is at least {HYBRID_SEAL_OVERHEAD_BYTES} bytes, not {}",
                bytes.len()
            ))
        };
        if bytes.len() < HYBRID_SEAL_OVERHEAD_BYTES {
            return Err(too_short());
        }
        let (ephemeral, rest) = bytes.split_first_chunk().ok_or_else(too_short)?;
        let (kem_ciphertext, rest) = rest.split_first_chunk().ok_or_else(too_short)?;
        let (nonce, sealed) = rest.split_first_chunk().ok_or_else(too_short)?;
        Ok(Self {
            ephemeral,
            kem_ciphertext,
            nonce,
            sealed,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::identity::NodeIdentity;
    use cordelia_core::protocol::SEALED_SECRET_BYTES;

    const SECRET: [u8; 32] = [0x5e; 32];

    fn device(n: u8) -> NodeIdentity {
        NodeIdentity::from_seed([n; 32]).unwrap()
    }

    fn sealed_to(device: &NodeIdentity, purpose: &Purpose) -> Vec<u8> {
        let kem = device.kem_public_key().unwrap();
        seal(&device.x25519_public_key(), &kem, purpose, &SECRET).unwrap()
    }

    fn opened_by(
        device: &NodeIdentity,
        purpose: &Purpose,
        sealed: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let kem = device.kem_secret_key().unwrap();
        open(&device.x25519_private_key(), &kem, purpose, sealed).map(|opened| opened.to_vec())
    }

    /// Rule 1: each seal draws its own randomness: the same secret sealed
    /// twice to the same device, for the same purpose, gives two seals
    /// whose ephemeral keys, ML-KEM ciphertexts and nonces all differ, and
    /// both open. A fill that was dropped, or reached only one buffer,
    /// would make two of them equal.
    #[test]
    fn each_seal_draws_fresh_randomness() {
        let (a, b) = (device(1), device(2));
        let purpose = Purpose::hand_over(&b.public_key(), &a.public_key());
        let (one, two) = (sealed_to(&a, &purpose), sealed_to(&a, &purpose));
        let (x, y) = (Envelope::read(&one).unwrap(), Envelope::read(&two).unwrap());
        assert_ne!(x.ephemeral, y.ephemeral, "ephemeral X25519 key");
        assert_ne!(x.kem_ciphertext, y.kem_ciphertext, "ML-KEM ciphertext");
        assert_ne!(x.nonce, y.nonce, "nonce");
        assert_eq!(opened_by(&a, &purpose, &one).unwrap(), SECRET);
        assert_eq!(opened_by(&a, &purpose, &two).unwrap(), SECRET);
    }

    /// Rule 1: the seal opens with the device's two secrets, and stays shut
    /// to whoever holds only one of them and everything that is public. The
    /// other half's secret, as another device's key takes it out, opens
    /// nothing. An X25519 half that anyone can work out is no half: such a
    /// seal is neither made nor opened, as in `ecies.rs`.
    #[test]
    fn a_hybrid_seal_opens_only_with_both_halves() {
        let (a, b) = (device(1), device(2));
        let purpose = Purpose::hand_over(&b.public_key(), &a.public_key());
        let sealed = sealed_to(&a, &purpose);
        // Rule 15: a 32-byte secret sealed is 1,180 bytes, 1,088 more than
        // the 92 of the old layout.
        assert_eq!(sealed.len(), SEALED_SECRET_BYTES);
        assert_eq!(
            sealed.len(),
            cordelia_core::protocol::OLD_SEALED_SECRET_BYTES + ML_KEM_768_CIPHERTEXT_BYTES
        );
        assert_eq!(opened_by(&a, &purpose, &sealed).unwrap(), SECRET);

        // One half's secret held, with the transcript: the device's public
        // keys and the envelope. Each secret as a's keys and b's take it out.
        let envelope = Envelope::read(&sealed).unwrap();
        let (a_kem, b_kem) = (a.kem_secret_key().unwrap(), b.kem_secret_key().unwrap());
        let a_kem_public = a_kem.public_key().to_bytes();
        let transcript = Transcript {
            ephemeral: envelope.ephemeral,
            x25519: &a.x25519_public_key(),
            kem_ciphertext: envelope.kem_ciphertext,
            kem: &a_kem_public,
        };
        let x25519_of = |device: &NodeIdentity| {
            StaticSecret::from(device.x25519_private_key())
                .diffie_hellman(&PublicKey::from(*envelope.ephemeral))
                .to_bytes()
        };
        let opens = |kem: &[u8; 32], x25519: &[u8; 32]| {
            open_under(
                kem,
                x25519,
                &purpose,
                &transcript,
                envelope.nonce,
                envelope.sealed,
            )
            .is_ok()
        };
        let (kem_a, kem_b) = (
            decapsulate(&a_kem, envelope.kem_ciphertext),
            decapsulate(&b_kem, envelope.kem_ciphertext),
        );
        let (x25519_a, x25519_b) = (x25519_of(&a), x25519_of(&b));
        assert!(opens(&kem_a, &x25519_a));
        assert_ne!(*kem_a, *kem_b);
        assert!(!opens(&kem_b, &x25519_a), "the X25519 half alone opened it");
        assert!(!opens(&kem_a, &x25519_b), "the ML-KEM half alone opened it");
        assert!(!opens(&[0; 32], &x25519_a));
        assert!(!opens(&kem_a, &[0; 32]));

        // The same through `open`: each half of another device's keys.
        let crossed = |x25519: &NodeIdentity, kem: &KemSecretKey| {
            open(&x25519.x25519_private_key(), kem, &purpose, &sealed)
        };
        assert!(matches!(
            crossed(&a, &b_kem),
            Err(CryptoError::DecryptionFailed)
        ));
        assert!(matches!(
            crossed(&b, &a_kem),
            Err(CryptoError::DecryptionFailed)
        ));
        assert!(opened_by(&b, &purpose, &sealed).is_err());

        // Nothing is sealed to an X25519 key of small order, and a seal
        // whose ephemeral key is of small order is not opened.
        let kem = a.kem_public_key().unwrap();
        assert!(seal(&[0; 32], &kem, &purpose, &SECRET).is_err());
        let mut small = sealed.clone();
        small[..32].fill(0);
        assert!(matches!(
            opened_by(&a, &purpose, &small),
            Err(CryptoError::InvalidMessage(_))
        ));
        // A seal shorter than its overhead is no seal, and reads nothing.
        for length in [0, 32, HYBRID_SEAL_OVERHEAD_BYTES - 1] {
            assert!(matches!(
                opened_by(&a, &purpose, &sealed[..length]),
                Err(CryptoError::InvalidMessage(_))
            ));
        }
        assert!(matches!(
            opened_by(&a, &purpose, &sealed[..HYBRID_SEAL_OVERHEAD_BYTES]),
            Err(CryptoError::DecryptionFailed)
        ));
    }

    /// Rules 1 and 2: the seal's key changes with each field of the
    /// transcript and with the purpose, each alone, the two secrets the
    /// same. So a seal opens for its purpose, for the device it was made
    /// to, and for none other.
    #[test]
    fn a_hybrid_seal_is_bound_to_its_transcript_and_purpose() {
        let (kem_shared, x25519_shared) = ([1u8; 32], [2u8; 32]);
        let fields = (
            [3u8; 32],
            [4u8; 32],
            [5u8; ML_KEM_768_CIPHERTEXT_BYTES],
            [6u8; ML_KEM_768_KEY_BYTES],
        );
        let key = |purpose: &Purpose,
                   (ephemeral, x25519, kem_ciphertext, kem): &(
            [u8; 32],
            [u8; 32],
            [u8; ML_KEM_768_CIPHERTEXT_BYTES],
            [u8; ML_KEM_768_KEY_BYTES],
        )| {
            *seal_key(
                &kem_shared,
                &x25519_shared,
                purpose,
                &Transcript {
                    ephemeral,
                    x25519,
                    kem_ciphertext,
                    kem,
                },
            )
            .unwrap()
        };
        let purpose = Purpose::hand_over(&[7; 32], &[8; 32]);
        let first = key(&purpose, &fields);
        assert_eq!(key(&purpose, &fields), first);

        let mut changed = fields;
        changed.0[31] ^= 1;
        assert_ne!(key(&purpose, &changed), first, "the ephemeral key");
        let mut changed = fields;
        changed.1[31] ^= 1;
        assert_ne!(key(&purpose, &changed), first, "the device's X25519 key");
        let mut changed = fields;
        changed.2[ML_KEM_768_CIPHERTEXT_BYTES - 1] ^= 1;
        assert_ne!(key(&purpose, &changed), first, "the ML-KEM ciphertext");
        let mut changed = fields;
        changed.3[ML_KEM_768_KEY_BYTES - 1] ^= 1;
        assert_ne!(key(&purpose, &changed), first, "the device's ML-KEM key");

        // Every purpose, and each field of each, gives a key of its own.
        let (one, other, third) = ([7u8; 32], [8u8; 32], [9u8; 32]);
        let purposes = [
            purpose.clone(),
            Purpose::hand_over(&other, &one),
            Purpose::share(&one, &other, &third),
            Purpose::share(&other, &one, &third),
            Purpose::share(&one, &other, &one),
            Purpose::change_secret(1, &one),
            Purpose::change_secret(2, &one),
            Purpose::change_secret(1, &other),
            Purpose::anew(&one, &other),
            Purpose::anew(&other, &one),
            Purpose::secret_key(&one, &other),
            Purpose::secret_key(&other, &one),
        ];
        let keys: std::collections::HashSet<[u8; 32]> = purposes
            .iter()
            .map(|purpose| key(purpose, &fields))
            .collect();
        assert_eq!(keys.len(), purposes.len());
        // The two purposes of today are the bytes the X25519 seals use.
        assert_eq!(
            Purpose::anew(&one, &other).as_bytes(),
            crate::shared::seal_info(&one, &other)
        );
        assert_eq!(
            Purpose::change_secret(3, &one).as_bytes(),
            [LABEL_CHANGE_SECRET, &3u64.to_be_bytes(), &one].concat()
        );

        // Whole: a seal opens for its purpose and its device alone.
        let (a, b) = (device(1), device(2));
        let sealed = sealed_to(&a, &purposes[0]);
        assert_eq!(opened_by(&a, &purposes[0], &sealed).unwrap(), SECRET);
        for other in &purposes[1..] {
            assert!(matches!(
                opened_by(&a, other, &sealed),
                Err(CryptoError::DecryptionFailed)
            ));
        }
        assert!(opened_by(&b, &purposes[0], &sealed).is_err());
    }

    /// Rule 3: the crate gives FIPS 203's vectors, from NIST's ACVP server
    /// (`ML-KEM-keyGen-FIPS203` and `ML-KEM-encapDecap-FIPS203`, the
    /// internal projections, test 26 of ML-KEM-768 in each). The long
    /// values are held by their SHA-256.
    #[test]
    fn ml_kem_768_gives_the_fips_203_vectors() {
        let unhex = |text: &str| hex::decode(text).unwrap();
        let seed: [u8; 64] = [
            unhex("662f991d44c84d2580dd89393968ec2ddd33b905195c3596ec5293cd714f78cb"),
            unhex("c843f5583d31b7593c28859da3a127764d124352b6a7cc5b87d74ffc22894e05"),
        ]
        .concat()
        .try_into()
        .unwrap();
        let key = KemSecretKey::from_seed(&Zeroizing::new(seed));
        assert_eq!(
            crate::sha256_hex(&key.public_key().to_bytes()),
            "1d36fae0368a910719b0a7f18524d0c4d4bad9f531a6b83d1b61ad2c37e1b165"
        );

        let key = KemPublicKey::from_bytes(&unhex(ACVP_ENCAPSULATION_KEY)).unwrap();
        assert_eq!(
            crate::sha256_hex(&key.to_bytes()),
            "98a21643a600d345ea374f2d9f4f8cdfad2568410f0257985c33c741b7f4893d"
        );
        let randomness: [u8; 32] =
            unhex("e6fdbf2bfa64beeac0fc8b546bdf79004a222e0aa372258f1f403246603258de")
                .try_into()
                .unwrap();
        let (ciphertext, shared) = key.0.encapsulate_deterministic(&randomness.into());
        assert_eq!(
            crate::sha256_hex(&ciphertext),
            "bae62bf4f1e6fbdab0942c3fba15d785e21b7eec37d82ed4bfce24baddc91a70"
        );
        assert_eq!(
            hex::encode(shared),
            "35ef26ba6059871449db4367b76aac203869e75362f6e6af7864af6e0de22c88"
        );
    }

    /// Rule 3: aws-lc-rs, here only for this test, and the crate agree. A
    /// key aws-lc-rs makes passes the crate's check, and what the crate
    /// encapsulates to it aws-lc-rs takes out. A device's key, from its
    /// seed, aws-lc-rs reads, and what it encapsulates the device takes
    /// out. A ciphertext changed in one bit gives both the same secret of
    /// no use (FIPS 203's implicit rejection).
    #[test]
    fn aws_lc_rs_and_ml_kem_agree() {
        use aws_lc_rs::kem::{
            Ciphertext as TheirCiphertext, DecapsulationKey as TheirKey,
            EncapsulationKey as TheirPublicKey, ML_KEM_768,
        };
        let rng = SystemRandom::new();
        for round in 0u8..4 {
            let theirs = TheirKey::generate(&ML_KEM_768).unwrap();
            let their_public = theirs.encapsulation_key().unwrap().key_bytes().unwrap();
            let key = KemPublicKey::from_bytes(their_public.as_ref()).unwrap();
            assert_eq!(key.to_bytes()[..], *their_public.as_ref());
            let mut randomness = [0u8; 32];
            rng.fill(&mut randomness).unwrap();
            let (ciphertext, shared) = key.0.encapsulate_deterministic(&randomness.into());
            let taken = theirs
                .decapsulate(TheirCiphertext::from(&ciphertext[..]))
                .unwrap();
            assert_eq!(*taken.as_ref(), shared[..]);

            let ours = device(round).kem_secret_key().unwrap();
            let their_view =
                TheirPublicKey::new(&ML_KEM_768, &ours.public_key().to_bytes()).unwrap();
            let (ciphertext, shared) = their_view.encapsulate().unwrap();
            let ciphertext: [u8; ML_KEM_768_CIPHERTEXT_BYTES] =
                ciphertext.as_ref().try_into().unwrap();
            assert_eq!(*decapsulate(&ours, &ciphertext), *shared.as_ref());

            #[allow(deprecated)]
            let expanded = ml_kem::ExpandedKeyEncoding::to_expanded_bytes(&ours.0);
            let their_copy = TheirKey::new(&ML_KEM_768, &expanded).unwrap();
            let mut changed = ciphertext;
            changed[usize::from(round)] ^= 1;
            let rejected = decapsulate(&ours, &changed);
            assert_ne!(*rejected, *shared.as_ref());
            assert_eq!(
                *their_copy
                    .decapsulate(TheirCiphertext::from(&changed[..]))
                    .unwrap()
                    .as_ref(),
                *rejected
            );
        }
    }

    /// The document of the vectors, which their tests read.
    pub(crate) const VECTORS: &str =
        include_str!("../../../docs/reference/encryption-test-vectors.md");

    /// Whether the document gives `value`, in hex: each line of 64
    /// characters of it, as the document sets a long value out.
    pub(crate) fn published(value: &str) -> bool {
        value
            .as_bytes()
            .chunks(64)
            .all(|line| VECTORS.contains(std::str::from_utf8(line).unwrap()))
    }

    /// The vectors of `docs/reference/encryption-test-vectors.md` §5.3: a
    /// hybrid seal made with given randomness. Each value the code gives is
    /// the document's, which OpenSSL and Python's `hmac` gave too.
    #[test]
    fn the_hybrid_seal_gives_the_published_vectors() {
        let unhex = |text: &str| -> [u8; 32] { hex::decode(text).unwrap().try_into().unwrap() };
        let recipient = NodeIdentity::from_seed(unhex(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        ))
        .unwrap();
        let ephemeral = unhex("8052030376d47112be7f73ed7a019293dd12ad910b654455798b4667d73de166");
        let encapsulated =
            unhex("101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f");
        let nonce: [u8; NONCE_BYTES] = *b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b";
        let phrase_key = unhex("3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29");
        let plaintext = unhex("aabbccdd11223344556677889900aabbccdd11223344556677889900aabbccdd");
        let purpose = Purpose::change_secret(1, &phrase_key);
        let kem = recipient.kem_public_key().unwrap();
        let x25519 = recipient.x25519_public_key();

        let sealed = seal_with(
            &ephemeral,
            &encapsulated,
            &nonce,
            &x25519,
            &kem,
            &purpose,
            &plaintext,
        )
        .unwrap();
        let envelope = Envelope::read(&sealed).unwrap();
        let x25519_shared = StaticSecret::from(recipient.x25519_private_key())
            .diffie_hellman(&PublicKey::from(*envelope.ephemeral));
        let kem_secret = recipient.kem_secret_key().unwrap();
        let kem_shared = decapsulate(&kem_secret, envelope.kem_ciphertext);
        // The info as rule 1 sets it out, in its order.
        let info = [
            LABEL_HYBRID_SEAL,
            &[0x00, 0x41],
            purpose.as_bytes(),
            envelope.ephemeral,
            &x25519,
            envelope.kem_ciphertext,
            &kem.to_bytes(),
        ]
        .concat();
        let key = seal_key(
            &kem_shared,
            x25519_shared.as_bytes(),
            &purpose,
            &Transcript {
                ephemeral: envelope.ephemeral,
                x25519: &x25519,
                kem_ciphertext: envelope.kem_ciphertext,
                kem: &kem.to_bytes(),
            },
        )
        .unwrap();
        let (ciphertext, tag) = envelope.sealed.split_at(32);

        assert_eq!(purpose.as_bytes().len(), 65);
        assert_eq!(info.len(), 2426);
        assert_eq!(sealed.len(), 1180);
        for (what, value) in [
            ("the ephemeral key", hex::encode(envelope.ephemeral)),
            ("the X25519 secret", hex::encode(x25519_shared.as_bytes())),
            (
                "the ML-KEM ciphertext's start",
                hex::encode(&envelope.kem_ciphertext[..32]),
            ),
            (
                "the ML-KEM ciphertext",
                crate::sha256_hex(envelope.kem_ciphertext),
            ),
            ("the ML-KEM secret", hex::encode(*kem_shared)),
            ("the purpose", hex::encode(purpose.as_bytes())),
            ("the info", crate::sha256_hex(&info)),
            ("the sealing key", hex::encode(*key)),
            ("the ciphertext", hex::encode(ciphertext)),
            ("the tag", hex::encode(tag)),
            ("the envelope", crate::sha256_hex(&sealed)),
        ] {
            assert!(published(&value), "{what}: {value} is not the document's");
        }
        assert_eq!(
            *open(
                &recipient.x25519_private_key(),
                &kem_secret,
                &purpose,
                &sealed
            )
            .unwrap(),
            plaintext
        );
    }

    /// The encapsulation key of ACVP's test 26 of ML-KEM-768 encapsulation.
    const ACVP_ENCAPSULATION_KEY: &str = concat!(
        "018a1fc1e2bd2c86099ca1558111661dfc88832419cbeb09e5353c0d210fe7b8",
        "460807938f694247b9ab59f3024108848586ad27e376fc4abca36a300463015b",
        "470e819abd6da451a00ca1a4ca85fdab1c348b0640c03f64225e475957e515c2",
        "091c4c7b7c0307662a734cc9c39a6dbf3085a7a671cbc45e4124560d4b9acef9",
        "9bcbf4364fb59ef725bf7e68c41cc52ddf788ab70c08bcb8723442484bdb4ead",
        "3863a3ccc385c83d466aac1920a825c1208384059fac353516cd259cba5bb13f",
        "8052ca89c4c8cf032906442d623c3fad02112a176576dc0af3c2b0f52cb33d69",
        "178d09ceba52a641c87b21338c66f1b0f8c7a39ce46a4c33047f0a5d0f34b385",
        "7461dc073e3b4c8e73e453c8e09f9c2b283d349e304c8d1f4a73b45026b8477e",
        "217a0ba28669410b913928ccdb03aefd0c8b4ae5c8c4165e1802c334d68f53f5",
        "bfd86aa1ef432e83b8ab34157a27e78237c81ba70c8ed21827fe2849c5271f44",
        "3218b112b4fec66095b74a64cba9a9c07713fcc646025787182d03589e209a5e",
        "b671833bea59f6493fa4643393e34579e88aed44c5bb77c9fd6b8f4e214227f8",
        "25f8e22135530d94c19ec309509da094f9b3a9272117617132d0f16c7d78bb56",
        "145b3bd26be33ac68379a4ef81bf348bc6f4f9178c4a85411b5cebcc02de10c0",
        "db133b2b64c96154b4ce48bb77acb130f3005f90810e4a8c02ca81a9178a19d8",
        "1cd3a120920088b18322962980a0c3767d49a5b29313e8c65875675774f5b34c",
        "2a2a03ac2ab11595eae43e1d2c3d5fc753da454cfbca3601aba7a130cff84a6e",
        "a82526fda8c2e267a39e054ce43167e3b7a90b6088646c786e0a3c0d4a4e0d24",
        "279ca857f0539ede0a2536acbd1fe25db105a174babb2f5b462ef05b4b61818d",
        "b60d261a95737b0659c376d2589f787a1f5187cea0d44578192829ac8cb9089d",
        "d5d95e03388e86600294869a88b8583c49c3013a7a9012997aa31441409a64c6",
        "11541c3e70b55d28fa83dd4b6d02ab3314724fb2b60b38f5cdb6f647ec067c80",
        "697b8bf1b7f0ab8753919d90b24966497d2e46b6952966cfbca43296ba4ed215",
        "14f991aef705a39a02efe86d1dc547622c48176716565036ff54923758218ec0",
        "872fa0643382a3fe5392cb326b47bcc13d5a16956c93330b44f4345314b5c80a",
        "dc00e3427ba3a62b39e5579781591f71925c7bbe246a0aae119b1865751feb27",
        "d280bd316013002496b9f7929869b308f76cc5590a96f54bb0dac28a323831a2",
        "51b2e65da3415272e91bb03453b71275beec997318b08c327248208a9d7ba3d8",
        "e94d5f31c1f4f0476dc48ad5473fb6662243d71c9939926d6783f774bd723718",
        "8b0b585b4315fa209b2e78980ff8586372cb926a0ed97a018ad1c3e0820abbb0",
        "5d97e6cf7f42b160d874e27037163a629d2b1e84851cee2793720113faf8b79f",
        "a3abf232448b71cba6e931120bceaa1363fb678985a20802bc6fb5a2c846ba1c",
        "404cbe0a1b9da6c482b00a288df11d47c906aec63281b170e775bc7555a50f49",
        "c8cae3698bb372a447242ac22a836cc4519b7b53ba1ec02b583a4320f39a4ee2",
        "ac80da994e989c8c88891c22c720c2e700d8a43d859a1c302b58ba31a8c0e0ab",
        "cbbbb57626cb6aea0f9898c3d99d7754bdaea7c07b21f23b899db09539e4a021",
    );

    /// Decision 2026-12-16 (post-quantum seals), rules 1, 2 and 4: every
    /// seal to a device is hybrid, at each of the four places a secret goes
    /// to a device's key: a change entry's secret for each device it lists,
    /// a hand-over's secret and statement key, a share's card, and an
    /// offer's seed for each key that stays. Each seal is of a hybrid seal's
    /// size, opens with the device's two secrets for its own purpose to
    /// what was sealed, opens for no other purpose, and holds no seal of
    /// X25519 alone at its start, under that purpose or the old seal's own
    /// words: what the opener of the old layout opens, made to the hybrid
    /// length.
    #[test]
    fn every_seal_to_a_device_is_hybrid() {
        use crate::addition::testing::added;
        use crate::change_entry::{self, ForPhrase};
        use crate::ecies::{
            EciesEnvelope, HKDF_INFO_FOR_TESTS, ecies_decrypt_for, ecies_encrypt_for,
        };
        use crate::hand_over::HandOver;
        use crate::share::{Card, Relays, Share};
        use crate::shared::Offer;
        use crate::statement::testing::*;
        use crate::statement::{Reader, SignedStatement};
        use cordelia_core::protocol::{
            CHANGE_ENTRY_DEVICES_PART_BYTES, LABEL_CHANGE_DEVICES, SHARE_SEALED_CARD_BYTES,
        };

        // Whether the start of `sealed` is a seal of X25519 alone of a
        // secret of `length` bytes, for the device `to`, under `purpose` or
        // the old seal's own words.
        let x25519_at_its_start = |sealed: &[u8], to: u16, purpose: &Purpose, length: usize| {
            let x25519 = identity(to).x25519_private_key();
            let old_length = 32 + 12 + length + 16;
            [purpose.as_bytes(), HKDF_INFO_FOR_TESTS]
                .iter()
                .any(|info| {
                    sealed.get(..old_length).is_some_and(|start| {
                        EciesEnvelope::from_bytes(start, length).is_ok_and(|envelope| {
                            ecies_decrypt_for(&x25519, &envelope, info).is_ok()
                        })
                    })
                })
        };
        // The check finds one: a seal of X25519 alone, made to the hybrid
        // length, as a fallback would make it.
        let purpose = Purpose::of_bytes(b"cordelia v2 a seal for the check");
        let to = identity(1).x25519_public_key();
        for info in [purpose.as_bytes(), HKDF_INFO_FOR_TESTS] {
            let mut old = ecies_encrypt_for(&to, &[7; 32], info).unwrap().to_bytes();
            old.resize(HYBRID_SEAL_OVERHEAD_BYTES + 32, 0);
            assert!(x25519_at_its_start(&old, 1, &purpose, 32));
        }

        // Each seal, for the device `to`, of `secret`, for `purpose`.
        let holds = |sealed: &[u8], to: u16, purpose: &Purpose, secret: &[u8], site: &str| {
            assert_eq!(
                sealed.len(),
                HYBRID_SEAL_OVERHEAD_BYTES + secret.len(),
                "{site}"
            );
            let device = identity(to);
            let (x25519, kem) = (
                device.x25519_private_key(),
                device.kem_secret_key().unwrap(),
            );
            assert_eq!(
                open(&x25519, &kem, purpose, sealed).unwrap()[..],
                secret[..],
                "{site}"
            );
            let other = Purpose::of_bytes(b"cordelia v2 no such seal");
            assert!(open(&x25519, &kem, &other, sealed).is_err(), "{site}");
            assert!(
                !x25519_at_its_start(sealed, to, purpose, secret.len()),
                "{site}: an X25519 seal"
            );
        };

        // A change entry: the secret, to each device the statement lists.
        let phrase = phrase();
        let statement = first(&phrase)
            .next(key(0), &secret(2), devices(&[0, 1, 2]), &[])
            .unwrap();
        let signed_statement = signed(&statement, &phrase);
        let statement_key = *phrase.statement_key().unwrap();
        let content = change_entry::build(
            &signed_statement,
            &ForPhrase::first(secret(2)),
            &statement_key,
            &phrase.seal_key().unwrap(),
            kem_keys(),
            1_790_000_000,
        )
        .unwrap();
        let phrase_key = phrase.public_key().unwrap();
        let said = crate::aes_gcm::item_decrypt(
            &statement_key,
            &content[..CHANGE_ENTRY_DEVICES_PART_BYTES],
            &change_entry::bound_to(LABEL_CHANGE_DEVICES, 2, &phrase_key),
        )
        .unwrap();
        let mut reader = Reader::new(&said);
        let length = reader.count().unwrap();
        assert_eq!(
            SignedStatement::from_bytes(reader.take(length).unwrap()).unwrap(),
            signed_statement
        );
        assert_eq!(reader.count(), Some(3));
        for n in 0..3u16 {
            let sealed = reader.take(SEALED_SECRET_BYTES).unwrap();
            holds(
                sealed,
                n,
                &Purpose::change_secret(2, &phrase_key),
                &secret(2),
                "a change entry",
            );
        }

        // A hand-over: the secret and the statement key, to the device it
        // adds.
        let hand_over = HandOver {
            made_at: 1_800_000_000,
            statement: signed_statement.clone(),
            secret: secret(2),
            statement_key,
            change_entry: change_entry::entry_of(
                &phrase,
                &signed_statement,
                &ForPhrase::first(secret(2)),
                kem_keys(),
                1_790_000_000,
            )
            .unwrap(),
            addition: Some(added(&statement, 0, 7)),
            adders_own: None,
        };
        let written = hand_over
            .to_written(&key(0), &key(7), &kem_keys()[&key(7)])
            .unwrap();
        let at = 8 + 2 + signed_statement.to_bytes().unwrap().len();
        holds(
            &written.value[at..at + 1212],
            7,
            &Purpose::hand_over(&key(0), &key(7)),
            &[secret(2), statement_key].concat(),
            "a hand-over",
        );

        // A share: the card, to the taker.
        let card = Card::make(Relays::new(&[[3; 32], [4; 32]]).unwrap()).unwrap();
        let channel = card.channel_id().unwrap();
        let value = Share {
            made: 1_800_000_000,
            for_key: key(8),
            card: card.clone(),
        }
        .to_value(&key(0), &kem_keys()[&key(8)])
        .unwrap();
        holds(
            &value[41..41 + SHARE_SEALED_CARD_BYTES],
            8,
            &Purpose::share(&key(0), &key(8), &channel),
            &card.to_bytes(),
            "a share",
        );

        // An offer: the new seed, to each key that stays.
        let offer = Offer::make(9, &[1; 32], &card, &[key(8), key(9)], kem_keys()).unwrap();
        for n in [8u16, 9] {
            let seal = offer.seals.iter().find(|seal| seal.key == key(n));
            holds(
                &seal.unwrap().sealed,
                n,
                &Purpose::anew(&[1; 32], &channel),
                &card.to_bytes()[..32],
                "an offer",
            );
        }
    }
}
