//! Ed25519 node identity -- keypair generation, storage, X25519 derivation.
//!
//! Key format: raw 32-byte Ed25519 seed (not PKCS#8 DER).
//! Storage: ~/.cordelia/identity.key (mode 0600)
//!
//! Spec: seed-drill/specs/identity.md

use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{Ed25519KeyPair, KeyPair};
use sha2::{Digest, Sha256, Sha512};
use std::path::Path;
use zeroize::{Zeroize, Zeroizing};

use cordelia_core::flush;
use cordelia_core::protocol::{
    KEM_FORM_ML_KEM_768, KEM_KEY_VALUE_BYTES, LABEL_KEM_KEY, LABEL_KEM_SEED, ML_KEM_SEED_BYTES,
    SIGNED_KEM_KEY_BYTES,
};

use crate::CryptoError;
use crate::ecies::hkdf_sha256_parts_wiped;
use crate::hybrid::{KemPublicKey, KemSecretKey};
use crate::remembered;

/// Node identity wrapping an Ed25519 keypair.
///
/// The canonical identifier is the Ed25519 public key (32 bytes),
/// encoded as Bech32 `cordelia_pk1...` for human-readable contexts.
///
/// **It is overwritten when it is dropped:** the seed, and the key pair
/// that the signing code made of it (decision 2026-10-04 §16). The key
/// that a recovery phrase signs with is one of these, and nothing of it
/// is left where it was.
pub struct NodeIdentity {
    keypair: Ed25519KeyPair,
    seed: [u8; 32],
}

// The key pair is overwritten where it lies when an identity is dropped.
// That is sound only while nothing is run for the key pair itself when
// it is dropped, which would read what was overwritten.
const _: () = assert!(!std::mem::needs_drop::<Ed25519KeyPair>());

impl Drop for NodeIdentity {
    fn drop(&mut self) {
        self.seed.zeroize();
        // SAFETY: the key pair is a value of this struct, which is being
        // dropped and is never read again; it is as large as its type, and
        // nothing is run for it when it is dropped (checked above), so the
        // zeros that are written over it are read by nobody.
        unsafe { zeroize::zeroize_flat_type(&mut self.keypair as *mut Ed25519KeyPair) };
    }
}

impl NodeIdentity {
    /// Generate a new random identity from CSPRNG.
    pub fn generate() -> Result<Self, CryptoError> {
        let rng = SystemRandom::new();
        // The seed is made in memory that is overwritten when it is
        // dropped: no copy of it is left here.
        let mut seed = Zeroizing::new([0u8; 32]);
        rng.fill(&mut seed[..])
            .map_err(|_| CryptoError::IdentityError("RNG failure".into()))?;
        Self::from_wiped_seed(&seed)
    }

    /// Create identity from a raw 32-byte Ed25519 seed.
    pub fn from_seed(seed: [u8; 32]) -> Result<Self, CryptoError> {
        Self::from_wiped_seed(&Zeroizing::new(seed))
    }

    /// [`NodeIdentity::from_seed`], from a seed that is in memory which is
    /// overwritten when it is dropped: the seed is copied into the
    /// identity, which is overwritten likewise, and its encoded form, which
    /// the signing code is given, is overwritten here.
    ///
    /// The pair is built from the encoded form once. That is the check of
    /// the form too: one that the signing code refuses is an error here.
    pub fn from_wiped_seed(seed: &Zeroizing<[u8; 32]>) -> Result<Self, CryptoError> {
        KEY_PAIRS.with(|n| n.set(n.get() + 1));
        // ring requires PKCS#8 DER, so we wrap the seed
        let pkcs8 = seed_to_pkcs8(seed);
        let keypair = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&pkcs8)
            .map_err(|e| CryptoError::IdentityError(format!("PKCS#8 construction failed: {e}")))?;
        let mut identity = Self {
            keypair,
            seed: [0u8; 32],
        };
        identity.seed.copy_from_slice(&seed[..]);
        Ok(identity)
    }

    /// Load identity from file (raw 32-byte seed). A file of another size
    /// is no key, and the error says what a person can do.
    pub fn from_file(path: &Path) -> Result<Self, CryptoError> {
        let bytes = Zeroizing::new(std::fs::read(path)?);
        if bytes.len() != KEY_FILE_BYTES {
            return Err(CryptoError::KeyFile(not_whole_says(path, bytes.len())));
        }
        let mut seed = Zeroizing::new([0u8; KEY_FILE_BYTES]);
        seed.copy_from_slice(&bytes);
        Self::from_wiped_seed(&seed)
    }

    /// Load identity from file, or generate and save if file doesn't exist
    /// ([`make_key_file`]). What is returned is what the file holds.
    pub fn load_or_create(path: &Path) -> Result<Self, CryptoError> {
        if !path.exists() {
            let identity = Self::generate()?;
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            make_key_file(path, &identity.seed, &|from, to| {
                std::fs::hard_link(from, to)
            })
            .map_err(|e| CryptoError::KeyFile(not_made_says(path, &e)))?;
        }
        Self::from_file(path)
    }

    /// Raw 32-byte Ed25519 seed.
    pub fn seed(&self) -> &[u8; 32] {
        &self.seed
    }

    /// Ed25519 public key (32 bytes). This is the canonical node identifier.
    pub fn public_key(&self) -> [u8; 32] {
        let mut pk = [0u8; 32];
        pk.copy_from_slice(self.keypair.public_key().as_ref());
        pk
    }

    /// Entity ID: `<name>_<4 hex chars>` derived from SHA-256 of public key.
    /// The name is provided externally; this returns only the 4-char suffix.
    pub fn entity_id_suffix(&self) -> String {
        let hash = Sha256::digest(self.keypair.public_key().as_ref());
        hex::encode(&hash[..2]) // First 2 bytes = 4 hex chars
    }

    /// Sign data with Ed25519.
    pub fn sign(&self, data: &[u8]) -> [u8; 64] {
        let sig = self.keypair.sign(data);
        let mut out = [0u8; 64];
        out.copy_from_slice(sig.as_ref());
        out
    }

    /// X25519 private key (derived from Ed25519 seed).
    pub fn x25519_private_key(&self) -> [u8; 32] {
        x25519_from_ed25519_seed(&self.seed).0
    }

    /// X25519 public key (derived from Ed25519 seed).
    pub fn x25519_public_key(&self) -> [u8; 32] {
        x25519_from_ed25519_seed(&self.seed).1
    }

    /// The device's ML-KEM-768 key pair (decision 2026-12-16 (post-quantum
    /// seals), rule 5): derived from the seed in `identity.key` each time,
    /// never stored. From the seed, never from the Ed25519 scalar, which a
    /// quantum computer works out from the public key.
    pub fn kem_secret_key(&self) -> Result<KemSecretKey, CryptoError> {
        Ok(KemSecretKey::from_seed(&kem_seed(&self.seed)?))
    }

    /// The public half of [`NodeIdentity::kem_secret_key`].
    pub fn kem_public_key(&self) -> Result<KemPublicKey, CryptoError> {
        Ok(self.kem_secret_key()?.public_key())
    }

    /// The device's ML-KEM key as it travels, signed (decision 2026-12-16
    /// (post-quantum seals), rule 6): the form byte, 1, then the key,
    /// signed under `cordelia v2 kem key` with the device's Ed25519 key.
    pub fn signed_kem_key(&self) -> Result<SignedKemKey, CryptoError> {
        let mut value = Vec::with_capacity(KEM_KEY_VALUE_BYTES);
        value.push(KEM_FORM_ML_KEM_768);
        value.extend_from_slice(&self.kem_public_key()?.to_bytes());
        let signature = self.sign(&kem_key_signed(&self.public_key(), &value));
        Ok(SignedKemKey { value, signature })
    }
}

/// What the key file holds: the device's seed, and nothing else.
const KEY_FILE_BYTES: usize = 32;

/// What gives a file its second name: [`std::fs::hard_link`], but in a
/// test.
type HardLink<'a> = dyn Fn(&Path, &Path) -> std::io::Result<()> + 'a;

/// Make the key file at `path`, which holds `seed` (decision 2026-10-04
/// §16): written whole and flushed under another name beside it
/// ([`write_key_beside`]), and then given its own name by a hard link. So
/// a power cut leaves the whole key there or nothing. And a link refuses
/// what is at `path` already, as a rename would not: a file or a link that
/// is there is left as it is.
///
/// **Where the volume has no hard links,** or the link fails for any other
/// reason but that something is there, the file is written in its place
/// ([`write_key_file`]), which refuses the same. There a power cut can
/// leave a file that is not whole, and [`not_whole_says`] is what a person
/// is then told.
fn make_key_file(
    path: &Path,
    seed: &[u8; KEY_FILE_BYTES],
    link: &HardLink<'_>,
) -> std::io::Result<()> {
    let beside = write_key_beside(path, seed)?;
    let linked = link(&beside, path);
    let _ = std::fs::remove_file(&beside);
    match linked {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => write_key_file(path, seed)?,
        done => done?,
    }
    // The name too, as far as the volume can.
    if let Some(folder) = path.parent() {
        let _ = flush::flush_names(folder);
    }
    Ok(())
}

/// Write `seed` to a file beside the key file at `path`, named as it is
/// with `.new` after, and return where (decision 2026-10-04 §16). It is
/// made new each time: never written through whatever was left under that
/// name.
pub fn write_key_beside(
    path: &Path,
    seed: &[u8; KEY_FILE_BYTES],
) -> std::io::Result<std::path::PathBuf> {
    let mut beside = path.as_os_str().to_owned();
    beside.push(".new");
    let beside = std::path::PathBuf::from(beside);
    let _ = std::fs::remove_file(&beside);
    write_key_file(&beside, seed)?;
    Ok(beside)
}

/// Write `seed` to a new file at `path`, and flush it. **The file is its
/// owner's alone from the moment it is made** (mode 0600), before the key
/// is in it, and what is at `path` already is refused and left as it is.
/// Where the write or the flush fails, the file is removed.
fn write_key_file(path: &Path, seed: &[u8; KEY_FILE_BYTES]) -> std::io::Result<()> {
    use std::io::Write;
    let mut file = new_file_of_its_owner(path)?;
    let written = file.write_all(seed).and_then(|()| flush::flush(&file));
    if written.is_err() {
        let _ = std::fs::remove_file(path);
    }
    written
}

/// A new, empty file at `path` that its owner alone may read or write.
fn new_file_of_its_owner(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path)?;
    #[cfg(all(test, unix))]
    tests::FILES_MADE.with(|made| {
        let empty = file.metadata().unwrap();
        made.borrow_mut().push((path.to_path_buf(), empty));
    });
    Ok(file)
}

/// What a person is told of a key file that is not whole. A version before
/// wrote the file under its own name, and a power cut then left it empty
/// or short; so can one on a volume with no hard links ([`make_key_file`]).
/// Where the device stood under a recovery phrase, its database still says
/// so of the ID that is gone, and another device's `add-device` brings it
/// nothing new: `cordelia init --new-key` has it forget that first.
fn not_whole_says(path: &Path, bytes: usize) -> String {
    format!(
        "this device's ID is not whole in the file {}. The file has {bytes} bytes, and a whole \
         one has {KEY_FILE_BYTES}. The power possibly went while the file was written. If you \
         have a copy of the file, put it back. If you have none, remove the file, and run \
         `cordelia init`. That makes a new device ID. If this was one of your devices, start \
         the node, run `cordelia init --new-key`, and then add it again.",
        path.display()
    )
}

/// What a person is told where the key file could not be made.
fn not_made_says(path: &Path, why: &std::io::Error) -> String {
    let path = path.display();
    match why.kind() {
        std::io::ErrorKind::AlreadyExists => format!(
            "could not make this device's ID, because a file or a link is already at {path}. It \
             was left as it is. If it is a link, the file that it leads to is not there."
        ),
        _ => format!("could not write this device's ID to {path}: {why}"),
    }
}

/// A device's ML-KEM seed (decision 2026-12-16 (post-quantum seals), rule
/// 5): 64 bytes of HKDF-SHA256 of its Ed25519 seed, salt empty, under
/// `cordelia v2 kem seed`; FIPS 203's d, then z.
pub(crate) fn kem_seed(seed: &[u8; 32]) -> Result<Zeroizing<[u8; ML_KEM_SEED_BYTES]>, CryptoError> {
    hkdf_sha256_parts_wiped(seed, &[], &[LABEL_KEM_SEED])
}

/// What a device signs for its ML-KEM key (rule 6): the label, its Ed25519
/// key and the key's value.
fn kem_key_signed(signer: &[u8; 32], value: &[u8]) -> Vec<u8> {
    [LABEL_KEM_KEY, signer, value].concat()
}

/// A device's ML-KEM key with its signature (decision 2026-12-16
/// (post-quantum seals), rule 6): the value, a form byte and the key, and
/// the device's Ed25519 signature over `cordelia v2 kem key`, its key and
/// the value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedKemKey {
    pub value: Vec<u8>,
    pub signature: [u8; 64],
}

impl SignedKemKey {
    /// The signed key as an entry carries it (decision 2026-12-16
    /// (post-quantum seals), rule 7): its value, then the signature.
    pub fn to_bytes(&self) -> Vec<u8> {
        [&self.value[..], &self.signature[..]].concat()
    }

    /// Read a signed key from the bytes an entry carries: exactly
    /// `SIGNED_KEM_KEY_BYTES`, or none. What it says is not yet checked:
    /// [`SignedKemKey::key_of`] checks it.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != SIGNED_KEM_KEY_BYTES {
            return None;
        }
        let (value, signature) = bytes.split_at(KEM_KEY_VALUE_BYTES);
        Some(Self {
            value: value.to_vec(),
            signature: signature.try_into().ok()?,
        })
    }

    /// The ML-KEM key, if `signer` signed it: `None` where the signer is no
    /// key that only its holder can sign for, the signature is not
    /// `signer`'s over this value, the form is not ML-KEM-768's, the key
    /// is not 1,184 bytes, or it fails FIPS 203's check. Any of these is no
    /// key, and nothing is sealed to it.
    pub fn key_of(&self, signer: &[u8; 32]) -> Option<KemPublicKey> {
        if !is_usable_public_key(signer)
            || !verify_signature(
                signer,
                &kem_key_signed(signer, &self.value),
                &self.signature,
            )
        {
            return None;
        }
        match self.value.split_first() {
            Some((&KEM_FORM_ML_KEM_768, key)) => KemPublicKey::from_bytes(key),
            _ => None,
        }
    }
}

/// Derive X25519 keypair from a raw Ed25519 seed.
///
/// Algorithm: SHA-512(seed) -> first 32 bytes -> RFC 7748 clamping -> scalarMultBase.
/// Returns (x25519_private_key, x25519_public_key).
pub fn x25519_from_ed25519_seed(seed: &[u8]) -> ([u8; 32], [u8; 32]) {
    let hash = Sha512::digest(seed);
    let mut scalar = [0u8; 32];
    scalar.copy_from_slice(&hash[..32]);
    // RFC 7748 clamping
    scalar[0] &= 0xF8;
    scalar[31] &= 0x7F;
    scalar[31] |= 0x40;

    let secret = x25519_dalek::StaticSecret::from(scalar);
    let public = x25519_dalek::PublicKey::from(&secret);
    let pub_key = *public.as_bytes();

    (scalar, pub_key)
}

/// Derive X25519 public key from an Ed25519 public key using the birational map.
///
/// This is the Edwards-to-Montgomery conversion: u = (1 + y) / (1 - y) mod p.
/// Used when we have only the peer's Ed25519 public key (no seed access).
///
/// `None` when there is no key to derive: the bytes are not a point on the
/// curve, or the point is not of the order every real key has. Every real
/// key is of one prime order. The identity, the other seven points of
/// small order, and a real key with one of those seven added, are not.
///
/// - **Not a point.** There is nothing to convert, and no signature under
///   such bytes is accepted either.
/// - **A point of small order** (there are eight). The secret agreed with
///   one is the same for everyone (all zero), so whatever was sealed to it
///   could be opened by anyone; and anyone can make a signature that is
///   accepted under one.
/// - **A point of mixed order** (a real key plus a point of small order
///   other than the identity).
///   It seals to the real key's holder alone, so nothing sealed to it
///   leaks. It is refused all the same: no device makes such a key,
///   libraries do not agree on which signatures under one are good, and
///   libsodium refuses it too. The test vectors in
///   `docs/reference/encryption-test-vectors.md` have one of each kind.
///
/// The check costs a multiplication on the curve. What a stranger sends
/// must not be put through it key by key (see [`key_checks`]). A key that
/// passed is remembered with its X25519 form, and is not worked out again
/// while it is ([`crate::remembered`]).
pub fn x25519_pub_from_ed25519_pub(ed_pk: &[u8; 32]) -> Option<[u8; 32]> {
    remembered::x25519_form(ed_pk, || x25519_form_worked_out(ed_pk))
}

/// [`x25519_pub_from_ed25519_pub`], worked out from the key's bytes alone.
fn x25519_form_worked_out(ed_pk: &[u8; 32]) -> Option<[u8; 32]> {
    use curve25519_dalek::edwards::CompressedEdwardsY;
    use curve25519_dalek::traits::IsIdentity;
    KEY_CHECKS.with(|n| n.set(n.get() + 1));
    let point = CompressedEdwardsY(*ed_pk).decompress()?;
    (point.is_torsion_free() && !point.is_identity()).then(|| point.to_montgomery().to_bytes())
}

thread_local! {
    static KEY_CHECKS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static SIGNATURE_CHECKS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static KEY_PAIRS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// How many keys the calling thread has worked out on the curve
/// ([`x25519_pub_from_ed25519_pub`]): one that is remembered is not
/// counted. It is here for tests of what a stranger, or a status, can make
/// a device spend: a count is exact where a clock is not.
#[doc(hidden)]
pub fn key_checks() -> u64 {
    KEY_CHECKS.with(std::cell::Cell::get)
}

/// How many signatures the calling thread has checked on the curve
/// ([`verify_signature`]): one that is remembered is not counted. It is
/// here for the same tests as [`key_checks`].
#[doc(hidden)]
pub fn signature_checks() -> u64 {
    SIGNATURE_CHECKS.with(std::cell::Cell::get)
}

/// How many key pairs the calling thread has worked out from their seeds
/// ([`NodeIdentity::from_wiped_seed`]), a channel's among them. It is here
/// for the same tests as [`key_checks`].
#[doc(hidden)]
pub fn key_pairs() -> u64 {
    KEY_PAIRS.with(std::cell::Cell::get)
}

/// Whether `ed_pk` can be a device's public key: a point on the curve of
/// the order every real key has (see [`x25519_pub_from_ed25519_pub`]).
pub fn is_usable_public_key(ed_pk: &[u8; 32]) -> bool {
    x25519_pub_from_ed25519_pub(ed_pk).is_some()
}

/// A key as the one who holds its secret: **a key and its twin are one
/// holder.** A key's twin is the key with its top bit flipped (bit 7 of
/// byte 31, the sign of x): the key's point negated. To Ed25519 it is
/// another key, and whoever holds the key's secret signs under the twin
/// with that secret negated. To X25519 it is the same key
/// ([`x25519_pub_from_ed25519_pub`] reads y alone), so what is sealed to
/// the one opens with the other's secret.
///
/// So a holder's equality, order and hash read the key without that bit,
/// and no comparison of two holders can tell a key from its twin. Who a
/// device must not reach or take from, its own devices, and who holds a
/// channel are compared as holders, never byte for byte. The key as it was
/// given is kept ([`Holder::key`]) for what needs its bytes: a signature
/// checked under it, a slot named by it, the key written or shown.
#[derive(Debug, Clone, Copy)]
pub struct Holder([u8; 32]);

impl Holder {
    pub fn of(key: &[u8; 32]) -> Self {
        Self(*key)
    }

    /// The key as it was given.
    pub fn key(&self) -> &[u8; 32] {
        &self.0
    }

    /// What a holder is compared by: the key without its top bit.
    fn one(&self) -> [u8; 32] {
        let mut key = self.0;
        key[31] &= 0x7f;
        key
    }
}

impl PartialEq for Holder {
    fn eq(&self, other: &Self) -> bool {
        self.one() == other.one()
    }
}

impl Eq for Holder {}

impl std::hash::Hash for Holder {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.one().hash(state);
    }
}

impl PartialOrd for Holder {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Holder {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.one().cmp(&other.one())
    }
}

/// Keys as their holders ([`Holder`]), each holder once, in the order
/// they were first added: asked with [`Holders::holds`], which finds a key
/// by its twin too. It has no other way to ask, so a set of removed keys
/// or of a person's devices cannot be asked byte for byte.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Holders(Vec<Holder>);

impl Holders {
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether `key`, or its twin, is one of these.
    pub fn holds(&self, key: &[u8; 32]) -> bool {
        self.0.contains(&Holder::of(key))
    }

    /// Add `key`, where neither it nor its twin is here yet; whether it was
    /// added.
    pub fn add(&mut self, key: &[u8; 32]) -> bool {
        let added = !self.holds(key);
        if added {
            self.0.push(Holder::of(key));
        }
        added
    }

    /// The keys, as each was first added, in that order.
    pub fn keys(&self) -> impl Iterator<Item = &[u8; 32]> + '_ {
        self.0.iter().map(Holder::key)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl<'a> FromIterator<&'a [u8; 32]> for Holders {
    fn from_iter<I: IntoIterator<Item = &'a [u8; 32]>>(keys: I) -> Self {
        let mut holders = Self::new();
        for key in keys {
            holders.add(key);
        }
        holders
    }
}

impl FromIterator<[u8; 32]> for Holders {
    fn from_iter<I: IntoIterator<Item = [u8; 32]>>(keys: I) -> Self {
        let mut holders = Self::new();
        for key in keys {
            holders.add(&key);
        }
        holders
    }
}

/// Wrap a raw 32-byte Ed25519 seed in PKCS#8 v1 DER for ring.
///
/// ring doesn't accept raw seeds directly -- it requires PKCS#8 DER.
/// This constructs the minimal v1 DER envelope around the seed.
/// Whoever builds the pair uses `from_pkcs8_maybe_unchecked`, since ring
/// 0.17's `from_pkcs8` requires v2 (with public key embedded). It is what
/// checks this form.
fn seed_to_pkcs8(seed: &[u8; 32]) -> Zeroizing<Vec<u8>> {
    // It holds the seed: it is overwritten when it is dropped, and has
    // its whole size from the start, so that it is never moved as it
    // grows.
    let mut der = Zeroizing::new(Vec::with_capacity(48));
    // SEQUENCE (outer)
    der.push(0x30);
    der.push(0x2e); // length = 46 bytes
    // INTEGER 0 (version v1)
    der.extend_from_slice(&[0x02, 0x01, 0x00]);
    // SEQUENCE { OID 1.3.101.112 }
    der.extend_from_slice(&[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70]);
    // OCTET STRING { OCTET STRING { 32-byte seed } }
    der.extend_from_slice(&[0x04, 0x22, 0x04, 0x20]);
    der.extend_from_slice(seed);
    der
}

/// Verify an Ed25519 signature against a public key. One that held is
/// remembered, and is not checked again while it is
/// ([`crate::remembered`]). One that does not hold is checked each time.
pub fn verify_signature(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    remembered::signature_holds(public_key, message, signature, || {
        use ring::signature::{ED25519, UnparsedPublicKey};
        SIGNATURE_CHECKS.with(|n| n.set(n.get() + 1));
        let peer_pk = UnparsedPublicKey::new(&ED25519, public_key);
        peer_pk.verify(message, signature).is_ok()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_identity() {
        let id = NodeIdentity::generate().unwrap();
        assert_eq!(id.public_key().len(), 32);
        assert_eq!(id.seed().len(), 32);
    }

    #[test]
    fn test_from_seed_deterministic() {
        let seed = [0x42u8; 32];
        let id1 = NodeIdentity::from_seed(seed).unwrap();
        let id2 = NodeIdentity::from_seed(seed).unwrap();
        assert_eq!(id1.public_key(), id2.public_key());
    }

    #[test]
    fn test_load_or_create() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.key");

        let id1 = NodeIdentity::load_or_create(&path).unwrap();
        let id2 = NodeIdentity::load_or_create(&path).unwrap();

        assert_eq!(id1.public_key(), id2.public_key());
        assert_eq!(id1.seed(), id2.seed());

        // File should be exactly 32 bytes
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(bytes.len(), 32);
    }

    #[test]
    fn test_sign_and_verify() {
        let id = NodeIdentity::generate().unwrap();
        let message = b"test message";
        let sig = id.sign(message);
        assert!(verify_signature(&id.public_key(), message, &sig));

        // Wrong message fails
        assert!(!verify_signature(&id.public_key(), b"wrong", &sig));
    }

    #[test]
    fn test_entity_id_suffix() {
        let id = NodeIdentity::generate().unwrap();
        let suffix = id.entity_id_suffix();
        assert_eq!(suffix.len(), 4);
        assert!(suffix.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn test_x25519_on_real_identity() {
        let id = NodeIdentity::generate().unwrap();
        let x_priv = id.x25519_private_key();
        let x_pub = id.x25519_public_key();

        let secret = x25519_dalek::StaticSecret::from(x_priv);
        let derived_pub = x25519_dalek::PublicKey::from(&secret);
        assert_eq!(&x_pub, derived_pub.as_bytes());
    }

    // ========================================================================
    // X25519 derivation test vectors (from encryption-test-vectors.md)
    // ========================================================================

    #[test]
    fn test_x25519_tv1_rfc8032() {
        let seed = hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
            .unwrap();
        let (x_priv, x_pub) = x25519_from_ed25519_seed(&seed);

        assert_eq!(
            hex::encode(x_priv),
            "307c83864f2833cb427a2ef1c00a013cfdff2768d980c0a3a520f006904de94f"
        );
        assert_eq!(
            hex::encode(x_pub),
            "d85e07ec22b0ad881537c2f44d662d1a143cf830c57aca4305d85c7a90f6b62e"
        );
    }

    #[test]
    fn test_x25519_tv2_all_zeros() {
        let seed = [0u8; 32];
        let (x_priv, x_pub) = x25519_from_ed25519_seed(&seed);

        assert_eq!(
            hex::encode(x_priv),
            "5046adc1dba838867b2bbbfdd0c3423e58b57970b5267a90f57960924a87f156"
        );
        assert_eq!(
            hex::encode(x_pub),
            "5bf55c73b82ebe22be80f3430667af570fae2556a6415e6b30d4065300aa947d"
        );
    }

    #[test]
    fn test_x25519_tv3_libsodium() {
        let seed = hex::decode("421151a459faeade3d247115f94aedae42318124095afabe4d1451a559faedee")
            .unwrap();
        let (x_priv, x_pub) = x25519_from_ed25519_seed(&seed);

        assert_eq!(
            hex::encode(x_priv),
            "8052030376d47112be7f73ed7a019293dd12ad910b654455798b4667d73de166"
        );
        assert_eq!(
            hex::encode(x_pub),
            "f1814f0e8ff1043d8a44d25babff3cedcae6c22c3edaa48f857ae70de2baae50"
        );
    }

    #[test]
    fn test_x25519_tv4_ed2curve_js() {
        let seed = hex::decode("9fc9b77445f8b077c29fe27fc581c52beb668ecd25f5bb2ba5777dee2a411e97")
            .unwrap();
        let (x_priv, x_pub) = x25519_from_ed25519_seed(&seed);

        assert_eq!(
            hex::encode(x_priv),
            "28e9e1d48cb0e52e437080e4a180058d7a42a07abcd05ea2ec4e6122cded8f6a"
        );
        assert_eq!(
            hex::encode(x_pub),
            "26100e941bdd2103038d8dec9a1884694736f591ee814e66ae6e2e2284757136"
        );
    }

    #[test]
    fn test_x25519_ecdh_shared_secret() {
        let seed_a =
            hex::decode("397ceb5a8d21d74a9258c20c33fc45ab152b02cf479b2e3081285f77454cf347")
                .unwrap();
        let seed_b =
            hex::decode("70559b9eecdc578d5fc2ca37f9969630029f1592aff3306392ab15546c6a184a")
                .unwrap();
        let (priv_a, pub_a) = x25519_from_ed25519_seed(&seed_a);
        let (priv_b, pub_b) = x25519_from_ed25519_seed(&seed_b);

        assert_eq!(
            hex::encode(priv_a),
            "48cb217ef470512fd65aba03f501d3d31a91aaed3f32c053caf9b69e26ffbb4c"
        );
        assert_eq!(
            hex::encode(pub_a),
            "243cc5b065ea4a4c0bce1264de6a2f3e5c0a578fb1ecb08b0aab6bc90e1cf318"
        );

        let sk_a = x25519_dalek::StaticSecret::from(priv_a);
        let pk_b = x25519_dalek::PublicKey::from(pub_b);
        let shared_ab = sk_a.diffie_hellman(&pk_b);

        let sk_b = x25519_dalek::StaticSecret::from(priv_b);
        let pk_a = x25519_dalek::PublicKey::from(pub_a);
        let shared_ba = sk_b.diffie_hellman(&pk_a);

        assert_eq!(shared_ab.as_bytes(), shared_ba.as_bytes());
        assert_eq!(
            hex::encode(shared_ab.as_bytes()),
            "4546babdb9482396c167af11d21953bfa49eb9f630c45de93ee4d3b9ef059576"
        );
    }

    // T1-1 (HIGH): x25519_pub_from_ed25519_pub round-trip
    #[test]
    fn test_x25519_pub_from_ed25519_pub_matches_seed_derivation() {
        let id = NodeIdentity::generate().unwrap();
        let ed_pk = id.public_key();
        let x_pub_from_seed = id.x25519_public_key();
        let x_pub_from_birational = x25519_pub_from_ed25519_pub(&ed_pk).unwrap();
        assert_eq!(x_pub_from_seed, x_pub_from_birational);
        assert!(is_usable_public_key(&ed_pk));
    }

    // T1-1: Known test vector (TV1 from spec)
    #[test]
    fn test_x25519_pub_from_ed25519_pub_tv1() {
        let seed = hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
            .unwrap();
        let id = NodeIdentity::from_seed(seed.try_into().unwrap()).unwrap();
        let ed_pk = id.public_key();
        let x_pub = x25519_pub_from_ed25519_pub(&ed_pk).unwrap();
        assert_eq!(
            hex::encode(x_pub),
            "d85e07ec22b0ad881537c2f44d662d1a143cf830c57aca4305d85c7a90f6b62e"
        );
    }

    /// T20. Bytes that are not a point on the curve, the eight points of
    /// small order, and a real key with one of those added to it, are no
    /// device's key: there is no key to seal to. A secret agreed with any
    /// of the first two kinds is all zero, whoever agrees it.
    #[test]
    fn a_key_that_is_not_a_point_or_is_of_small_order_is_no_key() {
        use curve25519_dalek::constants::EIGHT_TORSION;
        use curve25519_dalek::edwards::CompressedEdwardsY;

        for point in EIGHT_TORSION {
            let key = point.compress().to_bytes();
            assert_eq!(x25519_pub_from_ed25519_pub(&key), None, "{key:02x?}");
            assert!(!is_usable_public_key(&key));
        }
        // A real key is one; with a point of small order added, it is not.
        let real = NodeIdentity::generate().unwrap().public_key();
        assert!(is_usable_public_key(&real));
        let point = CompressedEdwardsY(real).decompress().unwrap();
        for torsion in &EIGHT_TORSION[1..] {
            let mixed = (point + torsion).compress().to_bytes();
            assert!(!is_usable_public_key(&mixed), "{mixed:02x?}");
        }
        // The keys the test vectors say are refused
        // (docs/reference/encryption-test-vectors.md): a point of order 4,
        // the identity, bytes that are no point, and a point of mixed
        // order.
        for first in [0u8, 1, 2, 5] {
            let mut key = [0u8; 32];
            key[0] = first;
            assert_eq!(x25519_pub_from_ed25519_pub(&key), None, "{first:02x} 00..");
        }
        // About half of all byte strings are not a point: find some.
        let not_points: Vec<[u8; 32]> = (0u8..=255)
            .map(|b| {
                let mut key = [0x42; 32];
                key[0] = b;
                key
            })
            .filter(|key| CompressedEdwardsY(*key).decompress().is_none())
            .collect();
        assert!(not_points.len() > 64, "{}", not_points.len());
        for key in not_points {
            assert_eq!(x25519_pub_from_ed25519_pub(&key), None);
            assert!(!is_usable_public_key(&key));
        }
    }

    /// The order of the base point, L: 2^252 and this, in little-endian
    /// bytes (RFC 8032 §5.1).
    const ORDER: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];

    /// A signature has one spelling. Its second half, S, is a number below
    /// the order of the base point. S raised by that order stands for the
    /// same number, so whoever sees a signature could write 15 more of it:
    /// each is refused. A word of the phrase's is taken once by its
    /// signature (decision 2026-10-04 §16), and rests on this.
    #[test]
    fn a_signature_with_s_raised_by_the_order_is_refused() {
        use curve25519_dalek::scalar::Scalar;

        for n in 0..8u8 {
            let id = NodeIdentity::from_seed([n; 32]).unwrap();
            let message = [n; 40];
            let signature = id.sign(&message);
            assert!(verify_signature(&id.public_key(), &message, &signature));
            let s = |of: &[u8; 64]| <[u8; 32]>::try_from(&of[32..]).unwrap();
            let own = Scalar::from_canonical_bytes(s(&signature)).unwrap();
            let mut raised = signature;
            for times in 1..=15 {
                let mut carry = 0u16;
                for (byte, add) in raised[32..].iter_mut().zip(ORDER) {
                    carry += u16::from(*byte) + u16::from(add);
                    *byte = carry as u8;
                    carry >>= 8;
                }
                // S below the order leaves room for 15 orders in 32 bytes.
                assert_eq!(carry, 0);
                assert_eq!(Scalar::from_bytes_mod_order(s(&raised)), own);
                assert!(
                    !verify_signature(&id.public_key(), &message, &raised),
                    "S raised {times} times"
                );
            }
        }
    }

    /// A signature that held is checked on the curve once
    /// ([`crate::remembered`]); a changed byte in the key, the message or
    /// the signature is checked, and refused; and one that does not hold is
    /// checked each time. So it is of a key: one that is usable is worked
    /// out once, and one that is not each time.
    #[test]
    fn what_held_is_checked_once_and_what_does_not_hold_each_time() {
        // Under `cargo test` other tests fill the same memory, and it can be
        // dropped between two checks: not in three in a row.
        let again = |check: &dyn Fn() -> bool, count: fn() -> u64| {
            let checks = (0..3).map(|_| {
                let before = count();
                assert!(check());
                count() - before
            });
            checks.min().unwrap()
        };
        let id = NodeIdentity::generate().unwrap();
        let (key, message) = (id.public_key(), [7u8; 90]);
        let signature = id.sign(&message);
        let before = signature_checks();
        assert!(verify_signature(&key, &message, &signature));
        assert_eq!(signature_checks() - before, 1);
        let holds = || verify_signature(&key, &message, &signature);
        assert_eq!(again(&holds, signature_checks), 0);
        let refused = |key: &[u8; 32], message: &[u8], signature: &[u8; 64]| {
            for _ in 0..2 {
                let before = signature_checks();
                assert!(!verify_signature(key, message, signature));
                assert_eq!(signature_checks() - before, 1);
            }
        };
        for at in 0..32 {
            let mut other = key;
            other[at] ^= 1;
            refused(&other, &message, &signature);
        }
        for at in 0..message.len() {
            let mut other = message;
            other[at] ^= 1;
            refused(&key, &other, &signature);
        }
        for at in 0..64 {
            let mut other = signature;
            other[at] ^= 1;
            refused(&key, &message, &other);
        }

        let before = key_checks();
        assert!(is_usable_public_key(&key));
        assert_eq!(key_checks() - before, 1);
        assert_eq!(again(&|| is_usable_public_key(&key), key_checks), 0);
        assert_eq!(
            x25519_pub_from_ed25519_pub(&key),
            Some(id.x25519_public_key())
        );
        // The identity, a point of small order.
        let mut unusable = [0; 32];
        unusable[0] = 1;
        for _ in 0..2 {
            let before = key_checks();
            assert!(!is_usable_public_key(&unusable));
            assert_eq!(key_checks() - before, 1);
        }
    }

    /// A signature is checked by the equation without the cofactor: the
    /// point that S, the key and the message give is its first half, byte
    /// for byte. The holder of a key can make one that holds only once both
    /// sides are multiplied by eight, which RFC 8032 §5.1.7 lets another
    /// library accept. It is refused here, so that every node agrees on
    /// what is an entry.
    #[test]
    fn a_signature_that_holds_only_with_the_cofactor_is_refused() {
        use curve25519_dalek::constants::EIGHT_TORSION;
        use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
        use curve25519_dalek::scalar::Scalar;

        let id = NodeIdentity::from_seed([3; 32]).unwrap();
        let public = id.public_key();
        let key = CompressedEdwardsY(public).decompress().unwrap();
        let secret = Scalar::from_bytes_mod_order(id.x25519_private_key());
        let message = b"an entry";
        let once = Scalar::from_bytes_mod_order([0x5a; 32]);
        for torsion in &EIGHT_TORSION {
            let first = EdwardsPoint::mul_base(&once) + torsion;
            let r = first.compress().to_bytes();
            let hash = crate::sha512(&[&r[..], &public, message].concat());
            let k = Scalar::from_bytes_mod_order_wide(&hash);
            let s = once + k * secret;
            let mut signature = [0u8; 64];
            signature[..32].copy_from_slice(&r);
            signature[32..].copy_from_slice(s.as_bytes());
            // It holds with the cofactor, whatever was added to its first
            // half.
            let left = EdwardsPoint::mul_base(&s);
            assert_eq!(left.mul_by_cofactor(), (first + k * key).mul_by_cofactor());
            let holds = left == first + k * key;
            assert_eq!(holds, *torsion == EIGHT_TORSION[0]);
            assert_eq!(verify_signature(&public, message, &signature), holds);
        }
    }

    /// A key has one spelling. The number in it is below 2^255 - 19, and
    /// each of the 19 numbers from there to 2^255 stands for one that is
    /// written lower. With either top bit none is a usable key: those that
    /// are points at all are of small or of mixed order.
    #[test]
    fn a_key_in_another_spelling_is_no_key() {
        use curve25519_dalek::edwards::CompressedEdwardsY;

        let mut points = 0;
        for low in 0xedu8..=0xff {
            for top in [0x7f, 0xff] {
                let mut key = [0xff; 32];
                key[0] = low;
                key[31] = top;
                points += usize::from(CompressedEdwardsY(key).decompress().is_some());
                assert_eq!(x25519_pub_from_ed25519_pub(&key), None, "{key:02x?}");
                assert!(!is_usable_public_key(&key));
            }
        }
        // Some are points, so it is their order that refuses them.
        assert!(points > 0);
    }

    // T8-4 (LOW): File permissions on Unix
    #[cfg(unix)]
    #[test]
    fn test_load_or_create_sets_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.key");
        NodeIdentity::load_or_create(&path).unwrap();
        let perms = std::fs::metadata(&path).unwrap().permissions();
        assert_eq!(perms.mode() & 0o777, 0o600);
    }

    thread_local! {
        /// Each file that [`new_file_of_its_owner`] made on this thread, as
        /// it was then: where, and what the system said of it.
        #[cfg(unix)]
        pub(super) static FILES_MADE: std::cell::RefCell<
            Vec<(std::path::PathBuf, std::fs::Metadata)>,
        > = const { std::cell::RefCell::new(Vec::new()) };
    }

    /// The names in `dir`.
    fn names_in(dir: &Path) -> Vec<String> {
        let each = std::fs::read_dir(dir).unwrap();
        each.map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect()
    }

    /// A new device's key file is made as one file, under another name,
    /// which is its owner's alone before anything is in it: no one can open
    /// it first and read the key once it is written. That very file is then
    /// the key file, and nothing is left beside it.
    #[cfg(unix)]
    #[test]
    fn the_key_file_is_its_owners_alone_before_the_key_is_in_it() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.key");
        FILES_MADE.take();
        let identity = NodeIdentity::load_or_create(&path).unwrap();
        let made = FILES_MADE.take();
        let [(at, empty)] = &made[..] else {
            panic!("{made:?}");
        };
        assert_eq!(*at, dir.path().join("identity.key.new"));
        assert_eq!(empty.len(), 0);
        assert_eq!(empty.permissions().mode() & 0o777, 0o600);
        let key_file = std::fs::metadata(&path).unwrap();
        assert_eq!((key_file.dev(), key_file.ino()), (empty.dev(), empty.ino()));
        assert_eq!(key_file.permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::read(&path).unwrap(), identity.seed());
        assert_eq!(names_in(dir.path()), ["identity.key"]);
    }

    /// The key file is whole from the moment it has its name: until then
    /// there is none, and the key is whole beside it. What a run that was
    /// stopped left beside it is not written through, and goes.
    #[test]
    fn the_key_file_has_its_name_only_once_it_is_whole() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.key");
        let beside = dir.path().join("identity.key.new");
        std::fs::write(&beside, b"left by a run that was stopped").unwrap();
        make_key_file(&path, &[7; 32], &|from, to| {
            assert_eq!((from, to), (beside.as_path(), path.as_path()));
            assert_eq!(std::fs::read(from).unwrap(), [7; 32]);
            assert!(!to.exists());
            std::fs::hard_link(from, to)
        })
        .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), [7; 32]);
        assert_eq!(names_in(dir.path()), ["identity.key"]);
    }

    /// On a volume that has no hard links the key file is written in its
    /// place: whole, its owner's alone, and with nothing left beside it.
    #[test]
    fn a_volume_with_no_hard_links_has_its_key_file_too() {
        // As Linux answers on FAT, and as a volume that has no such call.
        for kind in [
            std::io::ErrorKind::PermissionDenied,
            std::io::ErrorKind::Unsupported,
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("identity.key");
            make_key_file(&path, &[7; 32], &|_, _| Err(kind.into())).unwrap();
            assert_eq!(std::fs::read(&path).unwrap(), [7; 32]);
            assert_eq!(names_in(dir.path()), ["identity.key"]);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&path).unwrap().permissions().mode();
                assert_eq!(mode & 0o777, 0o600);
            }
        }
    }

    /// A key is never written through a link that is where the key file
    /// goes, or over a file that came there meanwhile, with hard links or
    /// without: what is there is left as it is, nothing is left beside it,
    /// and a person is told why.
    #[cfg(unix)]
    #[test]
    fn a_key_is_not_written_through_what_is_there() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.key");
        let elsewhere = dir.path().join("elsewhere");
        std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
        let refused = NodeIdentity::load_or_create(&path).err().unwrap();
        assert_eq!(
            refused.to_string(),
            format!(
                "could not make this device's ID, because a file or a link is already at {}. It \
                 was left as it is. If it is a link, the file that it leads to is not there.",
                path.display()
            )
        );
        let links: [&HardLink<'_>; 2] = [&|from, to| std::fs::hard_link(from, to), &|_, _| {
            Err(std::io::ErrorKind::Unsupported.into())
        }];
        for link in links {
            assert!(make_key_file(&path, &[7; 32], link).is_err());
            assert!(!elsewhere.exists(), "written through the link");
            assert_eq!(std::fs::read_link(&path).unwrap(), elsewhere);
            assert_eq!(names_in(dir.path()), ["identity.key"]);
        }
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, [1; 32]).unwrap();
        for link in links {
            let refused = make_key_file(&path, &[7; 32], link).unwrap_err();
            assert_eq!(refused.kind(), std::io::ErrorKind::AlreadyExists);
            assert_eq!(std::fs::read(&path).unwrap(), [1; 32]);
            assert_eq!(names_in(dir.path()), ["identity.key"]);
        }
    }

    /// A key file that is empty, short or long is no key. It is left as it
    /// is, and a person is told what happened and what to do.
    #[test]
    fn a_key_file_that_is_not_whole_says_what_to_do() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.key");
        for bytes in [0, 16, 31, 33] {
            std::fs::write(&path, vec![7; bytes]).unwrap();
            let says = format!(
                "this device's ID is not whole in the file {}. The file has {bytes} bytes, and \
                 a whole one has 32. The power possibly went while the file was written. If you \
                 have a copy of the file, put it back. If you have none, remove the file, and \
                 run `cordelia init`. That makes a new device ID. If this was one of your \
                 devices, start the node, run `cordelia init --new-key`, and then add it again.",
                path.display()
            );
            for read in [NodeIdentity::from_file, NodeIdentity::load_or_create] {
                assert_eq!(read(&path).err().unwrap().to_string(), says);
            }
            assert_eq!(std::fs::read(&path).unwrap(), vec![7; bytes]);
        }
    }

    /// A key's twin, its top bit flipped, is a usable key with the key's
    /// own X25519 key. As holders the two are one, by equality, order and
    /// hash, and no key that differs in any other bit is; `Holders` finds a
    /// key by its twin, keeps one of the two, and keeps the key as given.
    #[test]
    fn a_key_and_its_twin_are_one_holder() {
        use std::collections::HashSet;
        let id = NodeIdentity::from_seed([0x42u8; 32]).unwrap();
        let key = id.public_key();
        let mut twin = key;
        twin[31] ^= 0x80;
        assert!(is_usable_public_key(&twin));
        let x25519 = Some(id.x25519_public_key());
        assert_eq!(x25519_pub_from_ed25519_pub(&key), x25519);
        assert_eq!(x25519_pub_from_ed25519_pub(&twin), x25519);
        let (one, other) = (Holder::of(&key), Holder::of(&twin));
        assert!(one == other && other == one);
        assert_eq!(one.cmp(&other), std::cmp::Ordering::Equal);
        assert_eq!(HashSet::from([one, other]).len(), 1);
        assert_eq!(other.key(), &twin);
        for bit in 0..255 {
            let mut near = key;
            near[bit / 8] ^= 1 << (bit % 8);
            assert!(
                Holder::of(&near) != one && Holder::of(&near) != other,
                "{bit}"
            );
        }
        let mut holders = Holders::new();
        assert!(holders.add(&twin) && !holders.add(&key));
        assert!(holders.holds(&key) && holders.holds(&twin));
        assert_eq!(holders.keys().collect::<Vec<_>>(), vec![&twin]);
        let both: Holders = [key, twin, [9; 32]].into_iter().collect();
        assert_eq!(both.len(), 2);
    }

    /// Decision 2026-12-16 (post-quantum seals), rule 5: a device's ML-KEM
    /// key pair is FIPS 203's from 64 bytes of HKDF-SHA256 of its seed under
    /// `cordelia v2 kem seed`, d then z: the key of the published vectors
    /// (`docs/reference/encryption-test-vectors.md` §5.1), the same at every
    /// start, another for another seed. Not from the Ed25519 scalar, which
    /// is the X25519 private key, and which a quantum computer works out
    /// from the public key.
    #[test]
    fn the_kem_key_comes_from_the_seed() {
        use crate::hybrid::tests::published;
        let seed: [u8; 32] =
            hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
                .unwrap()
                .try_into()
                .unwrap();
        let id = NodeIdentity::from_seed(seed).unwrap();
        let kem_seed = kem_seed(&seed).unwrap();
        assert_eq!(
            hex::encode(&kem_seed[..32]),
            "e8c4ccf11dc21cddfa555ee8c4f2a1c3201c05085edfb5ce20c3a966cd630bb8"
        );
        assert_eq!(
            hex::encode(&kem_seed[32..]),
            "b1e58b34a87cc1231185b06b50be7488f352a805b3733bf63bb1ebe10b4a0588"
        );
        let key = id.kem_public_key().unwrap();
        assert_eq!(key, KemSecretKey::from_seed(&kem_seed).public_key());
        let as_published = crate::sha256_hex(&key.to_bytes());
        assert_eq!(
            as_published,
            "5c8f18db053d1a0141c704891f23e5a077b24c55a31f921f81ea8d8bb4b749aa"
        );
        for value in [
            hex::encode(&kem_seed[..]),
            hex::encode(&key.to_bytes()[..32]),
            as_published,
        ] {
            assert!(published(&value), "{value} is not the document's");
        }

        // The same at every start; another seed, another key.
        assert_eq!(
            NodeIdentity::from_seed(seed)
                .unwrap()
                .kem_public_key()
                .unwrap(),
            key
        );
        let mut other = seed;
        other[31] ^= 1;
        assert_ne!(
            NodeIdentity::from_seed(other)
                .unwrap()
                .kem_public_key()
                .unwrap(),
            key
        );
        // Not the key the scalar gives under the same label.
        let scalar = id.x25519_private_key();
        assert_ne!(scalar, seed);
        let from_scalar = KemSecretKey::from_seed(&kem_seed_of(&scalar)).public_key();
        assert_ne!(from_scalar, key);
    }

    fn kem_seed_of(bytes: &[u8; 32]) -> Zeroizing<[u8; ML_KEM_SEED_BYTES]> {
        kem_seed(bytes).unwrap()
    }

    /// Decision 2026-12-16 (post-quantum seals), rule 6: a device's signed
    /// ML-KEM key, as the vectors give it (§5.2), is its key under its own
    /// Ed25519 key, and under no other. A key signed by another device, a
    /// signature over the value alone, another form byte, a value of another
    /// length, a key that fails FIPS 203's check, and a signer that anyone
    /// can sign for, are each no key: every one but the first signed as the
    /// device would sign it, so that only its own check refuses it.
    #[test]
    fn a_kem_key_of_another_signer_or_form_is_no_key() {
        use crate::hybrid::tests::published;
        let a = NodeIdentity::from_seed(
            hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
                .unwrap()
                .try_into()
                .unwrap(),
        )
        .unwrap();
        let b = NodeIdentity::from_seed([2; 32]).unwrap();
        let signed = a.signed_kem_key().unwrap();
        assert_eq!(signed.value.len(), KEM_KEY_VALUE_BYTES);
        assert_eq!(signed.value[0], KEM_FORM_ML_KEM_768);
        for value in [
            crate::sha256_hex(&signed.value),
            crate::sha256_hex(&kem_key_signed(&a.public_key(), &signed.value)),
            hex::encode(signed.signature),
        ] {
            assert!(published(&value), "{value} is not the document's");
        }
        let key = a.kem_public_key().unwrap();
        assert_eq!(signed.key_of(&a.public_key()), Some(key.clone()));

        // The signer: under another key, or signed by another device.
        assert_eq!(signed.key_of(&b.public_key()), None);
        let by_b = SignedKemKey {
            value: signed.value.clone(),
            signature: b.sign(&kem_key_signed(&a.public_key(), &signed.value)),
        };
        assert_eq!(by_b.key_of(&a.public_key()), None);
        // A signature of the value alone, as the device might make for
        // another use, is not a signature of its key.
        let alone = SignedKemKey {
            value: signed.value.clone(),
            signature: a.sign(&signed.value),
        };
        assert_eq!(alone.key_of(&a.public_key()), None);

        let signed_by_a = |value: Vec<u8>| SignedKemKey {
            signature: a.sign(&kem_key_signed(&a.public_key(), &value)),
            value,
        };
        // Its control: the key signed again so is a key.
        assert_eq!(
            signed_by_a(signed.value.clone()).key_of(&a.public_key()),
            Some(key.clone())
        );
        // Another form, each but ML-KEM-768's.
        for form in (0..=u8::MAX).filter(|form| *form != KEM_FORM_ML_KEM_768) {
            let mut value = signed.value.clone();
            value[0] = form;
            assert_eq!(signed_by_a(value).key_of(&a.public_key()), None, "{form}");
        }
        // Another length: a byte more, a byte less, the form alone,
        // nothing.
        let mut longer = signed.value.clone();
        longer.push(0);
        for value in [
            longer,
            signed.value[..KEM_KEY_VALUE_BYTES - 1].to_vec(),
            vec![KEM_FORM_ML_KEM_768],
            vec![],
        ] {
            let length = value.len();
            assert_eq!(signed_by_a(value).key_of(&a.public_key()), None, "{length}");
        }
        // A key that fails FIPS 203's check: its first coefficient 4,095,
        // above q (3,329).
        let mut value = signed.value.clone();
        value[1] = 0xff;
        value[2] |= 0x0f;
        assert!(crate::hybrid::KemPublicKey::from_bytes(&value[1..]).is_none());
        assert_eq!(signed_by_a(value).key_of(&a.public_key()), None);

        // A signer anyone can sign for: the identity, under which the
        // identity and zero sign every message.
        let mut anyones = [0u8; 32];
        anyones[0] = 1;
        let mut signature = [0u8; 64];
        signature[0] = 1;
        let forged = SignedKemKey {
            value: signed.value.clone(),
            signature,
        };
        assert!(verify_signature(
            &anyones,
            &kem_key_signed(&anyones, &forged.value),
            &signature
        ));
        assert_eq!(forged.key_of(&anyones), None);
    }

    // T8-3 (LOW): generate_psk produces unique 32-byte values
    #[test]
    fn test_generate_psk() {
        let psk1 = crate::generate_psk().unwrap();
        let psk2 = crate::generate_psk().unwrap();
        assert_eq!(psk1.len(), 32);
        assert_eq!(psk2.len(), 32);
        assert_ne!(psk1, psk2);
    }
}
