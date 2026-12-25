//! The checks that passed, and the hashes of long contents, remembered while
//! the program runs
//! (`docs/specs/parameter-rationale.md` §16).
//!
//! A device at rest reads the same entries, lists and statements again and
//! again, and each carries signatures by the same keys. Whether a signature
//! holds, what a key's X25519 form is, and which ID a channel's secret
//! gives, follow from their bytes alone. So one check of the same bytes is
//! enough, for as long as the program runs.
//!
//! - **It is below every caller.** A caller asks as it did before, and is
//!   answered as it was before. What is right about a signer (whether it is
//!   removed, counts or is held) is asked anew each time, by the caller.
//! - **Only what passed is kept.** What fails is checked again each time it
//!   is asked, and takes no room.
//! - **It is in memory alone, and bounded.** Where it is full, all of it is
//!   dropped, and what is asked again is checked again.
//! - **It holds no secret and no message:** a SHA-256 of what was asked, and
//!   what is public. For a channel's ID that is a hash of its secret, which
//!   is 32 bytes that nobody can guess. A content of an entry is held as a
//!   relay has it, which is sealed.
//! - **Each kind is hashed under a label of its own,** so that no two kinds
//!   are ever one hash.
//! - **Nothing of it is logged or shown:** it has no `Debug`, and nothing
//!   outside this module can read it.
//!
//! **The hash of a long content is no check,** and has rules of its own
//! ([`content_hash`]). It is kept by the very bytes of the content, whether or
//! not the entry passes its check: it says what those bytes hash to and nothing
//! more. Where there is no room for one more, one goes.

use std::collections::{HashMap, VecDeque};
use std::sync::{LazyLock, Mutex, MutexGuard};

use cordelia_core::protocol::{
    CHANGE_ENTRY_BYTES, CHANNEL_IDS_REMEMBERED, CONTENTS_REMEMBERED, ENTRY_IDS_REMEMBERED,
    KEYS_REMEMBERED, LABEL_REMEMBERED_CHANNEL, LABEL_REMEMBERED_ENTRY, LABEL_REMEMBERED_KEY,
    LABEL_REMEMBERED_SIGNATURE, LONG_CONTENT_BYTES, SIGNATURES_REMEMBERED,
};

use crate::{CryptoError, sha256_parts};

/// At most `most` results, each by the hash of what was asked.
struct Remembered<V> {
    most: usize,
    held: Mutex<HashMap<[u8; 32], V>>,
}

impl<V: Copy> Remembered<V> {
    fn at_most(most: usize) -> Self {
        Self {
            most,
            held: Mutex::default(),
        }
    }

    /// What is held. Each change to it is one call, so it is whole even
    /// where another thread stopped while it had it.
    fn held(&self) -> MutexGuard<'_, HashMap<[u8; 32], V>> {
        self.held.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn get(&self, of: &[u8; 32]) -> Option<V> {
        self.held().get(of).copied()
    }

    /// Keep `result` for `of`. Where there is no room for one more, all
    /// that was held is dropped first.
    fn keep(&self, of: [u8; 32], result: V) {
        let mut held = self.held();
        if held.len() >= self.most {
            held.clear();
        }
        held.insert(of, result);
    }
}

/// The signatures that held.
static SIGNATURES: LazyLock<Remembered<()>> =
    LazyLock::new(|| Remembered::at_most(SIGNATURES_REMEMBERED));

/// The usable public keys, each with its X25519 form.
static KEYS: LazyLock<Remembered<[u8; 32]>> =
    LazyLock::new(|| Remembered::at_most(KEYS_REMEMBERED));

/// The IDs of channels, each by a hash of the channel's secret.
static CHANNEL_IDS: LazyLock<Remembered<[u8; 32]>> =
    LazyLock::new(|| Remembered::at_most(CHANNEL_IDS_REMEMBERED));

/// The IDs of entries, each by a hash of the entry but for its content.
static ENTRY_IDS: LazyLock<Remembered<[u8; 32]>> =
    LazyLock::new(|| Remembered::at_most(ENTRY_IDS_REMEMBERED));

/// What a signature is remembered by: SHA-256 of its label, the key, the
/// length of the message, the message and the signature. All but the message
/// have one length each, so no two askings are the same bytes.
fn asking(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> [u8; 32] {
    let length = (message.len() as u64).to_be_bytes();
    sha256_parts(&[
        LABEL_REMEMBERED_SIGNATURE,
        public_key,
        &length,
        message,
        signature,
    ])
}

/// Whether `signature` is `public_key`'s over `message`: as remembered, or
/// as `check` finds now. `check` answers for these bytes and nothing else.
pub(crate) fn signature_holds(
    public_key: &[u8; 32],
    message: &[u8],
    signature: &[u8; 64],
    check: impl FnOnce() -> bool,
) -> bool {
    holds_in(&SIGNATURES, public_key, message, signature, check)
}

fn holds_in(
    signatures: &Remembered<()>,
    public_key: &[u8; 32],
    message: &[u8],
    signature: &[u8; 64],
    check: impl FnOnce() -> bool,
) -> bool {
    let of = asking(public_key, message, signature);
    if signatures.get(&of).is_some() {
        return true;
    }
    let holds = check();
    if holds {
        signatures.keep(of, ());
    }
    holds
}

/// The X25519 form of `public_key`, where it is usable: as remembered, or
/// as `work_out` gives now for these bytes.
pub(crate) fn x25519_form(
    public_key: &[u8; 32],
    work_out: impl FnOnce() -> Option<[u8; 32]>,
) -> Option<[u8; 32]> {
    form_in(&KEYS, public_key, work_out)
}

fn form_in(
    keys: &Remembered<[u8; 32]>,
    public_key: &[u8; 32],
    work_out: impl FnOnce() -> Option<[u8; 32]>,
) -> Option<[u8; 32]> {
    let of = sha256_parts(&[LABEL_REMEMBERED_KEY, public_key]);
    if let Some(form) = keys.get(&of) {
        return Some(form);
    }
    let form = work_out()?;
    keys.keep(of, form);
    Some(form)
}

/// The ID of the channel whose secret is `secret`: as remembered, or as
/// `work_out` gives now for that secret. Of the secret, a hash alone is
/// kept.
pub(crate) fn channel_id(
    secret: &[u8; 32],
    work_out: impl FnOnce() -> Result<[u8; 32], CryptoError>,
) -> Result<[u8; 32], CryptoError> {
    let of = sha256_parts(&[LABEL_REMEMBERED_CHANNEL, secret]);
    if let Some(id) = CHANNEL_IDS.get(&of) {
        return Ok(id);
    }
    let id = work_out()?;
    CHANNEL_IDS.keep(of, id);
    Ok(id)
}

/// The ID of the entry whose parts but its content are `outside`, where it
/// is remembered ([`crate::entry::Entry::id_by_its_outside`]).
pub(crate) fn entry_id(outside: &[u8]) -> Option<[u8; 32]> {
    ENTRY_IDS.get(&sha256_parts(&[LABEL_REMEMBERED_ENTRY, outside]))
}

/// Keep `id` as that of the entry whose parts but its content are `outside`.
pub(crate) fn keep_entry_id(outside: &[u8], id: [u8; 32]) {
    ENTRY_IDS.keep(sha256_parts(&[LABEL_REMEMBERED_ENTRY, outside]), id);
}

/// Long contents of entries, each with its SHA-256: the one that was asked for
/// last at the end.
type Contents = Mutex<VecDeque<(Box<[u8]>, [u8; 32])>>;

static CONTENTS: Contents = Mutex::new(VecDeque::new());

/// SHA-256 of `content`, which is an entry's. A long one is remembered by its
/// very bytes: a device asks for that of its change entry many times in each
/// pass, and to compare 64 KB takes a small part of the time that hashing it does.
pub(crate) fn content_hash(content: &[u8]) -> [u8; 32] {
    hash_in(&CONTENTS, content, crate::sha256)
}

fn hash_in(contents: &Contents, content: &[u8], hash: impl FnOnce(&[u8]) -> [u8; 32]) -> [u8; 32] {
    if !(LONG_CONTENT_BYTES..=CHANGE_ENTRY_BYTES).contains(&content.len()) {
        return hash(content);
    }
    // As for the others, no more than whole changes are made to what is held.
    let held = || contents.lock().unwrap_or_else(|e| e.into_inner());
    {
        let mut held = held();
        let at = held.iter().rposition(|(bytes, _)| **bytes == *content);
        if let Some(it) = at.and_then(|at| held.remove(at)) {
            let hash = it.1;
            held.push_back(it);
            return hash;
        }
    }
    let hash = hash(content);
    let mut held = held();
    if held.len() >= CONTENTS_REMEMBERED {
        held.pop_front();
    }
    held.push_back((content.into(), hash));
    hash
}

/// Whether the hash of `content` is held.
#[cfg(test)]
pub(crate) fn holds_content(content: &[u8]) -> bool {
    let held = CONTENTS.lock().unwrap_or_else(|e| e.into_inner());
    held.iter().any(|(bytes, _)| **bytes == *content)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    /// A long content is hashed once. Another one, by one byte anywhere or by
    /// its length, is hashed for itself, and a short one or one longer than a
    /// change entry each time.
    #[test]
    fn a_long_content_is_hashed_once_and_any_other_byte_is_another() {
        let contents = Contents::default();
        let hashed = Cell::new(0);
        let asked = |content: &[u8]| {
            let before = hashed.get();
            let hash = hash_in(&contents, content, |content| {
                hashed.set(hashed.get() + 1);
                crate::sha256(content)
            });
            assert_eq!(hash, crate::sha256(content));
            hashed.get() - before
        };
        for length in [LONG_CONTENT_BYTES, CHANGE_ENTRY_BYTES] {
            let content = vec![7; length];
            assert_eq!(
                (asked(&content), asked(&content), asked(&content)),
                (1, 0, 0)
            );
            for at in [0, 1, length / 2, length - 1] {
                let mut other = content.clone();
                other[at] ^= 1;
                assert_eq!((asked(&other), asked(&other)), (1, 0), "{length}, {at}");
            }
            assert_eq!(asked(&content), 0);
        }
        for length in [0, 256, LONG_CONTENT_BYTES - 1, CHANGE_ENTRY_BYTES + 1] {
            let held = contents.lock().unwrap().len();
            let content = vec![7; length];
            assert_eq!((asked(&content), asked(&content)), (1, 1), "{length}");
            assert_eq!(contents.lock().unwrap().len(), held, "{length}");
        }
    }

    /// No more than the bound are held, and the one asked for longest ago goes
    /// first: so what is asked for all the time stays, whatever else is read.
    #[test]
    fn the_long_content_that_was_asked_for_longest_ago_goes_first() {
        let contents = Contents::default();
        let content = |n: usize| {
            let mut content = vec![0; LONG_CONTENT_BYTES];
            content[..8].copy_from_slice(&n.to_be_bytes()[..]);
            content
        };
        let is_hashed = |n: usize| {
            let mut hashed = false;
            hash_in(&contents, &content(n), |content| {
                hashed = true;
                crate::sha256(content)
            });
            hashed
        };
        assert!(is_hashed(0));
        for n in 1..=3 * CONTENTS_REMEMBERED {
            assert!(is_hashed(n));
            assert!(!is_hashed(0), "{n}");
            assert!(contents.lock().unwrap().len() <= CONTENTS_REMEMBERED);
        }
        assert_eq!(contents.lock().unwrap().len(), CONTENTS_REMEMBERED);
        assert!(is_hashed(1), "it went long ago");
    }

    /// A signature that held is checked once. Another key, message or
    /// signature, by one byte, and a message cut at another place, is
    /// another asking, and is checked.
    #[test]
    fn a_signature_that_held_is_checked_once_and_any_other_byte_is_checked() {
        let signatures = Remembered::at_most(16);
        let checks = Cell::new(0);
        let asked = |key: &[u8; 32], message: &[u8], signature: &[u8; 64], holds: bool| {
            let before = checks.get();
            let said = holds_in(&signatures, key, message, signature, || {
                checks.set(checks.get() + 1);
                holds
            });
            (said, checks.get() - before)
        };
        let (key, message, signature) = ([1; 32], [2; 100], [3; 64]);
        assert_eq!(asked(&key, &message, &signature, true), (true, 1));
        assert_eq!(asked(&key, &message, &signature, false), (true, 0));
        for at in 0..32 {
            let mut other = key;
            other[at] ^= 1;
            assert_eq!(asked(&other, &message, &signature, false), (false, 1));
        }
        for at in 0..100 {
            let mut other = message;
            other[at] ^= 1;
            assert_eq!(asked(&key, &other, &signature, false), (false, 1));
        }
        for at in 0..64 {
            let mut other = signature;
            other[at] ^= 1;
            assert_eq!(asked(&key, &message, &other, false), (false, 1));
        }
        assert_eq!(asked(&key, &message[..99], &signature, false), (false, 1));
        assert_eq!(asked(&key, &message, &signature, false), (true, 0));
    }

    /// The length of the message is part of what is hashed: a byte that
    /// goes from the message's end to the signature's front, with the rest
    /// moved along, is another asking.
    #[test]
    fn the_length_of_the_message_is_part_of_what_a_signature_is_remembered_by() {
        // The same bytes in a row, cut into message and signature at two
        // places: only the length tells them apart.
        let key = [1; 32];
        let row: Vec<u8> = (0..80).collect();
        let cut = |at: usize| {
            let mut signature = [0; 64];
            signature.copy_from_slice(&row[at..at + 64]);
            asking(&key, &row[..at], &signature)
        };
        assert_ne!(cut(8), cut(9));
        let zeros = |length: usize| asking(&key, &vec![0; length], &[0; 64]);
        assert_ne!(zeros(8), zeros(9));
    }

    /// What does not hold is never kept: it is checked each time.
    #[test]
    fn what_does_not_hold_is_checked_each_time_and_takes_no_room() {
        let signatures = Remembered::at_most(16);
        let keys = Remembered::at_most(16);
        let checks = Cell::new(0);
        for n in 1..=5 {
            let held = holds_in(&signatures, &[1; 32], b"m", &[3; 64], || {
                checks.set(checks.get() + 1);
                false
            });
            let form = form_in(&keys, &[1; 32], || {
                checks.set(checks.get() + 1);
                None
            });
            assert_eq!((held, form, checks.get()), (false, None, 2 * n));
        }
        assert!(signatures.held().is_empty());
        assert!(keys.held().is_empty());
    }

    /// The bound holds: past it all is dropped, and what is asked again is
    /// checked again.
    #[test]
    fn no_more_is_remembered_than_the_bound() {
        let keys = Remembered::at_most(4);
        let form_of = |n: u8| {
            let mut worked_out = false;
            let form = form_in(&keys, &[n; 32], || {
                worked_out = true;
                Some([n; 32])
            });
            assert_eq!(form, Some([n; 32]));
            worked_out
        };
        for n in 0..4 {
            assert!(form_of(n));
        }
        assert!((0..4).all(|n| !form_of(n)));
        assert_eq!(keys.held().len(), 4);
        assert!(form_of(4));
        assert_eq!(keys.held().len(), 1);
        for n in 0..40 {
            form_of(n);
            assert!(keys.held().len() <= 4);
        }
        assert_eq!(SIGNATURES.most, SIGNATURES_REMEMBERED);
        assert_eq!(KEYS.most, KEYS_REMEMBERED);
        assert_eq!(CHANNEL_IDS.most, CHANNEL_IDS_REMEMBERED);
        assert_eq!(ENTRY_IDS.most, ENTRY_IDS_REMEMBERED);
    }
}
