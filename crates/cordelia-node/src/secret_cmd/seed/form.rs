//! What goes through the two pipes of the short process ([`super`]): lengths and bytes, and no
//! JSON, which would write a value once more in memory that nothing overwrites.
//!
//! A part is its length in four bytes, the higher first, and then its bytes. A question is its
//! word of four letters and then its parts. An answer is one byte, which is 0 or says why there
//! is none ([`Refused`]), and then its parts.
//!
//! **No length is believed.** Each is held against its bound before anything is taken or read
//! for it, and the bounds come from those of the records. What is cut, or goes on after its end,
//! is no question and no answer.

use std::io::{self, Read};

use cordelia_core::protocol::{
    SECRET_CHIP_BLOCK_MAX_BYTES, SECRET_NATIVE_RECORD_MAX_BYTES,
    SECRET_NATIVE_RECORD_WRITTEN_MAX_BYTES, SECRET_NATIVE_VALUE_MAX_BYTES,
    SECRET_OPENER_RECORD_BYTES, SECRET_OPENERS_MAX, SECRETS_MAX, SIGNED_KEM_KEY_BYTES,
};
use cordelia_crypto::identity::SignedKemKey;
use cordelia_crypto::native_lock::NotOpened;
use cordelia_crypto::native_lock::setup::Named;
use zeroize::Zeroizing;

use super::Made;
use crate::secret_cmd::answer::SecretValue;
use crate::secret_cmd::chip::Refused;

/// The most bytes of the whole name of an entry: `opener/` and a device's key in words of its
/// own are the longest, with 71.
const NAME_MAX_BYTES: usize = 128;

/// What the short process is asked.
pub enum Question {
    /// Make a seed, have the chip keep it, and see that it opens.
    Make,
    Open(Opens),
    Seal(Seals),
}

/// The values in `records`, as the opener whose seed is in `block` reads them.
pub struct Opens {
    /// What the chip opens to the seed.
    pub block: Vec<u8>,
    /// The phrase's public key: what stands by it alone is opened.
    pub phrase: [u8; 32],
    pub records: Vec<Named>,
}

/// The record of a value that is set, or of a name that is removed, by the opener whose seed is
/// in `block`.
pub struct Seals {
    pub block: Vec<u8>,
    pub phrase: [u8; 32],
    /// The record of each opener that a value is sealed to. In the one of this device is the
    /// phrase's word for the opener that signs.
    pub openers: Vec<Named>,
    /// The whole name of the value's entry.
    pub name: String,
    pub date: u64,
    /// `None` for a name that is removed.
    pub value: Option<SecretValue>,
}

const MAKE: &[u8; 4] = b"make";
const OPEN: &[u8; 4] = b"open";
const SEAL: &[u8; 4] = b"seal";

impl Question {
    pub fn read(mut from: impl Read) -> Option<Self> {
        let mut word = [0; 4];
        from.read_exact(&mut word).ok()?;
        let mut parts = Parts(from);
        let question = match &word {
            MAKE => Self::Make,
            OPEN => Self::Open(Opens {
                block: parts.next(SECRET_CHIP_BLOCK_MAX_BYTES)?.to_vec(),
                phrase: *parts.exactly()?,
                records: parts.named(SECRETS_MAX, SECRET_NATIVE_RECORD_MAX_BYTES)?,
            }),
            SEAL => Self::Seal(Seals {
                block: parts.next(SECRET_CHIP_BLOCK_MAX_BYTES)?.to_vec(),
                phrase: *parts.exactly()?,
                openers: parts.named(SECRET_OPENERS_MAX, SECRET_OPENER_RECORD_BYTES)?,
                name: parts.name()?,
                date: u64::from_be_bytes(*parts.exactly()?),
                value: match parts.count(1)? {
                    0 => None,
                    _ => Some(SecretValue::of(parts.next(SECRET_NATIVE_VALUE_MAX_BYTES)?)),
                },
            }),
            _ => return None,
        };
        parts.end().then_some(question)
    }

    pub fn written(&self) -> Zeroizing<Vec<u8>> {
        let named = |to: &mut dyn FnMut(&[u8]), all: &[Named]| {
            to(&[all.len() as u8]);
            for (name, record) in all {
                to(name.as_bytes());
                to(record);
            }
        };
        match self {
            Self::Make => written(MAKE, |_| {}),
            Self::Open(opens) => written(OPEN, |to| {
                to(&opens.block);
                to(&opens.phrase);
                named(to, &opens.records);
            }),
            Self::Seal(seals) => written(SEAL, |to| {
                to(&seals.block);
                to(&seals.phrase);
                named(to, &seals.openers);
                to(seals.name.as_bytes());
                to(&seals.date.to_be_bytes());
                to(&[u8::from(seals.value.is_some())]);
                if let Some(value) = &seals.value {
                    to(value.bytes());
                }
            }),
        }
    }

    /// The most bytes that an answer to it has.
    pub fn answer_max_bytes(&self) -> usize {
        let part = |long: usize| 4 + long;
        1 + match self {
            Self::Make => part(SECRET_CHIP_BLOCK_MAX_BYTES) + part(32) + part(SIGNED_KEM_KEY_BYTES),
            Self::Open(opens) => {
                opens.records.len() * (part(1) + part(SECRET_NATIVE_VALUE_MAX_BYTES))
            }
            Self::Seal(_) => part(SECRET_NATIVE_RECORD_WRITTEN_MAX_BYTES),
        }
    }
}

// ── The answers ──────────────────────────────────────────────────────

/// What came of each record that was to be opened.
pub type Opened = Vec<Result<SecretValue, NotOpened>>;

const WHY_NOT_OPENED: [NotOpened; 3] = [
    NotOpened::NoCopy,
    NotOpened::DidNotOpen,
    NotOpened::OfALaterVersion,
];

/// That there is no answer, and why.
pub fn refused(why: Refused) -> Zeroizing<Vec<u8>> {
    written(&[number(&Refused::ALL, why)], |_| {})
}

/// The parts of an answer, or why there is none.
pub fn answered(answer: &[u8]) -> Result<Parts<&[u8]>, Refused> {
    match answer.split_first() {
        Some((0, parts)) => Ok(Parts(parts)),
        Some((n, [])) => Err(at(&Refused::ALL, *n).unwrap_or(Refused::Failed)),
        _ => Err(Refused::Failed),
    }
}

pub fn made(made: &Made) -> Zeroizing<Vec<u8>> {
    written(&[0], |to| {
        to(&made.block);
        to(&made.key);
        to(&made.kem.to_bytes());
    })
}

/// An opener that was made, where the opener itself signed its ML-KEM key.
pub fn read_made(mut parts: Parts<&[u8]>) -> Option<Made> {
    let made = Made {
        block: parts.next(SECRET_CHIP_BLOCK_MAX_BYTES)?.to_vec(),
        key: *parts.exactly()?,
        kem: SignedKemKey::from_bytes(&*parts.exactly::<SIGNED_KEM_KEY_BYTES>()?)?,
    };
    made.kem.key_of(&made.key)?;
    parts.end().then_some(made)
}

pub fn opened(all: &Opened) -> Zeroizing<Vec<u8>> {
    written(&[0], |to| {
        for one in all {
            match one {
                Ok(value) => {
                    to(&[0]);
                    to(value.bytes());
                }
                Err(why) => to(&[number(&WHY_NOT_OPENED, *why)]),
            }
        }
    })
}

/// What came of each of `count` records.
pub fn read_opened(mut parts: Parts<&[u8]>, count: usize) -> Option<Opened> {
    let mut all = Vec::with_capacity(count);
    for _ in 0..count {
        all.push(match parts.count(WHY_NOT_OPENED.len())? {
            0 => Ok(SecretValue::of(parts.next(SECRET_NATIVE_VALUE_MAX_BYTES)?)),
            n => Err(at(&WHY_NOT_OPENED, n as u8)?),
        });
    }
    parts.end().then_some(all)
}

pub fn sealed(record: &[u8]) -> Zeroizing<Vec<u8>> {
    written(&[0], |to| to(record))
}

pub fn read_sealed(mut parts: Parts<&[u8]>) -> Option<Vec<u8>> {
    let record = parts.next(SECRET_NATIVE_RECORD_WRITTEN_MAX_BYTES)?.to_vec();
    parts.end().then_some(record)
}

/// The number of `one` in `all`, from 1 on.
fn number<T: PartialEq>(all: &[T], one: T) -> u8 {
    let place = all.iter().position(|each| *each == one);
    place.map_or(u8::MAX, |place| place as u8 + 1)
}

fn at<T: Copy>(all: &[T], number: u8) -> Option<T> {
    all.get(usize::from(number).checked_sub(1)?).copied()
}

// ── Parts ────────────────────────────────────────────────────────────

/// `begins`, and then each part that `says` gives, in memory that is taken once and overwritten
/// when it is dropped: so `says` is asked twice, and the first time only how long they are.
fn written(begins: &[u8], says: impl Fn(&mut dyn FnMut(&[u8]))) -> Zeroizing<Vec<u8>> {
    let mut long = begins.len();
    says(&mut |part| long += 4 + part.len());
    let mut all = Zeroizing::new(Vec::with_capacity(long));
    all.extend_from_slice(begins);
    says(&mut |part| {
        all.extend_from_slice(&(part.len() as u32).to_be_bytes());
        all.extend_from_slice(part);
    });
    all
}

/// The parts that are left to read.
pub struct Parts<R>(R);

impl<R: Read> Parts<R> {
    /// The next one, of at most `most` bytes.
    fn next(&mut self, most: usize) -> Option<Zeroizing<Vec<u8>>> {
        let mut length = [0; 4];
        self.0.read_exact(&mut length).ok()?;
        let length = usize::try_from(u32::from_be_bytes(length)).ok()?;
        if length > most {
            return None;
        }
        let mut part = Zeroizing::new(vec![0; length]);
        self.0.read_exact(&mut part).ok()?;
        Some(part)
    }

    /// The next one, of `N` bytes and no other number.
    fn exactly<const N: usize>(&mut self) -> Option<Zeroizing<[u8; N]>> {
        let part = self.next(N)?;
        Some(Zeroizing::new(part.as_slice().try_into().ok()?))
    }

    /// The next one, as a number of at most `most`, in one byte.
    fn count(&mut self, most: usize) -> Option<usize> {
        let count = usize::from(self.exactly::<1>()?[0]);
        (count <= most).then_some(count)
    }

    fn name(&mut self) -> Option<String> {
        String::from_utf8(self.next(NAME_MAX_BYTES)?.to_vec()).ok()
    }

    /// At most `most` records, each of at most `long` bytes, with their names.
    fn named(&mut self, most: usize, long: usize) -> Option<Vec<Named>> {
        let count = self.count(most)?;
        let one = |_| Some((self.name()?, self.next(long)?.to_vec()));
        (0..count).map(one).collect()
    }

    /// Whether nothing comes after the last one.
    fn end(&mut self) -> bool {
        let more = self.0.read_exact(&mut [0]);
        more.is_err_and(|e| e.kind() == io::ErrorKind::UnexpectedEof)
    }
}

#[cfg(test)]
mod tests;
