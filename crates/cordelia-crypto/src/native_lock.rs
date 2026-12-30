//! The native lock's records, and the one function that judges them (decision
//! 2026-12-22 (native lock), rules 1, 3 and 4).
//!
//! A person with no vault keeps the values of their secrets in Cordelia
//! itself. Each stands in the channel `:secrets`, sealed to the person's
//! openers: each device whose chip keeps a seed for secrets, and the recovery
//! phrase. There are three records. A number is eight bytes, the higher byte
//! first.
//!
//! **The phrase's word** for an opener ([`Word`]), 138 bytes. It stands inside
//! each of the two others:
//!
//! ```text
//! date       8    when the phrase gave it, in seconds since 1970
//! whose      32   the key of the device whose the opener is, or the phrase's
//!                 own signing key for the phrase
//! of         1    1 a device's, 2 the person's own
//! keeper     1    what keeps the seed: 1 a TPM, 2 a Secure Enclave, 3 the
//!                 recovery phrase
//! opener     32   the opener's key
//! signature  64   the phrase's, over `cordelia v2 opener` and all of the above
//! ```
//!
//! **An opener's record** ([`Opener`]), 1,388 bytes, under `opener/` and the
//! device's key, or `opener/phrase`:
//!
//! ```text
//! form       1    1
//! word       138  the phrase's word for it
//! kem        1249 the opener's ML-KEM key, which the opener signed
//! ```
//!
//! **A value's record** ([`Native`]), 212 to 42,436 bytes, under `value/` and
//! the secret's name:
//!
//! ```text
//! form       1    1
//! word       138  the phrase's word for the opener that wrote it
//! date       8    when the value was set, in seconds since 1970
//! count      1    how many copies: 0 to 8. None is a name that was removed
//! copies          for each: the opener's key (32), a length (2), and the
//!                 value in a hybrid seal to that opener
//! signature  64   the writer's, over `cordelia v2 secret signed`, the
//!                 SHA-256 of the entry's name, and all of the above
//! ```
//!
//! - **So a value stands by the phrase's public key alone.** Whoever holds that
//!   can judge it, whichever devices came or went since, and with no secret.
//! - **The name is the whole name of the entry,** `value/` with it, in the
//!   signature and in each seal's purpose. A record that was made for one name
//!   is none under another, nor under a name of a later kind.
//! - **A byte that this version does not know in `of` or `keeper` changes
//!   nothing:** the phrase has signed it (rule 3). A form that it does not know
//!   does not stand: a later form goes under another name (rule 7).
//!
//! **[`judge`] is the one function that says what counts** (rule 4), wherever an
//! entry comes in.
//!
//! Pure functions: nothing here reads a clock, a file or a chip.

use cordelia_core::protocol::{
    HYBRID_SEAL_OVERHEAD_BYTES, LABEL_OPENER, LABEL_SECRET_SIGNED, SECRET_DATE_AHEAD_MAX_SECS,
    SECRET_FORM_NATIVE, SECRET_FORM_OPENER, SECRET_KEEPER_PHRASE, SECRET_NATIVE_VALUE_MAX_BYTES,
    SECRET_OPENER_OF_A_DEVICE, SECRET_OPENER_OF_THE_PERSON, SECRET_OPENER_PREFIX,
    SECRET_OPENERS_MAX, SECRET_PHRASE_OPENER_NAME, SECRET_VALUE_PREFIX, SECRET_WORD_BYTES,
};
use cordelia_core::secrets::SecretName;
use zeroize::Zeroizing;

use crate::CryptoError;
use crate::bech32::encode_public_key;
use crate::entry::Value;
use crate::hybrid::{self, KemPublicKey, Purpose};
use crate::identity::{
    NodeIdentity, SignedKemKey, is_usable_public_key, verify_signature, x25519_pub_from_ed25519_pub,
};

const SIGNATURE_BYTES: usize = 64;

/// The most bytes of one copy: a value's most, sealed.
const COPY_MAX_BYTES: usize = HYBRID_SEAL_OVERHEAD_BYTES + SECRET_NATIVE_VALUE_MAX_BYTES;

// ── The phrase's word ────────────────────────────────────────────────

/// Whose an opener is, as the phrase is asked to say it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Whose {
    /// A device's, by its key. `keeper` is what keeps the seed:
    /// `SECRET_KEEPER_TPM` or `SECRET_KEEPER_ENCLAVE`.
    Device { key: [u8; 32], keeper: u8 },
    /// The person's own: the recovery phrase itself.
    ThePhrase,
}

/// The phrase's word for one opener (rule 3). **There is none that the phrase
/// did not sign:** it is made with the phrase ([`Word::by`]), or read with the
/// phrase's public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Word {
    date: u64,
    whose: [u8; 32],
    of: u8,
    keeper: u8,
    opener: [u8; 32],
    signature: [u8; SIGNATURE_BYTES],
}

impl Word {
    /// What `phrase`, the phrase's signing key, says at `date` of the opener
    /// whose key is `opener`.
    pub fn by(phrase: &NodeIdentity, date: u64, whose: Whose, opener: &[u8; 32]) -> Self {
        let (whose, of, keeper) = match whose {
            Whose::Device { key, keeper } => (key, SECRET_OPENER_OF_A_DEVICE, keeper),
            Whose::ThePhrase => (
                phrase.public_key(),
                SECRET_OPENER_OF_THE_PERSON,
                SECRET_KEEPER_PHRASE,
            ),
        };
        let mut word = Self {
            date,
            whose,
            of,
            keeper,
            opener: *opener,
            signature: [0; SIGNATURE_BYTES],
        };
        word.signature = phrase.sign(&word.signed());
        word
    }

    /// What the phrase signs: the label, and every field.
    fn signed(&self) -> Vec<u8> {
        [
            LABEL_OPENER,
            &self.date.to_be_bytes(),
            &self.whose,
            &[self.of, self.keeper],
            &self.opener,
        ]
        .concat()
    }

    /// The word as each record holds it.
    pub fn to_bytes(&self) -> Vec<u8> {
        [&self.signed()[LABEL_OPENER.len()..], &self.signature].concat()
    }

    /// The word in `bytes`, where the phrase whose key is `phrase_key` signed
    /// it, for a key that only its holder can sign with.
    fn read(phrase_key: &[u8; 32], bytes: &[u8; SECRET_WORD_BYTES]) -> Option<Self> {
        let (date, rest) = bytes.split_first_chunk()?;
        let (whose, rest) = rest.split_first_chunk()?;
        let ([of, keeper], rest) = rest.split_first_chunk()?;
        let (opener, signature) = rest.split_first_chunk()?;
        let word = Self {
            date: u64::from_be_bytes(*date),
            whose: *whose,
            of: *of,
            keeper: *keeper,
            opener: *opener,
            signature: signature.try_into().ok()?,
        };
        (verify_signature(phrase_key, &word.signed(), &word.signature)
            && is_usable_public_key(&word.opener))
        .then_some(word)
    }

    /// When the phrase gave it, in seconds.
    pub fn date(&self) -> u64 {
        self.date
    }

    /// The key of the device whose the opener is, or the phrase's own.
    pub fn whose(&self) -> &[u8; 32] {
        &self.whose
    }

    /// The device that the opener counts with: it counts for as long as the
    /// device does. `None` for one that is the person's own, and for a kind
    /// that this version does not know: the phrase has signed for it, and no
    /// device's removal takes it out (rule 3).
    pub fn device(&self) -> Option<&[u8; 32]> {
        (self.of == SECRET_OPENER_OF_A_DEVICE).then_some(&self.whose)
    }

    /// What keeps the seed (`SECRET_KEEPER_TPM` and the others). To be shown,
    /// and nothing goes by it (rule 3).
    pub fn keeper(&self) -> u8 {
        self.keeper
    }

    /// The opener's key.
    pub fn opener(&self) -> &[u8; 32] {
        &self.opener
    }

    /// The name of the entry that holds this opener's record: `opener/phrase`
    /// for the phrase whose key is `phrase_key`, and else `opener/` with whose
    /// it is.
    pub fn entry_name(&self, phrase_key: &[u8; 32]) -> Result<String, CryptoError> {
        if self.whose == *phrase_key {
            return Ok(SECRET_PHRASE_OPENER_NAME.into());
        }
        let whose = encode_public_key(&self.whose)?;
        Ok(format!("{SECRET_OPENER_PREFIX}{whose}"))
    }
}

// ── An opener's record ───────────────────────────────────────────────

/// An opener, as whoever seals to it reads its record (rule 3).
#[derive(Debug, Clone)]
pub struct Opener {
    word: Word,
    is_the_phrase: bool,
    x25519: [u8; 32],
    kem: KemPublicKey,
}

impl Opener {
    /// The bytes of the record of `opener`, for which the phrase gave `word`.
    pub fn record(word: &Word, opener: &NodeIdentity) -> Result<Vec<u8>, CryptoError> {
        is_for(word, opener)?;
        let kem = opener.signed_kem_key()?;
        Ok([&[SECRET_FORM_OPENER][..], &word.to_bytes(), &kem.to_bytes()].concat())
    }

    /// The opener whose record stands under `name`, for the phrase whose key
    /// is `phrase_key`. `None` where the record is of another form or length,
    /// where the phrase did not sign its word, where the word is for another
    /// name, or where the opener did not sign the ML-KEM key.
    pub fn read(phrase_key: &[u8; 32], name: &str, record: &[u8]) -> Option<Self> {
        let (&SECRET_FORM_OPENER, rest) = record.split_first()? else {
            return None;
        };
        let (word, kem) = rest.split_first_chunk()?;
        let word = Word::read(phrase_key, word)?;
        if word.entry_name(phrase_key).ok()? != name {
            return None;
        }
        Some(Self {
            word,
            is_the_phrase: word.whose == *phrase_key,
            x25519: x25519_pub_from_ed25519_pub(&word.opener)?,
            kem: SignedKemKey::from_bytes(kem)?.key_of(&word.opener)?,
        })
    }

    pub fn word(&self) -> &Word {
        &self.word
    }

    /// Whether this is the recovery phrase.
    pub fn is_the_phrase(&self) -> bool {
        self.is_the_phrase
    }
}

/// Refuse a word that is not for the key that is about to sign with it.
fn is_for(word: &Word, opener: &NodeIdentity) -> Result<(), CryptoError> {
    match word.opener == opener.public_key() {
        true => Ok(()),
        false => Err(refused("the phrase's word is for another opener")),
    }
}

fn refused(why: &str) -> CryptoError {
    CryptoError::InvalidMessage(why.into())
}

// ── A value's record ─────────────────────────────────────────────────

/// The hash that a value's signature and its seals are bound to: of the whole
/// name of its entry. `None` where that is not `value/` and a secret's name.
fn hash_of(name: &str) -> Option<[u8; 32]> {
    SecretName::of(name.strip_prefix(SECRET_VALUE_PREFIX)?).ok()?;
    Some(crate::sha256(name.as_bytes()))
}

/// Why an opener could not open a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NotOpened {
    #[error("the value has no copy for this opener")]
    NoCopy,
    #[error("the copy for this opener does not open")]
    DidNotOpen,
}

/// A value's record that stands: an opener signed it, and the phrase signed for
/// that opener (rule 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Native<'a> {
    writer: Word,
    date: u64,
    name_hash: [u8; 32],
    copies: Vec<(&'a [u8; 32], &'a [u8])>,
}

impl<'a> Native<'a> {
    /// The bytes of the record of `value`, set at `date` by `writer`, for which
    /// the phrase gave `word`, under `name`: sealed to each of `to`.
    ///
    /// Refused: a value of no bytes or of more than
    /// `SECRET_NATIVE_VALUE_MAX_BYTES`, more openers than `SECRET_OPENERS_MAX`,
    /// one of them twice, and **openers without the recovery phrase among them**
    /// (rule 3): the loss of the chips would be the loss of the value.
    pub fn set(
        writer: &NodeIdentity,
        word: &Word,
        name: &str,
        date: u64,
        value: &[u8],
        to: &[Opener],
    ) -> Result<Vec<u8>, CryptoError> {
        let name_hash = hash_of(name).ok_or_else(|| refused("not the name of a value"))?;
        if value.is_empty() || value.len() > SECRET_NATIVE_VALUE_MAX_BYTES {
            return Err(refused("a value is 1 to 4,096 bytes"));
        }
        if !to.iter().any(Opener::is_the_phrase) {
            return Err(refused("the recovery phrase is not among the openers"));
        }
        let mut copies: Vec<([u8; 32], Vec<u8>)> = Vec::new();
        for one in to {
            let key = one.word.opener;
            if copies.len() == SECRET_OPENERS_MAX || copies.iter().any(|(to, _)| *to == key) {
                return Err(refused("too many openers, or one of them twice"));
            }
            let purpose = Purpose::secret_value(&key, &name_hash);
            copies.push((key, hybrid::seal(&one.x25519, &one.kem, &purpose, value)?));
        }
        Self::signed(writer, word, &name_hash, date, &copies)
    }

    /// The bytes of the record that `name` was removed at `date`, by `writer`:
    /// one with no copy (rule 1).
    pub fn removed(
        writer: &NodeIdentity,
        word: &Word,
        name: &str,
        date: u64,
    ) -> Result<Vec<u8>, CryptoError> {
        let name_hash = hash_of(name).ok_or_else(|| refused("not the name of a value"))?;
        Self::signed(writer, word, &name_hash, date, &[])
    }

    /// The record with these copies, signed.
    pub(crate) fn signed(
        writer: &NodeIdentity,
        word: &Word,
        name_hash: &[u8; 32],
        date: u64,
        copies: &[([u8; 32], Vec<u8>)],
    ) -> Result<Vec<u8>, CryptoError> {
        is_for(word, writer)?;
        let too_long = |_| refused("a count or a length that its bytes do not hold");
        let mut record = vec![SECRET_FORM_NATIVE];
        record.extend(word.to_bytes());
        record.extend(date.to_be_bytes());
        record.push(u8::try_from(copies.len()).map_err(too_long)?);
        for (to, sealed) in copies {
            record.extend(to);
            record.extend(u16::try_from(sealed.len()).map_err(too_long)?.to_be_bytes());
            record.extend(sealed);
        }
        let signature = writer.sign(&bound_to(name_hash, &record));
        record.extend(signature);
        Ok(record)
    }

    /// The value whose record stands under `name`, for the phrase whose key is
    /// `phrase_key`. `None` where the record is of another form, is cut or has
    /// more after its end, has more copies than openers can be, one that no
    /// value gives or two for one opener, where the phrase did not sign its
    /// word, or where the opener of that word did not sign this record for this
    /// name.
    ///
    /// Every count and length is held against its bound before anything is read
    /// or kept by it.
    pub fn read(phrase_key: &[u8; 32], name: &str, record: &'a [u8]) -> Option<Self> {
        let name_hash = hash_of(name)?;
        let (said, signature) = record.split_last_chunk::<SIGNATURE_BYTES>()?;
        let (&SECRET_FORM_NATIVE, rest) = said.split_first()? else {
            return None;
        };
        let (word, rest) = rest.split_first_chunk()?;
        let (date, rest) = rest.split_first_chunk()?;
        let (count, mut rest) = rest.split_first()?;
        let count = usize::from(*count);
        if count > SECRET_OPENERS_MAX {
            return None;
        }
        let mut copies: Vec<(&[u8; 32], &[u8])> = Vec::with_capacity(count);
        for _ in 0..count {
            let (to, more) = rest.split_first_chunk()?;
            let (length, more) = more.split_first_chunk()?;
            let length = usize::from(u16::from_be_bytes(*length));
            // A copy of a value of no bytes is none.
            if length <= HYBRID_SEAL_OVERHEAD_BYTES
                || length > COPY_MAX_BYTES
                || copies.iter().any(|(one, _)| *one == to)
            {
                return None;
            }
            let (sealed, more) = more.split_at_checked(length)?;
            copies.push((to, sealed));
            rest = more;
        }
        if !rest.is_empty() {
            return None;
        }
        let writer = Word::read(phrase_key, word)?;
        verify_signature(&writer.opener, &bound_to(&name_hash, said), signature).then_some(Self {
            writer,
            date: u64::from_be_bytes(*date),
            name_hash,
            copies,
        })
    }

    /// The phrase's word for the opener that sealed it last.
    pub fn writer(&self) -> &Word {
        &self.writer
    }

    /// When the value was set, in seconds.
    pub fn date(&self) -> u64 {
        self.date
    }

    /// Whether the name was removed: there is no copy.
    pub fn is_removed(&self) -> bool {
        self.copies.is_empty()
    }

    /// The key of each opener that has a copy.
    pub fn sealed_to(&self) -> impl Iterator<Item = &'a [u8; 32]> + '_ {
        self.copies.iter().map(|(to, _)| *to)
    }

    /// The value, as `opener` opens its own copy, in memory that is
    /// overwritten when it is dropped.
    pub fn open(&self, opener: &NodeIdentity) -> Result<Zeroizing<Vec<u8>>, NotOpened> {
        let key = opener.public_key();
        let copy = self.copies.iter().find(|(to, _)| **to == key);
        let (_, sealed) = copy.ok_or(NotOpened::NoCopy)?;
        let kem = opener.kem_secret_key().map_err(|_| NotOpened::DidNotOpen)?;
        let x25519 = Zeroizing::new(opener.x25519_private_key());
        let purpose = Purpose::secret_value(&key, &self.name_hash);
        hybrid::open(&x25519, &kem, &purpose, sealed).map_err(|_| NotOpened::DidNotOpen)
    }
}

/// What the writer of a value's record signs: the label, the hash of the
/// entry's name, and the record up to the signature.
fn bound_to(name_hash: &[u8; 32], record: &[u8]) -> Vec<u8> {
    [LABEL_SECRET_SIGNED, name_hash, record].concat()
}

// ── The judge ────────────────────────────────────────────────────────

/// Whether the entry `name` of the channel `:secrets` is one that [`judge`]
/// judges, and no other rule of the channel (rule 4).
pub fn is_judged(name: &str) -> bool {
    name.starts_with(SECRET_VALUE_PREFIX) || name.starts_with(SECRET_OPENER_PREFIX)
}

/// What [`judge`] says of an entry that comes in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Judged {
    /// It stands, and counts over what the device holds, or the device holds
    /// nothing that stands. It is stored.
    Later,
    /// It stands, and what the device holds counts: that is later, or is the
    /// very same.
    NotLater,
    /// It would count, but for its date, which is more than a day ahead of the
    /// agreed time. It is not stored. `date` is the later of its dates, and `by`
    /// says whose the opener is that wrote it.
    NotYet { date: u64, by: [u8; 32] },
    /// No opener signed it, or it is of no form that this version knows, or it
    /// is for another name. Such is every text and every ordinary delete. It is
    /// not stored.
    DoesNotStand,
}

/// A record that stands under its name.
struct Standing {
    /// What decides which of two counts, the greater winning: the date, the
    /// date of the writer's word, and the hash of the bytes. An opener's record
    /// has one date, that of its word.
    place: (u64, u64, Option<[u8; 32]>),
    /// Whose the opener is that wrote it.
    by: [u8; 32],
}

fn standing(phrase_key: &[u8; 32], name: &str, value: &Value) -> Option<Standing> {
    let Value::Other(record) = value else {
        return None;
    };
    let (date, word) = match name.starts_with(SECRET_OPENER_PREFIX) {
        true => {
            let word = Opener::read(phrase_key, name, record)?.word;
            (word.date, word)
        }
        false => {
            let native = Native::read(phrase_key, name, record)?;
            (native.date, native.writer)
        }
    };
    Some(Standing {
        place: (date, word.date, value.hash()),
        by: word.whose,
    })
}

/// Judge an entry that comes in under `name` ([`is_judged`]) with the value
/// `came`, by whichever door (rule 4). `phrase_key` is the public key of the
/// phrase that the device follows, `held` what counts on this device under that
/// name, and `agreed` the time that another node agreed to, in seconds.
///
/// - **Of two, the one with the later date counts.** Of two with one date, the
///   one whose writer's word is later, and then the one whose bytes have the
///   higher hash. So any two devices that saw the same entries end with the same
///   one, in whichever order they came.
/// - **It goes by no revision.** A device that counts can put an old seal, or the
///   very one that is held, at the highest revision that there is. Were that news,
///   nobody could set the value again until the next change of devices.
/// - **Neither date may be more than a day ahead** (`SECRET_DATE_AHEAD_MAX_SECS`)
///   of what would count here. A value whose writer's word is dated far ahead
///   would else win every tie, and no `setup` could seal it to a new opener.
/// - **Without an agreed time nothing new counts.** What this device holds is
///   not judged by the time again: it was, when it came.
pub fn judge(
    phrase_key: &[u8; 32],
    name: &str,
    came: &Value,
    held: Option<&Value>,
    agreed: Option<i64>,
) -> Judged {
    let Some(stands) = standing(phrase_key, name, came) else {
        return Judged::DoesNotStand;
    };
    let (date, word, _) = stands.place;
    if let Some(held) = held.and_then(|held| standing(phrase_key, name, held)) {
        if stands.place <= held.place {
            return Judged::NotLater;
        }
        if (date, word) == (held.place.0, held.place.1) {
            return Judged::Later;
        }
    }
    let latest = agreed
        .and_then(|at| u64::try_from(at).ok())
        .map(|at| at.saturating_add(SECRET_DATE_AHEAD_MAX_SECS));
    let date = date.max(word);
    match latest {
        Some(latest) if date <= latest => Judged::Later,
        _ => Judged::NotYet {
            date,
            by: stands.by,
        },
    }
}

/// Of `held`, each of which a device holds under `name`, the place of the one
/// that counts, by the order of [`judge`]. Each was judged when it came, so no
/// time is asked. `None` where none of them stands.
pub fn which_counts<'a>(
    phrase_key: &[u8; 32],
    name: &str,
    held: impl IntoIterator<Item = &'a Value>,
) -> Option<usize> {
    let places = held.into_iter().enumerate();
    places
        .filter_map(|(at, value)| Some((standing(phrase_key, name, value)?.place, at)))
        // Of two that are one value, the first.
        .max_by_key(|(place, at)| (*place, std::cmp::Reverse(*at)))
        .map(|(_, at)| at)
}

#[cfg(test)]
mod tests;
