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
//! **A value's record** ([`Native`]), 245 to 14,097 bytes, under `value/` and
//! the secret's name. The value is sealed once, under a key of its own, and that
//! key to each opener:
//!
//! ```text
//! form       1    1
//! word       138  the phrase's word for the opener that signed the record
//! set by     32   the key of the device that set the value
//! asks       1    what the secret asks before it opens: 1 is nothing
//! date       8    when the value was set, in seconds since 1970
//! count      1    how many copies: 1 to 8. 0 is a name that was removed, and
//!                 then the signature follows
//! key hash   32   the SHA-256 of the value's key
//! value           what is left: the value under its key (AES-256-GCM), 28
//!                 bytes longer than it, bound to `cordelia v2 secret value`,
//!                 the hash of the entry's name and all of the above
//! copies          for each: the opener's key (32), and the value's key in a
//!                 hybrid seal to that opener (1,180)
//! signature  64   the opener's, over `cordelia v2 secret signed`, the hash of
//!                 the entry's name and all of the above
//! ```
//!
//! - **So a value stands by the phrase's public key alone.** Whoever holds that
//!   can judge it, whichever devices came or went since, and with no secret.
//! - **The name is the whole name of the entry,** `value/` with it, by its SHA-256.
//!   A record that was made for one name is none under another.
//! - **A device's opener signs for its own device alone:** `set by` is that device.
//!   Only an opener of the person's own, as the phrase is, can say that another set
//!   the value: so `setup` seals it again, and nobody says it falsely.
//! - **All who can open it read one value,** or see that their copy does not open:
//!   each checks the key's hash first. That the phrase's copy opens only the phrase
//!   can tell.
//! - **A byte that this version does not know in `of` or `keeper` changes
//!   nothing:** the phrase has signed it (rule 3). In `asks` too, but for one thing:
//!   this version does not open such a value. A form that it does not know does not
//!   stand: a later form goes under another name (rule 7).
//!
//! **[`judge`] is the one function that says what counts** (rule 4), wherever an
//! entry comes in.
//!
//! Pure functions: nothing here reads a clock, a file or a chip.

use std::collections::BTreeSet;

use cordelia_core::protocol::{
    ITEM_SEAL_OVERHEAD_BYTES, LABEL_OPENER, LABEL_SECRET_SIGNED, LABEL_SECRET_VALUE,
    SECRET_ASKS_NOTHING, SECRET_COPY_BYTES, SECRET_DATE_AHEAD_MAX_SECS, SECRET_FORM_NATIVE,
    SECRET_FORM_OPENER, SECRET_KEEPER_PHRASE, SECRET_NATIVE_VALUE_MAX_BYTES,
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
    #[error("a newer version of Cordelia set this value")]
    OfALaterVersion,
}

/// A value's record that stands: an opener signed it, and the phrase signed for
/// that opener (rule 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Native<'a> {
    signer: Word,
    set_by: [u8; 32],
    asks: u8,
    date: u64,
    name_hash: [u8; 32],
    /// `None` for a name that was removed.
    sealed: Option<Sealed<'a>>,
}

/// The value in a record, and its key for each opener.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Sealed<'a> {
    /// The record up to the value, which the seal of it is bound to.
    above: &'a [u8],
    key_hash: &'a [u8; 32],
    value: &'a [u8],
    copies: Vec<(&'a [u8; 32], &'a [u8])>,
}

impl<'a> Native<'a> {
    /// The bytes of the record of `value`, set at `date` under `name` by the opener
    /// `signer`, for which the phrase gave `word`: sealed to each of `to`.
    ///
    /// Refused: a value of no bytes or of more than
    /// `SECRET_NATIVE_VALUE_MAX_BYTES`, more openers than `SECRET_OPENERS_MAX`,
    /// one of them twice, and **openers without the recovery phrase among them**
    /// (rule 3): the loss of the chips would be the loss of the value.
    pub fn set(
        signer: &NodeIdentity,
        word: &Word,
        name: &str,
        date: u64,
        value: &[u8],
        to: &[Opener],
    ) -> Result<Vec<u8>, CryptoError> {
        Self::sealed((signer, word), name, (&word.whose, date), value, to)
    }

    /// The bytes of the record that `name` was removed at `date`, by the opener
    /// `signer`: one with no value (rule 1).
    pub fn removed(
        signer: &NodeIdentity,
        word: &Word,
        name: &str,
        date: u64,
    ) -> Result<Vec<u8>, CryptoError> {
        let name_hash = hash_of(name).ok_or_else(|| refused("not the name of a value"))?;
        let said = head(word, &word.whose, SECRET_ASKS_NOTHING, date, 0);
        signed((signer, word), &name_hash, said)
    }

    /// The bytes of this value, which stands under `name`, sealed again to each of
    /// `to` by `phrase`, the recovery phrase as an opener, for which it gave `word`
    /// (rule 3): **the date, and who set it, stay.** Refused by any opener that is a
    /// device's.
    pub fn sealed_again(
        &self,
        phrase: &NodeIdentity,
        word: &Word,
        name: &str,
        to: &[Opener],
    ) -> Result<Vec<u8>, CryptoError> {
        if word.device().is_some() || hash_of(name) != Some(self.name_hash) {
            return Err(refused("a device's opener, or another name"));
        }
        let value = self.open(phrase).map_err(|why| refused(&why.to_string()))?;
        Self::sealed((phrase, word), name, (&self.set_by, self.date), &value, to)
    }

    fn sealed(
        signer: (&NodeIdentity, &Word),
        name: &str,
        (set_by, date): (&[u8; 32], u64),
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
        let keys: BTreeSet<&[u8; 32]> = to.iter().map(|one| &one.word.opener).collect();
        if keys.len() != to.len() || to.len() > SECRET_OPENERS_MAX {
            return Err(refused("too many openers, or one of them twice"));
        }
        let key = Zeroizing::new(crate::generate_psk()?);
        let count = to.len() as u8;
        let mut said = head(signer.1, set_by, SECRET_ASKS_NOTHING, date, count);
        said.extend(crate::sha256(&*key));
        let bound = bound_to(LABEL_SECRET_VALUE, &name_hash, &said);
        said.extend(crate::item_encrypt(&key, value, &bound)?);
        for one in to {
            let purpose = Purpose::secret_key(&one.word.opener, &name_hash);
            said.extend(one.word.opener);
            said.extend(hybrid::seal(&one.x25519, &one.kem, &purpose, &*key)?);
        }
        signed(signer, &name_hash, said)
    }

    /// The value whose record stands under `name`, for the phrase whose key is
    /// `phrase_key`. `None` where the record is of another form, is cut or has
    /// more after its end, has more copies than openers can be or two for one
    /// opener, has a value of no length that one gives, asks for what is no number,
    /// where the phrase did not sign its word, where the opener of that word did not
    /// sign this record for this name, or where that is a device's and another
    /// device is said to have set it.
    ///
    /// The count and the length are held against their bounds before anything is
    /// read or kept by them.
    pub fn read(phrase_key: &[u8; 32], name: &str, record: &'a [u8]) -> Option<Self> {
        let name_hash = hash_of(name)?;
        let (said, signature) = record.split_last_chunk::<SIGNATURE_BYTES>()?;
        let (&SECRET_FORM_NATIVE, rest) = said.split_first()? else {
            return None;
        };
        let (word, rest) = rest.split_first_chunk()?;
        let (set_by, rest) = rest.split_first_chunk()?;
        let (&asks, rest) = rest.split_first()?;
        let (date, rest) = rest.split_first_chunk()?;
        let (&count, rest) = rest.split_first()?;
        let sealed = match count {
            0 if rest.is_empty() => None,
            0 => return None,
            _ => Some(Sealed::read(said, rest, usize::from(count))?),
        };
        let signer = Word::read(phrase_key, word)?;
        let bound = bound_to(LABEL_SECRET_SIGNED, &name_hash, said);
        (asks != 0
            && signer.device().is_none_or(|device| device == set_by)
            && verify_signature(&signer.opener, &bound, signature))
        .then_some(Self {
            signer,
            set_by: *set_by,
            asks,
            date: u64::from_be_bytes(*date),
            name_hash,
            sealed,
        })
    }

    /// The phrase's word for the opener that signed the record.
    pub fn signer(&self) -> &Word {
        &self.signer
    }

    /// The key of the device that set the value, or that removed the name.
    pub fn set_by(&self) -> &[u8; 32] {
        &self.set_by
    }

    /// When the value was set, in seconds.
    pub fn date(&self) -> u64 {
        self.date
    }

    /// Whether the secret asks for something before it opens that this version does
    /// not know. It is judged, kept and carried as any other. This version does not
    /// open it, seal it again, or write over it (rule 5).
    pub fn is_of_a_later_version(&self) -> bool {
        self.asks != SECRET_ASKS_NOTHING
    }

    /// Whether the name was removed.
    pub fn is_removed(&self) -> bool {
        self.sealed.is_none()
    }

    /// The key of each opener that has a copy.
    pub fn sealed_to(&self) -> impl Iterator<Item = &'a [u8; 32]> + '_ {
        let copies = self.sealed.iter().flat_map(|sealed| &sealed.copies);
        copies.map(|(to, _)| *to)
    }

    /// The value, as `opener` opens it by its own copy, in memory that is
    /// overwritten when it is dropped.
    pub fn open(&self, opener: &NodeIdentity) -> Result<Zeroizing<Vec<u8>>, NotOpened> {
        if self.is_of_a_later_version() {
            return Err(NotOpened::OfALaterVersion);
        }
        let own = opener.public_key();
        let sealed = self.sealed.as_ref().ok_or(NotOpened::NoCopy)?;
        let copy = sealed.copies.iter().find(|(to, _)| **to == own);
        let (_, copy) = copy.ok_or(NotOpened::NoCopy)?;
        let opens = || -> Result<Zeroizing<Vec<u8>>, CryptoError> {
            let kem = opener.kem_secret_key()?;
            let x25519 = Zeroizing::new(opener.x25519_private_key());
            let purpose = Purpose::secret_key(&own, &self.name_hash);
            let key = hybrid::open(&x25519, &kem, &purpose, copy)?;
            // Before anything is opened under it: else one copy could hold another
            // key, under which the value reads as something else.
            let key: &[u8; 32] = key[..]
                .try_into()
                .ok()
                .filter(|key: &&[u8; 32]| crate::sha256(*key) == *sealed.key_hash)
                .ok_or_else(|| refused("the copy is of another key"))?;
            let bound = bound_to(LABEL_SECRET_VALUE, &self.name_hash, sealed.above);
            crate::item_decrypt(key, sealed.value, &bound)
        };
        opens().map_err(|_| NotOpened::DidNotOpen)
    }
}

impl<'a> Sealed<'a> {
    /// What follows the count in `said`, a record without its signature: `rest`,
    /// with `count` copies. The value is what the copies leave of it.
    fn read(said: &'a [u8], rest: &'a [u8], count: usize) -> Option<Self> {
        if count > SECRET_OPENERS_MAX {
            return None;
        }
        let (key_hash, rest) = rest.split_first_chunk()?;
        let length = rest.len().checked_sub(count * SECRET_COPY_BYTES)?;
        // A value of no bytes is none.
        let of_a_value = length.checked_sub(ITEM_SEAL_OVERHEAD_BYTES)?;
        if of_a_value == 0 || of_a_value > SECRET_NATIVE_VALUE_MAX_BYTES {
            return None;
        }
        let (value, copies) = rest.split_at(length);
        let (copies, _) = copies.as_chunks::<SECRET_COPY_BYTES>();
        let split = |copy: &'a [u8; SECRET_COPY_BYTES]| copy.split_first_chunk();
        let copies: Vec<_> = copies.iter().filter_map(split).collect();
        let keys: BTreeSet<&[u8; 32]> = copies.iter().map(|(to, _)| *to).collect();
        (keys.len() == count).then_some(Self {
            above: &said[..said.len() - rest.len()],
            key_hash,
            value,
            copies,
        })
    }
}

/// A record up to its count.
fn head(word: &Word, set_by: &[u8; 32], asks: u8, date: u64, count: u8) -> Vec<u8> {
    let (word, date) = (word.to_bytes(), date.to_be_bytes());
    let parts: [&[u8]; 6] = [
        &[SECRET_FORM_NATIVE],
        &word,
        set_by,
        &[asks],
        &date,
        &[count],
    ];
    parts.concat()
}

/// `said`, a record without its signature, signed for the name of `name_hash` by the
/// opener that the word is for.
fn signed(
    (signer, word): (&NodeIdentity, &Word),
    name_hash: &[u8; 32],
    mut said: Vec<u8>,
) -> Result<Vec<u8>, CryptoError> {
    is_for(word, signer)?;
    said.extend(signer.sign(&bound_to(LABEL_SECRET_SIGNED, name_hash, &said)));
    Ok(said)
}

/// What a seal or a signature in a value's record is bound to: its label, the hash
/// of the entry's name, and what stands above it.
fn bound_to(label: &[u8], name_hash: &[u8; 32], above: &[u8]) -> Vec<u8> {
    [label, name_hash, above].concat()
}

// ── The judge ────────────────────────────────────────────────────────

/// Whether the entry `name` of the channel `:secrets` is one that [`judge`]
/// judges, and no other rule of the channel (rule 4).
pub fn is_judged(name: &str) -> bool {
    name.starts_with(SECRET_VALUE_PREFIX) || name.starts_with(SECRET_OPENER_PREFIX)
}

/// What a record under one of the lock's names says, where it stands there: what
/// everything that reads the channel goes by, beside its bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stands {
    /// What decides which of two counts, the greater winning: the date, the date
    /// of the word of the opener that signed it, and the hash of the bytes. An
    /// opener's record has one date, that of its word.
    pub place: (u64, u64, Option<[u8; 32]>),
    pub what: What,
    /// Who set it: a device, or the phrase. Of an opener's record whose the opener
    /// is.
    pub by: [u8; 32],
    /// Whether the opener that signed it, or whose record it is, is the person's
    /// own: it goes with no device.
    pub is_the_persons: bool,
}

/// What a record that stands is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum What {
    Value,
    /// That a name was removed.
    Removed,
    Opener,
}

impl Stands {
    /// Of `value`, under `name` ([`is_judged`]), for the phrase whose public key is
    /// `phrase_key`. `None` where no opener signed it, where it is of no form that
    /// this version knows, or is for another name. Such is every text and every
    /// ordinary delete.
    pub fn read(phrase_key: &[u8; 32], name: &str, value: &Value) -> Option<Self> {
        let Value::Other(record) = value else {
            return None;
        };
        let (what, date, word, by) = match name.starts_with(SECRET_OPENER_PREFIX) {
            true => {
                let word = Opener::read(phrase_key, name, record)?.word;
                (What::Opener, word.date, word, word.whose)
            }
            false => {
                let native = Native::read(phrase_key, name, record)?;
                let what = match native.is_removed() {
                    true => What::Removed,
                    false => What::Value,
                };
                (what, native.date, native.signer, native.set_by)
            }
        };
        Some(Self {
            place: (date, word.date, value.hash()),
            what,
            by,
            is_the_persons: word.device().is_none(),
        })
    }

    /// Whether this is the value that `held` is, sealed again since: by an opener of
    /// the person's own, of the same date and set by the same device. Only the phrase
    /// can make one, and what it seals so it has opened: it is nothing new.
    pub fn is_sealed_again(&self, held: &Self) -> bool {
        self.is_the_persons && (self.place.0, self.by) == (held.place.0, held.by)
    }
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
    /// says who set it.
    NotYet { date: u64, by: [u8; 32] },
    /// It does not stand ([`Stands::read`]). It is not stored.
    DoesNotStand,
}

/// Judge an entry that comes in under one of the lock's names, by whichever door
/// (rule 4). `came` is what it says there, `held` what counts on this device under
/// that name, and `agreed` the time that another node agreed to, in seconds.
///
/// - **Of two, the one with the later date counts.** Of two with one date, the one
///   whose signer's word is later, and then the one whose bytes have the higher
///   hash. So any two devices that saw the same entries end with the same one, in
///   whichever order they came.
/// - **It goes by no revision.** A device that counts can put an old seal, or the
///   very one that is held, at the highest revision that there is. Were that news,
///   nobody could set the value again until the next change of devices.
/// - **Neither date may be more than a day ahead** (`SECRET_DATE_AHEAD_MAX_SECS`)
///   of what would count here. A value whose signer's word is dated far ahead would
///   else win every tie, and no `setup` could seal it to a new opener.
/// - **Without an agreed time nothing new counts.** What this device holds is
///   not judged by the time again: it was, when it came.
pub fn judge(came: Option<&Stands>, held: Option<&Stands>, agreed: Option<i64>) -> Judged {
    let Some(came) = came else {
        return Judged::DoesNotStand;
    };
    let (date, word, _) = came.place;
    if let Some(held) = held {
        if came.place <= held.place {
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
        _ => Judged::NotYet { date, by: came.by },
    }
}

#[cfg(test)]
mod tests;
