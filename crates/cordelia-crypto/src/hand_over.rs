//! The hand-over: what a device is handed when it is added (decision
//! 2026-10-04 §6).
//!
//! The device that adds writes one entry in the pair channel it has with
//! the new device, under the name `hand-over`, and the change entry it
//! holds beside it, in three entries named by its hash (decision 2026-12-16
//! (post-quantum seals), rule 16). This module makes and reads what those
//! entries hold, and nothing else of them: when it was made, the statement
//! the adder has applied, the secret and the statement key, sealed to the
//! new device, the change entry, the record of the addition, and, where
//! the adder was itself added since that statement, the record of its own
//! addition.
//!
//! ## Form
//!
//! A length is two bytes and a time is eight, the higher byte first.
//!
//! ```text
//! made           8: when it was made, in seconds, in UTC, by the clock of
//!                the device that adds
//! statement      its length, then the signed statement
//! sealed         1,212: the secret (32) and the statement key (32), in a
//!                hybrid seal to the device it is for, for the purpose
//!                `cordelia v2 hand-over seal`, the adder's key and that
//!                device's key
//! change entry   32: SHA-256 of the change entry as its parts carry it
//! records        1: how many, from 0 to 2; then for each its length and
//!                the signed record
//! ```
//!
//! **The secret and the statement key are never in the clear** in a pair
//! channel, whose secret is X25519 of two public keys: whoever opened that
//! channel with a quantum computer would hold the person secret, and the
//! statement key for every statement after. They are sealed in one hybrid
//! seal, X25519 and ML-KEM-768, to the device the hand-over is for
//! ([`crate::hybrid`]), which only that device opens.
//!
//! The change entry is carried whole, so that the new device can keep it
//! and show it to a relay as every device does (§4.6): its channel's ID,
//! its slot, its two signatures and its content, 65,728 bytes for one of
//! 64 KB, which no longer fits in the hand-over's value of at most 60 KB.
//! So it goes beside it, cut in three, each part in an entry of its own
//! named `hand-over/`, the hash in hex, `/` and the part's number from 0
//! ([`part_name`]); the hand-over names the hash, and the parts are taken
//! only where they join to bytes of that hash. Its author and its revision
//! are the statement's phrase key and number, and are not written a second
//! time. The first record is the record of the addition, and the second
//! the record of the adder's own addition.
//!
//! The time a hand-over was made is part of what it says, and the entry
//! that carries it signs it with the rest: whoever accepts it sets that
//! time beside the time a key was typed. The revision of that entry only
//! orders the hand-overs of one device to another, and can run ahead of
//! any clock.
//!
//! ## What is refused
//!
//! Reading is strict, and a hand-over that is read holds together. Bytes
//! after its end, a part that is missing or cut short, and each of these:
//!
//! - a statement that its phrase's key did not sign;
//! - a seal that this device's keys do not open, for its purpose: it was
//!   made for another device, by another adder, or for nothing;
//! - a change entry whose parts are missing, or do not join to the hash
//!   that the hand-over names;
//! - a secret that the statement does not commit to;
//! - a change entry whose signatures do not hold, or that is not the entry
//!   of that statement: the phrase's key did not write it, it is not in
//!   the change entry's slot of its channel, the statement key does not
//!   open it, or it carries another statement;
//! - a record that its adder did not sign, or that is made under another
//!   statement than the one handed over;
//! - a record that adds a key the statement lists as removed, or one it
//!   already lists as a device: such a key is handed the change with no
//!   record;
//! - a record whose adder neither is a device of the statement nor comes
//!   with the record of its own addition by one: a chain is two long at
//!   most;
//! - a record of the adder's own addition that is not needed, or with no
//!   record of an addition before it.
//!
//! Making one refuses the same, so no hand-over is written that the device
//! it is for would refuse.

use std::fmt;

use cordelia_core::protocol::{
    HAND_OVER_CHANGE_ENTRY_BYTES, HAND_OVER_PART_PREFIX, HAND_OVER_PARTS, HAND_OVER_SEALED_BYTES,
    MAX_ADDITION_BYTES, MAX_HAND_OVER_RECORDS,
};
use zeroize::Zeroize;

use crate::addition::{AdditionError, SignedAddition};
use crate::change_entry::{ChangeEntryError, open_statement};
use crate::entry::{Entry, EntryError};
use crate::hybrid::{self, KemPublicKey, Purpose};
use crate::identity::{NodeIdentity, x25519_pub_from_ed25519_pub};
use crate::statement::{Reader, SignedStatement, StatementError, put_count};

/// Why bytes are not a hand-over, or why one was not made.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HandOverError {
    #[error("the hand-over ends before it is whole")]
    Truncated,

    #[error("there are bytes after the hand-over's end")]
    TrailingBytes,

    #[error("the statement that is handed over is no statement: {0}")]
    Statement(#[from] StatementError),

    #[error("the secret is not the one that the statement commits to")]
    SecretNotCommitted,

    #[error("the change entry that is handed over is no entry: {0}")]
    Entry(#[from] EntryError),

    #[error("the change entry is not the entry of the statement that is handed over")]
    NotTheStatementsEntry,

    #[error("the change entry is not opened: {0}")]
    ChangeEntry(#[from] ChangeEntryError),

    #[error("a hand-over carries at most 2 records, and this carries {0}")]
    TooManyRecords(usize),

    #[error("a record is at most 226 bytes, and this is {0}")]
    RecordLength(usize),

    #[error("a record that is handed over is no record: {0}")]
    Record(#[from] AdditionError),

    #[error("a record is made under another statement than the one that is handed over")]
    RecordUnderAnotherStatement,

    #[error("a record adds a key that the statement lists as removed")]
    AddsARemovedKey,

    #[error("a record adds a key that the statement already lists as a device")]
    AddsAListedKey,

    #[error(
        "the device that adds is no device of the statement, and no record of its own addition comes with it"
    )]
    AdderNotKnown,

    #[error("the record of the adder's own addition is not of the device that adds")]
    NotTheAddersOwn,

    #[error(
        "the adder was itself added by a device that is no device of the statement: a chain is two long at most"
    )]
    ChainTooLong,

    #[error("the record of the adder's own addition is not needed: the statement lists the adder")]
    RecordNotNeeded,

    #[error(
        "the seal of the secret does not open with this device's keys: it was made for another device, by another adder, or for nothing"
    )]
    DidNotOpen,

    #[error("the hand-over is not for the device it would be sealed to")]
    NotForThatDevice,

    #[error("a part of the change entry that the hand-over names is missing")]
    PartMissing,

    #[error("the parts of the change entry do not join to the hash that the hand-over names")]
    NotTheEntryNamed,

    #[error("the device a hand-over is for has a key that nothing can be sealed to")]
    KeyNotUsable,

    #[error("sealing failed: {0}")]
    Seal(String),
}

/// What a hand-over is as it is written (decision 2026-12-16 (post-quantum
/// seals), rule 16): the value of the entry `hand-over`, and each part of
/// the change entry beside it, with its name. The parts hold nothing
/// secret: a change entry's content is sealed, and is at the relays in the
/// phrase's channel too.
#[derive(Clone, PartialEq, Eq)]
pub struct Written {
    pub value: Vec<u8>,
    pub parts: Vec<(String, Vec<u8>)>,
}

impl Written {
    /// The hash that names the parts ([`part_name`]): that of the change
    /// entry they hold, joined.
    pub fn parts_of(&self) -> [u8; 32] {
        crate::sha256(
            &self
                .parts
                .iter()
                .flat_map(|(_, part)| part.iter().copied())
                .collect::<Vec<u8>>(),
        )
    }
}

impl fmt::Debug for Written {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Written")
            .field("value", &self.value.len())
            .field("parts", &self.parts.len())
            .finish()
    }
}

/// The name of part `n` of the change entry whose hash is `hash`, beside a
/// hand-over: `hand-over/`, the hash in hex, `/` and the number.
pub fn part_name(hash: &[u8; 32], n: usize) -> String {
    format!("{HAND_OVER_PART_PREFIX}{}/{n}", hex::encode(hash))
}

/// Whether `name` is the name of a part of a change entry beside a
/// hand-over.
pub fn is_a_part(name: &str) -> bool {
    name.starts_with(HAND_OVER_PART_PREFIX)
}

/// The change entry as its parts carry it: its channel's ID, its slot, its
/// two signatures and its content.
fn entry_bytes(entry: &Entry) -> Vec<u8> {
    [
        &entry.channel[..],
        &entry.slot[..],
        &entry.author_signature[..],
        &entry.channel_signature[..],
        &entry.content[..],
    ]
    .concat()
}

/// What a device is handed when it is added (decision 2026-10-04 §6).
#[derive(Clone, PartialEq, Eq)]
pub struct HandOver {
    /// When the hand-over was made, by the clock of the device that adds:
    /// seconds, in UTC. Any time is in the form: whether it is near
    /// enough to now is for the device that accepts to say.
    pub made_at: u64,
    /// The statement the adder has applied.
    pub statement: SignedStatement,
    /// The person secret of that statement.
    pub secret: [u8; 32],
    /// The statement key of the phrase the adder follows (§4.6).
    pub statement_key: [u8; 32],
    /// The change entry of that statement, whole: the latest the adder
    /// holds.
    pub change_entry: Entry,
    /// The record of the addition. `None` where a key that the statement
    /// already lists is handed the change again.
    pub addition: Option<SignedAddition>,
    /// The record of the adder's own addition, where the adder was itself
    /// added since that statement.
    pub adders_own: Option<SignedAddition>,
}

impl HandOver {
    /// Whether the hand-over holds together: every rule of the module's
    /// documentation.
    pub fn validate(&self) -> Result<(), HandOverError> {
        self.statement.verify()?;
        let statement = &self.statement.statement;
        if !statement.commits_to(&self.secret) {
            return Err(HandOverError::SecretNotCommitted);
        }

        // The change entry is an entry, by the check that needs no key, and
        // it is this statement's. It is opened as a device opens one: the
        // phrase's key wrote it, in the change entry's slot of the channel
        // it names, and it is no delete. And the statement key opens it to
        // this very statement, whose number is its revision.
        let entry = self.change_entry.clone().check()?;
        let carried = open_statement(
            &entry,
            &statement.phrase_key,
            &entry.channel,
            &self.statement_key,
        )?;
        if carried != self.statement {
            return Err(HandOverError::NotTheStatementsEntry);
        }

        let under = statement.link()?;
        let Some(addition) = &self.addition else {
            // A record of the adder's own addition comes only with the
            // record it is for.
            return match self.adders_own {
                Some(_) => Err(HandOverError::RecordNotNeeded),
                None => Ok(()),
            };
        };
        addition.verify()?;
        let added = &addition.addition;
        if added.under != under {
            return Err(HandOverError::RecordUnderAnotherStatement);
        }
        if statement.removes(&added.device.key) {
            return Err(HandOverError::AddsARemovedKey);
        }
        if statement.lists(&added.device.key) {
            return Err(HandOverError::AddsAListedKey);
        }

        match (&self.adders_own, statement.lists(&added.adder)) {
            (None, true) => Ok(()),
            (Some(_), true) => Err(HandOverError::RecordNotNeeded),
            (None, false) => Err(HandOverError::AdderNotKnown),
            (Some(own), false) => {
                own.verify()?;
                let own = &own.addition;
                if own.under != under {
                    return Err(HandOverError::RecordUnderAnotherStatement);
                }
                if own.device.key != added.adder {
                    return Err(HandOverError::NotTheAddersOwn);
                }
                if statement.removes(&own.device.key) {
                    return Err(HandOverError::AddsARemovedKey);
                }
                // The adder was added by a device of the statement. One
                // that was added by a device added since may not add.
                if !statement.lists(&own.adder) {
                    return Err(HandOverError::ChainTooLong);
                }
                Ok(())
            }
        }
    }

    /// Whether the hand-over is for the device whose key is `device`: its
    /// record adds that key, or it has no record and its statement lists
    /// that key.
    pub fn is_for(&self, device: &[u8; 32]) -> bool {
        match &self.addition {
            Some(addition) => addition.addition.device.key == *device,
            None => self.statement.statement.lists(device),
        }
    }

    /// The hand-over as it is written (see the module's documentation),
    /// for the device whose key is `to` and whose ML-KEM key is `to_kem`,
    /// by the device whose key is `adder`: the secret and the statement key
    /// sealed to it in one hybrid seal, for the purpose of a hand-over from
    /// that adder to that device, and the change entry beside it in three
    /// parts. One that does not hold together, or is not for `to`, has
    /// none.
    pub fn to_written(
        &self,
        adder: &[u8; 32],
        to: &[u8; 32],
        to_kem: &KemPublicKey,
    ) -> Result<Written, HandOverError> {
        self.validate()?;
        if !self.is_for(to) {
            return Err(HandOverError::NotForThatDevice);
        }
        let to_x25519 = x25519_pub_from_ed25519_pub(to).ok_or(HandOverError::KeyNotUsable)?;
        let mut secrets = zeroize::Zeroizing::new([0u8; 64]);
        secrets[..32].copy_from_slice(&self.secret);
        secrets[32..].copy_from_slice(&self.statement_key);
        let sealed = hybrid::seal(
            &to_x25519,
            to_kem,
            &Purpose::hand_over(adder, to),
            &secrets[..],
        )
        .map_err(|e| HandOverError::Seal(e.to_string()))?;
        debug_assert_eq!(sealed.len(), HAND_OVER_SEALED_BYTES);

        let entry = entry_bytes(&self.change_entry);
        let hash = crate::sha256(&entry);
        let mut out = Vec::new();
        out.extend_from_slice(&self.made_at.to_be_bytes());
        let statement = self.statement.to_bytes()?;
        put_count(&mut out, statement.len());
        out.extend_from_slice(&statement);
        out.extend_from_slice(&sealed);
        out.extend_from_slice(&hash);

        let records: Vec<&SignedAddition> = self.addition.iter().chain(&self.adders_own).collect();
        out.push(records.len() as u8);
        for record in records {
            let record = record.to_bytes()?;
            put_count(&mut out, record.len());
            out.extend_from_slice(&record);
        }
        let each = entry.len().div_ceil(HAND_OVER_PARTS);
        let parts = entry
            .chunks(each)
            .enumerate()
            .map(|(n, part)| (part_name(&hash, n), part.to_vec()))
            .collect();
        Ok(Written { value: out, parts })
    }

    /// Read a hand-over, strictly, as the device `device` that it is for,
    /// from the device whose key is `adder`: `value` is the value of the
    /// entry `hand-over`, and `part` gives the value of the entry of a
    /// name beside it, where there is one. The change entry is joined from
    /// its parts, and taken only where it has the hash the hand-over names;
    /// then, and only then, the seal is opened with the device's keys, for
    /// a hand-over from that adder to it, so that no secret is opened for a
    /// hand-over that is refused for its form. And it is checked that it
    /// holds together ([`HandOver::validate`]) and is for the device: where
    /// it is not, what the seal held is wiped before it is refused.
    pub fn from_written(
        value: &[u8],
        part: impl Fn(&str) -> Option<Vec<u8>>,
        adder: &[u8; 32],
        device: &NodeIdentity,
    ) -> Result<Self, HandOverError> {
        let short = || HandOverError::Truncated;
        let mut reader = Reader::new(value);

        let made_at = reader.u64().ok_or_else(short)?;
        let length = reader.count().ok_or_else(short)?;
        let statement = SignedStatement::from_bytes(reader.take(length).ok_or_else(short)?)?;
        let sealed = reader.take(HAND_OVER_SEALED_BYTES).ok_or_else(short)?;
        let hash: [u8; 32] = reader.array().ok_or_else(short)?;
        let records = read_records(&mut reader)?;
        if !reader.is_empty() {
            return Err(HandOverError::TrailingBytes);
        }

        // The parts, in order, each within its bound, and the whole of the
        // hash named: the hand-over binds the change entry it brings.
        let mut joined = Vec::with_capacity(HAND_OVER_CHANGE_ENTRY_BYTES);
        for n in 0..HAND_OVER_PARTS {
            let part = part(&part_name(&hash, n)).ok_or(HandOverError::PartMissing)?;
            if joined.len() + part.len() > HAND_OVER_CHANGE_ENTRY_BYTES {
                return Err(HandOverError::NotTheEntryNamed);
            }
            joined.extend_from_slice(&part);
        }
        if crate::sha256(&joined) != hash {
            return Err(HandOverError::NotTheEntryNamed);
        }
        let mut entry = Reader::new(&joined);
        let change_entry = Entry {
            channel: entry.array().ok_or_else(short)?,
            slot: entry.array().ok_or_else(short)?,
            author: statement.statement.phrase_key,
            rev: statement.statement.number,
            delete: false,
            author_signature: entry.array().ok_or_else(short)?,
            channel_signature: entry.array().ok_or_else(short)?,
            content: entry.rest().to_vec(),
        };

        // The seal, last: what it holds goes straight into the hand-over,
        // and is wiped there where the hand-over is refused.
        let kem = device
            .kem_secret_key()
            .map_err(|e| HandOverError::Seal(e.to_string()))?;
        let own = device.public_key();
        let opened = hybrid::open(
            &device.x25519_private_key(),
            &kem,
            &Purpose::hand_over(adder, &own),
            sealed,
        )
        .map_err(|_| HandOverError::DidNotOpen)?;
        if opened.len() != 64 {
            return Err(HandOverError::DidNotOpen);
        }
        let mut records = records.into_iter();
        let mut hand_over = Self {
            made_at,
            statement,
            secret: [0; 32],
            statement_key: [0; 32],
            change_entry,
            addition: records.next(),
            adders_own: records.next(),
        };
        hand_over.secret.copy_from_slice(&opened[..32]);
        hand_over.statement_key.copy_from_slice(&opened[32..]);
        drop(opened);
        let refused = match hand_over.validate() {
            Err(e) => Some(e),
            Ok(()) if !hand_over.is_for(&own) => Some(HandOverError::DidNotOpen),
            Ok(()) => None,
        };
        if let Some(e) = refused {
            hand_over.secret.zeroize();
            hand_over.statement_key.zeroize();
            return Err(e);
        }
        Ok(hand_over)
    }
}

/// Read the records at the end of a hand-over: a count, checked against its
/// bound before a record is read, and each record behind its length.
fn read_records(reader: &mut Reader) -> Result<Vec<SignedAddition>, HandOverError> {
    let short = || HandOverError::Truncated;
    let count = usize::from(reader.array::<1>().ok_or_else(short)?[0]);
    if count > MAX_HAND_OVER_RECORDS {
        return Err(HandOverError::TooManyRecords(count));
    }
    let mut records = Vec::with_capacity(count);
    for _ in 0..count {
        let length = reader.count().ok_or_else(short)?;
        if length > MAX_ADDITION_BYTES {
            return Err(HandOverError::RecordLength(length));
        }
        let record = reader.take(length).ok_or_else(short)?;
        records.push(SignedAddition::from_bytes(record)?);
    }
    Ok(records)
}

// A hand-over holds the person secret and the statement key. What is shown
// for debugging is when it was made, the statement's number and which
// records come with it.
impl fmt::Debug for HandOver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HandOver")
            .field("made_at", &self.made_at)
            .field("statement", &self.statement.statement.number)
            .field("addition", &self.addition.is_some())
            .field("adders_own", &self.adders_own.is_some())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::addition::Addition;
    use crate::addition::testing::added;
    use crate::change_entry::{ForPhrase, entry_of};
    use crate::entry::CheckedEntry;
    use crate::phrase::Phrase;
    use crate::statement::testing::*;
    use crate::statement::{Device, Statement};
    use cordelia_core::protocol::{
        HAND_OVER_NAME, HAND_OVER_PART_BYTES, MAX_ENTRY_NAME_AND_VALUE_BYTES, MAX_HAND_OVER_BYTES,
    };

    /// When the hand-overs of these tests say they were made.
    const MADE_AT: u64 = 1_800_000_000;

    /// Statement 2 of the phrase, which lists devices 0 and 1 and removes
    /// device 2. It commits to secret 2.
    fn second(phrase: &Phrase) -> Statement {
        first(phrase)
            .next(key(0), &secret(2), devices(&[0, 1]), &[key(2)])
            .unwrap()
    }

    /// The change entry of `statement`, which commits to `secret`, in the
    /// hybrid layout.
    fn change_entry(phrase: &Phrase, statement: &Statement, secret: [u8; 32]) -> Entry {
        entry_of(
            phrase,
            &signed(statement, phrase),
            &ForPhrase::first(secret),
            kem_keys(),
            1_790_000_000,
        )
        .unwrap()
    }

    /// The change entry of `statement` in the old layout, as a device that
    /// has not renewed still holds it (decision 2026-12-16 (post-quantum
    /// seals), rule 14): what a hand-over brings until then.
    fn old_change_entry(phrase: &Phrase, statement: &Statement, secret: [u8; 32]) -> Entry {
        let channel_key = crate::derive::signing_key(&phrase.channel_secret().unwrap()).unwrap();
        let content = crate::change_entry::old::build(
            &signed(statement, phrase),
            &ForPhrase::first(secret),
            &phrase.statement_key().unwrap(),
            &phrase.seal_key().unwrap(),
            1_790_000_000,
        )
        .unwrap();
        crate::entry::signed(
            &channel_key,
            &phrase.signing_key().unwrap(),
            crate::change_entry::slot(&channel_key.public_key()),
            statement.number,
            false,
            content,
        )
    }

    /// What device 0 hands device 7 under statement 2: the record of the
    /// addition, and no other.
    fn sample(phrase: &Phrase) -> HandOver {
        let statement = second(phrase);
        HandOver {
            made_at: MADE_AT,
            statement: signed(&statement, phrase),
            secret: secret(2),
            statement_key: *phrase.statement_key().unwrap(),
            change_entry: change_entry(phrase, &statement, secret(2)),
            addition: Some(added(&statement, 0, 7)),
            adders_own: None,
        }
    }

    /// What device 7, which device 0 added, hands device 8.
    fn from_an_added_device(phrase: &Phrase) -> HandOver {
        let statement = second(phrase);
        HandOver {
            addition: Some(added(&statement, 7, 8)),
            adders_own: Some(added(&statement, 0, 7)),
            ..sample(phrase)
        }
    }

    /// What device 0 hands device 1, which the statement lists: the
    /// change again, with no record.
    fn again(phrase: &Phrase) -> HandOver {
        HandOver {
            addition: None,
            ..sample(phrase)
        }
    }

    /// Who hands `hand_over` to whom, by number: the adder that the record
    /// names and the device it adds, and device 0 to device 1 where it has
    /// no record.
    fn between(hand_over: &HandOver) -> (u16, u16) {
        let number =
            |key: &[u8; 32]| (0u16..300).find(|n| crate::statement::testing::key(*n) == *key);
        match &hand_over.addition {
            Some(record) => (
                number(&record.addition.adder).unwrap(),
                number(&record.addition.device.key).unwrap(),
            ),
            None => (0, 1),
        }
    }

    /// The hand-over as it is written, by its adder for the device it is
    /// for.
    fn written(hand_over: &HandOver) -> Written {
        let (adder, to) = between(hand_over);
        hand_over
            .to_written(&key(adder), &key(to), &kem_keys()[&key(to)])
            .unwrap()
    }

    /// The hand-over that `value` and `parts` hold, as device `to` reads
    /// it from device `adder`.
    fn read_as(
        value: &[u8],
        parts: &[(String, Vec<u8>)],
        adder: u16,
        to: u16,
    ) -> Result<HandOver, HandOverError> {
        let part = |name: &str| {
            parts
                .iter()
                .find(|(named, _)| named == name)
                .map(|(_, part)| part.clone())
        };
        HandOver::from_written(value, part, &key(adder), &identity(to))
    }

    /// `written`'s hand-over, as the device it is for reads it.
    fn read(written: &Written, hand_over: &HandOver) -> Result<HandOver, HandOverError> {
        let (adder, to) = between(hand_over);
        read_as(&written.value, &written.parts, adder, to)
    }

    /// Where the fields of a hand-over's value begin: the seal, the hash of
    /// the change entry, and the count of records. The time is before them
    /// all, and the statement follows it.
    fn places(hand_over: &HandOver) -> (usize, usize, usize) {
        let sealed = 8 + 2 + hand_over.statement.to_bytes().unwrap().len();
        (sealed, sealed + 1212, sealed + 1212 + 32)
    }

    /// `written` with its seal made again, of `secret` and `statement_key`,
    /// as `adder` seals for `to`: a seal that opens, of what the hand-over
    /// does not hold.
    fn sealed_again(
        written: &Written,
        hand_over: &HandOver,
        secret: [u8; 32],
        statement_key: [u8; 32],
    ) -> Written {
        let (adder, to) = between(hand_over);
        let (sealed_at, hash_at, _) = places(hand_over);
        let x25519 = crate::identity::x25519_pub_from_ed25519_pub(&key(to)).unwrap();
        let seal = hybrid::seal(
            &x25519,
            &kem_keys()[&key(to)],
            &Purpose::hand_over(&key(adder), &key(to)),
            &[secret, statement_key].concat(),
        )
        .unwrap();
        let mut value = written.value.clone();
        value[sealed_at..hash_at].copy_from_slice(&seal);
        Written {
            value,
            parts: written.parts.clone(),
        }
    }

    /// `written` with `entry` beside it in place of its change entry, and
    /// the hash in its value that names it.
    fn with_entry(written: &Written, hand_over: &HandOver, entry: &Entry) -> Written {
        let (_, hash_at, records_at) = places(hand_over);
        let bytes = entry_bytes(entry);
        let hash = crate::sha256(&bytes);
        let mut value = written.value.clone();
        value[hash_at..records_at].copy_from_slice(&hash);
        let each = bytes.len().div_ceil(HAND_OVER_PARTS);
        Written {
            value,
            parts: bytes
                .chunks(each)
                .enumerate()
                .map(|(n, part)| (part_name(&hash, n), part.to_vec()))
                .collect(),
        }
    }

    /// Decision 2026-12-16 (post-quantum seals), rule 16: a hand-over's
    /// value is the time, the statement, one hybrid seal of the secret and
    /// the statement key to the device it is for, the hash of the change
    /// entry, and the records; the change entry is beside it in three
    /// parts named by that hash, which join to it whole.
    #[test]
    fn a_hand_over_is_laid_out_as_documented() {
        let phrase = phrase();
        let hand_over = sample(&phrase);
        let written = written(&hand_over);
        let bytes = &written.value;

        let statement = hand_over.statement.to_bytes().unwrap();
        let (sealed_at, hash_at, records_at) = places(&hand_over);
        assert_eq!(bytes[..8], MADE_AT.to_be_bytes());
        assert_eq!(bytes[8..10], (statement.len() as u16).to_be_bytes());
        assert_eq!(bytes[10..sealed_at], statement);

        // The seal opens for device 7 alone, as a hand-over from device 0,
        // to the secret and then the statement key.
        let seal = &bytes[sealed_at..hash_at];
        let to = identity(7);
        let opened = hybrid::open(
            &to.x25519_private_key(),
            &to.kem_secret_key().unwrap(),
            &Purpose::hand_over(&key(0), &key(7)),
            seal,
        )
        .unwrap();
        assert_eq!(opened[..32], secret(2));
        assert_eq!(opened[32..], phrase.statement_key().unwrap()[..]);

        // The change entry, beside it in three parts named by its hash.
        let entry = &hand_over.change_entry;
        let whole = [
            &entry.channel[..],
            &entry.slot[..],
            &entry.author_signature[..],
            &entry.channel_signature[..],
            &entry.content[..],
        ]
        .concat();
        assert_eq!(whole.len(), 192 + 65_536);
        let hash = crate::sha256(&whole);
        assert_eq!(bytes[hash_at..records_at], hash);
        assert_eq!(written.parts.len(), 3);
        let mut joined = Vec::new();
        for (n, (name, part)) in written.parts.iter().enumerate() {
            assert_eq!(*name, format!("hand-over/{}/{n}", hex::encode(hash)));
            assert!(is_a_part(name) && !is_a_part(HAND_OVER_NAME));
            assert!(part.len() <= HAND_OVER_PART_BYTES);
            joined.extend_from_slice(part);
        }
        assert_eq!(joined, whole);

        let record = hand_over.addition.as_ref().unwrap().to_bytes().unwrap();
        assert_eq!(bytes[records_at], 1);
        assert_eq!(
            bytes[records_at + 1..records_at + 3],
            (record.len() as u16).to_be_bytes()
        );
        assert_eq!(bytes[records_at + 3..], record);
    }

    /// Rule 16: the secret and the statement key are in the clear nowhere
    /// in what is written, and the seal opens only for the device the
    /// hand-over is for, from the adder that made it: another device, the
    /// right device reading it as another adder's, and a device whose
    /// ML-KEM key it was not sealed under, each open nothing.
    #[test]
    fn a_hand_over_seals_the_secret_and_the_statement_key_to_the_device_it_is_for() {
        let phrase = phrase();
        let hand_over = sample(&phrase);
        let written = written(&hand_over);
        let statement_key = *phrase.statement_key().unwrap();
        let everything = [
            written.value.clone(),
            written
                .parts
                .iter()
                .flat_map(|(_, part)| part.clone())
                .collect(),
        ]
        .concat();
        for secret in [secret(2), statement_key] {
            assert!(
                !everything.windows(32).any(|window| window == secret),
                "a secret is in the clear"
            );
        }
        assert_eq!(read(&written, &hand_over), Ok(hand_over.clone()));
        // Device 8 reads what was written for device 7.
        assert_eq!(
            read_as(&written.value, &written.parts, 0, 8),
            Err(HandOverError::DidNotOpen)
        );
        // Device 7 reads it as device 1's.
        assert_eq!(
            read_as(&written.value, &written.parts, 1, 7),
            Err(HandOverError::DidNotOpen)
        );
        // Sealed to device 7's X25519 key under device 8's ML-KEM key.
        let under_another = hand_over
            .to_written(&key(0), &key(7), &kem_keys()[&key(8)])
            .unwrap();
        assert_eq!(
            read(&under_another, &hand_over),
            Err(HandOverError::DidNotOpen)
        );
        // Nothing is written for a device it is not for.
        assert_eq!(
            hand_over.to_written(&key(0), &key(8), &kem_keys()[&key(8)]),
            Err(HandOverError::NotForThatDevice)
        );
    }

    /// Rule 16: the change entry is taken only whole and as the hand-over
    /// names it: a part missing, a part changed, parts in another order,
    /// or another entry's parts, are each refused. They are judged before
    /// the seal is opened: a device that the seal does not open for is
    /// refused them for the part, and no secret is opened for them.
    #[test]
    fn the_change_entry_beside_a_hand_over_is_taken_only_as_it_names_it() {
        let phrase = phrase();
        let hand_over = sample(&phrase);
        let written = written(&hand_over);
        for gone in 0..3 {
            let mut parts = written.parts.clone();
            parts.remove(gone);
            assert_eq!(
                read_as(&written.value, &parts, 0, 7),
                Err(HandOverError::PartMissing)
            );
            assert_eq!(
                read_as(&written.value, &parts, 0, 8),
                Err(HandOverError::PartMissing)
            );
        }
        for at in [0, 1000, 21_909] {
            let mut parts = written.parts.clone();
            let last = parts[1].1.len() - 1;
            parts[1].1[at.min(last)] ^= 1;
            assert_eq!(
                read_as(&written.value, &parts, 0, 7),
                Err(HandOverError::NotTheEntryNamed)
            );
        }
        let mut swapped = written.parts.clone();
        let (zero, one) = (swapped[0].1.clone(), swapped[1].1.clone());
        swapped[0].1 = one;
        swapped[1].1 = zero;
        assert_eq!(
            read_as(&written.value, &swapped, 0, 7),
            Err(HandOverError::NotTheEntryNamed)
        );
        // The parts of another hand-over's entry, under this one's names.
        let other = HandOver {
            change_entry: change_entry(&phrase, &second(&phrase), secret(2)),
            ..hand_over.clone()
        };
        let theirs: Vec<(String, Vec<u8>)> = written
            .parts
            .iter()
            .zip(self::written(&other).parts)
            .map(|((name, _), (_, part))| (name.clone(), part))
            .collect();
        assert_eq!(
            read_as(&written.value, &theirs, 0, 7),
            Err(HandOverError::NotTheEntryNamed)
        );
    }

    /// A hand-over says when it was made, in its first eight bytes, and
    /// reads back with that time: any time is in the form.
    #[test]
    fn a_hand_over_says_when_it_was_made() {
        let phrase = phrase();
        let made = sample(&phrase);
        let at = |made_at: u64| HandOver {
            made_at,
            ..made.clone()
        };
        let (sealed_at, hash_at, _) = places(&made);
        let bytes = written(&at(MADE_AT)).value;
        for made_at in [0, 1, MADE_AT + 1, u64::MAX] {
            let other = written(&at(made_at));
            // Two that differ in their time differ in those bytes, and in
            // the seal, which is made afresh each time, alone.
            assert_eq!(other.value[..8], made_at.to_be_bytes());
            assert!(
                other.value[8..sealed_at] == bytes[8..sealed_at],
                "{made_at}"
            );
            assert!(other.value[hash_at..] == bytes[hash_at..], "{made_at}");
            let read = read(&other, &made).unwrap();
            assert_eq!(read.made_at, made_at);
            assert_eq!(read, at(made_at));
            assert_ne!(read, at(MADE_AT));
        }
    }

    #[test]
    fn a_hand_over_reads_back_as_it_was_made() {
        let phrase = phrase();
        let statement = second(&phrase);
        for hand_over in [
            sample(&phrase),
            from_an_added_device(&phrase),
            again(&phrase),
        ] {
            let written = written(&hand_over);
            let read = read(&written, &hand_over).unwrap();
            assert_eq!(read, hand_over);
            // The change entry it carries is whole: it passes the check
            // that needs no key, as it must to be shown to a relay.
            let entry = read.change_entry.clone().check().unwrap();
            assert_eq!(entry.author, phrase.public_key().unwrap());
            assert_eq!(entry.rev, 2);
            assert_eq!(read.statement.statement, statement);
        }
        // One of the old layout, as a device that has not renewed holds.
        let old = HandOver {
            change_entry: old_change_entry(&phrase, &statement, secret(2)),
            ..sample(&phrase)
        };
        let written = written(&old);
        assert_eq!(written.parts.len(), 3);
        assert_eq!(read(&written, &old), Ok(old));
    }

    #[test]
    fn a_hand_over_that_ends_early_or_goes_on_is_refused() {
        let phrase = phrase();
        for hand_over in [sample(&phrase), from_an_added_device(&phrase)] {
            let written = written(&hand_over);
            let bytes = &written.value;
            let (sealed_at, hash_at, records_at) = places(&hand_over);
            // Cut within each field, at each field's end, and one byte
            // short of the whole.
            let mut cuts = vec![0, 1, 7, 8, 9, 10, sealed_at - 1, sealed_at, sealed_at + 1];
            cuts.extend([hash_at - 1, hash_at, hash_at + 31]);
            cuts.extend([records_at, records_at + 1, records_at + 2]);
            cuts.extend([records_at + 3, bytes.len() - 65, bytes.len() - 1]);
            for cut in cuts {
                let (adder, to) = between(&hand_over);
                let refused = read_as(&bytes[..cut], &written.parts, adder, to).unwrap_err();
                assert!(
                    matches!(
                        refused,
                        HandOverError::Truncated
                            | HandOverError::Statement(StatementError::Truncated)
                    ),
                    "{cut}: {refused:?}"
                );
            }
            for extra in [vec![0u8], vec![0xff], vec![0; 64]] {
                let mut longer = bytes.clone();
                longer.extend_from_slice(&extra);
                let (adder, to) = between(&hand_over);
                assert_eq!(
                    read_as(&longer, &written.parts, adder, to),
                    Err(HandOverError::TrailingBytes)
                );
            }
        }
    }

    /// A count of records over its bound, and a record over its length,
    /// are refused where they are read, before anything is read for them.
    #[test]
    fn a_count_or_a_length_over_its_bound_is_refused_where_it_is_read() {
        let phrase = phrase();
        let hand_over = sample(&phrase);
        let written = written(&hand_over);
        let bytes = &written.value;
        let (.., records_at) = places(&hand_over);
        let read = |value: &[u8]| read_as(value, &written.parts, 0, 7);

        for count in [3u8, 4, 255] {
            let mut claims = bytes[..=records_at].to_vec();
            claims[records_at] = count;
            assert_eq!(
                read(&claims),
                Err(HandOverError::TooManyRecords(usize::from(count)))
            );
        }
        for length in [227u16, 1000, u16::MAX] {
            let mut claims = bytes[..records_at + 3].to_vec();
            claims[records_at + 1..].copy_from_slice(&length.to_be_bytes());
            assert_eq!(
                read(&claims),
                Err(HandOverError::RecordLength(usize::from(length)))
            );
        }
        // A count that says more records than follow: a part is missing.
        let mut claims = bytes.clone();
        claims[records_at] = 2;
        assert_eq!(read(&claims), Err(HandOverError::Truncated));
        // And one that says fewer: bytes are left over.
        let mut claims = bytes.clone();
        claims[records_at] = 0;
        assert_eq!(read(&claims), Err(HandOverError::TrailingBytes));
    }

    #[test]
    fn a_statement_or_a_secret_that_does_not_hold_is_refused() {
        let phrase = phrase();
        let hand_over = sample(&phrase);
        let written = written(&hand_over);
        let (sealed_at, ..) = places(&hand_over);

        // The statement's signature is changed.
        let mut forged = written.value.clone();
        forged[sealed_at - 1] ^= 1;
        assert_eq!(
            read_as(&forged, &written.parts, 0, 7),
            Err(HandOverError::Statement(StatementError::Signature))
        );
        // A statement that another phrase signed, with that phrase's own
        // entry: it holds together, and says whose it is. Whether a device
        // takes it is for the device to say.
        let other = Phrase::parse(OTHER_WORDS).unwrap();
        let theirs = sample(&other);
        assert_eq!(theirs.validate(), Ok(()));
        assert_ne!(
            theirs.statement.statement.phrase_key,
            hand_over.statement.statement.phrase_key
        );

        // The seal changed does not open.
        let mut damaged = written.value.clone();
        damaged[sealed_at + 40] ^= 1;
        assert_eq!(
            read_as(&damaged, &written.parts, 0, 7),
            Err(HandOverError::DidNotOpen)
        );
        // A seal that opens to another secret than the one the statement
        // commits to.
        let another = sealed_again(
            &written,
            &hand_over,
            secret(1),
            *phrase.statement_key().unwrap(),
        );
        assert_eq!(
            read(&another, &hand_over),
            Err(HandOverError::SecretNotCommitted)
        );
        let made = HandOver {
            secret: secret(1),
            ..hand_over.clone()
        };
        assert_eq!(made.validate(), Err(HandOverError::SecretNotCommitted));
        assert_eq!(
            made.to_written(&key(0), &key(7), &kem_keys()[&key(7)]),
            Err(HandOverError::SecretNotCommitted)
        );
        // A seal that opens to another statement key: it does not open the
        // change entry.
        let mut wrong = *phrase.statement_key().unwrap();
        wrong[0] ^= 1;
        let another = sealed_again(&written, &hand_over, secret(2), wrong);
        assert_eq!(
            read(&another, &hand_over),
            Err(HandOverError::ChangeEntry(ChangeEntryError::DidNotOpen))
        );
    }

    #[test]
    fn a_change_entry_that_is_not_the_statements_is_refused() {
        let phrase = phrase();
        let hand_over = sample(&phrase);
        let written = written(&hand_over);

        // Each clear field and each signature changed, beside a hand-over
        // that names it: a signature does not hold.
        for (field, refused) in [
            (0usize, EntryError::AuthorSignature),
            (1, EntryError::AuthorSignature),
            (2, EntryError::AuthorSignature),
            (3, EntryError::ChannelSignature),
            (4, EntryError::AuthorSignature),
        ] {
            let mut entry = hand_over.change_entry.clone();
            match field {
                0 => entry.channel[0] ^= 1,
                1 => entry.slot[0] ^= 1,
                2 => entry.author_signature[0] ^= 1,
                3 => entry.channel_signature[0] ^= 1,
                _ => *entry.content.last_mut().unwrap() ^= 1,
            }
            let read = read(&with_entry(&written, &hand_over, &entry), &hand_over).unwrap_err();
            // A channel's ID that was changed may be no usable key at all.
            if field == 0 {
                assert!(matches!(read, HandOverError::Entry(_)), "{read:?}");
            } else {
                assert_eq!(read, HandOverError::Entry(refused), "{field}");
            }
        }

        // The entry of another statement of the phrase: statement 1's,
        // which the phrase signed at another number.
        let one = first(&phrase);
        let earlier = HandOver {
            change_entry: change_entry(&phrase, &one, secret(1)),
            ..hand_over.clone()
        };
        assert_eq!(
            earlier.validate(),
            Err(HandOverError::NotTheStatementsEntry)
        );
        // Beside a hand-over that names it, it is read with the hand-over's
        // statement's number, under which its signatures do not hold.
        assert!(matches!(
            read(
                &with_entry(&written, &hand_over, &earlier.change_entry),
                &hand_over
            ),
            Err(HandOverError::Entry(_))
        ));
        // Another statement at the same number: one made apart.
        let apart = first(&phrase)
            .next(key(0), &secret(2), devices(&[0, 3]), &[key(2)])
            .unwrap();
        let other = HandOver {
            change_entry: change_entry(&phrase, &apart, secret(2)),
            ..hand_over.clone()
        };
        assert_eq!(other.validate(), Err(HandOverError::NotTheStatementsEntry));
        assert_eq!(
            read(
                &with_entry(&written, &hand_over, &other.change_entry),
                &hand_over
            ),
            Err(HandOverError::NotTheStatementsEntry)
        );
        // An entry that says it is a delete: one that was made to say so
        // after it was signed, and one that the phrase signed so.
        let mut deleted = hand_over.clone();
        deleted.change_entry.delete = true;
        assert!(matches!(
            deleted.validate(),
            Err(HandOverError::Entry(EntryError::AuthorSignature))
        ));
        let channel_key = crate::derive::signing_key(&phrase.channel_secret().unwrap()).unwrap();
        let by_the_phrase = |slot: [u8; 32], delete: bool| HandOver {
            change_entry: crate::entry::signed(
                &channel_key,
                &phrase.signing_key().unwrap(),
                slot,
                2,
                delete,
                hand_over.change_entry.content.clone(),
            ),
            ..hand_over.clone()
        };
        assert_eq!(
            by_the_phrase(hand_over.change_entry.slot, true).validate(),
            Err(HandOverError::ChangeEntry(ChangeEntryError::Delete))
        );
        // An entry that the phrase's key wrote in another slot of its
        // channel than the change entry's.
        assert_eq!(
            by_the_phrase([7u8; 32], false).validate(),
            Err(HandOverError::ChangeEntry(ChangeEntryError::AnotherSlot))
        );
        assert_eq!(
            by_the_phrase(hand_over.change_entry.slot, false).validate(),
            Ok(())
        );
        // An entry of the same content that another key wrote, in a
        // channel of its own: the phrase's key did not sign it.
        let secret_of_another = [0x44; 32];
        let stranger = identity(9);
        let mut theirs = crate::entry::signed(
            &crate::derive::signing_key(&secret_of_another).unwrap(),
            &stranger,
            hand_over.change_entry.slot,
            2,
            false,
            hand_over.change_entry.content.clone(),
        );
        assert!(theirs.clone().check().is_ok());
        let with_theirs = HandOver {
            change_entry: theirs.clone(),
            ..hand_over.clone()
        };
        assert_eq!(
            with_theirs.validate(),
            Err(HandOverError::ChangeEntry(ChangeEntryError::AnotherAuthor))
        );
        // Written out, its author is read as the phrase's key, under
        // which its signature does not hold.
        theirs.author = phrase.public_key().unwrap();
        let with_theirs = HandOver {
            change_entry: theirs,
            ..hand_over
        };
        assert_eq!(
            with_theirs.validate(),
            Err(HandOverError::Entry(EntryError::AuthorSignature))
        );
    }

    #[test]
    fn a_record_that_does_not_verify_is_refused() {
        let phrase = phrase();
        let hand_over = sample(&phrase);
        let written = written(&hand_over);
        let bytes = &written.value;
        let read = |value: &[u8]| read_as(value, &written.parts, 0, 7);

        // The record's signature is changed, and then each of its fields.
        let last = bytes.len() - 1;
        let mut forged = bytes.clone();
        forged[last] ^= 1;
        assert_eq!(
            read(&forged),
            Err(HandOverError::Record(AdditionError::Signature))
        );
        let (.., records_at) = places(&hand_over);
        let mut renamed = bytes.clone();
        renamed[records_at + 3 + 34] ^= 1;
        assert_eq!(
            read(&renamed),
            Err(HandOverError::Record(AdditionError::Signature))
        );

        // A record that another device signed in the adder's name.
        let statement = second(&phrase);
        let mut theirs = added(&statement, 1, 7);
        theirs.addition.adder = key(0);
        let made = HandOver {
            addition: Some(theirs),
            ..hand_over.clone()
        };
        assert_eq!(
            made.validate(),
            Err(HandOverError::Record(AdditionError::Signature))
        );

        // The record of the adder's own addition is held to the same.
        let chained = from_an_added_device(&phrase);
        let mut own = chained.adders_own.clone().unwrap();
        own.signature[0] ^= 1;
        let made = HandOver {
            adders_own: Some(own),
            ..chained
        };
        assert_eq!(
            made.validate(),
            Err(HandOverError::Record(AdditionError::Signature))
        );
    }

    /// A record counts only under the statement it names: one under
    /// another statement than the one handed over is refused.
    #[test]
    fn a_record_under_another_statement_is_refused() {
        let phrase = phrase();
        let one = first(&phrase);
        let hand_over = sample(&phrase);
        let made = HandOver {
            addition: Some(added(&one, 0, 7)),
            ..hand_over
        };
        assert_eq!(
            made.validate(),
            Err(HandOverError::RecordUnderAnotherStatement)
        );

        let chained = from_an_added_device(&phrase);
        let made = HandOver {
            adders_own: Some(added(&one, 0, 7)),
            ..chained
        };
        assert_eq!(
            made.validate(),
            Err(HandOverError::RecordUnderAnotherStatement)
        );
    }

    #[test]
    fn a_record_that_adds_a_removed_or_a_listed_key_is_refused() {
        let phrase = phrase();
        let statement = second(&phrase);
        let hand_over = sample(&phrase);

        // Device 2 is among the statement's removed keys.
        let made = HandOver {
            addition: Some(added(&statement, 0, 2)),
            ..hand_over.clone()
        };
        assert_eq!(made.validate(), Err(HandOverError::AddsARemovedKey));

        // Device 1 is among its devices: it is handed the change with no
        // record.
        let made = HandOver {
            addition: Some(added(&statement, 0, 1)),
            ..hand_over.clone()
        };
        assert_eq!(made.validate(), Err(HandOverError::AddsAListedKey));
        let made = again(&phrase);
        assert_eq!(made.validate(), Ok(()));
        assert!(made.is_for(&key(1)) && made.is_for(&key(0)));
        assert!(!made.is_for(&key(7)) && !made.is_for(&key(2)));

        // With a record it is for the key the record adds, and no other.
        assert!(hand_over.is_for(&key(7)));
        assert!(!hand_over.is_for(&key(0)) && !hand_over.is_for(&key(8)));

        // A removed key that added the adder: its record is refused too.
        let made = HandOver {
            addition: Some(added(&statement, 2, 8)),
            adders_own: Some(added(&statement, 0, 2)),
            ..hand_over
        };
        assert_eq!(made.validate(), Err(HandOverError::AddsARemovedKey));
    }

    /// A device that the statement lists may add, and so may a device that
    /// such a device added. A device added by one of those may not: a
    /// chain is two long at most.
    #[test]
    fn a_chain_of_additions_is_two_long_at_most() {
        let phrase = phrase();
        let statement = second(&phrase);
        let hand_over = sample(&phrase);

        // Device 7, which is no device of the statement, adds with no
        // record of its own addition.
        let made = HandOver {
            addition: Some(added(&statement, 7, 8)),
            ..hand_over.clone()
        };
        assert_eq!(made.validate(), Err(HandOverError::AdderNotKnown));

        // With it, where a device of the statement added it.
        assert_eq!(from_an_added_device(&phrase).validate(), Ok(()));

        // Device 8, which device 7 added, adds device 9: the record that
        // comes with it was signed by a device that was itself added.
        let made = HandOver {
            addition: Some(added(&statement, 8, 9)),
            adders_own: Some(added(&statement, 7, 8)),
            ..hand_over.clone()
        };
        assert_eq!(made.validate(), Err(HandOverError::ChainTooLong));

        // The record that comes with it is of another device than the
        // adder.
        let made = HandOver {
            addition: Some(added(&statement, 7, 8)),
            adders_own: Some(added(&statement, 0, 9)),
            ..hand_over.clone()
        };
        assert_eq!(made.validate(), Err(HandOverError::NotTheAddersOwn));

        // A record of the adder's own addition where the statement lists
        // the adder, and one with no record of an addition before it.
        let made = HandOver {
            adders_own: Some(added(&statement, 1, 0)),
            ..hand_over.clone()
        };
        assert_eq!(made.validate(), Err(HandOverError::RecordNotNeeded));
        let made = HandOver {
            addition: None,
            adders_own: Some(added(&statement, 0, 7)),
            ..hand_over
        };
        assert_eq!(made.validate(), Err(HandOverError::RecordNotNeeded));
    }

    /// At every bound together a hand-over is as large as its bound says,
    /// and with its name it fits one entry of 32 KB, as does each part
    /// beside it (rule 16): with a statement of the old layout, of 64
    /// devices, which a device that has not renewed hands over, 22,495
    /// bytes; with one of 32, 19,359.
    #[test]
    fn at_every_bound_together_a_hand_over_fits_one_entry() {
        let phrase = phrase();
        for (statement, size) in [
            (at_every_bound(&phrase), MAX_HAND_OVER_BYTES),
            (at_every_change_bound(&phrase), 19_359),
        ] {
            let longest = |n: u16| Device::new(key(n), &"x".repeat(64)).unwrap();
            // Device 100 was added by device 0 of the statement, and adds
            // 101.
            let own = Addition::under(&statement, longest(100), key(0), u64::MAX)
                .unwrap()
                .sign(&identity(0))
                .unwrap();
            let addition = Addition::under(&statement, longest(101), key(100), u64::MAX)
                .unwrap()
                .sign(&identity(100))
                .unwrap();
            let entry = match statement.devices.len() {
                64 => old_change_entry(&phrase, &statement, secret(9)),
                _ => change_entry(&phrase, &statement, secret(9)),
            };
            let hand_over = HandOver {
                made_at: u64::MAX,
                statement: signed(&statement, &phrase),
                secret: secret(9),
                statement_key: *phrase.statement_key().unwrap(),
                change_entry: entry,
                addition: Some(addition),
                adders_own: Some(own),
            };
            let written = written(&hand_over);
            assert_eq!(written.value.len(), size);
            assert!(HAND_OVER_NAME.len() + written.value.len() <= MAX_ENTRY_NAME_AND_VALUE_BYTES);
            assert_eq!(read(&written, &hand_over).unwrap(), hand_over);

            // It is the value of one entry of a pair channel, under its
            // name, and each part another, each of 32 KB.
            let pair = crate::derive::pair_secret(&identity(100), &key(101)).unwrap();
            let seal = |name: &str, value: &[u8]| {
                let inside = crate::entry::Inside {
                    name: name.to_string(),
                    value: crate::entry::Value::Other(value.to_vec()),
                    chain: Some(Vec::new()),
                };
                Entry::seal(&pair, &identity(100), 1, &inside)
                    .unwrap()
                    .check()
                    .unwrap()
            };
            let entry = seal(HAND_OVER_NAME, &written.value);
            assert_eq!(entry.content.len(), 32 * 1024);
            let parts: Vec<CheckedEntry> = written
                .parts
                .iter()
                .map(|(name, part)| seal(name, part))
                .collect();
            for part in &parts {
                assert!(part.content.len() <= 32 * 1024);
            }
            // The new device derives the same channel, and reads them
            // there.
            let theirs = crate::derive::pair_secret(&identity(101), &key(100)).unwrap();
            let read = entry.open(&theirs).unwrap();
            assert_eq!(read.name, "hand-over");
            let opened: Vec<crate::entry::Inside> = parts
                .iter()
                .map(|part| part.open(&theirs).unwrap())
                .collect();
            let part = |name: &str| {
                opened
                    .iter()
                    .find(|inside| inside.name == name)
                    .map(|inside| inside.value.bytes().to_vec())
            };
            assert_eq!(
                HandOver::from_written(read.value.bytes(), part, &key(100), &identity(101))
                    .unwrap(),
                hand_over
            );
        }
    }

    #[test]
    fn what_a_hand_over_holds_prints_no_secret() {
        let phrase = phrase();
        let mut hand_over = sample(&phrase);
        hand_over.secret = [0x9c; 32];
        hand_over.statement_key = [0x9d; 32];
        let printed = format!("{hand_over:?}");
        assert_eq!(
            printed,
            "HandOver { made_at: 1800000000, statement: 2, addition: true, adders_own: false, .. }"
        );
        assert!(!printed.contains("156") && !printed.contains("157"));
    }
}
