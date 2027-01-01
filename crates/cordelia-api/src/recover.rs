//! Recovery (decision 2026-10-04 §9): a person who has no device left
//! that they trust types their recovery phrase on a new machine.
//!
//! The command that is typed the phrase does the part that needs it, in
//! its own process, and the node does the rest. Nothing here reads a
//! phrase.
//!
//! ## What the command reads, in its own process
//!
//! The phrase proves the key of the phrase's own channel, which no
//! device can. The command has the node pull that channel at every relay
//! (the node is handed proofs, and no secret), and reads each change
//! entry that came back with the phrase.
//!
//! - [`found`] takes **the change entry with the highest number,** of
//!   those whose signatures hold and whose secret opens to its
//!   statement's commitment. **Any other that is not on that one's chain
//!   is a fork,** whatever its number: the command shows both lists, and
//!   the statement it makes settles them.
//! - [`read_generation`] reads the personal channel of the generation
//!   that is recovered from, as a device that had applied its statement
//!   reads it. **Every device of the statement is shown, always, and
//!   first;** after them the keys added since that count, each under the
//!   device that added it; and after those the records that do not count,
//!   in the order a reader keeps them (decision 2026-10-17 §2.2), **up to
//!   256 rows in all**, each with how much its key signed there. One key
//!   has one row. No device can push a device of the statement out of the
//!   rows by what it signs, nor another adder's first three keys that the
//!   64 kept out. A row of such a key shows the label that each adder
//!   gave it (§2.4). **It counts the keys that a
//!   record of an addition was read for and that have no row at all:** a
//!   reader keeps 256 records that do not count, and where more were
//!   written, one that was read is not among them. **And it says of each
//!   row whether a record that was read for its key is not among those
//!   kept:** the row is then by another record, and may say less of the
//!   key than was written. It also reads the names that those devices
//!   list, and whether the device it recovers from had written that it
//!   sent what it carried.
//! - A person says one of three things of each row that counts
//!   ([`Answer`]). **A record that does not count is shown as that and is
//!   not asked about:** it is no device, nothing is taken from it, and it
//!   is not made a removed key. **One that fails only for the bound of 64
//!   counted devices is asked about all the same** ([`asked_for_room`]),
//!   where a key that added it may add (a device of the statement, or a
//!   key that counts and that such a device added) and is not in someone
//!   else's hands, by what was said of it and of the device that added
//!   it: filling the 64 alone pushes no device out of what is asked.
//!   Nothing is taken from it either way; said to be gone, its key is
//!   removed. [`takes`] is then the keys that the look takes from: a key
//!   that counts, and that the person still has or that is lost or
//!   broken. **Nothing is taken from a device that may
//!   be in someone else's hands, nor from a key that it added, nor from a
//!   key that such a key added,** unless a device that is not in someone
//!   else's hands added that key too ([`in_other_hands`]). [`room`] says, before anything is
//!   asked, whether the answers could all be kept: a statement has room
//!   for 256 removed keys.
//! - [`names_in_order`] is the names that are carried, **at most 512,**
//!   in the order that §9 gives: those of the generation recovered from
//!   that a device the person still has lists, then those that a device
//!   which is lost or broken lists, then those of the generations before
//!   ([`names_before`]), the newest first.
//!
//! ## What the node does
//!
//! [`make`] is handed the change entry that the command made, the
//! phrase's statement key, the secrets of the generations before (which
//! the machine keeps, as a device keeps a secret it left: §3, §9), and a
//! word that the phrase signed for the look ([`crate::carry::Allows::Look`]).
//! **It first reads each name's channel at every relay, in the generation
//! recovered from and in those before it, before the change entry is shown
//! to any relay** ([`read_before`]; decision 2026-10-24 (removal), the third
//! read of slice 8, its third finding): a device the person called lost or
//! broken may be in anyone's hands, and reads each statement once it is at
//! a relay, so what it writes after that is never taken. Then it applies
//! the statement, lists the names in its new personal channel, and wakes
//! the node: **the change entry is shown to every relay at once, before
//! anything is carried,** and the names go straight after it.
//!
//! **The look is then made once** ([`the_look`]): from what was read before
//! the change was shown, and from nothing read after it, what the keys of
//! the word signed is brought in through the one function that judges a
//! version for a carry ([`crate::carry::bring`]). A look that is
//! interrupted is not taken up again by itself. What it found is kept in
//! memory for the command to read ([`progress`]): which relays and names it
//! could not read, and, for each removed key, how much that key signed
//! there that the new channels lack.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::time::{Duration, Instant};

use actix_web::{HttpRequest, HttpResponse, web};
use serde::Deserialize;
use serde_json::json;
use zeroize::Zeroizing;

use cordelia_core::protocol::{
    CARRY_READ_MAX_SECS, MAX_STATEMENT_REMOVED, PERSONAL_ADDED_PREFIX, PERSONAL_NAME_PREFIX,
    RECOVERY_MAX_DEVICES_SHOWN, RECOVERY_MAX_NAMES, SECRETS_CHANNEL_NAME,
};
use cordelia_core::revision::band;
use cordelia_core::secrets::SecretName;
use cordelia_crypto::addition::SignedAddition;
use cordelia_crypto::derive;
use cordelia_crypto::entry::{CheckedEntry, Entry, Value};
use cordelia_crypto::identity::NodeIdentity;
use cordelia_crypto::native_lock::{Stands, What};
use cordelia_crypto::statement::{SignedStatement, Statement};
use cordelia_storage::acts;
use cordelia_storage::at_relays as kept_rows;
use cordelia_storage::meta;
use cordelia_storage::person::{self as held_rows, Following, KeptAddition, Person, State};

use crate::at_relays::known::RelayId;
use crate::carry::{self, Allows, Rule, Tally, Word};
use crate::carrying;
use crate::commands;
use crate::error::ApiError;
use crate::look::CarriedWordLook;
use crate::names;
use crate::native_lock::{self, to_change};
use crate::person::{self, NotCounted, PersonError, in_one};
use crate::state::{AppState, AtRelays};
use crate::take;

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

fn db(state: &AppState) -> cordelia_core::lock::TimedGuard<'_, rusqlite::Connection> {
    state.db.lock().unwrap_or_else(|e| e.into_inner())
}

// ── What the command reads, in its own process ───────────────────────

/// A change entry that a relay handed of the phrase's channel, as the
/// command read it with the phrase: its signatures hold, and its secret
/// opens to its statement's commitment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub entry: CheckedEntry,
    pub statement: SignedStatement,
}

/// What a recovery found in the phrase's channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// The change entry with the highest number.
    pub from: Candidate,
    /// Each other that is not on that one's chain, the highest number
    /// first: with any of these, the changes were made apart.
    pub apart: Vec<Candidate>,
}

impl Found {
    /// The change that was made apart from [`Self::from`] and that a
    /// recovery settles with it, where there is one: the first of those
    /// that are apart. With how many of the others are **on the chain of
    /// neither of the two** (decision 2026-10-04 §9, step 2): one that
    /// is on the second's chain is behind that one, and is nothing, as
    /// one on the first's chain is. Those on neither's chain are not
    /// settled by the recovery.
    pub fn second(&self) -> Option<(&Candidate, usize)> {
        let (second, others) = self.apart.split_first()?;
        let behind = |other: &&Candidate| {
            let link = other.statement.statement.link();
            link.is_ok_and(|link| second.statement.statement.has_on_chain(&link))
        };
        let on_neither = others.len() - others.iter().filter(behind).count();
        Some((second, on_neither))
    }
}

/// Of the change entries that the relays handed, the one to recover from
/// (decision 2026-10-04 §9, step 2): the one with the highest number.
/// **Any other that is not on that one's chain is a fork, whatever its
/// number:** two relays can hold two. One that is on its chain is behind
/// it, and is nothing.
///
/// Of two at one number, the one whose statement has the greater hash is
/// first: every machine that is handed the two says the same. `None`
/// where none was handed.
pub fn found(mut candidates: Vec<Candidate>) -> Option<Found> {
    let rank = |candidate: &Candidate| {
        let statement = &candidate.statement.statement;
        (
            statement.number,
            statement.link().map(|link| link.hash).ok(),
        )
    };
    candidates.sort_by_key(|candidate| std::cmp::Reverse(rank(candidate)));
    candidates.dedup_by(|a, b| rank(a) == rank(b));
    let mut all = candidates.into_iter();
    let from = all.next()?;
    let apart = all
        .filter(|other| {
            let link = other.statement.statement.link();
            !link.is_ok_and(|link| from.statement.statement.has_on_chain(&link))
        })
        .collect();
    Some(Found { from, apart })
}

/// Every key that any change a recovery read removes, each once, in
/// order (decision 2026-10-24 (removal), rule 22): the one it recovers
/// from, one made apart that it settles, one on the chain of neither, and
/// one behind. The recovery lists each as removed, and lists one device,
/// so its secret is clear by construction.
pub fn removed_by_any(read: &[&Statement]) -> Vec<[u8; 32]> {
    let removed: BTreeSet<[u8; 32]> = read
        .iter()
        .flat_map(|statement| statement.removed.iter().copied())
        .collect();
    removed.into_iter().collect()
}

/// Every change that a recovery read (decision 2026-10-24 (removal),
/// rule 22), taken whole from what the phrase opened, before
/// [`found`] picks one to recover from. The command asks, counts its
/// room and prepares its statement from this one list, so that no change
/// it read is left out of any of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Read(Vec<Statement>);

impl Read {
    /// The statement of each change that the phrase opened.
    pub fn of(candidates: &[Candidate]) -> Self {
        Self(
            candidates
                .iter()
                .map(|candidate| candidate.statement.statement.clone())
                .collect(),
        )
    }

    /// Each change read.
    pub fn all(&self) -> Vec<&Statement> {
        self.0.iter().collect()
    }

    /// Every key that any of them removes ([`removed_by_any`]).
    pub fn removed(&self) -> Vec<[u8; 32]> {
        removed_by_any(&self.all())
    }

    /// The recovery's statement ([`crate::change::prepare_recovery`]),
    /// which lists as removed every key that any change read removes, its
    /// secret sealed to the machine that recovers under its ML-KEM key in
    /// `kem` (decision 2026-12-16 (post-quantum seals), rule 1).
    pub fn prepare(
        &self,
        from: &SignedStatement,
        apart: Option<&SignedStatement>,
        maker: cordelia_crypto::statement::Device,
        removed: &[[u8; 32]],
        kem: &cordelia_crypto::hybrid::KemKeys,
    ) -> Result<crate::change::Prepared, PersonError> {
        crate::change::prepare_recovery(from, apart, &self.all(), maker, removed, kem)
    }
}

/// One of the three things that a person says of a device at a recovery
/// (decision 2026-10-04 §9, step 3), or that nothing was asked of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// Nothing was asked: the row is a record that does not count. It is
    /// no device: nothing is taken from it, its key is not removed, and
    /// it is not one that the person still has.
    NotAsked,
    /// The person still has it: it is in no list, and is added again by
    /// hand.
    Have,
    /// It is lost or broken: its key is removed, and what it wrote is
    /// taken.
    Lost,
    /// It may be in someone else's hands: its key is removed, and nothing
    /// that it wrote is taken.
    OtherHands,
}

/// A key that added the key of a row, with when its record says so and
/// the label that it gave (decision 2026-10-17 §2.4).
pub type AddedAs = ([u8; 32], u64, String);

/// A device that a recovery shows, of the generation it recovers from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub key: [u8; 32],
    /// The label of the statement, or the one its adder gave it. For a
    /// key that the 64 kept out, the label of the first of [`Row::no_room`].
    pub label: String,
    /// The key that added it since the statement, and when its record
    /// says so: `None` for a device of the statement. For a key that the
    /// 64 kept out, the first of [`Row::no_room`].
    pub added_by: Option<([u8; 32], u64)>,
    /// For a key that counts by the record of [`Row::added_by`]: each
    /// other key that may add and that signed a record for it too, with
    /// when that record says so and the label it gave, in the order of
    /// their own rows (decision 2026-10-17 (recovery), rule 14.9). One
    /// record counts, the first that is read, and a device that stands
    /// early in the list can sign one for another's device: that takes no
    /// device out of the look.
    pub also_by: Vec<AddedAs>,
    /// Whether it counts under the statement: a device of the statement,
    /// or a key that a record which counts adds.
    pub counts: bool,
    /// How many entries it signed in the personal channel, as the relays
    /// handed it.
    pub signed: usize,
    /// The keys that signed a record of it which fails for one thing
    /// only, that 32 devices counted already (decision 2026-10-04 §9,
    /// step 3): each with when its record says so and the label it gave,
    /// in the order of their own rows (decision 2026-10-17 §2.4). Each of
    /// them may add: it is a device of the statement, or a key that counts
    /// and that such a device added, so each has a row among the first 64.
    /// Where one signed two such records, the one that takes its place in
    /// the order of keeping is the one here. None for a row that counts,
    /// and none for a record that does not count for another reason. Such
    /// a key is asked about all the same, where one of these is not in
    /// someone else's hands ([`asked_for_room`]).
    pub no_room: Vec<AddedAs>,
    /// Whether a record of an addition that was read for this key, under
    /// some adder, is not among the records that the reader kept
    /// (decision 2026-10-04 §9, step 3): a reader keeps 256 records that
    /// do not count, in the order of keeping (decision 2026-10-17 §2.2).
    /// The row is then by another record of the key, and may say less of
    /// it than was written: the record that went may be one that fails
    /// only for the bound of 64, under an adder that may add, beyond that
    /// adder's first `KEPT_OUT_PER_ADDER` keys. Such a record goes only
    /// once every record that fails for another reason has gone, so where
    /// its key still has a row, the row is by another adder's record that
    /// fails only for the bound. Never so for a key that the
    /// statement removes: it stays removed whatever a record says of it.
    pub record_let_go: bool,
    /// Whether a key that the 64 kept out signed a record of an addition
    /// in the personal channel (decision 2026-10-17 §2.3). A key that does
    /// not count adds nothing, so the device that such a record adds has
    /// no row, and is counted nowhere: the row says so. False for every
    /// other row.
    pub signed_a_record: bool,
}

/// What a recovery reads of the generation that it recovers from.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Generation {
    /// Every device of the statement, in its order; then the keys added
    /// since that count, under the device that added each, and under
    /// each of those the keys that it added; then the records that do
    /// not count, in the order of keeping (decision 2026-10-17 §2.2), each
    /// key at the best place that any of its records gives it. One row
    /// for a key, and no more than 256 in all.
    pub rows: Vec<Row>,
    /// The rows that could not be shown beyond those: the look takes
    /// nothing from them, and the new machine keeps their keys as left
    /// out.
    pub not_shown: Vec<Row>,
    /// How many keys a record of an addition was read for that have no
    /// row at all, shown or not (decision 2026-10-04 §9, step 3). A
    /// reader keeps 256 records that do not count, in the order of
    /// keeping (decision 2026-10-17 §2.2): where more were written, one
    /// that was read is not among those it kept. A device that was added since the change,
    /// and that the bound of 64 kept out, may be among them. Nothing is
    /// asked of such a key, nothing is taken from it, and the reader
    /// does not hold it: the command says how many there are. Keys are
    /// counted, and not records, and no key in either list of the
    /// statement is among them.
    pub no_row: usize,
    /// Each name that the personal channel lists, with the keys that
    /// count and list it. A name that only keys list which do not count
    /// is here too, with no key: nothing is taken for it, and it is
    /// named among the names that are left.
    pub names: Vec<(String, Vec<[u8; 32]>)>,
    /// The one device of the statement, where the statement lists one
    /// alone and was made after another, and that device's word that it
    /// had sent what it carried is not among what was handed: a
    /// recovery, or a change, that was made on it was cut short, unless
    /// the word is in what was not read, or no relay holds the channel.
    /// (Whoever had the channel read knows how it was read at each
    /// relay, and says which it is.)
    pub cut_short: Option<[u8; 32]>,
    /// That device's carried word, where it wrote it and not `sent`, as a
    /// device that had applied the statement reads it (decision
    /// 2026-10-19 §4, rule 5): what it carried is at the relays that the
    /// word names ([`Generation::judged`]).
    pub carried_word: Option<CarriedWordLook>,
    /// The list of shared channels of each key of a row, as that key's own
    /// entry in the personal channel holds it (decision 2026-10-10 §3.5):
    /// what the recovery takes acts from by the rules of §3.4.
    pub lists: Vec<([u8; 32], cordelia_crypto::acts::SharedList)>,
}

/// What a recovery judges of the one device of the statement it recovers
/// from, by that device's words, before its yes (decision 2026-10-19 §4,
/// rule 10): one of four cases.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Judged {
    /// It wrote `sent`, or the statement lists more devices than one, or
    /// is the first: not cut short, and nothing is said.
    Sent,
    /// It wrote the carried word, and one of the keys that the word names
    /// is the key of a relay that this machine read: what it carried is at
    /// a relay that the look reads. Not cut short, and nothing is said.
    CarriedToARelayRead,
    /// It wrote the carried word, and this machine read none of the relays
    /// that it names: what it carried may be only there.
    CarriedElsewhere(CarriedWordLook),
    /// Neither word was found: it may have been cut short, by how the
    /// channel was read.
    NoWord,
}

impl Generation {
    /// What this recovery judges of the one device it recovers from
    /// (rule 10), where `read` is the node key, as a key is written, of
    /// each relay at which it read the personal channel of the change it
    /// recovers from to its end, by the key of the connection that it read
    /// on. Section 1's "reached" is not used: before its yes the machine
    /// keeps no change entry, and makes no show.
    pub fn judged(&self, read: &[String]) -> Judged {
        if self.cut_short.is_none() {
            return Judged::Sent;
        }
        match &self.carried_word {
            None => Judged::NoWord,
            Some(word) if word.keys.iter().any(|key| read.contains(key)) => {
                Judged::CarriedToARelayRead
            }
            Some(word) => Judged::CarriedElsewhere(word.clone()),
        }
    }
}

/// Read the personal channel of the generation that is recovered from
/// (decision 2026-10-04 §9, step 3), in the command's own process.
/// `from` is the change entry that was found, `statement_key` the
/// phrase's statement key, `secret` the person secret of that generation
/// (which the phrase opened), and `handed` what the relays handed of its
/// personal channel.
///
/// **It is read as a device that had applied that statement reads it,**
/// with the same functions, over a database of its own in memory: an
/// entry is taken only where its signer counts, a record of an addition
/// counts by the one rule for that, and a name is listed by a key that
/// counts. The records are judged together, before any other entry is given
/// ([`person::see_additions_at_once`]). The entries are given in an order that no device chooses by
/// when it signs: by the place of their signer in the statement, and
/// then by key.
pub fn read_generation(
    from: &Candidate,
    statement_key: &[u8; 32],
    secret: &[u8; 32],
    handed: &[CheckedEntry],
    now: i64,
) -> Result<Generation, PersonError> {
    let statement = &from.statement.statement;
    if !statement.commits_to(secret) {
        return Err(PersonError::SecretNotCommitted);
    }
    let conn = cordelia_storage::db::open_in_memory()
        .map_err(|e| PersonError::Held(format!("a database in memory: {e}")))?;
    held_rows::put_person(
        &conn,
        &Person {
            state: State::Applied,
            following: Following {
                phrase_key: from.entry.author,
                statement_key: *statement_key,
                phrase_channel: from.entry.channel,
            },
            statement: from.statement.to_bytes()?,
        },
    )?;
    held_rows::apply_secret(&conn, statement.number, secret, now)?;
    held_rows::keep_followed(&conn, &from.entry)?;
    // Whoever reads is in no list: it only reads.
    let reader = NodeIdentity::generate()?;

    let personal = Zeroizing::new(derive::personal_secret(secret)?);
    let channel = derive::channel_id(&personal)?;
    let place = |key: &[u8; 32]| {
        let listed = statement.devices.iter().position(|one| one.key == *key);
        listed.unwrap_or(usize::MAX)
    };
    // Each entry once, by its ID, which is worked out once: a personal
    // channel may hold thousands.
    let mut held: HashSet<[u8; 32]> = HashSet::new();
    let mut of_it: Vec<&CheckedEntry> = handed
        .iter()
        .filter(|entry| entry.channel == channel && held.insert(entry.id()))
        .collect();
    of_it.sort_by_key(|entry| (place(&entry.author), entry.author, entry.slot, entry.rev));
    // The records of additions first, all of them together (decision
    // 2026-10-17 (recovery), rule 14.7): who counts is known then, and each
    // other entry is given to the one door once.
    let mut records: Vec<SignedAddition> = Vec::new();
    let mut others: Vec<&CheckedEntry> = Vec::new();
    for entry in &of_it {
        match take::record_to_read(entry, &personal, statement.number)? {
            Some(record) => records.push(record),
            None => others.push(entry),
        }
    }
    let seen = person::see_additions_at_once(&conn, &records, now)?;
    // Of each record that was seen, the key that it adds and the key that
    // signed it, with when it says so and the label it gave. Its signer
    // counts, and the record is its signer's own word, verifies, and is
    // made under this statement.
    let mut read_for: BTreeMap<([u8; 32], [u8; 32]), (u64, String)> = BTreeMap::new();
    for (record, _) in records.into_iter().zip(seen).filter(|(_, seen)| *seen) {
        let added = record.addition;
        read_for.insert(
            (added.device.key, added.adder),
            (added.at, added.device.label),
        );
    }
    for entry in others {
        take::take_to_read(&conn, &reader, entry, now)?;
    }

    let counting = person::who_counts(&conn)?;
    let mut signed: BTreeMap<[u8; 32], usize> = BTreeMap::new();
    for entry in &of_it {
        *signed.entry(entry.author).or_default() += 1;
    }
    let kept = held_rows::additions(&conn)?;
    // The keys one of whose records was read, under some adder, and is
    // not among the records kept: the reader let go of it. A key that
    // the statement removes stays removed whatever a record says of it,
    // and is not among them.
    let is_kept = |key: &[u8; 32], adder: &[u8; 32]| {
        let records = kept.iter();
        records
            .filter(|record| record.key == *key)
            .any(|record| record.adder == *adder)
    };
    let let_go: BTreeSet<[u8; 32]> = read_for
        .iter()
        .filter(|((key, adder), _)| !is_kept(key, adder) && !statement.removes(key))
        .map(|((key, _), _)| *key)
        .collect();
    let row_of = |record: &KeptAddition| -> Result<Row, PersonError> {
        let read = SignedAddition::from_bytes(&record.record)?.addition;
        Ok(Row {
            key: record.key,
            label: read.device.label,
            added_by: Some((record.adder, read.at)),
            also_by: Vec::new(),
            counts: record.counted && counting.counts(&record.key),
            signed: signed.get(&record.key).copied().unwrap_or(0),
            no_room: Vec::new(),
            record_let_go: let_go.contains(&record.key),
            signed_a_record: false,
        })
    };
    // A key that counts by a record counts by that one alone, which is
    // shown for it, in order of key.
    let mut counted: Vec<(Row, [u8; 32])> = Vec::new();
    for record in kept.iter().filter(|record| record.counted) {
        let row = row_of(record)?;
        if row.counts && !statement.lists(&row.key) {
            counted.push((row, record.adder));
        }
    }
    counted.sort_by_key(|(row, _)| row.key);

    // Every device of the statement, always, and first: there are at
    // most 64, and no device can push another out of the rows by what it
    // signs (§9, step 3).
    let mut rows: Vec<Row> = Vec::new();
    for device in &statement.devices {
        rows.push(Row {
            key: device.key,
            label: device.label.clone(),
            added_by: None,
            also_by: Vec::new(),
            counts: counting.counts(&device.key),
            signed: signed.get(&device.key).copied().unwrap_or(0),
            no_room: Vec::new(),
            record_let_go: let_go.contains(&device.key),
            signed_a_record: false,
        });
    }
    // Then the keys added since that count, each under the device that
    // added it, and under each of those the keys that it added.
    let under = |adder: &[u8; 32], records: &mut Vec<(Row, [u8; 32])>| -> Vec<Row> {
        let (added, rest): (Vec<_>, Vec<_>) = std::mem::take(records)
            .into_iter()
            .partition(|(_, by)| by == adder);
        *records = rest;
        added.into_iter().map(|(row, _)| row).collect()
    };
    for device in &statement.devices {
        for added in under(&device.key, &mut counted) {
            let key = added.key;
            rows.push(added);
            rows.extend(under(&key, &mut counted));
        }
    }
    rows.extend(counted.into_iter().map(|(row, _)| row));
    // And each other device that may add and signed a record for such a
    // key, in the order of their rows (decision 2026-10-17 (recovery), rule
    // 14.9): of all the records read, whether or not one was kept, so that
    // no device drops another's word by how many it signs.
    let places: Vec<[u8; 32]> = rows.iter().map(|row| row.key).collect();
    for row in &mut rows {
        let Some((adder, _)) = row.added_by else {
            continue;
        };
        let too = |by: &&[u8; 32]| **by != adder && counting.may_add(by);
        for by in places.iter().filter(too) {
            if let Some((at, label)) = read_for.get(&(row.key, *by)) {
                row.also_by.push((*by, *at, label.clone()));
            }
        }
    }

    // And then the records that do not count, in the order a reader keeps
    // them (decision 2026-10-17 §2.2): so each adder that may add has a
    // row for its first `KEPT_OUT_PER_ADDER` keys that the 64 kept out,
    // whatever another key signs (§1, property 1). A key has one row, at
    // the best place that any of its records gives it.
    //
    // Of the records that fail only for the bound of 64 counted devices,
    // each key keeps every adder that signed one, with when and under
    // what label: the one rule says that a record fails for the bound
    // only where nothing else keeps it out ([`Counting::why_not`]), so
    // its adder may add. An adder's first in the order is the one that
    // takes its place there.
    let mut no_room: BTreeMap<[u8; 32], Vec<AddedAs>> = BTreeMap::new();
    let mut not_counted: Vec<Row> = Vec::new();
    for record in person::in_the_order_of_keeping(statement, &counting, &kept) {
        let row = row_of(record)?;
        if counting.why_not(&record.key, &record.adder) == Some(NotCounted::NoRoom) {
            let by = no_room.entry(record.key).or_default();
            if !by.iter().any(|(adder, ..)| *adder == record.adder) {
                let at = row.added_by.map_or(0, |(_, at)| at);
                by.push((record.adder, at, row.label.clone()));
            }
        }
        let has_a_row = |key: &[u8; 32]| rows.iter().chain(&not_counted).any(|row| row.key == *key);
        if !has_a_row(&record.key) {
            not_counted.push(row);
        }
    }
    // Each label beside the adder that gave it, in the order of the
    // adders' rows, which no adder chooses: the statement's order, and
    // under each device the keys that it added (§2.4). The row is by the
    // first of them.
    let place = |key: &[u8; 32]| rows.iter().position(|row| row.key == *key);
    // The keys that the 64 kept out and that signed a record of an
    // addition (§2.3). The door takes nothing that a key which does not
    // count signed, so it is looked for in what the relays handed, as
    // `names_before` reads names there: an entry under an `added/` name
    // that opens with the channel's secret and holds a record whose
    // signature holds by that very key (a delete holds none).
    let a_record_by_its_signer = |entry: &CheckedEntry| {
        let Ok(inside) = entry.open(&personal) else {
            return false;
        };
        let Value::Other(bytes) = &inside.value else {
            return false;
        };
        let Ok(record) = SignedAddition::from_bytes(bytes) else {
            return false;
        };
        inside.name.starts_with(PERSONAL_ADDED_PREFIX)
            && record.addition.adder == entry.author
            && record.verify().is_ok()
    };
    let signed_records: BTreeSet<[u8; 32]> = of_it
        .iter()
        .filter(|entry| no_room.contains_key(&entry.author) && a_record_by_its_signer(entry))
        .map(|entry| entry.author)
        .collect();
    for row in &mut not_counted {
        let Some(mut by) = no_room.remove(&row.key) else {
            continue;
        };
        by.sort_by_key(|(adder, ..)| (place(adder).unwrap_or(usize::MAX), *adder));
        let (adder, at, label) = &by[0];
        (row.added_by, row.label) = (Some((*adder, *at)), label.clone());
        row.signed_a_record = signed_records.contains(&row.key);
        row.no_room = by;
    }
    rows.extend(not_counted);
    let not_shown = rows.split_off(RECOVERY_MAX_DEVICES_SHOWN.min(rows.len()));
    // The keys that a record was read for and that have no row, shown
    // or not: the reader kept 256 records that do not count, and let go
    // of those beyond them in the order of keeping. A key that the
    // statement removes stays removed whatever a record says of it, and
    // is not counted. (A device of the statement always has a row.)
    let has_a_row = |key: &[u8; 32]| rows.iter().chain(&not_shown).any(|row| row.key == *key);
    let read_keys: BTreeSet<[u8; 32]> = read_for.keys().map(|(key, _)| *key).collect();
    let no_row = read_keys
        .iter()
        .filter(|key| !has_a_row(key) && !statement.removes(key))
        .count();

    let mut names: Vec<(String, Vec<[u8; 32]>)> = names::listed(&conn)?
        .into_iter()
        .map(|listed| (listed.name, listed.by))
        .collect();
    // A name that only keys list which do not count (§9): their words
    // are in what the relays handed, and in no store, since nothing that
    // such a key signed is taken. It is read from there, as the names of
    // a generation before are, and listed by no key: the look leaves it,
    // and the person is told that it did.
    let of_no_count = |key: &[u8; 32]| !counting.counts(key);
    let listed: HashSet<String> = names.iter().map(|(name, _)| name.clone()).collect();
    for name in names_before(handed, secret, statement.number, of_no_count)? {
        if !listed.contains(&name) {
            names.push((name, Vec::new()));
        }
    }

    // Whether the one device of a statement that was made after another
    // wrote that it had sent what it carried (§8), and its carried word,
    // which the same reader reads (decision 2026-10-19 §4, rules 5 and
    // 10).
    let mut cut_short = None;
    let mut carried_word = None;
    if statement.devices.len() == 1 && statement.number > 1 {
        let seen = crate::look::look(&conn, &reader, &AtRelays::default(), now)?;
        let device = seen.devices.first();
        let said_sent =
            device.is_some_and(|device| device.applied == Some(statement.number) && device.sent);
        if !said_sent {
            cut_short = Some(statement.devices[0].key);
            carried_word = device.and_then(|device| device.carried_word.clone());
        }
    }
    let shown_keys: Vec<[u8; 32]> = rows.iter().map(|row| row.key).collect();
    let lists = crate::lists::lists_in(handed, &personal, &shown_keys)?;
    Ok(Generation {
        rows,
        not_shown,
        no_row,
        names,
        cut_short,
        carried_word,
        lists,
    })
}

/// Whether nothing is taken from the device of the row at `at` because
/// of whose hands it may be in (decision 2026-10-04 §9, step 3): a
/// person said so of it, or of **every** device that added it, or of every
/// device that added each of those (decision 2026-10-17 (recovery), rule
/// 14.9). What one of them signed is no word against a device that another
/// added too: a key that a thief makes has a record of the thief's alone.
///
/// A device of which nothing is said yet is taken to be in the person's
/// hands.
pub fn in_other_hands(rows: &[Row], answers: &[Answer], at: usize) -> bool {
    let place: HashMap<[u8; 32], usize> = rows
        .iter()
        .enumerate()
        .map(|(at, row)| (row.key, at))
        .collect();
    // Which rows are led to, from adder to added, by devices of which
    // nobody said so, starting from those of the statement.
    let said = |at: usize| answers.get(at) == Some(&Answer::OtherHands);
    let mut led_to: Vec<bool> = rows
        .iter()
        .enumerate()
        .map(|(at, row)| row.added_by.is_none() && !said(at))
        .collect();
    loop {
        let reached: Vec<usize> = (0..rows.len())
            .filter(|at| !led_to[*at] && !said(*at))
            .filter(|at| {
                let leads = |by: [u8; 32]| place.get(&by).is_none_or(|by| led_to[*by]);
                rows[*at].adders().any(leads)
            })
            .collect();
        if reached.is_empty() {
            return !led_to[at];
        }
        reached.into_iter().for_each(|at| led_to[at] = true);
    }
}

impl Row {
    /// Every key that may add and that signed a record for the row's key:
    /// none for a device of the statement.
    pub fn adders(&self) -> impl Iterator<Item = [u8; 32]> + '_ {
        let first = self.added_by.iter().map(|(adder, _)| *adder);
        let others = self.also_by.iter().chain(&self.no_room);
        first.chain(others.map(|(adder, ..)| *adder))
    }
}

/// The adders of `row` that are shown, in the order of their rows, and
/// how many are not (decision 2026-10-17 §2.4): an adder that may be in
/// someone else's hands by `answers` ([`in_other_hands`] of its own
/// row) is counted, and neither it nor its label is shown. `rows` are the
/// rows that are shown, and hold every adder; `row` may be one of them or
/// one that could not be shown. None for a row that no key added for
/// the bound of 64 alone ([`Row::no_room`]).
pub fn adders_shown<'a>(
    rows: &[Row],
    answers: &[Answer],
    row: &'a Row,
) -> (Vec<&'a AddedAs>, usize) {
    let hidden = |(adder, ..): &&AddedAs| {
        let place = rows.iter().position(|row| row.key == *adder);
        place.is_some_and(|place| in_other_hands(rows, answers, place))
    };
    let (hidden, shown): (Vec<_>, Vec<_>) = row.no_room.iter().partition(hidden);
    (shown, hidden.len())
}

/// The label that `row` is shown by, at its row, before the yes, and in
/// what the machine keeps of it (decision 2026-10-17 §2.4, §1 property
/// 3): the statement's, or its adder's. For a key that the 64 kept out,
/// that of the first adder shown ([`adders_shown`]), so that no adder
/// that may be in someone else's hands chooses it; and none where every
/// adder may be: the key is then shown by its words alone, as an empty
/// label is everywhere. **So too for a record that does not count for
/// another reason:** its one adder's label is not shown where that adder
/// may be in someone else's hands ([`in_other_hands`] of its row).
pub fn label_shown<'a>(rows: &[Row], answers: &[Answer], row: &'a Row) -> &'a str {
    // One that several devices added is shown by the word of the first of
    // whom nobody said that it may be in someone else's hands.
    let hands = |adder: &[u8; 32]| {
        let place = rows.iter().position(|row| row.key == *adder);
        place.is_some_and(|place| in_other_hands(rows, answers, place))
    };
    if let Some((first, _)) = row.added_by.filter(|_| !row.also_by.is_empty())
        && hands(&first)
        && let Some((_, _, label)) = row.also_by.iter().find(|(by, ..)| !hands(by))
    {
        return label;
    }
    if row.no_room.is_empty() {
        let adders_hands = !row.counts
            && row.added_by.is_some_and(|(adder, _)| {
                let place = rows.iter().position(|row| row.key == adder);
                place.is_some_and(|place| in_other_hands(rows, answers, place))
            });
        return match adders_hands {
            true => "",
            false => &row.label,
        };
    }
    let (shown, _) = adders_shown(rows, answers, row);
    shown.first().map_or("", |(_, _, label)| label.as_str())
}

/// The keys that the look of a recovery takes from (decision 2026-10-04
/// §9, steps 3 and 5): each device that was shown, that counts under the
/// statement recovered from, and of which the person said that they
/// still have it or that it is lost or broken. **Nothing is taken from a
/// device that may be in someone else's hands, nor from a key that it
/// added, nor from a key that such a key added** ([`in_other_hands`]). A
/// row that has no answer is not taken from, and nor is a record that
/// does not count, whatever is said of it.
pub fn takes(rows: &[Row], answers: &[Answer]) -> Vec<[u8; 32]> {
    rows.iter()
        .enumerate()
        .filter(|(at, row)| {
            let said = matches!(answers.get(*at), Some(Answer::Have | Answer::Lost));
            row.counts && said && !in_other_hands(rows, answers, *at)
        })
        .map(|(_, row)| row.key)
        .collect()
}

/// The key for whose record the row at `at` is asked about though it
/// does not count (decision 2026-10-04 §9, step 3), with when that
/// record says it was added: the row's key fails only for the bound of
/// 64 counted devices ([`Row::no_room`]), and this key signed a record of
/// it, **was said to be one that the person still has, or that is lost
/// or broken, and is not in someone else's hands** ([`in_other_hands`]
/// of its own row: by what was said of it, of the device that added it,
/// and of the device that added that one). The first such, in the order
/// of their rows (decision 2026-10-17 §2.4), which is the statement's,
/// and which no adder chooses.
///
/// `answers` are those given so far. A key that signed such a record may
/// add, so it counts: its row comes before every row that does not
/// count, and it was asked about, with the device that added it, before
/// this row is reached.
///
/// `None` for a row that counts, which is asked about as that; for a
/// record that does not count for another reason; and where each key
/// that signed such a record may be in someone else's hands, or has no
/// answer: what such a key added is not asked about, and nothing is
/// taken from it.
///
/// **So filling the 64 alone pushes no device out of what is asked.**
/// A device that is listed can sign additions until 64 count, and a
/// device that another added since then finds no room. It is asked about
/// all the same. Nothing is taken from it by the look, whatever is said:
/// said to be gone, its key is removed ([`gone`]), and what it wrote
/// comes in by the command that names a removed key, with the phrase.
///
/// **The two bounds of 256 can be reached by what one device signs:** a
/// reader keeps 256 records that do not count, and 256 rows are shown.
/// What they leave out is counted and said: the rows beyond those shown
/// ([`Generation::not_shown`]), and the keys whose record was read and
/// that have no row at all ([`Generation::no_row`]).
pub fn asked_for_room(rows: &[Row], answers: &[Answer], at: usize) -> Option<([u8; 32], u64)> {
    let row = rows.get(at).filter(|row| !row.counts)?;
    let not_in_other_hands = |(adder, ..): &&AddedAs| {
        let Some(place) = rows.iter().position(|row| row.key == *adder) else {
            return false;
        };
        let said = matches!(answers.get(place), Some(Answer::Have | Answer::Lost));
        said && !in_other_hands(rows, answers, place)
    };
    let under = row.no_room.iter().find(not_in_other_hands);
    under.map(|(adder, at, _)| (*adder, *at))
}

/// The keys that the statement of a recovery removes (decision
/// 2026-10-04 §9, step 4): each device of which the person said that it
/// is gone, lost or broken or in someone else's hands. A device that
/// they still have is in neither list. **A record that does not count is
/// not made a removed key,** whatever is said of it: it is no device, a
/// device that counts can sign hundreds, and each removal is one of the
/// 256 that a phrase has. **One that was asked about for the bound of 64
/// alone is** ([`asked_for_room`]): it is then a removed key, and what
/// it wrote can be brought in by the command that names one.
pub fn gone(rows: &[Row], answers: &[Answer]) -> Vec<[u8; 32]> {
    rows.iter()
        .zip(answers)
        .enumerate()
        .filter(|(at, (row, answer))| {
            let asked = row.counts || asked_for_room(rows, answers, *at).is_some();
            asked && matches!(answer, Answer::Lost | Answer::OtherHands)
        })
        .map(|(_, (row, _))| row.key)
        .collect()
}

/// Whether the answers of a recovery could all be kept (decision
/// 2026-10-04 §9, step 3): a statement has room for 256 removed keys, and
/// it lists every key removed so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Room {
    /// How many keys are removed already: by the statement recovered
    /// from, and by every other change the recovery read (decision
    /// 2026-10-24 (removal), rule 22), which it lists as removed too.
    pub removed: usize,
    /// How many rows are asked about, at most: each device that counts,
    /// but the machine itself, and each key that fails only for the
    /// bound of 64 counted devices. (Whether one of those is asked about
    /// turns on what is said of the device that added it, which is not
    /// known before the first question.)
    pub asked: usize,
    /// How many of those can be said to be gone, at most.
    pub can_go: usize,
}

impl Room {
    /// Whether every row that is asked about could be said to be gone.
    pub fn for_every_answer(&self) -> bool {
        self.asked <= self.can_go
    }
}

/// What room the statement of a recovery has for the keys that the
/// person may say are gone ([`Room`]), worked out before anything is
/// asked. `from` is the statement recovered from, `others` every other
/// change the recovery read, whose removals it lists too (decision
/// 2026-10-24 (removal), rule 22), `rows` the rows that are shown, and
/// `own` the key of the machine that recovers.
pub fn room(from: &Statement, others: &[&Statement], rows: &[Row], own: &[u8; 32]) -> Room {
    let mut removed: BTreeSet<[u8; 32]> = from.removed.iter().copied().collect();
    removed.extend(
        others
            .iter()
            .flat_map(|other| other.removed.iter().copied()),
    );
    let asked = rows
        .iter()
        .filter(|row| row.counts || !row.no_room.is_empty())
        .filter(|row| row.key != *own && !removed.contains(&row.key))
        .count();
    Room {
        removed: removed.len(),
        asked,
        can_go: MAX_STATEMENT_REMOVED.saturating_sub(removed.len()),
    }
}

/// The names that a recovery carries, and those it leaves.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Names {
    /// The names that are carried, in their order: no more than the
    /// bound.
    pub carried: Vec<String>,
    /// How many of them, the last ones, only a generation before lists: each
    /// is held where the look brings something into it, and otherwise not
    /// (decision 2026-10-17 (recovery), rule 14.14).
    pub only_before: usize,
    /// The names that are left because the bound was reached.
    pub over_the_bound: Vec<String>,
    /// The names that only a device lists from which nothing is taken: one
    /// that may be in someone else's hands, in the generation recovered from
    /// or in one before, and a key that does not count.
    pub only_other_hands: Vec<String>,
}

/// The names that one key lists in one personal channel, by the key.
pub type ListOf = ([u8; 32], Vec<String>);

/// The names that a recovery carries, in their order, and no more than
/// `max` (decision 2026-10-04 §9, "It listed the names"; decision 2026-10-17
/// (recovery), rule 14.15): the names of the generation recovered from, and
/// then those that only the generations before list, as `before` gives them,
/// the newest first. Of the latter, those that a device lists which the look
/// takes from stand before those of a key that a statement removed. Each
/// name once, at its first place.
///
/// **In each of the three, the devices take turns** ([`in_turns`]): each
/// one's first name, then each one's second. A device that the person still
/// has takes its turn before one that is lost or broken. So however many
/// names one device lists, each other device's stand among the first.
///
/// **A name that only a device lists from which nothing is taken is not
/// carried,** and is named apart, whichever generation it lists it in. The
/// names beyond the bound are named too. Those of the names carried that
/// only a generation before lists are counted ([`Names::only_before`]).
pub fn names_in_order(
    generation: &Generation,
    answers: &[Answer],
    before: &[Vec<ListOf>],
    max: usize,
) -> Names {
    let rows = &generation.rows;
    let taken = takes(rows, answers);
    // The devices that the look takes from, in the order of their turns.
    let mut devices: Vec<[u8; 32]> = Vec::new();
    for answer in [Answer::Have, Answer::Lost] {
        let said_so = rows
            .iter()
            .zip(answers)
            .filter(|(_, said)| **said == answer);
        let keys = said_so.map(|(row, _)| row.key);
        devices.extend(keys.filter(|key| taken.contains(key)));
    }
    let mut lists: HashMap<[u8; 32], Vec<String>> = HashMap::new();
    for (name, by) in &generation.names {
        for key in by {
            lists.entry(*key).or_default().push(name.clone());
        }
    }
    let mut ordered: Vec<String> = Vec::new();
    let mut placed: HashSet<String> = HashSet::new();
    let now: Vec<Vec<String>> = devices.iter().filter_map(|key| lists.remove(key)).collect();
    in_turns(now, &mut ordered, &mut placed);
    let listed_now = ordered.len();

    // What each key listed before, the newest first, in the order in which
    // the keys are met.
    let mut keys: Vec<[u8; 32]> = Vec::new();
    let mut lists: HashMap<[u8; 32], Vec<String>> = HashMap::new();
    for (key, names) in before.iter().flatten() {
        let list = lists.entry(*key).or_insert_with(|| {
            keys.push(*key);
            Vec::new()
        });
        list.extend(names.iter().cloned());
    }
    let then: Vec<Vec<String>> = devices.iter().filter_map(|key| lists.remove(key)).collect();
    in_turns(then, &mut ordered, &mut placed);
    let hands: HashSet<[u8; 32]> = (0..rows.len())
        .filter(|at| in_other_hands(rows, answers, *at))
        .map(|at| rows[at].key)
        .collect();
    let of_hands: Vec<String> = keys
        .iter()
        .filter(|key| hands.contains(*key))
        .filter_map(|key| lists.remove(key))
        .flatten()
        .collect();
    let removed: Vec<Vec<String>> = keys.iter().filter_map(|key| lists.remove(key)).collect();
    in_turns(removed, &mut ordered, &mut placed);

    let mut only_other_hands: Vec<String> = Vec::new();
    let listed = generation.names.iter().map(|(name, _)| name);
    for name in listed.chain(&of_hands) {
        if placed.insert(name.clone()) {
            only_other_hands.push(name.clone());
        }
    }
    let over_the_bound = ordered.split_off(max.min(ordered.len()));
    Names {
        only_before: ordered.len().saturating_sub(listed_now),
        carried: ordered,
        over_the_bound,
        only_other_hands,
    }
}

/// Put the names of `lists` in `ordered`, each once, where `placed` has not
/// got it: the first that each list still has, then the next of each, until
/// every list is at its end.
fn in_turns(lists: Vec<Vec<String>>, ordered: &mut Vec<String>, placed: &mut HashSet<String>) {
    let mut lists: Vec<_> = lists.into_iter().map(IntoIterator::into_iter).collect();
    loop {
        let before = ordered.len();
        for list in &mut lists {
            if let Some(name) = list.find(|name| !placed.contains(name)) {
                placed.insert(name.clone());
                ordered.push(name);
            }
        }
        if ordered.len() == before {
            return;
        }
    }
}

/// The names that the personal channel of a generation before lists
/// (decision 2026-10-04 §9, step 5): a recovery reads the names there,
/// and only the names. `handed` is what the relays handed of that
/// channel, `secret` the generation's person secret and `number` its
/// statement's number. `of` says whose words are read: a recovery holds
/// no statement for such a generation, and anyone who ever held its
/// secret can write there.
///
/// A word is an entry under a name's place that is no delete, read from
/// its own signer: the one at the highest revision that the relays
/// handed of that signer in that slot, and no entry in a band above the
/// generation's. What it lists is read as a name only where it is one.
pub fn names_before(
    handed: &[CheckedEntry],
    secret: &[u8; 32],
    number: u64,
    of: impl Fn(&[u8; 32]) -> bool,
) -> Result<Vec<String>, PersonError> {
    let personal = Zeroizing::new(derive::personal_secret(secret)?);
    names_listed(handed, &personal, number, of)
}

/// [`names_before`], by the key that lists them: a name that several list
/// is in the list of each.
pub fn lists_before(
    handed: &[CheckedEntry],
    secret: &[u8; 32],
    number: u64,
    of: impl Fn(&[u8; 32]) -> bool,
) -> Result<Vec<ListOf>, PersonError> {
    let personal = Zeroizing::new(derive::personal_secret(secret)?);
    let listed = listed_by_each(handed, &personal, number, of)?;
    let names = |(key, names): ([u8; 32], BTreeSet<String>)| (key, names.into_iter().collect());
    Ok(listed.into_iter().map(names).collect())
}

/// [`names_before`], of the personal channel whose secret is `personal`.
pub(crate) fn names_listed(
    handed: &[CheckedEntry],
    personal: &[u8; 32],
    number: u64,
    of: impl Fn(&[u8; 32]) -> bool,
) -> Result<Vec<String>, PersonError> {
    let listed = listed_by_each(handed, personal, number, of)?;
    let names: BTreeSet<String> = listed.into_values().flatten().collect();
    Ok(names.into_iter().collect())
}

fn listed_by_each(
    handed: &[CheckedEntry],
    personal: &[u8; 32],
    number: u64,
    of: impl Fn(&[u8; 32]) -> bool,
) -> Result<BTreeMap<[u8; 32], BTreeSet<String>>, PersonError> {
    let channel = derive::channel_id(personal)?;
    let mut last: BTreeMap<([u8; 32], [u8; 32]), &CheckedEntry> = BTreeMap::new();
    for entry in handed {
        let read = entry.channel == channel && of(&entry.author) && band(entry.rev) <= number;
        if !read {
            continue;
        }
        let held = last.entry((entry.slot, entry.author)).or_insert(entry);
        if entry.rev > held.rev {
            *held = entry;
        }
    }
    let mut listed: BTreeMap<[u8; 32], BTreeSet<String>> = BTreeMap::new();
    for entry in last.values().filter(|entry| !entry.delete) {
        let Ok(inside) = entry.open(personal) else {
            continue;
        };
        if let Some(name) = inside.name.strip_prefix(PERSONAL_NAME_PREFIX)
            && names::is_a_name(name)
        {
            let by = listed.entry(entry.author).or_default();
            by.insert(name.to_string());
        }
    }
    Ok(listed)
}

// ── What the node does ───────────────────────────────────────────────

/// `POST /api/v1/recover/look`: what `cordelia recover` asks before
/// anything else: this device's key, whether it follows a phrase (a
/// recovery is refused where it does), and each relay that it is set up
/// with, with the value of the session of its connection, over which the
/// command makes its proofs. A relay with no session is not reached.
///
/// And each relay that it is set up with, by its name, with the key that
/// its configuration gives it, where it gives one: with the key of each
/// connection that a read is made on, what the command names a relay by
/// where a device's carried word names it (decision 2026-10-19 §4, rule
/// 10).
///
/// And whether a recovery is being made here now (`making`), and the number
/// of the change that one made here (`recovered`), with whether its look was
/// interrupted (`cut_off`; decision 2026-10-17 (recovery), rule 14.5): a
/// command that is run again says so.
pub async fn look(req: HttpRequest, state: web::Data<AppState>) -> Result<HttpResponse, ApiError> {
    commands::asked(&req, &state)?;
    let making = state.own_channels.makes_any();
    let sessions = carrying::sessions(&state).await;
    let (follows, recovered, pending) = {
        let conn = db(&state);
        (
            held_rows::person(&conn)?.is_some(),
            recovered(&conn)?,
            meta::get(&conn, meta::PERSON_LOOK_PENDING)?.is_some(),
        )
    };
    let this_device = cordelia_crypto::bech32::encode_public_key(&state.identity.public_key())
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok(HttpResponse::Ok().json(json!({
        "this_device": this_device,
        "follows_a_phrase": follows,
        "making": making,
        "recovered": recovered,
        "cut_off": pending && state.own_channels.look().is_none(),
        "sessions": carrying::sessions_say(&sessions),
        "relays": set_up_say(&state.own_channels.relays_set_up_as()),
    })))
}

/// The number of the change that a recovery made on this machine, where one
/// did, and the machine still follows that phrase.
fn recovered(conn: &rusqlite::Connection) -> Result<Option<u64>, cordelia_core::CordeliaError> {
    let number = meta::get(conn, meta::PERSON_RECOVERED)?;
    Ok(number.and_then(|number| number.parse().ok()))
}

/// The relays that the device is set up with, as a command is told them:
/// each by its name, with the key that its configuration gives it, as a
/// key is written, where it gives one.
fn set_up_say(relays: &[RelayId]) -> Vec<serde_json::Value> {
    let key = |relay: &RelayId| {
        let key = relay.key.as_ref();
        key.and_then(|key| cordelia_crypto::bech32::encode_public_key(key).ok())
    };
    relays
        .iter()
        .map(|relay| json!({ "relay": relay.name, "key": key(relay) }))
        .collect()
}

#[derive(Deserialize)]
pub struct LeftSecret {
    /// The number of the generation's statement.
    pub number: u64,
    /// Its person secret, in hex.
    pub secret: String,
}

#[derive(Deserialize)]
pub struct KeyLabel {
    /// The key, in hex.
    pub key: String,
    /// The label that the person was shown it by.
    #[serde(default)]
    pub label: String,
}

#[derive(Deserialize)]
pub struct MakeRequest {
    /// The change entry of the recovery's statement, which the command
    /// made: hex of its bytes.
    pub entry: String,
    /// The phrase's statement key, in hex.
    pub statement_key: String,
    /// The change entry that the recovery is made from, and that of a change
    /// made apart that it settles: hex of the bytes of each, as a relay handed
    /// them. The machine notes which keys they removed
    /// ([`person::note_recovered_from`]).
    #[serde(default)]
    pub from: Vec<String>,
    /// The secrets of the generation recovered from, and of those before
    /// it that its change entry gave the phrase: what the machine keeps
    /// as a device keeps a secret it left (decision 2026-10-04 §3, §9).
    pub left: Vec<LeftSecret>,
    /// The keys that the person said are gone, lost or in someone else's
    /// hands, each with the label that the person was shown it by.
    #[serde(default)]
    pub gone: Vec<KeyLabel>,
    /// Those of `gone` that someone else may have, each with its label.
    #[serde(default)]
    pub hands: Vec<KeyLabel>,
    /// The devices of the change recovered from that another change the
    /// recovery read removed, of which the person was asked nothing
    /// (decision 2026-10-24 (removal), rule 22), each with its label.
    #[serde(default)]
    pub removed_apart: Vec<KeyLabel>,
    /// The devices that the person still has, which are in neither list:
    /// each is shown as that until it is added again (§8).
    #[serde(default)]
    pub still_have: Vec<KeyLabel>,
    /// The keys of the rows that the command could not show, each with
    /// the label of its record: nothing was asked of them, and each is
    /// kept as left out, so that `cordelia devices` shows it with its
    /// key (§9, step 3).
    #[serde(default)]
    pub not_shown: Vec<KeyLabel>,
    /// How many of the word's names, the last ones, only a generation
    /// before lists ([`Names::only_before`]). It is no part of the word: it
    /// can only have the machine hold fewer names.
    #[serde(default)]
    pub only_before: usize,
    /// How many names the person was shown that the look leaves out: beyond
    /// the bound, or listed only by a device that nothing is taken from.
    #[serde(default)]
    pub left_out: usize,
    /// The word that the phrase gave for the look ([`Allows::Look`]),
    /// under this very change entry.
    pub word: Word,
    /// The list of shared channels that this machine is to write: what
    /// the recovery takes of the lists of the devices it showed, as one
    /// list within a list's bounds ([`crate::lists::taken_at_a_recovery`],
    /// decision 2026-10-10 §3.5; decision 2026-10-17 (recovery), rule
    /// 14.5), its value in hex. None where it takes nothing.
    #[serde(default)]
    pub shared_list: Option<String>,
}

/// What a recovery is to look at, as its word allows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToLook {
    pub names: Vec<String>,
    /// Whether it looks at the names of the person's secrets too, as the word
    /// of each recovery says (decision 2026-12-22 (secrets), rule 8). They are
    /// none of `names`: no device lists them, and nothing is said of them but
    /// where some were there and could not all be read.
    pub secrets: bool,
    pub takes: Vec<[u8; 32]>,
    /// The devices that the recovery removes.
    pub gone: Vec<[u8; 32]>,
    /// What the look's end says beside what it found: how many names the
    /// person was shown that it leaves out ([`Shown::left_out`]), and
    /// whether the person still has a device.
    pub left_out: usize,
    pub still_have: bool,
    /// The devices that the change recovered from had removed.
    pub before: Vec<[u8; 32]>,
}

/// What `word` allows a recovery to look at, where the phrase whose
/// change entry is `entry` gave it for this device, under that entry,
/// within its time: refused otherwise, and where it names more names
/// than a recovery carries, what is no name, or what is no key.
fn to_look(state: &AppState, entry: &CheckedEntry, word: &Word) -> Result<ToLook, PersonError> {
    let own = state.identity.public_key();
    if !word.holds(&entry.author, &own, &entry.id(), now()) {
        return Err(PersonError::NoWord);
    }
    let Some(Allows::Look { mut names, takes }) = Allows::of(word) else {
        return Err(PersonError::NoWord);
    };
    let of_all = names.len();
    names.retain(|name| name != SECRETS_CHANNEL_NAME);
    let secrets = names.len() < of_all;
    let not = |why: &str| {
        PersonError::NotCarried(format!(
            "the permission to copy in what your \
                                                           devices wrote: {why}"
        ))
    };
    if names.len() > RECOVERY_MAX_NAMES {
        return Err(not("it lists more names than a recovery copies over"));
    }
    if !names.iter().all(|name| names::is_a_name(name)) {
        return Err(not("it lists a name that is not valid"));
    }
    let takes: Option<Vec<[u8; 32]>> = takes.iter().map(|key| carry::key_named(key)).collect();
    Ok(ToLook {
        names,
        secrets,
        takes: takes.ok_or_else(|| not("it lists a device ID that is not valid"))?,
        gone: Vec::new(),
        left_out: 0,
        still_have: false,
        before: Vec::new(),
    })
}

/// What the person was shown, or could not be shown, of the keys of the
/// generation recovered from, as the command hands it to the node: each
/// key with its label.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Shown {
    /// The change entries that the recovery is made from ([`MakeRequest::from`]).
    pub from: Vec<CheckedEntry>,
    /// The keys that the person said are gone.
    pub gone: Vec<([u8; 32], String)>,
    /// Those of them that someone else may have.
    pub hands: Vec<([u8; 32], String)>,
    /// The keys that another change the recovery read removed: the person
    /// was asked nothing of them.
    pub removed_apart: Vec<([u8; 32], String)>,
    /// The devices that the person still has, which are in neither list.
    pub still_have: Vec<([u8; 32], String)>,
    /// The keys of the rows that could not be shown.
    pub not_shown: Vec<([u8; 32], String)>,
    /// How many of the look's names, the last ones, only a generation
    /// before lists ([`Names::only_before`]).
    pub only_before: usize,
    /// How many names the person was shown that the look leaves out.
    pub left_out: usize,
}

/// The node's half of a recovery (decision 2026-10-04 §9, step 4, and
/// the first part of step 5), in one transaction: the statement is
/// applied on this machine ([`person::follow_recovered`]), which keeps
/// the secrets of the generations before; what the person was shown of
/// each key is kept, so that `cordelia devices` shows the removed keys
/// by their labels, and each device that they still have as not in the
/// last change; **the key of each row that could not be shown is kept as
/// left out too, and as one that was not shown,** so that `cordelia
/// devices` shows it with its key; and **the names are listed in the new
/// personal channel** ([`names::hold_for_a_carry`]), so that a recovery
/// which follows this one finds them, whether or not this machine ever
/// maps a folder.
///
/// **A name that only a generation before lists is not held yet** (decision
/// 2026-10-17 (recovery), rule 14.14): the look has the machine hold it
/// where it brings something into it ([`the_look`]). Whoever once held that
/// generation's secret can list names there, a device that was removed
/// among them, and each name that this machine holds takes a place on each
/// of its connections.
///
/// **A folder's first cycle in a name of the look waits for the look**
/// (§7.3): this machine may map folders already, and what a folder
/// publishes is to be written over what the look carried, not beside it.
/// A file published first, at the first revision, would tie with the
/// version of before at that revision, which no command could then
/// bring. Each name's channel is held back from here on ([`held_back`]),
/// under the hold of the database's lock that the statement was applied
/// under: no cycle runs between the two.
///
/// Refused, with nothing changed: whatever [`person::follow_recovered`]
/// refuses, and a word for the look that does not hold ([`to_look`]).
pub fn follow(
    state: &AppState,
    entry: &CheckedEntry,
    statement_key: &[u8; 32],
    left: &[(u64, [u8; 32])],
    shown: &Shown,
    (word, read): (&Word, &ReadBefore),
    shared_lists: &[([u8; 32], cordelia_crypto::acts::SharedList)],
) -> Result<(u64, ToLook), PersonError> {
    let gone = shown.gone.iter().chain(&shown.removed_apart);
    let to_look = ToLook {
        gone: gone.map(|(key, _)| *key).collect(),
        left_out: shown.left_out,
        still_have: !shown.still_have.is_empty(),
        ..to_look(state, entry, word)?
    };
    let at = now();
    let identity = &state.identity;
    let (number, before) = state.as_a_change(|conn| {
        let applied = in_one(conn, || {
            let applied = person::follow_recovered(conn, identity, entry, statement_key, left, at)?;
            // Those that the change recovered from had removed, and not those of
            // one made apart: the person was asked nothing of these.
            let mut before = Vec::new();
            for (at, from) in shown.from.iter().enumerate() {
                let removed = person::note_recovered_from(conn, from)?;
                if at == 0 {
                    before = removed;
                }
            }
            // What the person said is a device they still have is kept,
            // before the look brings the records that added it: a removed
            // key's record of it is judged again by its cut, and spares it
            // (decision 2026-10-24 (removal), rule 6).
            for (key, _) in &shown.still_have {
                held_rows::keep_by_answer(conn, key, applied.number)?;
            }
            // The word for the look is taken once (§16), as one with
            // the statement that it was given under.
            carry::take_once(conn, word, at)?;
            // Whatever key was typed at `cordelia accept` before was
            // typed by a device that followed no phrase: none of them is
            // spent under this one (§16).
            acts::forget_every_typed_key(conn)?;
            let held = person::held(conn)?.ok_or(PersonError::FollowsNoPhrase)?;
            let listed = &held.statement.statement;
            let removed: Vec<([u8; 32], String)> = shown
                .gone
                .iter()
                .chain(&shown.removed_apart)
                .cloned()
                .collect();
            crate::look::note_removed_labels(conn, listed, &removed)?;
            let in_no_list = |key: &[u8; 32]| !listed.lists(key) && !listed.removes(key);
            for (key, label) in shown.still_have.iter().filter(|(key, _)| in_no_list(key)) {
                acts::note_left_out(conn, key, label, applied.number, at)?;
            }
            // What could not be shown is in no list either, and the
            // person was asked nothing of it: it is kept as left out,
            // and as that.
            let mut not_shown: Vec<[u8; 32]> = Vec::new();
            for (key, label) in shown.not_shown.iter().filter(|(key, _)| in_no_list(key)) {
                acts::note_left_out(conn, key, label, applied.number, at)?;
                not_shown.push(*key);
            }
            crate::look::note_not_shown(conn, &not_shown)?;
            // The folders that this machine maps, and then the names of
            // the look, each held and listed.
            names::hold_mapped(conn, identity, at)?;
            let listed = to_look.names.len().saturating_sub(shown.only_before);
            for name in &to_look.names[..listed] {
                names::hold_for_a_carry(conn, identity, name, at)?;
            }
            // What this machine carries, it carries by the look: until
            // that has ended it does not write that it has sent what it
            // carried (§8).
            meta::set(conn, meta::PERSON_LOOK_PENDING, "1")?;
            meta::set(conn, meta::PERSON_RECOVERED, &applied.number.to_string())?;
            shared_recovered(conn, identity, shared_lists, (shown, &before), at)?;
            // This machine reminds of what to do at the vaults for each device that it
            // removes, where it or any relay has a name in a vault (decision 2026-12-22
            // (secrets), rule 9): from now on, though its look is cut. A fault in that
            // undoes no recovery.
            let noted = person::by_itself(conn, || {
                let at_a_relay = read.secrets.iter().any(|of| {
                    let mut entries = of.entries.iter();
                    entries.any(|entry| native_lock::is_another(&of.secret, entry))
                });
                let here = crate::secret_names::Channel::of(conn)?;
                let here = here.map(|here| crate::secret_devices::knows_any(conn, &here.secret));
                match at_a_relay || here.transpose()?.unwrap_or(false) {
                    true => {
                        crate::secret_devices::removed_here(conn, &to_look.gone, &to_look.takes)
                    }
                    false => Ok(()),
                }
            })?;
            if let Err(e) = noted {
                tracing::error!(error = %e, "secrets: could not note of which devices to remind");
            }
            // And of the values that Cordelia keeps itself, where a device that it removes could
            // open them (decision 2026-12-22 (native lock), rule 6). The look says later which of
            // them did not come in.
            let noted = person::by_itself(conn, || {
                let held = person::held(conn)?.ok_or(PersonError::FollowsNoPhrase)?;
                let phrase_key = held.following.phrase_key;
                let openers = native_lock::openers_among(&phrase_key, &read.secrets, &to_look.gone);
                to_change::removed(conn, &openers, at)
            })?;
            if let Err(e) = noted {
                tracing::error!(error = %e, "secrets: could not note what is to be changed");
            }
            Ok((applied.number, before))
        });
        if applied.is_ok() {
            held_back(state, &channels_of(conn, &to_look.names));
        }
        applied
    })?;
    Ok((number, ToLook { before, ..to_look }))
}

/// The person's lists of shared channels on the machine of a recovery
/// (decision 2026-10-10 §3.5), in the caller's transaction: the acts the
/// recovery takes by the rules of §3.4 are written as this machine's list,
/// and it holds the channels they file. **The acts of a device the person
/// said is gone are taken, by the person's word** (decision 2026-10-24
/// (removal), rule 6), **and those of the devices that the change recovered from
/// had removed, `before`:** they stand in the lists of those that are left as on
/// every device. Those of a device that another change removed, of
/// which the person was asked nothing, are passed over, as are those of a
/// device still had (rule 22: the look takes nothing that it wrote). Every
/// key the recovery removes, either way, held each seed: each channel is
/// owed its making anew without them once read (rule 24).
pub(crate) fn shared_recovered(
    conn: &rusqlite::Connection,
    identity: &NodeIdentity,
    shared_lists: &[([u8; 32], cordelia_crypto::acts::SharedList)],
    (shown, before): (&Shown, &[[u8; 32]]),
    at: i64,
) -> Result<(), PersonError> {
    let gone = shown.gone.iter().map(|(key, _)| *key);
    let by_word: Vec<[u8; 32]> = gone.chain(before.iter().copied()).collect();
    crate::lists::write_recovered(conn, identity, shared_lists, &by_word, at)?;
    let without: Vec<[u8; 32]> = shown
        .gone
        .iter()
        .chain(&shown.removed_apart)
        .map(|(key, _)| *key)
        .collect();
    if !without.is_empty() {
        crate::shared_anew::recovered(conn, &without, at)?;
    }
    Ok(())
}

/// The channel of each of `names` under the statement applied, in their
/// order, whether this device holds the name yet or not: a folder can come
/// to be mapped to one while the look goes on.
fn channels_of(conn: &rusqlite::Connection, names: &[String]) -> Vec<Option<[u8; 32]>> {
    let standing = crate::publish::Standing::of(conn).ok();
    let of = |name: &String| {
        let secret = derive::own_secret(&standing.as_ref()?.secret, name).ok()?;
        derive::channel_id(&secret).ok()
    };
    names.iter().map(of).collect()
}

/// A folder's first cycle in each of `channels` waits from now on
/// ([`crate::state::OwnChannels::carrying`], decision 2026-10-04 §7.3):
/// the look of a recovery has still to read the name. The wait lasts
/// until the look says that it has read the name, and for no longer than
/// a carry may take: so the look says it again for the names it has not
/// read yet, each time it begins one.
fn held_back(state: &AppState, channels: &[Option<[u8; 32]>]) {
    let now = Instant::now();
    for channel in channels.iter().flatten() {
        state.own_channels.carrying(channel, now);
    }
}

/// What a recovery read of the channels of its names in the generations
/// before, before its change entry was shown to any relay ([`read_before`]).
pub struct ReadBefore {
    /// The generations that were read, each by its statement's number,
    /// with its secret, in the order that each name was read in them. Two
    /// can have one number: two changes made apart.
    left: carrying::Secrets,
    /// For each name of the look, in its order, what each of those
    /// generations handed; or why no name could be read.
    names: Result<Vec<Vec<carrying::Generation>>, String>,
    /// What each generation handed of the names of the person's secrets.
    secrets: Vec<carrying::Generation>,
}

impl ReadBefore {
    /// What was read of no name: a look from it takes nothing.
    pub fn nothing() -> Self {
        Self {
            left: Vec::new(),
            names: Ok(Vec::new()),
            secrets: Vec::new(),
        }
    }
}

/// Read the channel of each of `to_look`'s names at every relay, in each
/// generation of `left` (the secrets the command was handed), **before the
/// recovery's change entry is shown to any relay** (decision 2026-10-24
/// (removal), the third read of slice 8, its third finding). The look takes
/// what the keys of its word signed, a device the person called lost or
/// broken among them, by the person's word; that device may be in anyone's
/// hands, and a removed device reads each later statement (property 1's
/// limit). Read before the change is shown, what it signed was written
/// before its removal; read after, it could be what it wrote once it had
/// read the statement that removes it, which the person never saw.
///
/// The machine follows no phrase yet, so it shows nothing: the reads go
/// through the door on the connections that the command read the phrase's
/// channel on. All of them end by one deadline, `CARRY_READ_MAX_SECS` from
/// now: the change waits for no longer. **Each relay has all of that time
/// to itself, and at each the names have turns** (decision 2026-10-17
/// (recovery), rules 14.1 and 14.2): neither a relay that answers slowly
/// nor what fills one name takes the time of another name at another
/// relay. A name not read to its end by then is said to be so, and what
/// was not read is not taken.
pub async fn read_before(
    state: &AppState,
    to_look: &ToLook,
    left: &[(u64, [u8; 32])],
) -> ReadBefore {
    let left: carrying::Secrets = left
        .iter()
        .map(|(number, secret)| (*number, Zeroizing::new(*secret)))
        .collect();
    let until = Instant::now() + Duration::from_secs(CARRY_READ_MAX_SECS);
    // The names of secrets have the last turn in each round at a relay.
    let mut all = to_look.names.clone();
    all.extend(to_look.secrets.then(|| SECRETS_CHANNEL_NAME.to_string()));
    let mut names = carrying::read_generations_of(state, &all, &left, until).await;
    let secrets = match &mut names {
        Ok(names) if to_look.secrets => names.pop().unwrap_or_default(),
        _ => Vec::new(),
    };
    ReadBefore {
        left,
        names: names.map_err(|e| e.to_string()),
        secrets,
    }
}

impl ReadBefore {
    /// The relays that were asked, each by its name, where none of them
    /// answered for any channel. `None` where one did, and where nothing
    /// was asked of any.
    fn not_answered(&self) -> Option<Vec<String>> {
        let names = self.names.as_ref().ok()?;
        let said = || names.iter().flatten().flat_map(|of| &of.said);
        if said().any(carrying::answered) {
            return None;
        }
        let relays: BTreeSet<&str> = said().filter_map(|said| said["relay"].as_str()).collect();
        let relays: Vec<String> = relays.into_iter().map(str::to_string).collect();
        (!relays.is_empty()).then_some(relays)
    }
}

/// [`read_before`], refused where no relay answers in all of its time
/// (decision 2026-10-17 (recovery), rule 14.5). **Nothing is made yet
/// then,** and nothing would be gained by it: a change that no relay has
/// removes nobody, and each name would be brought in by a command of its
/// own, with the phrase each time. Where the look has no name, a relay that
/// is connected is waited for as long.
async fn read_where_one_answers(
    state: &AppState,
    to_look: &ToLook,
    left: &[(u64, [u8; 32])],
) -> Result<ReadBefore, PersonError> {
    let until = Instant::now() + Duration::from_secs(CARRY_READ_MAX_SECS);
    let read = read_before(state, to_look, left).await;
    let not_answered = match to_look.names.is_empty() {
        true => carrying::none_connected_until(state, until).await,
        false => read.not_answered(),
    };
    match not_answered {
        None => Ok(read),
        Some(relays) => Err(PersonError::NotCarried(no_relay_answered_says(&relays))),
    }
}

/// What is said where no relay answered after a recovery's yes, with each
/// that did not.
fn no_relay_answered_says(relays: &[String]) -> String {
    let (these, relays) = match relays {
        [one] => ("This one", one.clone()),
        all => ("These", all.join(", ")),
    };
    format!(
        "no relay answered after your yes. {these} did not: {relays}. With no relay, this recovery \
         brings back nothing, and stops no device of yours. Run `cordelia recover` again when a \
         relay answers."
    )
}

/// `POST /api/v1/recover/make`: the node's half of `cordelia recover`.
/// **The channels of the look's names are read first** ([`read_before`]),
/// before anything is applied or shown, and then the statement is applied
/// ([`follow`]). The node is then woken: **it shows the change entry to
/// every relay at once, before anything is carried,** and sends the
/// names straight after it. The look is begun, from what was read before,
/// and goes on after this has answered ([`the_look`]): the command reads
/// how far it is ([`progress`]).
pub async fn make(
    req: HttpRequest,
    state: web::Data<AppState>,
    body: web::Json<MakeRequest>,
) -> Result<HttpResponse, ApiError> {
    commands::asked(&req, &state)?;
    // For as long as this is held, a command whose answer was lost is told
    // that a recovery may still be made here (decision 2026-10-17
    // (recovery), rule 14.5).
    let _making = state.own_channels.makes_one();
    let bad = |what: &str| ApiError::BadRequest(format!("{what} is not 32 bytes in hex"));
    let entry = hex::decode(&body.entry)
        .ok()
        .and_then(|bytes| Entry::from_wire(&bytes).ok()?.check().ok())
        .ok_or_else(|| ApiError::BadRequest("the change is not valid".into()))?;
    let statement_key =
        carry::key_named(&body.statement_key).ok_or_else(|| bad("statement_key"))?;
    let mut left: Vec<(u64, [u8; 32])> = Vec::new();
    for secret in &body.left {
        let bytes = carry::key_named(&secret.secret).ok_or_else(|| bad("a secret"))?;
        left.push((secret.number, bytes));
    }
    let labelled = |keys: &[KeyLabel]| -> Result<Vec<([u8; 32], String)>, ApiError> {
        keys.iter()
            .map(|one| {
                let key = carry::key_named(&one.key).ok_or_else(|| bad("a device"))?;
                Ok((key, one.label.clone()))
            })
            .collect()
    };
    // None is taken where one of them is no entry: the first has a part of its own.
    let from = body.from.iter().map(|bytes| {
        let entry = Entry::from_wire(&hex::decode(bytes).ok()?).ok()?;
        entry.check().ok()
    });
    let shown = Shown {
        from: from.collect::<Option<_>>().unwrap_or_default(),
        gone: labelled(&body.gone)?,
        hands: labelled(&body.hands)?,
        removed_apart: labelled(&body.removed_apart)?,
        still_have: labelled(&body.still_have)?,
        not_shown: labelled(&body.not_shown)?,
        only_before: body.only_before,
        left_out: body.left_out,
    };
    let mut shared_lists = Vec::new();
    if let Some(handed) = &body.shared_list {
        let value = hex::decode(handed).map_err(|_| {
            ApiError::BadRequest("the list of shared channels is not in hex".into())
        })?;
        // A list that is no list is passed over, as any device passes it
        // over (§3.4). This machine is who writes it.
        if let Ok(list) =
            cordelia_crypto::acts::SharedList::from_value(&Value::Other(value), names::is_a_name)
        {
            shared_lists.push((state.identity.public_key(), list));
        }
    }
    // What the look may take is read before the change is shown: a word
    // that does not hold, or a machine that follows a phrase, is refused
    // before anything is read.
    let read = match to_look(&state, &entry, &body.word) {
        Ok(_) if person::held(&db(&state)).ok().flatten().is_some() => {
            Err(PersonError::FollowsAPhrase)
        }
        Ok(looked) => read_where_one_answers(&state, &looked, &left).await,
        Err(e) => Err(e),
    };
    let made = read.and_then(|read| {
        let made = follow(
            &state,
            &entry,
            &statement_key,
            &left,
            &shown,
            (&body.word, &read),
            &shared_lists,
        )?;
        Ok((made, read))
    });
    // What was handed of the secrets is overwritten here: the store
    // holds them now, or nothing was made.
    for (_, secret) in &mut left {
        zeroize::Zeroize::zeroize(secret);
    }
    let ((number, to_look), read) = made.map_err(commands::refused)?;
    // One line in the log, of numbers alone: no key, and no name.
    tracing::info!(
        "a recovery was made on this machine: change {number}, {} to look through",
        names_counted(to_look.names.len())
    );
    state.own_channels.set_look(json!({
        "change": number,
        "finished": false,
        "names": to_look.names.len(),
        "read": 0,
    }));
    // What the end of the look says of what a device that someone else may
    // have did in the shared channels (decision 2026-10-10 §3.5).
    let hands: Vec<[u8; 32]> = shown.hands.iter().map(|(key, _)| *key).collect();
    let shared = crate::shared_anew::shared_at_a_recovery(
        &shared_lists,
        &shown.gone,
        &to_look.before,
        &hands,
        &shown.still_have,
    )
    .map_err(commands::refused)?;
    state.own_channels.set_shared_recovered(shared.undone);
    state.own_channels.written();
    state.own_channels.ask_whole();
    state.sync_control.ask_cycle();
    // On a thread of its own: it signs a version for each file that it
    // brings in, and no request waits for that.
    let node = state.clone();
    tokio::task::spawn_blocking(move || the_look(&node, number, &to_look, read));
    Ok(HttpResponse::Ok().json(json!({ "change": number })))
}

/// How many names, in words: `1 name`, `3 names`.
fn names_counted(names: usize) -> String {
    match names {
        1 => "1 name".to_string(),
        names => format!("{names} names"),
    }
}

/// What the node's log says when the look of a recovery is over
/// (decision 2026-10-04 §9, step 5), in numbers alone: no key, and no
/// name of a file or of a folder. It says the change, how many names it
/// looked through, how many versions it carried and in how many names, how
/// many reads did not reach their end, and how many names failed.
fn look_over_says(number: u64, found: &serde_json::Value) -> String {
    let count = |field: &str| found[field].as_u64().unwrap_or(0);
    let listed = |field: &str| found[field].as_array().map_or(0, Vec::len);
    format!(
        "the look of the recovery (change {number}) has ended: {} looked through, {} carried \
         in {}, {} not to their end, {} failed",
        names_counted(count("names") as usize),
        match count("carried") {
            1 => "1 version".to_string(),
            carried => format!("{carried} versions"),
        },
        names_counted(count("carried_names") as usize),
        match listed("not_read") {
            1 => "1 read".to_string(),
            reads => format!("{reads} reads"),
        },
        names_counted(listed("failed")),
    )
}

/// `POST /api/v1/recover/progress`: how far the look of a recovery is,
/// and what it found once it has ended ([`the_look`]). `null` where this
/// node has made no look since it started: one that was interrupted is
/// not taken up again by itself.
///
/// And whether a recovery is being made here now (`making`): one that is
/// not, on a node that follows no phrase, was not made. And how far the
/// read that goes on for a command is, a relay each (`reading`; decision
/// 2026-10-17 (recovery), rules 14.5 and 14.8).
pub async fn progress(
    req: HttpRequest,
    state: web::Data<AppState>,
) -> Result<HttpResponse, ApiError> {
    commands::asked(&req, &state)?;
    Ok(HttpResponse::Ok().json(json!({
        "look": state.own_channels.look(),
        "shared": state.own_channels.shared_recovered(),
        "making": state.own_channels.makes_any(),
        "reading": state
            .own_channels
            .reading()
            .iter()
            .map(|at| {
                json!({
                    "relay": at.relay, "done": at.done, "of": at.of, "bytes": at.bytes,
                    "away": at.away,
                })
            })
            .collect::<Vec<_>>(),
    })))
}

/// What the node says of a relay that holds none of a channel, in the
/// `read` of a read there: a machine value, never shown as words.
pub const NOT_HELD: &str = "not held";

/// What the look says of a name that was not read before the change was
/// shown: nothing of it is taken.
const NOT_READ_BEFORE: &str = "Cordelia did not read it before it sent the change";

/// The look of a recovery (decision 2026-10-04 §9, step 5), made once.
///
/// **The change entry goes first:** nothing is sent to a relay in a
/// channel of the machine's own before the entry was shown there (§4.6).
///
/// For each name of `to_look`, in its order: what `read` holds of
/// the name's channel, read at every relay in the generation recovered
/// from and in each generation before it whose secret the machine was
/// handed **before the change was shown** ([`read_before`]), and nothing
/// read since, goes to the one function that judges a version for a carry
/// ([`carry::bring`]): what the keys of `to_look` signed there comes in as
/// this machine's own entry, at its revision, with a first link for the
/// key that signed it, where the new channel holds neither that version
/// nor a version at a higher revision. **From any other key it takes
/// nothing.**
///
/// **It asks no relay for the new channels, and waits for none** (decision
/// 2026-10-17 (recovery), rule 14.3). This machine made their secret a
/// moment ago, and is the only device of the statement, so nobody else has
/// written there. Two recoveries made at once make two secrets, and
/// neither writes in the other's channels. A device added while the look
/// goes on writes there by revision, as any two devices do. So a relay
/// that gives this machine no leave keeps nothing from it.
///
/// What it found is kept for the command, and given back: how many
/// versions were carried; which relays and which names it could not read
/// to their end; which names this machine does not hold, since only a
/// generation before lists them and nothing came into them; and, for each
/// removed key, how many versions that key
/// signed in what was read that the new channels lack, with the names
/// they are in.
///
/// **When it has ended, what the store has taken is what this machine
/// carried:** it is sent as what a device carries is sent, and only then
/// may the machine come to write that it has sent what it carried
/// ([`crate::at_relays::say_sent`]).
///
/// **A folder's first cycle in a name waits until the look has read that
/// name** ([`held_back`]): each name that is still to be read is held
/// back afresh when the look begins a name, and let go once it is read.
///
/// **It waits for nothing, and takes as long as what it brings in takes to
/// sign:** it is run on a thread of its own, and lets go of the store every
/// LOOK_HOLDS_FOR, so that the node answers meanwhile.
pub fn the_look(
    state: &AppState,
    number: u64,
    to_look: &ToLook,
    read: ReadBefore,
) -> serde_json::Value {
    let channels = channels_of(&db(state), &to_look.names);
    // Each generation read is judged where the machine knows it, now that
    // the statement is applied: by its statement's commitment.
    let (changes, removed) = {
        let conn = db(state);
        let cuts = crate::cut::Cuts::read(&conn).ok();
        let changes: Vec<Option<carry::Generation>> = read
            .left
            .iter()
            .map(|(number, secret)| cuts.as_ref()?.generation_of(*number, secret))
            .collect();
        let removed = person::held(&conn)
            .ok()
            .flatten()
            .map(|held| held.statement.statement.removed)
            .unwrap_or_default();
        (changes, removed)
    };
    let (read_names, why_not) = match read.names {
        Ok(names) => (names, NOT_READ_BEFORE.to_string()),
        Err(why) => (Vec::new(), why),
    };
    let mut read_names = read_names.into_iter();
    let of_secrets = looks_at_secrets(state, to_look, read.secrets, &changes, &removed);
    // What is said of every channel at every relay.
    let mut said: Vec<serde_json::Value> = Vec::new();
    let mut tally = Tally::default();
    let mut carried_names = 0usize;
    let mut not_read: Vec<serde_json::Value> = Vec::new();
    let mut failed: Vec<String> = Vec::new();
    // For each removed key: how many versions the new channels lack, and
    // in which names.
    let mut lacking: BTreeMap<[u8; 32], (usize, Vec<String>)> = BTreeMap::new();
    for (done, name) in to_look.names.iter().enumerate() {
        // This name, and each after it, is still to be read.
        held_back(state, &channels[done..]);
        // What was read of it before the change was shown, and nothing
        // read since.
        let Some(mut read) = read_names.next() else {
            failed.push(format!("{name}: {why_not}"));
            continue;
        };
        for (generation, change) in read.iter_mut().zip(&changes) {
            generation.change = *change;
        }
        for generation in &read {
            // Whether a relay handed all that it holds of it: what is
            // missing at another is then only what that one alone holds.
            let handed_by_one = generation.said.iter().any(|at| at["read"] == "whole");
            for relay in &generation.said {
                let how = relay["read"].as_str().unwrap_or_default();
                if !matches!(how, "whole" | NOT_HELD) {
                    not_read.push(json!({
                        "name": name,
                        "change": generation.number,
                        "relay": relay["relay"],
                        "read": how,
                        "whole_at_another": handed_by_one,
                    }));
                }
            }
            if generation.said.is_empty() {
                not_read.push(json!({
                    "name": name, "change": generation.number, "relay": null,
                    "read": "no relay was reached", "whole_at_another": false,
                }));
            }
            said.extend(generation.said.iter().cloned());
        }
        let before = tally.carried;
        let brought = (|| -> Result<(), PersonError> {
            let mut store = Store::of(state);
            // A name that only a generation before lists is held from the
            // first version that comes in (rule 14.14).
            let mut held = held_rows::channel_of_name(store.held(), name)?.is_some();
            for generation in &read {
                let was = carry::read(
                    &generation.entries,
                    &generation.secret,
                    generation.number,
                    |key| to_look.takes.contains(key),
                )?;
                // Judged by the cut where it was read (decision 2026-10-24
                // (removal), rule 7), but for the keys the person said are
                // lost or broken, whose writing the look takes by their
                // word: a version that a removed key the person did not
                // name signed, or wrote what it was written over, is left.
                for version in &was.versions {
                    let rule = Rule::Counts(generation.change);
                    let (conn, takes) = (store.held(), &to_look.takes);
                    let brought = match held {
                        true => carry::bring_by_word(
                            conn,
                            &state.identity,
                            name,
                            version,
                            rule,
                            takes,
                            now(),
                        )?,
                        false => bring_holding(state, conn, name, version, rule, takes)?,
                    };
                    held |= brought == carry::Brought::Carried;
                    tally.count(&format!("{name}: {}", version.name), brought);
                }
            }
            // What each removed key signed there that the new channel
            // lacks, once what is taken has come in.
            let mut signers: BTreeSet<[u8; 32]> = BTreeSet::new();
            for generation in &read {
                signers.extend(generation.entries.iter().map(|entry| entry.author));
            }
            for key in removed.iter().filter(|key| signers.contains(*key)) {
                let mut lacks = 0;
                for version in carrying::newest_of(&read, &[*key])? {
                    let conn = store.held();
                    // Of a name that is not held the new channel has nothing:
                    // it lacks all but a delete, which is never taken.
                    let would = match held {
                        true => {
                            let (own, rule) = (&state.identity, Rule::Above);
                            carry::would_bring(conn, own, name, &version, rule, None)?
                        }
                        false if version.value == Value::Delete => carry::Brought::Delete,
                        false => carry::Brought::Carried,
                    };
                    lacks += usize::from(would == carry::Brought::Carried);
                }
                if lacks > 0 {
                    let of = lacking.entry(*key).or_default();
                    of.0 += lacks;
                    of.1.push(name.clone());
                }
            }
            Ok(())
        })();
        if let Err(e) = brought {
            failed.push(format!("{name}: {e}"));
        }
        if tally.carried > before {
            carried_names += 1;
            state.own_channels.written();
        }
        if let Some(channel) = &channels[done] {
            state.own_channels.carried(channel);
        }
        state.own_channels.set_look(json!({
            "change": number,
            "finished": false,
            "names": to_look.names.len(),
            "read": done + 1,
        }));
    }
    let relays: BTreeSet<&str> = said.iter().filter_map(|at| at["relay"].as_str()).collect();
    let short = carrying::fell_short(said.iter());
    // The names that this machine does not hold: nothing came into them.
    let not_held: Vec<&String> = {
        let conn = db(state);
        let holds = |name: &str| held_rows::channel_of_name(&conn, name).ok().flatten();
        let names = to_look.names.iter();
        names.filter(|name| holds(name).is_none()).collect()
    };
    let labels = crate::look::removed_labels(&db(state)).unwrap_or_default();
    let label_of = |key: &[u8; 32]| -> String {
        let label = labels.iter().find(|(known, _)| known == key);
        label.map(|(_, label)| label.clone()).unwrap_or_default()
    };
    // Every removed key that this machine knows of, with its label:
    // whether a key's six words name it, and no other, is said of each
    // key that the new channels lack something of (§7.3).
    let all: Vec<carry::Removed> = removed
        .iter()
        .map(|key| carry::Removed {
            key: *key,
            label: label_of(key),
        })
        .collect();
    // The devices that it takes from and that are removed now: what they
    // wrote and it did not read comes in with `--from`.
    let taken_from: Vec<serde_json::Value> = to_look
        .takes
        .iter()
        .filter(|key| removed.contains(key))
        .map(|key| {
            json!({
                "key": hex::encode(key),
                "label": label_of(key),
                "by_words": carry::words_tell(key, &all),
            })
        })
        .collect();
    let lacking: Vec<serde_json::Value> = lacking
        .into_iter()
        .map(|(key, (versions, names))| {
            json!({
                "key": hex::encode(key),
                "label": label_of(&key),
                "by_words": carry::words_tell(&key, &all),
                "versions": versions,
                "names": names,
            })
        })
        .collect();
    let mut found = json!({
        "change": number,
        "finished": true,
        "names": to_look.names.len(),
        "read": to_look.names.len(),
        "carried": tally.carried,
        "carried_names": carried_names,
        "held": tally.held,
        "higher": tally.higher,
        "cut": tally.cut,
        "ties": tally.ties,
        "not_held": not_held,
        "left_out": to_look.left_out,
        "still_have": to_look.still_have,
        "not_read": not_read,
        "relays": relays.len(),
        "short": short,
        "taken_from": taken_from,
        "failed": failed,
        "lacking": lacking,
        "secrets_not_read": of_secrets.not_all,
        "cut_short": of_secrets.cut_short,
    });
    if !of_secrets.left.is_empty() {
        let one = |(name, by): &(SecretName, [u8; 32])| {
            json!({
                "name": name.as_str(), "key": hex::encode(by), "label": label_of(by),
            })
        };
        found["secrets_left"] = of_secrets.left.iter().map(one).collect();
    }
    if !of_secrets.older.is_empty() {
        let names = of_secrets.older.iter().map(|name| json!(name.as_str()));
        found["secrets_older"] = names.collect();
    }
    // The look has ended: what the store has taken up to here is what
    // this machine carried, and it may now come to say that it has sent
    // it (§7.3, §8).
    {
        let conn = db(state);
        let ended = in_one(&conn, || {
            kept_rows::carried_to_here(&conn)?;
            meta::remove(&conn, meta::PERSON_LOOK_PENDING)?;
            Ok(())
        });
        if let Err(e) = ended {
            tracing::warn!("the look of a recovery could not be noted as ended: {e}");
        }
    }
    tracing::info!("{}", look_over_says(number, &found));
    state.own_channels.set_look(found.clone());
    state.own_channels.written();
    found
}

/// What [`looks_at_secrets`] came to.
struct OfSecrets {
    /// Some were there and did not all come, so that a person can ask for those again.
    not_all: bool,
    /// A relay did not hand all that it has, also where there were none.
    cut_short: bool,
    /// The values that Cordelia keeps itself and that did not come, each by its name and with
    /// the removed device that set it. Under these names there is none on this machine.
    left: Vec<(SecretName, [u8; 32])>,
    /// Those of which an older value came in, which another device had set.
    older: Vec<SecretName>,
}

/// The look at the names of the person's secrets (decision 2026-12-22
/// (secrets), rule 8), in `read`, what each generation handed of them before
/// the change was shown: each comes in as any name's versions do, from the same
/// keys.
///
/// **It fails no recovery, and most people have none,** so nothing is said of
/// it where all went well, or where no relay handed any.
fn looks_at_secrets(
    state: &AppState,
    to_look: &ToLook,
    mut read: Vec<carrying::Generation>,
    changes: &[Option<carry::Generation>],
    removed: &[[u8; 32]],
) -> OfSecrets {
    for (generation, change) in read.iter_mut().zip(changes) {
        generation.change = *change;
    }
    let whole = |at: &serde_json::Value| matches!(at["read"].as_str(), Some("whole" | NOT_HELD));
    let to_its_end = read
        .iter()
        .all(|generation| !generation.said.is_empty() && generation.said.iter().all(whole));
    // Those that it removes and takes nothing from.
    let not_taken = removed.iter().filter(|key| !to_look.takes.contains(key));
    let not_taken: Vec<[u8; 32]> = not_taken.copied().collect();
    // The last that was set or removed under each name by a device that nothing is taken from.
    let mut last: BTreeMap<SecretName, Stands> = BTreeMap::new();
    let brought = (|| -> Result<usize, PersonError> {
        let (mut store, mut came) = (Store::of(state), 0);
        let name = SECRETS_CHANNEL_NAME;
        let mut brings =
            |version: &cordelia_crypto::version::Version, read_in| -> Result<_, PersonError> {
                let brought = carry::bring_by_word(
                    store.held(),
                    &state.identity,
                    name,
                    version,
                    Rule::Counts(read_in),
                    &to_look.takes,
                    native_lock::When::of(state),
                )?;
                came += usize::from(brought == carry::Brought::Carried);
                Ok(brought)
            };
        // The native lock's go by who set them, and not by who signed them: what a
        // device in someone else's hands set stays out, and no more.
        let agreed = native_lock::When::of(state).agreed;
        let of_the_lock = native_lock::last_set(db(state), name, &read, agreed)?;
        for one in &of_the_lock {
            let is_cut = brings(&one.version, one.read_in)? == carry::Brought::Cut;
            // The latest comes first.
            if let Some(name) = one.secret().filter(|_| is_cut) {
                last.entry(name).or_insert(one.stands);
            }
        }
        // The newest first: what it has under a name stands.
        read.sort_by_key(|generation| std::cmp::Reverse(generation.number));
        for generation in &read {
            let was = carry::read(
                &generation.entries,
                &generation.secret,
                generation.number,
                |key| to_look.takes.contains(key),
            )?;
            for version in &was.versions {
                // As at any removal: what is no secret's name goes with its maker.
                if SecretName::of(&version.name).is_err()
                    && crate::secret_devices::goes_with(version, &not_taken)
                {
                    continue;
                }
                brings(version, generation.change)?;
            }
        }
        Ok(came)
    })();
    let there = read.iter().any(|generation| !generation.entries.is_empty());
    let cut = there && (!to_its_end || brought.is_err());
    if let Err(e) = notes_what_they_used(state, to_look, &read) {
        tracing::error!(error = %e, "secrets: the recovery could not note what the devices used");
    }
    match brought {
        Ok(0) => {}
        Ok(names) => tracing::info!(names, "secrets: the recovery brought their names back"),
        Err(e) => {
            tracing::warn!(error = %e, "secrets: the recovery could not bring their names back");
        }
    }
    // **What went is what differs for the person:** a value that counts no more. What such a
    // device had itself removed is not said: a name that is gone was gone before. Nor is what
    // another device set or removed later, which is there.
    let conn = db(state);
    let (mut left, mut older) = (Vec::new(), Vec::new());
    let is_removed =
        |(name, was): (&SecretName, &Stands)| (was.what == What::Removed).then(|| name.clone());
    let removed_there: Vec<SecretName> = last.iter().filter_map(is_removed).collect();
    for (name, was) in last.into_iter().filter(|(_, it)| it.what == What::Value) {
        match native_lock::values::counts(&conn, &name).unwrap_or(None) {
            Some(is) if is.place >= was.place => {}
            Some(is) if is.what == What::Value => older.push(name),
            _ => left.push((name, was.by)),
        }
    }
    let gone = left.iter().map(|(name, _)| name.clone());
    if let Err(e) = in_one(&conn, || to_change::left_out(&conn, gone, removed_there)) {
        tracing::error!(error = %e, "secrets: could not note what did not come in");
    }
    OfSecrets {
        not_all: cut,
        cut_short: !to_its_end,
        left,
        older,
    }
}

/// Note what each device that a recovery removes used at a vault, from `read`, for its
/// list (decision 2026-12-22 (secrets), rule 9).
///
/// What was written first is noted first, and the devices whose word is taken before
/// the others. The store is let go between entries: a thief can have written many.
fn notes_what_they_used(
    state: &AppState,
    to_look: &ToLook,
    read: &[carrying::Generation],
) -> Result<(), PersonError> {
    let (gone, takes) = (&to_look.gone, &to_look.takes);
    let mut oldest_first: Vec<&carrying::Generation> = read.iter().collect();
    oldest_first.sort_by_key(|generation| generation.number);
    let mut store = Store::of(state);
    for generation in oldest_first {
        // Whoever knows the secret can have signed with a key that is nobody's.
        let is_a_device = |key: &[u8; 32]| takes.contains(key) || gone.contains(key);
        let mut entries: Vec<&CheckedEntry> = generation.entries.iter().collect();
        entries.retain(|entry| is_a_device(&entry.author));
        entries.sort_by_key(|entry| (!takes.contains(&entry.author), entry.rev));
        for entry in entries {
            crate::secret_devices::heard(store.held(), &generation.secret, entry, now())?;
        }
    }
    let of_nobody = gone.iter().filter(|key| !takes.contains(key));
    let of_nobody: Vec<[u8; 32]> = of_nobody.copied().collect();
    let conn = store.held();
    in_one(conn, || {
        crate::secret_devices::not_copied_in(conn, read, &of_nobody, now())
    })
}

/// [`carry::bring_by_word`], of a name that this machine does not hold yet:
/// where the version is carried, the machine holds and lists the name from
/// then ([`names::hold_for_a_carry`]), in the same transaction. Where it is
/// not, the machine holds the name no more than it did.
fn bring_holding(
    state: &AppState,
    conn: &rusqlite::Connection,
    name: &str,
    version: &cordelia_crypto::version::Version,
    rule: Rule,
    takes: &[[u8; 32]],
) -> Result<carry::Brought, PersonError> {
    let mut left = None;
    let brought = in_one(conn, || {
        let (own, at) = (&state.identity, now());
        names::hold_for_a_carry(conn, own, name, at)?;
        let brought = carry::bring_by_word(conn, own, name, version, rule, takes, at)?;
        if brought != carry::Brought::Carried {
            left = Some(brought);
            return Err(PersonError::NotCarried("undone".into()));
        }
        Ok(brought)
    });
    match left {
        Some(left) => Ok(left),
        None => brought,
    }
}

/// How long the look holds the store at a time.
const LOOK_HOLDS_FOR: Duration = Duration::from_millis(50);

/// How long it lets go of it.
const LOOK_LETS_GO_FOR: Duration = Duration::from_millis(2);

/// The node's store, as the look holds it: for LOOK_HOLDS_FOR at a time.
struct Store<'a> {
    state: &'a AppState,
    held: Option<(
        cordelia_core::lock::TimedGuard<'a, rusqlite::Connection>,
        Instant,
    )>,
}

impl<'a> Store<'a> {
    fn of(state: &'a AppState) -> Self {
        Self { state, held: None }
    }

    /// The store, held: whoever waited for it had it in between, where it
    /// was held for long enough.
    fn held(&mut self) -> &rusqlite::Connection {
        if let Some((_, since)) = &self.held
            && since.elapsed() >= LOOK_HOLDS_FOR
        {
            self.held = None;
            std::thread::sleep(LOOK_LETS_GO_FOR);
        }
        let state = self.state;
        let (conn, _) = self.held.get_or_insert_with(|| (db(state), Instant::now()));
        conn
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[allow(unused_imports)]
    use crate::several::{Kept, kept_entry};

    use cordelia_crypto::addition::Addition;
    use cordelia_crypto::entry::Link;
    use cordelia_crypto::phrase::Phrase;
    use cordelia_crypto::statement::Device;

    use crate::change::{make_change, prepare_recovery, read_with};
    use crate::person::{added_name, applied_name, applied_word};
    use crate::several::{
        Machine, Node, OTHER_WORDS, Several, WORDS, entry_by, identity_of, link, text,
    };

    const LAB: &str = "lab";

    /// What the node's log says of the look of a recovery, in numbers
    /// alone (decision 2026-10-04 §9, step 5).
    #[test]
    fn test_the_log_says_what_a_look_did_in_numbers() {
        let ended = json!({
            "change": 2, "finished": true, "names": 3, "read": 3, "carried": 5,
            "carried_names": 2, "not_read": [], "failed": [],
        });
        assert_eq!(
            look_over_says(2, &ended),
            "the look of the recovery (change 2) has ended: 3 names looked through, 5 versions \
             carried in 2 names, 0 reads not to their end, 0 names failed"
        );
    }

    fn phrase() -> Phrase {
        Phrase::parse(WORDS).unwrap()
    }

    /// A change entry as a recovery reads it with the phrase.
    fn candidate(entry: &CheckedEntry) -> Candidate {
        let (statement, _) = read_with(&phrase(), entry).unwrap();
        Candidate {
            entry: entry.clone(),
            statement,
        }
    }

    /// Device `n` holds `name`, and says that it syncs it.
    fn syncs(s: &mut Several, n: usize, name: &str) {
        s.hold(&[n], name);
        let now = s.tick();
        names::say(&s[n].conn, &s[n].identity, name, now).unwrap();
    }

    /// What the devices numbered so hold between them of the channel
    /// whose secret is `channel`: what a relay that each had sent
    /// everything holds.
    fn sent_by(s: &Several, who: &[usize], channel: &[u8; 32]) -> Vec<CheckedEntry> {
        let mut all: Vec<CheckedEntry> = Vec::new();
        for n in who {
            for entry in s[*n].stored_in(channel) {
                if !all.iter().any(|held| held.id() == entry.id()) {
                    all.push(entry);
                }
            }
        }
        all
    }

    /// Add to `handed` an entry that device 1 signed in the channel of a
    /// name, which is no entry of the personal channel.
    fn syncs_file(s: &Several, handed: &mut Vec<CheckedEntry>) {
        let lab = s[1].own(LAB);
        handed.push(entry_by(
            &s[1].identity,
            &lab,
            1,
            "notes.md",
            text("a file"),
            &[],
        ));
    }

    /// The change entry with the highest number is the one that a
    /// recovery is made from (decision 2026-10-04 §9, step 2). One that
    /// is on its chain is behind it, and is nothing; one that two relays
    /// handed is read once. **Any other that is not on its chain is a
    /// fork, whatever its number.** Of two at one number the same one is
    /// first, in whichever order they were handed.
    #[test]
    fn test_a_recovery_is_made_from_the_highest_change_and_what_is_off_its_chain_is_a_fork() {
        let mut s = Several::of_one_person(2);
        let first = s[0].latest();
        let second = s.change(0, &[0, 1], &[]);
        // A change made apart from the third: it is made after the
        // second, and never applied.
        let other = make_change(
            &s.phrase,
            &s[0].held().statement,
            &s[0].latest(),
            &s.key(0),
            s.listed(&[0, 1]),
            &[],
            crate::several::all_kem(),
        )
        .unwrap();
        let third = s.change(0, &[0, 1], &[]);
        let fourth = s.change(0, &[0, 1], &[]);
        let of = |entries: &[&CheckedEntry]| -> Option<Found> {
            found(entries.iter().map(|entry| candidate(entry)).collect())
        };

        let one_chain = of(&[&first, &fourth, &second, &fourth, &third]).unwrap();
        assert_eq!(one_chain.from.entry.id(), fourth.id());
        assert_eq!(one_chain.from.statement.statement.number, 4);
        assert!(one_chain.apart.is_empty());

        // The other was made at number 3, and the fourth is higher: it
        // is not on the fourth's chain, and is a fork all the same.
        let forked = of(&[&other, &second, &fourth]).unwrap();
        assert_eq!(forked.from.entry.id(), fourth.id());
        let apart: Vec<[u8; 32]> = forked.apart.iter().map(|c| c.entry.id()).collect();
        assert_eq!(apart, [other.id()]);

        // Two at one number: a fork, and the same one first either way.
        let (a, b) = (
            of(&[&third, &other]).unwrap(),
            of(&[&other, &third]).unwrap(),
        );
        assert_eq!(a, b);
        assert_eq!(a.apart.len(), 1);
        assert_ne!(a.from.entry.id(), a.apart[0].entry.id());

        assert_eq!(of(&[&first]).unwrap().from.entry.id(), first.id());
        assert_eq!(of(&[]), None);

        // **What is on neither's chain is counted against both.** A
        // change is made after the other, at number 4, as the fourth is:
        // whichever of the two is first, the other is the second, and
        // the change that it was made after is behind it, on its chain,
        // and is nothing. A change made apart from the second, which is
        // on the chain of neither, is counted.
        assert_eq!(one_chain.second(), None);
        let (second_of, none) = forked.second().unwrap();
        assert_eq!((second_of.entry.id(), none), (other.id(), 0));
        let made_after = |entry: &CheckedEntry| {
            let after = candidate(entry).statement;
            make_change(
                &s.phrase,
                &after,
                entry,
                &s.key(0),
                s.listed(&[0, 1]),
                &[],
                crate::several::all_kem(),
            )
            .unwrap()
        };
        let after_other = made_after(&other);
        let apart_from_second = made_after(&first);
        // Each of the two at number 4 has a change behind it that is off
        // the other's chain: the third is behind the fourth, and the
        // other behind the one made after it. Which of the two is first
        // goes by the hash of its statement, and a change is made with a
        // new secret: it is the one in one run and the other in the
        // next. Both of those behind are handed, so that whichever is
        // the second, the one behind it is among those apart from the
        // first, and is counted as nothing.
        let both = of(&[&fourth, &after_other, &other, &third]).unwrap();
        let (second_of, on_neither) = both.second().unwrap();
        let two = [both.from.entry.id(), second_of.entry.id()];
        assert!(two.contains(&fourth.id()) && two.contains(&after_other.id()));
        let behind_the_second = match second_of.entry.id() == fourth.id() {
            true => third.id(),
            false => other.id(),
        };
        let apart: Vec<[u8; 32]> = both.apart.iter().map(|c| c.entry.id()).collect();
        assert_eq!(apart, [second_of.entry.id(), behind_the_second]);
        assert_eq!(on_neither, 0);
        let all = [&fourth, &after_other, &other, &third, &apart_from_second];
        let three = of(&all).unwrap();
        assert_eq!(three.apart.len(), 3);
        assert_eq!(three.second().unwrap().1, 1);
    }

    /// **A recovery lists as removed every key that any change it read
    /// removes** (decision 2026-10-24 (removal), rule 22): three changes
    /// made apart from change 2, each removing another device. The
    /// recovery settles the first two, and the third is on the chain of
    /// neither: its removal is listed all the same. It lists one device.
    #[test]
    fn test_a_recovery_lists_as_removed_every_key_that_any_change_it_read_removes() {
        use cordelia_crypto::statement::{Device, Statement};
        let mut s = Several::of_one_person(5);
        s.change(0, &[0, 1, 2, 3, 4], &[]);
        let (applied, held) = (s[0].held().statement, s[0].latest());
        let apart_of = |removes: usize, stay: &[usize]| {
            let removed = [s.key(removes)];
            make_change(
                &s.phrase,
                &applied,
                &held,
                &s.key(0),
                s.listed(stay),
                &removed,
                crate::several::all_kem(),
            )
            .unwrap()
        };
        let made = [
            apart_of(2, &[0, 1, 3, 4]),
            apart_of(3, &[0, 1, 2, 4]),
            apart_of(4, &[0, 1, 2, 3]),
        ];
        let candidates: Vec<Candidate> = made.iter().map(candidate).collect();
        let read: Vec<Statement> = candidates
            .iter()
            .map(|c| c.statement.statement.clone())
            .collect();
        let read: Vec<&Statement> = read.iter().collect();
        let mut every = vec![s.key(2), s.key(3), s.key(4)];
        every.sort_unstable();
        assert_eq!(removed_by_any(&read), every);

        // What the command reads from: every change the phrase opened,
        // the third branch's included (the review's low of slice 4).
        let changes = Read::of(&candidates);
        assert_eq!(changes.all(), read);
        assert_eq!(changes.removed(), every);

        let found = found(candidates).unwrap();
        let (second, on_neither) = found.second().unwrap();
        assert_eq!(on_neither, 1);
        let maker = || Device::new(Machine::new(9).key(), "new machine").unwrap();
        let prepared = changes
            .prepare(
                &found.from.statement,
                Some(&second.statement),
                maker(),
                &[],
                crate::several::all_kem(),
            )
            .unwrap();
        let signs = Statement::from_bytes(prepared.bytes()).unwrap();
        assert_eq!(signs.removed, every);
        assert_eq!(signs.devices, [maker()]);
        // Its room counts each of the three removals once.
        assert_eq!(
            room(&found.from.statement.statement, &read, &[], &[9; 32]).removed,
            3
        );
        // The control: of the two it settles alone, the third's removal
        // would be missing.
        let two = [&found.from.statement.statement, &second.statement.statement];
        let of_two = prepare_recovery(
            &found.from.statement,
            Some(&second.statement),
            &two,
            maker(),
            &[],
            crate::several::all_kem(),
        )
        .unwrap();
        assert_eq!(
            Statement::from_bytes(of_two.bytes()).unwrap().removed.len(),
            2
        );
        // What was read holds the change recovered from, and the one it
        // settles.
        for read in [&[][..], &two[1..], &two[..1]] {
            assert!(matches!(
                prepare_recovery(
                    &found.from.statement,
                    Some(&second.statement),
                    read,
                    maker(),
                    &[],
                    crate::several::all_kem()
                ),
                Err(PersonError::NotAllRead)
            ));
        }
    }

    /// **A name that only a key lists which does not count is named
    /// among the names that the look leaves** (decision 2026-10-04 §9).
    /// Such a key's word is in what the relays hand, and nothing that it
    /// signed is taken: the name is read all the same, listed by no key,
    /// not carried, and said. A name that a device which counts lists
    /// too is listed once, by that device.
    #[test]
    fn test_a_name_that_only_a_key_which_does_not_count_lists_is_named_as_left() {
        let gone = two_gone();
        let from = candidate(&gone.s[0].latest());
        let (_, for_phrase) = read_with(&phrase(), &from.entry).unwrap();
        let statement_key = *phrase().statement_key().unwrap();
        let personal = derive::personal_secret(&for_phrase.secret).unwrap();
        // A key that holds the generation's secret, and is no device of
        // the statement nor added by one, says that it syncs a name of
        // its own, and one that the devices list.
        let stranger = identity_of(77);
        let says = |name: &str| {
            let word = names::word_name(name);
            entry_by(&stranger, &personal, 1, &word, text("it syncs this"), &[])
        };
        let handed = &gone.at_the_relay[1].1;
        let mut with_theirs = handed.clone();
        with_theirs.extend([says("theirs"), says(LAB)]);
        let reads = |handed: &[CheckedEntry]| {
            read_generation(&from, &statement_key, &for_phrase.secret, handed, now()).unwrap()
        };

        let before = reads(handed);
        assert!(before.names.iter().all(|(_, by)| !by.is_empty()));
        let read = reads(&with_theirs);
        // The stranger's own name, listed by no key, after those that
        // devices list; and the other name once, by its devices.
        let mut expected = before.names.clone();
        expected.push(("theirs".to_string(), Vec::new()));
        assert_eq!(read.names, expected);
        assert_eq!(read.rows, before.rows);

        let answers = [Answer::Lost, Answer::Lost];
        let names = names_in_order(&read, &answers, &[], RECOVERY_MAX_NAMES);
        assert_eq!(names.carried, [LAB, "desk"]);
        assert_eq!(names.only_other_hands, ["theirs"]);
        assert!(names.over_the_bound.is_empty());
    }

    /// Six devices: 0, 1 and 2 are the statement's; device 1 added 3,
    /// which added 4; device 2 added 5. Each lists names. Returns the
    /// fixture and what a relay holds of the personal channel.
    fn six_devices() -> (Several, Vec<CheckedEntry>) {
        let mut s = Several::new(6);
        s.make_phrase(0);
        s.add(0, 1);
        s.add(0, 2);
        s.meet(&[0, 1, 2]);
        s.change(0, &[0, 1, 2], &[]);
        s.pass(0, 1);
        s.pass(0, 2);
        s.add(1, 3);
        s.meet(&[0, 1, 2, 3]);
        s.add(3, 4);
        s.add(2, 5);
        s.meet(&[0, 1, 2, 3, 4, 5]);
        for (n, names) in [
            (0, &["lab"][..]),
            (1, &["lab", "desk"][..]),
            (3, &["tablet"][..]),
            (4, &["deep"][..]),
            (5, &["phone"][..]),
        ] {
            for name in names {
                syncs(&mut s, n, name);
            }
        }
        let personal = s[0].personal();
        let handed = sent_by(&s, &[0, 1, 2, 3, 4, 5], &personal);
        (s, handed)
    }

    /// A recovery shows every device of the generation it recovers from
    /// (decision 2026-10-04 §9, step 3): the statement's devices first,
    /// in its order; then the keys added since, each under the device
    /// that added it, and under each of those the keys that it added,
    /// each with who added it and how much it signed in the personal
    /// channel; and the names that they list. It is read as a device that
    /// had applied the statement reads it. One key has one row: a key
    /// with a record that counts and one that does not is shown once, as
    /// counting.
    #[test]
    fn test_a_recovery_shows_each_device_under_the_one_that_added_it() {
        let (s, handed) = six_devices();
        let from = candidate(&s[0].latest());
        let statement_key = *phrase().statement_key().unwrap();
        let secret = s[0].secret();
        let read = read_generation(&from, &statement_key, &secret, &handed, s.now).unwrap();
        let shown: Vec<([u8; 32], Option<[u8; 32]>, bool)> = read
            .rows
            .iter()
            .map(|row| (row.key, row.added_by.map(|(adder, _)| adder), row.counts))
            .collect();
        let k = |n: usize| s.key(n);
        assert_eq!(
            shown,
            [
                (k(0), None, true),
                (k(1), None, true),
                (k(2), None, true),
                (k(3), Some(k(1)), true),
                (k(4), Some(k(3)), true),
                (k(5), Some(k(2)), true),
            ]
        );
        assert!(read.not_shown.is_empty());
        let labels: Vec<&str> = read.rows.iter().map(|row| row.label.as_str()).collect();
        assert_eq!(
            labels,
            [
                "device 0", "device 1", "device 2", "device 3", "device 4", "device 5"
            ]
        );
        // Each signed something there: its word that it applied the
        // statement, its records, its names.
        assert!(
            read.rows.iter().all(|row| row.signed > 0),
            "{:?}",
            read.rows
        );
        let signed_by_one = handed.iter().filter(|entry| entry.author == k(1)).count();
        assert_eq!(read.rows[1].signed, signed_by_one);
        assert_eq!(
            read.names,
            [
                ("deep".to_string(), vec![k(4)]),
                ("desk".to_string(), vec![k(1)]),
                ("lab".to_string(), {
                    let mut by = vec![k(0), k(1)];
                    by.sort();
                    by
                }),
                ("phone".to_string(), vec![k(5)]),
                ("tablet".to_string(), vec![k(3)]),
            ]
        );
        // Three devices: no one device whose carry could be cut short.
        assert_eq!(read.cut_short, None);
        // In whichever order the relays handed the entries.
        let mut turned = handed.clone();
        turned.reverse();
        let again = read_generation(&from, &statement_key, &secret, &turned, s.now).unwrap();
        assert_eq!(again, read);
        // What the relays handed of another channel is not read with it.
        let mut with_another = handed.clone();
        syncs_file(&s, &mut with_another);
        let same = read_generation(&from, &statement_key, &secret, &with_another, s.now).unwrap();
        assert_eq!(same, read);
        // A secret that the statement does not commit to reads nothing.
        let refused = read_generation(&from, &statement_key, &[9; 32], &handed, s.now);
        assert!(matches!(refused, Err(PersonError::SecretNotCommitted)));
        // What the relays handed of another channel is not read.
        let none = read_generation(&from, &statement_key, &secret, &[], s.now).unwrap();
        assert_eq!(none.rows.len(), 3);
        assert!(none.names.is_empty());

        // One key has one row. Device 0 signs a record for device 3 too:
        // it is read first, and device 3 counts by it. The record that
        // device 1 signed for that key does not count then, and is no
        // second row.
        let statement = &from.statement.statement;
        let again = Addition::under(statement, s[3].listed(), k(0), 1_800_000_000)
            .unwrap()
            .sign(&s[0].identity)
            .unwrap();
        let mut twice = handed.clone();
        twice.push(entry_by(
            &s[0].identity,
            &s[0].personal(),
            (2u64 << cordelia_core::protocol::REV_COUNT_BITS) + 1,
            &added_name(&k(3)).unwrap(),
            Value::Other(again.to_bytes().unwrap()),
            &[],
        ));
        let read = read_generation(&from, &statement_key, &secret, &twice, s.now).unwrap();
        let shown: Vec<([u8; 32], Option<[u8; 32]>, bool)> = read
            .rows
            .iter()
            .map(|row| (row.key, row.added_by.map(|(adder, _)| adder), row.counts))
            .collect();
        assert_eq!(
            shown,
            [
                (k(0), None, true),
                (k(1), None, true),
                (k(2), None, true),
                (k(3), Some(k(0)), true),
                (k(4), Some(k(3)), true),
                (k(5), Some(k(2)), true),
            ]
        );
        // The row says that device 1 added it too, by the label it gave.
        let too: Vec<Vec<([u8; 32], &str)>> = read
            .rows
            .iter()
            .map(|row| row.also_by.iter().map(|by| (by.0, by.2.as_str())).collect())
            .collect();
        let none = Vec::new;
        assert_eq!(
            too,
            [
                none(),
                none(),
                none(),
                vec![(k(1), "device 3")],
                none(),
                none()
            ]
        );
        // **A stolen device takes no other out of the look by adding it
        // again itself** (decision 2026-10-17 (recovery), rule 14.9). Device
        // 0 is in someone else's hands: device 3 is taken from, on device
        // 1's word, and so is device 4, which 3 added.
        use Answer::{Lost, OtherHands};
        let thief = [OtherHands, Lost, Lost, Lost, Lost, Lost];
        assert_eq!(takes(&read.rows, &thief), [k(1), k(2), k(3), k(4), k(5)]);
        // Where device 1 may be too, every device that added it may be.
        let both = [OtherHands, OtherHands, Lost, Lost, Lost, Lost];
        assert_eq!(takes(&read.rows, &both), [k(2), k(5)]);
        // And said of device 3 itself, it is what stands, for it and for
        // what it added.
        let itself = [Lost, Lost, Lost, OtherHands, Lost, Lost];
        assert_eq!(takes(&read.rows, &itself), [k(0), k(1), k(2), k(5)]);
        // Its label is that of the first of whom nobody said so.
        let mut named = read.rows.clone();
        named[3].also_by[0].2 = "tablet".into();
        assert_eq!(label_shown(&named, &[Lost; 6], &named[3]), "device 3");
        assert_eq!(label_shown(&named, &thief, &named[3]), "tablet");
        // Two keys that added each other, and no device of the statement
        // that added either: neither is led to.
        let mut round = read.rows.clone();
        (round[3].added_by, round[3].also_by) = (Some((k(4), 1)), Vec::new());
        assert!(in_other_hands(&round, &[Lost; 6], 3));
        assert!(in_other_hands(&round, &[Lost; 6], 4));
    }

    /// **What a device writes in the personal channel costs a recovery no
    /// more than one look at each entry** (decision 2026-10-17 (recovery),
    /// rule 14.7): eight times as many entries take about eight times as
    /// long, and not sixty-four.
    #[test]
    fn test_a_full_personal_channel_is_worked_through_once() {
        let s = Several::of_one_person(2);
        let from = candidate(&s[0].latest());
        let (_, for_phrase) = read_with(&phrase(), &from.entry).unwrap();
        let statement_key = *phrase().statement_key().unwrap();
        let personal = derive::personal_secret(&for_phrase.secret).unwrap();
        let handed: Vec<CheckedEntry> = (0..4_000)
            .map(|n| {
                let name = names::word_name(&format!("name-{n:05}"));
                entry_by(&s[1].identity, &personal, 1, &name, text("on"), &[])
            })
            .collect();
        let takes = |handed: &[CheckedEntry]| {
            let began = Instant::now();
            let secret = &for_phrase.secret;
            let read = read_generation(&from, &statement_key, secret, handed, now()).unwrap();
            assert_eq!(read.names.len(), handed.len());
            let answers = [Answer::Lost, Answer::OtherHands];
            let names = names_in_order(&read, &answers, &[], RECOVERY_MAX_NAMES);
            assert_eq!(names.only_other_hands.len(), handed.len());
            began.elapsed()
        };
        let (few, many) = (takes(&handed[..500]), takes(&handed));
        println!("500 took {few:?}, 4,000 took {many:?}");
        assert!(many < few * 8 * 3, "500 took {few:?}, 4,000 took {many:?}");
    }

    /// **So do the records of additions that a device which counts signs**
    /// (decision 2026-10-17 (recovery), rule 14.7): they are judged together,
    /// once they have all been read. Eight times as many take no longer to
    /// judge than one reading of each does: who counts is asked as often as
    /// a key comes to count, and once more, and the order of keeping is
    /// worked out once.
    #[test]
    fn test_the_records_of_a_device_that_counts_are_judged_once() {
        use cordelia_crypto::addition::Addition;
        use cordelia_crypto::statement::Device;
        let s = Several::of_one_person(2);
        let from = candidate(&s[0].latest());
        let (_, for_phrase) = read_with(&phrase(), &from.entry).unwrap();
        let statement_key = *phrase().statement_key().unwrap();
        let personal = derive::personal_secret(&for_phrase.secret).unwrap();
        let key = |n: u32| -> [u8; 32] {
            let mut seed = [3; 32];
            seed[..4].copy_from_slice(&n.to_be_bytes());
            NodeIdentity::from_seed(seed).unwrap().public_key()
        };
        const RECORDS: u32 = 2_400;
        let handed: Vec<CheckedEntry> = (0..RECORDS)
            .map(|n| {
                let device = Device::new(key(n), "made up").unwrap();
                let adder = s.key(0);
                let at = 1_760_000_000 + u64::from(n);
                let record = Addition::under(&from.statement.statement, device, adder, at)
                    .unwrap()
                    .sign(&s[0].identity)
                    .unwrap();
                let name = person::added_name(&key(n)).unwrap();
                let held = Value::Other(record.to_bytes().unwrap());
                entry_by(&s[0].identity, &personal, 1, &name, held, &[])
            })
            .collect();
        let takes = |handed: &[CheckedEntry]| {
            let (judged, orders) = person::worked_out();
            let began = Instant::now();
            let secret = &for_phrase.secret;
            let read = read_generation(&from, &statement_key, secret, handed, now()).unwrap();
            let took = began.elapsed();
            let after = person::worked_out();
            // The one device of the change, which signed them, and as many
            // more as count.
            let counted = read.rows.iter().filter(|row| row.counts).count();
            assert_eq!(counted, cordelia_core::protocol::MAX_COUNTED_DEVICES);
            // Every record is accounted for: in a row, or counted as one of
            // a key that has none.
            let shown = read.rows.len() + read.not_shown.len() - 1;
            assert_eq!(shown + read.no_row, handed.len());
            (took, after.0 - judged, after.1 - orders)
        };
        let (few, many) = (takes(&handed[..300]), takes(&handed));
        println!("300 took {few:?}, {RECORDS} took {many:?}");
        let counted_since = cordelia_core::protocol::MAX_COUNTED_DEVICES - 1;
        for (_, judged, orders) in [few, many] {
            assert_eq!(judged, counted_since + 1);
            // Once to keep what the bound allows, and once for the rows.
            assert_eq!(orders, 2);
        }
        assert!(
            many.0 < few.0 * 8 * 3,
            "300 took {few:?}, {RECORDS} took {many:?}"
        );
    }

    /// What the look takes from whom (decision 2026-10-04 §9, step 3):
    /// from each device that the person still has, or that is lost or
    /// broken. From a device that may be in someone else's hands it
    /// takes nothing, nor from a key that it added, nor from a key that
    /// such a key added. Every device that is gone is removed, whichever
    /// way; one that the person still has is in neither list.
    #[test]
    fn test_the_look_takes_nothing_from_other_hands_nor_from_what_they_added() {
        use Answer::{Have, Lost, NotAsked, OtherHands};
        let (s, handed) = six_devices();
        let from = candidate(&s[0].latest());
        let statement_key = *phrase().statement_key().unwrap();
        let read = read_generation(&from, &statement_key, &s[0].secret(), &handed, s.now).unwrap();
        // The rows are devices 0 to 5, in that order: 1 added 3, which
        // added 4, and 2 added 5.
        let rows = &read.rows;
        let k = |n: usize| s.key(n);
        let taken = |answers: &[Answer]| takes(rows, answers);

        assert_eq!(
            taken(&[Lost, Lost, Lost, Lost, Lost, Lost]),
            [k(0), k(1), k(2), k(3), k(4), k(5)]
        );
        assert_eq!(
            taken(&[Have, Have, Lost, Lost, Have, Have]),
            [k(0), k(1), k(2), k(3), k(4), k(5)]
        );
        // Device 1 may be in someone else's hands: nothing from it, from
        // device 3, which it added, or from device 4, which 3 added.
        let ones = [Lost, OtherHands, Lost, Lost, Have, Lost];
        assert_eq!(taken(&ones), [k(0), k(2), k(5)]);
        for (at, so) in [false, true, false, true, true, false].iter().enumerate() {
            assert_eq!(in_other_hands(rows, &ones, at), *so, "{at}");
        }
        // Device 3: nothing from it, or from device 4.
        assert_eq!(
            taken(&[Lost, Lost, Lost, OtherHands, Lost, Lost]),
            [k(0), k(1), k(2), k(5)]
        );
        // Device 4, which added nobody: nothing from it alone.
        assert_eq!(
            taken(&[Lost, Lost, Lost, Lost, OtherHands, Lost]),
            [k(0), k(1), k(2), k(3), k(5)]
        );
        // A row that was not answered is not taken from, and nor is one
        // of which nothing was asked.
        assert_eq!(taken(&[Lost, Lost]), [k(0), k(1)]);
        assert_eq!(
            taken(&[Lost, Lost, NotAsked, Lost, Lost, NotAsked]),
            [k(0), k(1), k(3), k(4)]
        );
        // A key that does not count is not taken from, whatever is said.
        let mut not_counted = rows.clone();
        not_counted[5].counts = false;
        assert_eq!(
            takes(&not_counted, &[Lost, Lost, Lost, Lost, Lost, Have]),
            [k(0), k(1), k(2), k(3), k(4)]
        );

        // What is gone is removed, whichever way it went.
        assert_eq!(
            gone(rows, &[Have, OtherHands, Lost, Lost, Have, Have]),
            [k(1), k(2), k(3)]
        );
        assert!(gone(rows, &[Have, Have, Have, Have, Have, Have]).is_empty());
        // A record that does not count is not made a removed key,
        // whatever is said of it: and nothing is said of one.
        for of_the_last in [Lost, OtherHands, NotAsked] {
            assert_eq!(
                gone(&not_counted, &[Lost, Lost, Lost, Lost, Lost, of_the_last]),
                [k(0), k(1), k(2), k(3), k(4)]
            );
        }
        assert_eq!(
            gone(rows, &[Lost, NotAsked, Lost, NotAsked, Have, Lost]),
            [k(0), k(2), k(5)]
        );
    }

    /// The names that a recovery carries, in their order, and no more
    /// than the bound (decision 2026-10-04 §9; decision 2026-10-17
    /// (recovery), rule 14.15): those of the generation recovered from, a
    /// device in its turn, one that the person still has first; then those
    /// that only the generations before list. A name that only a device
    /// lists from which nothing is taken is left, and named; so are the
    /// names beyond the bound.
    #[test]
    fn test_a_recovery_carries_at_most_so_many_names_in_their_order() {
        use Answer::{Have, Lost, OtherHands};
        let (s, handed) = six_devices();
        let from = candidate(&s[0].latest());
        let statement_key = *phrase().statement_key().unwrap();
        let read = read_generation(&from, &statement_key, &s[0].secret(), &handed, s.now).unwrap();
        // The rows are devices 0 to 5, in that order: device 0 lists lab;
        // 1 lists lab and desk; 3 lists tablet; 4 lists deep; 5 lists
        // phone.
        let answers = [Lost, Have, Have, Lost, OtherHands, Lost];
        let list = |key: [u8; 32], names: &[&str]| -> ListOf {
            (key, names.iter().map(|name| name.to_string()).collect())
        };
        let before = vec![
            vec![list(s.key(0), &["lab", "older"])],
            vec![list(s.key(0), &["older", "oldest"])],
        ];
        // Device 1 has its first turn, then 0, 3 and 5.
        let all = names_in_order(&read, &answers, &before, RECOVERY_MAX_NAMES);
        assert_eq!(
            all.carried,
            ["desk", "lab", "tablet", "phone", "older", "oldest"]
        );
        assert_eq!(all.only_other_hands, ["deep"]);
        assert!(all.over_the_bound.is_empty());
        // The last two only a generation before lists: not `lab`, which this
        // one lists too.
        assert_eq!(all.only_before, 2);
        // The bound: what is beyond it is left, from the end.
        let four = names_in_order(&read, &answers, &before, 4);
        assert_eq!(four.carried, ["desk", "lab", "tablet", "phone"]);
        assert_eq!(four.over_the_bound, ["older", "oldest"]);
        assert_eq!(four.only_before, 0);
        let none = names_in_order(&read, &answers, &before, 0);
        assert!(none.carried.is_empty());
        assert_eq!(none.over_the_bound.len(), 6);
        // With device 1 in someone else's hands, what only it and the
        // devices under it list is left: desk, tablet and deep. The name
        // that device 0 lists too is carried.
        let ones = [Lost, OtherHands, Lost, Lost, Lost, Lost];
        let left = names_in_order(&read, &ones, &[], RECOVERY_MAX_NAMES);
        assert_eq!(left.carried, ["lab", "phone"]);
        assert_eq!(left.only_other_hands, ["deep", "desk", "tablet"]);

        // The bound itself, with more names than it: 512 are carried.
        let many: Vec<String> = (0..RECOVERY_MAX_NAMES + 10)
            .map(|n| format!("name-{n:05}"))
            .collect();
        let many = [vec![(s.key(0), many)]];
        let most = names_in_order(&read, &answers, &many, RECOVERY_MAX_NAMES);
        assert_eq!(most.carried.len(), RECOVERY_MAX_NAMES);
        assert_eq!(most.over_the_bound.len(), 14);
        assert_eq!(most.carried[..4], ["desk", "lab", "tablet", "phone"]);
        assert_eq!(most.only_before, RECOVERY_MAX_NAMES - 4);
    }

    /// **However many names one device lists, each other device's stand among
    /// the first** (decision 2026-10-17 (recovery), rule 14.15): in the
    /// generation recovered from, and in those before. There, what a device
    /// lists that the look takes from stands before what a removed key does.
    /// And a name that only a device in someone else's hands lists is named
    /// among those that are left, in whichever generation it lists it.
    #[test]
    fn test_no_device_takes_the_places_of_another_by_the_names_it_lists() {
        use Answer::{Have, Lost, OtherHands};
        let many = |of: &str| -> Vec<String> {
            let names = 0..2 * RECOVERY_MAX_NAMES;
            names.map(|n| format!("{of}-{n:05}")).collect()
        };
        let row = |n: u8| Row {
            key: [n; 32],
            label: String::new(),
            added_by: None,
            also_by: Vec::new(),
            counts: true,
            signed: 0,
            no_room: Vec::new(),
            record_let_go: false,
            signed_a_record: false,
        };
        let names = |lists: &[ListOf]| -> Vec<(String, Vec<[u8; 32]>)> {
            let lists = lists.iter();
            lists
                .flat_map(|(key, names)| names.iter().map(|name| (name.clone(), vec![*key])))
                .collect()
        };
        let list = |n: u8, names: &[&str]| -> ListOf {
            ([n; 32], names.iter().map(|name| name.to_string()).collect())
        };
        // Device 1 lists more names than there are places.
        let generation = Generation {
            rows: vec![row(1), row(2), row(3)],
            names: names(&[
                ([1; 32], many("a")),
                list(2, &["lab", "zz"]),
                list(3, &["zzz"]),
            ]),
            ..Default::default()
        };
        let ordered = |answers: &[Answer], before: &[Vec<ListOf>]| {
            names_in_order(&generation, answers, before, RECOVERY_MAX_NAMES)
        };
        let now = ordered(&[Lost, Have, Lost], &[]);
        assert_eq!(
            now.carried[..5],
            ["lab", "a-00000", "zzz", "zz", "a-00001"].map(String::from)
        );
        assert_eq!(now.carried.len(), RECOVERY_MAX_NAMES);
        assert_eq!(now.over_the_bound.len(), RECOVERY_MAX_NAMES + 3);

        // In the generations before: keys 8 and 9 were removed, and 8 lists
        // more names than there are places.
        let few = Generation {
            names: names(&[list(2, &["lab"])]),
            ..generation.clone()
        };
        let before = vec![
            vec![list(1, &["b"]), ([8; 32], many("a")), list(9, &["y"])],
            vec![list(1, &["c"]), list(2, &["lab", "z"]), list(3, &["x"])],
        ];
        let then = names_in_order(&few, &[Lost, Lost, OtherHands], &before, RECOVERY_MAX_NAMES);
        assert_eq!(
            then.carried[..7],
            ["lab", "b", "z", "c", "a-00000", "y", "a-00001"].map(String::from)
        );
        assert_eq!(then.only_before, RECOVERY_MAX_NAMES - 1);
        assert_eq!(then.only_other_hands, ["x"]);
    }

    /// The names of a generation before are read from its personal
    /// channel, and only the names (decision 2026-10-04 §9, step 5): a
    /// word under a name's place that is no delete, read from its own
    /// signer at the highest revision that was handed, by a key of which
    /// the caller says so, and in no band above the generation's.
    #[test]
    fn test_the_names_of_a_generation_before_are_read_from_the_keys_that_are_said() {
        let mut s = Several::of_one_person(3);
        for (n, name) in [(0, "lab"), (1, "desk"), (2, "phone"), (1, "gone")] {
            syncs(&mut s, n, name);
        }
        let (secret, personal) = (s[0].secret(), s[0].personal());
        let mut handed = sent_by(&s, &[0, 1, 2], &personal);
        // Device 1 stopped syncing a name: a relay holds its word, and
        // another the delete over it.
        let now = s.tick();
        names::unsay(&s[1].conn, &s[1].identity, "gone", now).unwrap();
        handed.extend(s[1].stored_in(&personal));
        let (k0, k1) = (s.key(0), s.key(1));
        let of = |handed: &[CheckedEntry], of: &dyn Fn(&[u8; 32]) -> bool| {
            names_before(handed, &secret, 1, of).unwrap()
        };
        assert_eq!(of(&handed, &|_| true), ["desk", "lab", "phone"]);
        assert_eq!(
            of(&handed, &|key| *key == k0 || *key == k1),
            ["desk", "lab"]
        );
        assert!(of(&handed, &|_| false).is_empty());
        // A word in a band above the generation's is none, and nor is
        // what is no name, or an entry of another channel.
        let above = (2u64 << cordelia_core::protocol::REV_COUNT_BITS) + 1;
        for (rev, name) in [
            (above, "name/above"),
            (5, "name/Not A Name"),
            (5, "other/x"),
        ] {
            handed.push(entry_by(
                &s[0].identity,
                &personal,
                rev,
                name,
                text(""),
                &[],
            ));
        }
        let elsewhere = s[0].own(LAB);
        handed.push(entry_by(
            &s[0].identity,
            &elsewhere,
            5,
            "name/elsewhere",
            text(""),
            &[],
        ));
        assert_eq!(of(&handed, &|_| true), ["desk", "lab", "phone"]);
        // Under the generation after, the word in its band is read.
        let later = names_before(&handed, &secret, 2, |_| true).unwrap();
        assert_eq!(later, ["above", "desk", "lab", "phone"]);
    }

    /// Every record under the statement is shown, up to 256 (decision
    /// 2026-10-04 §9, step 3). Beyond that the command says how many it
    /// could not show, and the look takes nothing from those. Of the
    /// keys that are shown, the look takes only from those that count,
    /// and only those are made removed keys.
    #[test]
    fn test_a_recovery_shows_at_most_so_many_devices_and_takes_nothing_from_the_rest() {
        let mut s = Several::new(1);
        s.make_phrase(0);
        let statement = s[0].held().statement.statement;
        let personal = s[0].personal();
        let mut handed = s[0].stored_in(&personal);
        // Device 0 signs 330 records: more than count, and more than
        // are kept as not counted.
        for n in 0..330u16 {
            let key = identity_of(1_000 + n).public_key();
            let device = Device::new(key, &format!("added {n}")).unwrap();
            let record = Addition::under(&statement, device, s.key(0), 1_800_000_000)
                .unwrap()
                .sign(&s[0].identity)
                .unwrap();
            handed.push(entry_by(
                &s[0].identity,
                &personal,
                (1u64 << cordelia_core::protocol::REV_COUNT_BITS) + 1,
                &added_name(&key).unwrap(),
                Value::Other(record.to_bytes().unwrap()),
                &[],
            ));
        }
        let from = candidate(&s[0].latest());
        let statement_key = *phrase().statement_key().unwrap();
        let read = read_generation(&from, &statement_key, &s[0].secret(), &handed, s.now).unwrap();
        assert_eq!(read.rows.len(), RECOVERY_MAX_DEVICES_SHOWN);
        // 256 rows, and no more: the number itself is what is promised.
        assert_eq!(read.rows.len(), 256);
        let counted = cordelia_core::protocol::MAX_COUNTED_DEVICES;
        let kept = cordelia_core::protocol::MAX_NOT_COUNTED_RECORDS;
        assert_eq!(
            read.not_shown.len(),
            counted + kept - RECOVERY_MAX_DEVICES_SHOWN
        );
        assert!(read.not_shown.iter().all(|row| !row.counts));
        // The statement's device first, then the keys it added: those
        // that count ahead of those that do not.
        assert_eq!(read.rows[0].key, s.key(0));
        let counts: Vec<bool> = read.rows.iter().map(|row| row.counts).collect();
        assert!(counts[..counted].iter().all(|counts| *counts));
        assert!(counts[counted..].iter().all(|counts| !*counts));
        // The look takes from those that count, and from no other.
        let answers = vec![Answer::Lost; read.rows.len()];
        assert_eq!(takes(&read.rows, &answers).len(), counted);
        // Each record that does not count fails only for the bound of 64,
        // and the device of the statement signed it. Where that device
        // may be in someone else's hands, none of them is asked about,
        // and none is made a removed key, whatever is said of it.
        assert!(
            read.rows[counted..]
                .iter()
                .all(|row| { row.no_room.len() == 1 && row.no_room[0].0 == s.key(0) })
        );
        let mut hands = answers.clone();
        hands[0] = Answer::OtherHands;
        assert_eq!(gone(&read.rows, &hands).len(), counted);
        // Where it is lost or broken, each that is shown is asked about,
        // and is removed as it is answered.
        assert_eq!(gone(&read.rows, &answers).len(), read.rows.len());
        let mut still = vec![Answer::Have; read.rows.len()];
        still[0] = Answer::Lost;
        assert_eq!(gone(&read.rows, &still), [s.key(0)]);
    }

    /// What a relay holds once two devices of one person have sent it
    /// everything, of two names and the personal channel; with the
    /// fixture, and the keys of the two devices.
    struct TwoGone {
        s: Several,
        /// The secrets of the channels, and what the relay holds of
        /// each.
        at_the_relay: Vec<([u8; 32], Vec<CheckedEntry>)>,
    }

    /// Device 0 and device 1 are the devices of change 2. Both sync
    /// `lab`: device 0 wrote `a.md` and device 1 wrote `b.md`. Device 1
    /// alone syncs `desk`, with `d.md`. Before that change, under the
    /// first, device 0 wrote `old.md` in `lab`, which no device carried:
    /// the relay holds it in the generation before.
    fn two_gone() -> TwoGone {
        two_gone_and(0)
    }

    /// The same, where that change removed as many other devices.
    fn two_gone_and(phones: usize) -> TwoGone {
        let mut s = Several::of_one_person(2 + phones as u16);
        s.hold(&[0], LAB);
        let first_lab = s[0].own(LAB);
        let old = entry_by(
            &s[0].identity,
            &first_lab,
            1,
            "old.md",
            text("from before"),
            &[],
        );
        let mut at_the_relay = vec![(first_lab, vec![old])];
        s.change(0, &[0, 1], &(2..2 + phones).collect::<Vec<_>>());
        s.pass(0, 1);
        syncs(&mut s, 0, LAB);
        syncs(&mut s, 1, LAB);
        syncs(&mut s, 1, "desk");
        s.write(0, LAB, "a.md", "of device 0");
        s.write(1, LAB, "b.md", "of device 1");
        s.write(1, "desk", "d.md", "on the desk");
        for secret in [s[0].personal(), s[0].own(LAB), s[1].own("desk")] {
            at_the_relay.push((secret, sent_by(&s, &[0, 1], &secret)));
        }
        TwoGone { s, at_the_relay }
    }

    /// What the command does with the phrase, for a test: the statement
    /// of a recovery from `from` on the machine of `node`, with the rows
    /// answered so, and the word for the look.
    struct Made {
        entry: CheckedEntry,
        statement_key: [u8; 32],
        left: Vec<(u64, [u8; 32])>,
        shown: Shown,
        word: Word,
        names: Names,
        cut_short: Option<[u8; 32]>,
        shared_lists: Vec<([u8; 32], cordelia_crypto::acts::SharedList)>,
    }

    fn makes(node: &Node, from: &Candidate, handed: &[CheckedEntry], answers: &[Answer]) -> Made {
        makes_as(node, from, handed, |_, at| answers[at])
    }

    /// As [`makes`], with each row answered as `answer` says of it and of
    /// its place: but a record that does not count, of which the command
    /// asks nothing, unless it is asked about for the bound of 64 alone
    /// ([`asked_for_room`]).
    fn makes_as(
        node: &Node,
        from: &Candidate,
        handed: &[CheckedEntry],
        answer: impl Fn(&Row, usize) -> Answer,
    ) -> Made {
        makes_with(node, from, handed, answer, &[])
    }

    /// [`makes_as`], where the generations before list the names of
    /// `before`.
    fn makes_with(
        node: &Node,
        from: &Candidate,
        handed: &[CheckedEntry],
        answer: impl Fn(&Row, usize) -> Answer,
        before: &[Vec<ListOf>],
    ) -> Made {
        let phrase = phrase();
        let own = node.state.identity.public_key();
        let (_, for_phrase) = read_with(&phrase, &from.entry).unwrap();
        let statement_key = *phrase.statement_key().unwrap();
        let read =
            read_generation(from, &statement_key, &for_phrase.secret, handed, now()).unwrap();
        let mut answers: Vec<Answer> = Vec::new();
        for (at, row) in read.rows.iter().enumerate() {
            let asked = row.counts || asked_for_room(&read.rows, &answers, at).is_some();
            answers.push(match asked {
                true => answer(row, at),
                false => Answer::NotAsked,
            });
        }
        let answers = &answers[..];
        let names = names_in_order(&read, answers, before, RECOVERY_MAX_NAMES);
        let removed = gone(&read.rows, answers);
        let maker = Device::new(own, "new machine").unwrap();
        let entry = prepare_recovery(
            &from.statement,
            None,
            &[&from.statement.statement],
            maker,
            &removed,
            crate::several::all_kem(),
        )
        .unwrap()
        .sign(&phrase, &from.entry, &[])
        .unwrap();
        let secrets = SECRETS_CHANNEL_NAME.to_string();
        let allows = Allows::Look {
            names: names.carried.iter().cloned().chain([secrets]).collect(),
            takes: takes(&read.rows, answers).iter().map(hex::encode).collect(),
        };
        let word = Word::give(&phrase, &own, &entry.id(), allows.says().unwrap(), now()).unwrap();
        let mut left = vec![(from.statement.statement.number, for_phrase.secret)];
        left.extend(for_phrase.earlier.iter().map(|e| (e.number, e.secret)));
        let labelled = |said_so: fn(&Answer) -> bool| -> Vec<([u8; 32], String)> {
            let rows = read.rows.iter().zip(answers);
            rows.filter(|(_, said)| said_so(said))
                .map(|(row, _)| (row.key, row.label.clone()))
                .collect()
        };
        let not_shown = read.not_shown.iter();
        Made {
            entry,
            statement_key,
            left,
            shown: Shown {
                from: vec![from.entry.clone()],
                gone: labelled(|said| matches!(said, Answer::Lost | Answer::OtherHands)),
                hands: labelled(|said| *said == Answer::OtherHands),
                removed_apart: Vec::new(),
                still_have: labelled(|said| *said == Answer::Have),
                not_shown: not_shown.map(|row| (row.key, row.label.clone())).collect(),
                only_before: names.only_before,
                left_out: names.over_the_bound.len() + names.only_other_hands.len(),
            },
            word,
            names,
            cut_short: read.cut_short,
            shared_lists: read.lists.clone(),
        }
    }

    fn follows(node: &Node, made: &Made) -> Result<(u64, ToLook), PersonError> {
        follows_after(node, made, &ReadBefore::nothing())
    }

    fn follows_after(
        node: &Node,
        made: &Made,
        read: &ReadBefore,
    ) -> Result<(u64, ToLook), PersonError> {
        follow(
            &node.state,
            &made.entry,
            &made.statement_key,
            &made.left,
            &made.shown,
            (&made.word, read),
            &made.shared_lists,
        )
    }

    /// The node's half of a recovery, as `make` does it: the channels of the
    /// look's names are read first, before anything is applied or shown
    /// ([`read_before`]), and then the statement is applied ([`follow`]).
    async fn recovered(node: &Node, made: &Made) -> (u64, ToLook, ReadBefore) {
        let looked = to_look(&node.state, &made.entry, &made.word).unwrap();
        let read = read_before(&node.state, &looked, &made.left).await;
        let (number, to_look) = follows_after(node, made, &read).unwrap();
        (number, to_look, read)
    }

    /// The node of a new machine, whose relay holds what `gone` says.
    fn new_machine(n: u16, gone: &TwoGone) -> Node {
        let node = Node::of(Machine::new(n));
        for (secret, entries) in &gone.at_the_relay {
            node.relay_holds(secret, entries);
        }
        node
    }

    /// A recovery, on the node (decision 2026-10-04 §9, steps 4 and 5).
    /// The statement is applied on a machine that followed no phrase,
    /// which keeps the secrets of the generations before as secrets it
    /// left, and lists the names in its new personal channel. The look
    /// then takes, from the generation recovered from and from those
    /// before it, what the keys of the phrase's word signed, and nothing
    /// that another key signed: of a device that may be in someone
    /// else's hands it says how much the new channels lack. That comes
    /// in afterwards by the command that names its key, with the phrase.
    #[actix_web::test]
    async fn test_a_recovery_takes_what_the_answered_keys_signed_and_nothing_of_other_hands() {
        let gone = two_gone();
        let s = &gone.s;
        let (k0, k1) = (s.key(0), s.key(1));
        let from = candidate(&s[0].latest());
        let personal = &gone.at_the_relay[1].1;
        let node = new_machine(9, &gone);
        let own = node.state.identity.public_key();
        // Device 0 is lost; device 1 may be in someone else's hands.
        let made = makes(&node, &from, personal, &[Answer::Lost, Answer::OtherHands]);
        assert_eq!(made.names.carried, [LAB]);
        assert_eq!(made.names.only_other_hands, ["desk"]);
        assert_eq!(made.cut_short, None);

        // A word that does not hold: nothing is made.
        let other = Phrase::parse(OTHER_WORDS).unwrap();
        let says = made.word.what.clone();
        let no_words = [
            Word::give(&other, &own, &made.entry.id(), says.clone(), now()).unwrap(),
            Word::give(&phrase(), &own, &[9; 32], says.clone(), now()).unwrap(),
            Word::give(&phrase(), &k0, &made.entry.id(), says.clone(), now()).unwrap(),
            Word::give(&phrase(), &own, &made.entry.id(), says.clone(), now() - 601).unwrap(),
            Word::give(
                &phrase(),
                &own,
                &made.entry.id(),
                Allows::Handed {
                    name: LAB.into(),
                    run: hex::encode(k0),
                }
                .says()
                .unwrap(),
                now(),
            )
            .unwrap(),
        ];
        for word in no_words {
            let refused = follows(
                &node,
                &Made {
                    word,
                    ..clone(&made)
                },
            );
            assert!(matches!(refused, Err(PersonError::NoWord)), "{refused:?}");
        }
        // A word that names what is no name, or no key.
        for allows in [
            Allows::Look {
                names: vec!["Not A Name".into()],
                takes: vec![],
            },
            Allows::Look {
                names: vec![],
                takes: vec!["zz".into()],
            },
        ] {
            let says = allows.says().unwrap();
            let word = Word::give(&phrase(), &own, &made.entry.id(), says, now()).unwrap();
            let refused = follows(
                &node,
                &Made {
                    word,
                    ..clone(&made)
                },
            );
            assert!(
                matches!(refused, Err(PersonError::NotCarried(_))),
                "{refused:?}"
            );
        }
        // More secrets than an entry gives, and one of a later change.
        let too_many = Made {
            left: vec![(1, [7; 32]); 10],
            ..clone(&made)
        };
        assert!(matches!(
            follows(&node, &too_many),
            Err(PersonError::NotARecovery)
        ));
        let later = Made {
            left: vec![(3, [7; 32])],
            ..clone(&made)
        };
        assert!(matches!(
            follows(&node, &later),
            Err(PersonError::NotARecovery)
        ));
        assert!(person::held(&db(&node.state)).unwrap().is_none());
        assert_eq!(node.stored(), 0);

        // The recovery: change 3, with this machine alone, and both
        // devices removed. What the look takes is read first, before
        // anything is applied or shown: the machine follows no phrase
        // while it reads.
        node.did.lock().unwrap().clear();
        let (number, to_look, read) = recovered(&node, &made).await;
        // The name in two generations, and the names of secrets in each.
        assert_eq!(*node.did.lock().unwrap(), ["read"; 4]);
        let asked_before = node.asked.lock().unwrap().clone();
        assert_eq!(number, 3);
        assert_eq!(to_look.names, [LAB]);
        assert_eq!(to_look.takes, [k0]);
        {
            let conn = db(&node.state);
            let held = person::held(&conn).unwrap().unwrap();
            let statement = &held.statement.statement;
            assert_eq!(statement.devices.len(), 1);
            assert_eq!(statement.devices[0].key, own);
            assert!(statement.removes(&k0) && statement.removes(&k1));
            // It keeps the secrets of the generations before, as left.
            let left: Vec<(u64, [u8; 32])> = carrying::left_secrets(&conn)
                .unwrap()
                .into_iter()
                .map(|(number, secret)| (number, *secret))
                .collect();
            assert_eq!(left, made.left);
            assert_eq!(left.len(), 2);
            // The name is held and listed, with no folder mapped to it.
            assert!(held_rows::channel_of_name(&conn, LAB).unwrap().is_some());
            assert!(
                names::said_here(&conn, &node.state.identity)
                    .unwrap()
                    .contains(LAB)
            );
            assert!(names::carried(&conn).unwrap().contains(LAB));
            assert!(held_rows::channel_of_name(&conn, "desk").unwrap().is_none());
            // What the person was shown each removed key by is kept.
            let labels = crate::look::removed_labels(&conn).unwrap();
            assert!(labels.contains(&(k0, "device 0".to_string())), "{labels:?}");
            assert!(labels.contains(&(k1, "device 1".to_string())));
        }
        // It is made once: a machine that follows a phrase is refused.
        assert!(matches!(
            follows(&node, &made),
            Err(PersonError::FollowsAPhrase)
        ));
        // And the word for the look is taken with it: a word is taken
        // once (§16).
        assert!(carry::is_taken(&db(&node.state), &made.word, now()).unwrap());

        // Until the look has ended, the machine does not write that it
        // has sent what it carried, though nothing waits at its relay:
        // what it carries, it carries by the look.
        let relay = [7u8; 32];
        let sent_everything = |node: &Node| {
            let conn = db(&node.state);
            let far = i64::MAX / 2;
            for channel in crate::at_relays::channels(&conn, &node.state.identity).unwrap() {
                kept_rows::sent(&conn, &relay, &channel.id, far).unwrap();
                kept_rows::carried(&conn, &relay, &channel.id, far).unwrap();
            }
        };
        let says_sent = |node: &Node| {
            let conn = db(&node.state);
            crate::at_relays::say_sent(&conn, &node.state.identity, &[relay], now()).unwrap()
        };
        sent_everything(&node);
        assert!(
            meta::get(&db(&node.state), meta::PERSON_LOOK_PENDING)
                .unwrap()
                .is_some()
        );
        assert!(!says_sent(&node));

        // The look. Nothing more is read at a relay, and no pass is waited
        // for: the look brings from what was read before.
        node.asked.lock().unwrap().clear();
        node.did.lock().unwrap().clear();
        let found = the_look(&node.state, number, &to_look, read);
        assert!(node.did.lock().unwrap().is_empty());
        assert_eq!(found["finished"], true, "{found}");
        assert_eq!((&found["names"], &found["read"]), (&json!(1), &json!(1)));
        // What device 0 signed, in the generation recovered from and in
        // the one before: two versions.
        assert_eq!(found["carried"], 2, "{found}");
        assert_eq!(node.text(LAB, "a.md").as_deref(), Some("of device 0"));
        assert_eq!(node.text(LAB, "old.md").as_deref(), Some("from before"));
        // Nothing of the device that may be in someone else's hands.
        assert_eq!(node.text(LAB, "b.md"), None);
        assert_eq!(
            found["lacking"],
            json!([{
                "key": hex::encode(k1), "label": "device 1", "by_words": true, "versions": 1,
                "names": [LAB],
            }])
        );
        assert_eq!(found["not_read"], json!([]));
        assert_eq!(node.state.own_channels.look(), Some(found.clone()));
        // It read the name, and the names of secrets, in each generation that
        // it was handed the secret of, with the node's own proof, and nothing
        // else: before the change was shown, and nothing in the look.
        assert_eq!(asked_before.len(), 4, "{asked_before:?}");
        assert!(asked_before.iter().all(|(_, by_secret)| *by_secret));
        assert!(node.asked.lock().unwrap().is_empty());
        // Each is this machine's own entry, with a first link for the
        // key that signed it.
        let slot = crate::publish::read(&db(&node.state), LAB, "a.md")
            .unwrap()
            .slot;
        let current = slot.current.unwrap();
        assert_eq!(current.entries[0].author, own);
        let chain = current.entries[0].chain.clone().unwrap();
        assert_eq!(
            chain[0],
            cordelia_crypto::entry::Link::of(&text("of device 0"), k0)
        );

        // The look has ended: what it brought in is what this machine
        // carried, and waits to be sent as that. Once it is sent, the
        // machine writes that it has sent what it carried.
        assert_eq!(
            meta::get(&db(&node.state), meta::PERSON_LOOK_PENDING).unwrap(),
            None
        );
        {
            let conn = db(&node.state);
            let other_relay = [8u8; 32];
            let waits =
                crate::at_relays::carried_waits_at(&conn, &node.state.identity, &other_relay);
            assert!(waits.unwrap());
            let lab = held_rows::channel_of_name(&conn, LAB).unwrap().unwrap();
            let last = cordelia_storage::entries::channel_entries_after(&conn, &lab, 0, 100)
                .unwrap()
                .iter()
                .map(|held| held.seq)
                .max()
                .unwrap();
            assert!(kept_rows::carried_up_to(&conn).unwrap() >= last);
        }
        assert!(says_sent(&node));

        // What the other device wrote comes in by the command that names
        // its key, with the phrase: by the label it was shown by.
        let said = carrying::look_from(&node.state, LAB, &["device 1".to_string()])
            .await
            .unwrap();
        assert_eq!(said["empty"], 1, "{said}");
        let word = node.word(
            &phrase(),
            &Allows::From {
                name: LAB.into(),
                keys: vec![hex::encode(k1)],
                above: vec![],
            },
        );
        let done = carrying::take_from(&node.state, &word).await.unwrap();
        assert_eq!(done["carried"], 1, "{done}");
        assert_eq!(node.text(LAB, "b.md").as_deref(), Some("of device 1"));
    }

    /// **No device can push another out of a recovery by what it signs**
    /// (decision 2026-10-04 §9, step 3). A statement lists two devices,
    /// and the first signs 300 records of additions: 30 count, and the
    /// rest do not, of which a reader keeps 256. The other device is shown all the same, straight
    /// after the first: it is asked about, and what it wrote comes back.
    ///
    /// A record that does not count is shown as that and is asked
    /// nothing: nothing is taken from its key, and its key is not made a
    /// removed key. The rows beyond 256 are kept as left out on the new
    /// machine, each with its key.
    #[actix_web::test]
    async fn test_a_device_that_signs_hundreds_of_records_pushes_no_device_out_of_a_recovery() {
        let gone = two_gone();
        let s = &gone.s;
        let (k0, k1) = (s.key(0), s.key(1));
        let from = candidate(&s[0].latest());
        let statement = from.statement.statement.clone();
        assert_eq!(statement.devices[0].key, k0);
        // What the relay holds of the personal channel, and 300 records
        // that device 0 signed since.
        let mut personal = gone.at_the_relay[1].1.clone();
        let added: Vec<[u8; 32]> = (0..300u16)
            .map(|n| identity_of(1_000 + n).public_key())
            .collect();
        for (n, key) in added.iter().enumerate() {
            let device = Device::new(*key, &format!("added {n}")).unwrap();
            let record = Addition::under(&statement, device, k0, 1_800_000_000)
                .unwrap()
                .sign(&s[0].identity)
                .unwrap();
            personal.push(entry_by(
                &s[0].identity,
                &s[0].personal(),
                (2u64 << cordelia_core::protocol::REV_COUNT_BITS) + 1,
                &added_name(key).unwrap(),
                Value::Other(record.to_bytes().unwrap()),
                &[],
            ));
        }
        let statement_key = *phrase().statement_key().unwrap();
        let read =
            read_generation(&from, &statement_key, &s[0].secret(), &personal, s.now).unwrap();
        // Both devices of the statement, first: and then the records.
        assert_eq!((read.rows[0].key, read.rows[1].key), (k0, k1));
        assert!(read.rows[1].counts && read.rows[1].added_by.is_none());
        assert_eq!(read.rows.len(), RECOVERY_MAX_DEVICES_SHOWN);
        let counted = cordelia_core::protocol::MAX_COUNTED_DEVICES;
        assert!(read.rows[..counted].iter().all(|row| row.counts));
        assert!(read.rows[counted..].iter().all(|row| !row.counts));
        // The 32 that count, and the 256 that do not that a reader keeps:
        // the 14 more are let go.
        let kept = counted + cordelia_core::protocol::MAX_NOT_COUNTED_RECORDS;
        assert_eq!(kept, 288);
        assert_eq!(read.not_shown.len(), kept - RECOVERY_MAX_DEVICES_SHOWN);
        // One row for a key, shown or not.
        let mut keys: Vec<[u8; 32]> = read.rows.iter().map(|row| row.key).collect();
        keys.extend(read.not_shown.iter().map(|row| row.key));
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(keys.len(), kept);

        // Device 0 may be in someone else's hands, and so may each key
        // that it added and that counts. Device 1 is lost.
        let node = new_machine(9, &gone);
        let made = makes_as(&node, &from, &personal, |row, _| match row.key == k1 {
            true => Answer::Lost,
            false => Answer::OtherHands,
        });
        assert_eq!(made.shown.gone.len(), counted);
        assert!(made.shown.still_have.is_empty());
        assert_eq!(
            made.shown.not_shown.len(),
            kept - RECOVERY_MAX_DEVICES_SHOWN
        );
        let (number, to_look, read_before) = recovered(&node, &made).await;
        assert_eq!(to_look.takes, [k1]);
        {
            let conn = db(&node.state);
            let held = person::held(&conn).unwrap().unwrap();
            let listed = &held.statement.statement;
            // The devices that count are removed, and no other key.
            assert_eq!(listed.removed.len(), counted);
            assert!(listed.removes(&k0) && listed.removes(&k1));
            let not_counted: Vec<&Row> = read.rows[counted..].iter().collect();
            assert_eq!(not_counted.len(), RECOVERY_MAX_DEVICES_SHOWN - counted);
            for row in not_counted.iter().copied().chain(&read.not_shown) {
                assert!(!listed.removes(&row.key) && !listed.lists(&row.key));
            }
            // What could not be shown is kept as left out, each with its
            // key: and nothing else is.
            let mut not_shown: Vec<[u8; 32]> = read.not_shown.iter().map(|row| row.key).collect();
            not_shown.sort_unstable();
            let mut noted = crate::look::not_shown(&conn).unwrap();
            noted.sort_unstable();
            assert_eq!(noted, not_shown);
            let left_out: Vec<[u8; 32]> = acts::left_out(&conn)
                .unwrap()
                .iter()
                .map(|kept| kept.key)
                .collect();
            assert_eq!(left_out, not_shown);
            let seen = crate::look::look(&conn, &node.state.identity, &AtRelays::default(), now())
                .unwrap();
            assert_eq!(seen.left_out.len(), not_shown.len());
            let written = |key: &[u8; 32]| cordelia_crypto::bech32::encode_public_key(key).unwrap();
            let keys: Vec<String> = seen
                .left_out
                .iter()
                .map(|kept| kept.key.clone().unwrap())
                .collect();
            assert_eq!(keys, not_shown.iter().map(written).collect::<Vec<_>>());
            let notice = &seen.notices[0];
            assert_eq!(notice.kind, "left_out");
            assert!(
                notice.says.contains("The recovery could not show it")
                    && notice.says.contains(&written(&not_shown[0])),
                "{}",
                notice.says
            );
        }

        // What the other device wrote comes back: its file in each name.
        let found = the_look(&node.state, number, &to_look, read_before);
        assert_eq!(found["carried"], 2, "{found}");
        assert_eq!(node.text(LAB, "b.md").as_deref(), Some("of device 1"));
        assert_eq!(node.text("desk", "d.md").as_deref(), Some("on the desk"));
        assert_eq!(node.text(LAB, "a.md"), None);
    }

    /// **No device pushes another out of a recovery by filling the 64**
    /// (decision 2026-10-04 §9, step 3). A statement lists device 0 and
    /// device 1. Device 1 added a phone since, which wrote a file.
    /// Device 0 signed 62 additions, which are read first and count: the
    /// phone's record then fails for the bound of 64, and for nothing
    /// else.
    ///
    /// The phone is shown with the device that added it, and is asked
    /// about where that device was not said to be in someone else's
    /// hands. The room for removed keys counts it. The look takes
    /// nothing from it. Said to be lost, its key is removed, and what it
    /// wrote comes in by the command that names its key, with the
    /// phrase.
    ///
    /// A key that counts and that a device of the statement added may add
    /// too. Two of the 62 signed records: one for the phone, and one for a
    /// key of nobody's. Each fails for the bound alone, as the record of
    /// device 1 does, and each is asked about under its adder only where
    /// that adder, and device 0, which added it, are not in someone
    /// else's hands.
    #[actix_web::test]
    async fn test_a_device_added_since_is_asked_about_where_only_the_bound_of_64_kept_it_out() {
        use Answer::{Have, Lost, OtherHands};
        const AT: u64 = 1_800_000_000;
        let mut gone_two = two_gone();
        let s = &gone_two.s;
        let (k0, k1) = (s.key(0), s.key(1));
        let from = candidate(&s[0].latest());
        let statement = from.statement.statement.clone();
        let listed: Vec<[u8; 32]> = statement.devices.iter().map(|one| one.key).collect();
        assert_eq!(listed, [k0, k1]);
        let phone = identity_of(500);
        let phone_key = phone.public_key();
        let band = 2u64 << cordelia_core::protocol::REV_COUNT_BITS;
        let record_by = |adder: &NodeIdentity, key: [u8; 32], label: &str| {
            let device = Device::new(key, label).unwrap();
            let record = Addition::under(&statement, device, adder.public_key(), AT)
                .unwrap()
                .sign(adder)
                .unwrap();
            entry_by(
                adder,
                &s[0].personal(),
                band + 1,
                &added_name(&key).unwrap(),
                Value::Other(record.to_bytes().unwrap()),
                &[],
            )
        };
        let mut personal = gone_two.at_the_relay[1].1.clone();
        personal.push(record_by(&s[1].identity, phone_key, "phone"));
        for n in 0..30u16 {
            let key = identity_of(1_000 + n).public_key();
            personal.push(record_by(&s[0].identity, key, &format!("added {n}")));
        }
        // Device 1 signed a record for one of the 30 too: that key
        // counts already, by the record of device 0.
        let counted_twice = identity_of(1_000).public_key();
        personal.push(record_by(&s[1].identity, counted_twice, "added 0, again"));
        // And two of the 30, which device 0 added, signed records: one
        // for the phone, and one for a key of nobody's. Neither is a
        // device of the statement, and each may add.
        let nobody = identity_of(600).public_key();
        let (k1001, k1002) = (
            identity_of(1_001).public_key(),
            identity_of(1_002).public_key(),
        );
        personal.push(record_by(&identity_of(1_001), phone_key, "their phone"));
        personal.push(record_by(&identity_of(1_002), nobody, "nobody"));
        // What the phone wrote in `lab`, as the relay holds it.
        let lab = s[0].own(LAB);
        let of_the_phone = entry_by(&phone, &lab, band + 1, "p.md", text("of the phone"), &[]);
        assert_eq!(gone_two.at_the_relay[2].0, lab);
        gone_two.at_the_relay[2].1.push(of_the_phone);

        let statement_key = *phrase().statement_key().unwrap();
        let read =
            read_generation(&from, &statement_key, &s[0].secret(), &personal, s.now).unwrap();
        // The two devices, the 30 that count, and then the phone and
        // the key of nobody's, in the order of keeping: each adder's first
        // key is in the first turn, where device 1, a device of the
        // statement, comes first (decision 2026-10-17 §2.2). Each row
        // has the keys that added it, and that only the bound kept it
        // out. One row for a key: the phone's is by the record of device
        // 1, whose row comes first, and shows the other's label too.
        let counted = cordelia_core::protocol::MAX_COUNTED_DEVICES;
        assert_eq!(counted, 32);
        assert_eq!(read.rows.len(), counted + 2);
        assert_eq!((read.rows[0].key, read.rows[1].key), (k0, k1));
        let all_count = |rows: &[Row]| rows.iter().all(|row| row.counts && row.no_room.is_empty());
        assert!(all_count(&read.rows[..counted]));
        let place = |key: [u8; 32]| read.rows.iter().position(|row| row.key == key).unwrap();
        let (phone_at, nobody_at) = (place(phone_key), place(nobody));
        assert_eq!([phone_at, nobody_at], [counted, counted + 1]);
        let of_the_phone = &read.rows[phone_at];
        let phone_label = "phone";
        assert_eq!(of_the_phone.label, phone_label);
        assert!(!of_the_phone.counts);
        assert_eq!(of_the_phone.added_by, Some((k1, AT)));
        let by = [(k1, AT, "phone".into()), (k1001, AT, "their phone".into())];
        assert_eq!(of_the_phone.no_room, by);
        // The record that one of the 30 signed for a key of nobody's
        // fails for the bound alone too: its adder may add.
        let other = &read.rows[nobody_at];
        assert_eq!((other.key, other.counts), (nobody, false));
        assert_eq!(other.no_room, [(k1002, AT, "nobody".into())]);
        // The room for removed keys is worked out with both, before
        // anything is asked.
        assert_eq!(
            room(&statement, &[], &read.rows, &[9; 32]).asked,
            counted + 2
        );

        // What is said of the two devices, and of the 30: each of those
        // was added by device 0.
        let said = |of_0: Answer, of_1: Answer| -> Vec<Answer> {
            let mut answers = vec![of_0, of_1];
            answers.extend(vec![OtherHands; counted - 2]);
            answers
        };
        // The phone is asked about where device 1 was not said to be in
        // someone else's hands, whatever was said of device 0: the other
        // key that added it, one of the 30, may be in someone else's
        // hands here.
        for of_0 in [Have, Lost, OtherHands] {
            for (of_1, asked) in [(Have, true), (Lost, true), (OtherHands, false)] {
                let so_far = said(of_0, of_1);
                let under = asked_for_room(&read.rows, &so_far, phone_at);
                assert_eq!(under, asked.then_some((k1, AT)), "{of_0:?} {of_1:?}");
                // Nothing is asked of what such a key added.
                assert_eq!(asked_for_room(&read.rows, &so_far, nobody_at), None);
            }
        }
        // Where device 1 may be in someone else's hands, the phone is
        // asked about for the record of the other key that added it:
        // where that key, and device 0, which added it, are not.
        let with_the_62 = |of_0: Answer, of_1: Answer, of_the_62: Answer| -> Vec<Answer> {
            let mut answers = vec![of_0, of_1];
            answers.extend(vec![of_the_62; counted - 2]);
            answers
        };
        for (of_0, of_the_62, asked) in [
            (Lost, Lost, true),
            (Have, Have, true),
            (Lost, OtherHands, false),
            (OtherHands, Lost, false),
            (OtherHands, Have, false),
        ] {
            let so_far = with_the_62(of_0, OtherHands, of_the_62);
            let (of_the_phone, of_nobody) = (
                asked_for_room(&read.rows, &so_far, phone_at),
                asked_for_room(&read.rows, &so_far, nobody_at),
            );
            let why = format!("{of_0:?} {of_the_62:?}");
            assert_eq!(of_the_phone, asked.then_some((k1001, AT)), "{why}");
            assert_eq!(of_nobody, asked.then_some((k1002, AT)), "{why}");
        }
        // Not before its adder was asked about. A row that counts is
        // asked about as that.
        assert_eq!(asked_for_room(&read.rows, &[], phone_at), None);
        assert_eq!(asked_for_room(&read.rows, &[OtherHands], phone_at), None);
        assert_eq!(asked_for_room(&read.rows, &said(Lost, Lost), 1), None);
        let all_lost = vec![Lost; counted + 2];
        assert_eq!(
            asked_for_room(&read.rows, &all_lost, nobody_at),
            Some((k1002, AT))
        );
        assert_eq!(asked_for_room(&read.rows, &all_lost, counted + 2), None);
        assert!(gone(&read.rows, &all_lost).contains(&nobody));
        assert_eq!(gone(&read.rows, &all_lost).len(), counted + 2);

        // As answered: gone removes it, and the look takes nothing from
        // it, whatever is said.
        let with = |of_1: Answer, of_the_phone: Answer| -> Vec<Answer> {
            let mut answers = said(OtherHands, of_1);
            answers.extend([Have, Have]);
            answers[phone_at] = of_the_phone;
            answers
        };
        assert!(gone(&read.rows, &with(Lost, Lost)).contains(&phone_key));
        assert!(gone(&read.rows, &with(Lost, OtherHands)).contains(&phone_key));
        assert!(!gone(&read.rows, &with(Lost, Have)).contains(&phone_key));
        // What a device in someone else's hands added is not asked
        // about: whatever is said of it, it is not removed.
        assert!(!gone(&read.rows, &with(OtherHands, Lost)).contains(&phone_key));
        for of_the_phone in [Have, Lost, OtherHands] {
            assert_eq!(takes(&read.rows, &with(Lost, of_the_phone)), [k1]);
        }

        // The recovery: device 0 may be in someone else's hands, with
        // what it added; device 1 is lost, and so is the phone.
        let node = new_machine(9, &gone_two);
        let made = makes_as(&node, &from, &personal, |row, _| {
            match row.key == k1 || row.key == phone_key || row.key == nobody {
                true => Lost,
                false => OtherHands,
            }
        });
        assert_eq!(made.shown.gone.len(), counted + 1);
        assert!(
            made.shown
                .gone
                .contains(&(phone_key, phone_label.to_string()))
        );
        assert!(made.shown.still_have.is_empty());
        let (number, to_look, read) = recovered(&node, &made).await;
        assert_eq!(to_look.takes, [k1]);
        {
            let conn = db(&node.state);
            let held = person::held(&conn).unwrap().unwrap();
            assert!(held.statement.statement.removes(&phone_key));
            // The key of nobody's was not asked about: the key that
            // added it may be in someone else's hands.
            assert!(!held.statement.statement.removes(&nobody));
        }
        // The look takes what device 1 wrote, and nothing of the phone:
        // it says how much the phone signed that the new channels lack.
        let found = the_look(&node.state, number, &to_look, read);
        assert_eq!(found["carried"], 2, "{found}");
        assert_eq!(node.text(LAB, "b.md").as_deref(), Some("of device 1"));
        assert_eq!(node.text(LAB, "p.md"), None);
        let lacking = found["lacking"].as_array().unwrap();
        let of_the_phone = lacking
            .iter()
            .find(|lacks| lacks["key"] == hex::encode(phone_key));
        let of_the_phone = of_the_phone.unwrap_or_else(|| panic!("{found}"));
        assert_eq!(
            (&of_the_phone["label"], &of_the_phone["versions"]),
            (&json!(phone_label), &json!(1))
        );
        assert_eq!(of_the_phone["names"], json!([LAB]));

        // Its key is a removed key: what it wrote comes in by the
        // command that names it, with the phrase.
        let said = carrying::look_from(&node.state, LAB, &[phone_label.to_string()])
            .await
            .unwrap();
        assert_eq!(said["empty"], 1, "{said}");
        let word = node.word(
            &phrase(),
            &Allows::From {
                name: LAB.into(),
                keys: vec![hex::encode(phone_key)],
                above: vec![],
            },
        );
        let done = carrying::take_from(&node.state, &word).await.unwrap();
        assert_eq!(done["carried"], 1, "{done}");
        assert_eq!(node.text(LAB, "p.md").as_deref(), Some("of the phone"));
    }

    /// **A device added since, kept out by the 32, is asked about where
    /// its adder may add** (decision 2026-10-04 §9, step 3): also where
    /// that adder is no device of the statement, but a key that counts
    /// and that a device of the statement added. A chain is two long.
    ///
    /// A statement lists device 0 and device 1. Device 0 added 29 keys
    /// since, a desktop among them, and all of them count. The desktop
    /// added two: the first that is read counts, as the 32nd, and the
    /// other, a tablet, finds no room. The one that counts added a third
    /// key: it may not add, and that record fails for that.
    ///
    /// The tablet is asked about under the desktop, where the desktop
    /// was said to be one that the person still has, or that is lost or
    /// broken, and neither it nor device 0, which added it, may be in
    /// someone else's hands. In each case the look takes nothing from
    /// the tablet, and it is a removed key only where it was asked about
    /// and said to be gone. A name that only the tablet listed is not
    /// carried, and is named among the names that are left.
    #[test]
    fn test_a_device_kept_out_by_the_64_is_asked_about_where_its_adder_may_add() {
        use Answer::{Have, Lost, NotAsked, OtherHands};
        const AT: u64 = 1_800_000_000;
        let gone_two = two_gone();
        let s = &gone_two.s;
        let (k0, k1) = (s.key(0), s.key(1));
        let from = candidate(&s[0].latest());
        let statement = from.statement.statement.clone();
        let listed: Vec<[u8; 32]> = statement.devices.iter().map(|one| one.key).collect();
        assert_eq!(listed, [k0, k1]);
        let band = 2u64 << cordelia_core::protocol::REV_COUNT_BITS;
        let personal_secret = s[0].personal();
        let record_by = |adder: &NodeIdentity, key: [u8; 32], label: &str| {
            let device = Device::new(key, label).unwrap();
            let record = Addition::under(&statement, device, adder.public_key(), AT)
                .unwrap()
                .sign(adder)
                .unwrap();
            entry_by(
                adder,
                &personal_secret,
                band + 1,
                &added_name(&key).unwrap(),
                Value::Other(record.to_bytes().unwrap()),
                &[],
            )
        };
        let desktop = identity_of(700);
        let kx = desktop.public_key();
        let (one, other) = (identity_of(701), identity_of(702));
        let third = identity_of(703).public_key();
        let base = {
            let mut personal = gone_two.at_the_relay[1].1.clone();
            for n in 0..28u16 {
                let key = identity_of(1_000 + n).public_key();
                personal.push(record_by(&s[0].identity, key, &format!("added {n}")));
            }
            personal.push(record_by(&s[0].identity, kx, "desktop"));
            personal.push(record_by(&desktop, one.public_key(), "one"));
            personal.push(record_by(&desktop, other.public_key(), "another"));
            personal
        };
        let statement_key = *phrase().statement_key().unwrap();
        let reads = |handed: &[CheckedEntry]| {
            read_generation(&from, &statement_key, &s[0].secret(), handed, s.now).unwrap()
        };
        // Of the two that the desktop added, the first that is read
        // counts, and the other is the tablet.
        let first = reads(&base);
        let counts = |key: [u8; 32]| first.rows.iter().any(|row| row.key == key && row.counts);
        let (counted_one, tablet) = match counts(one.public_key()) {
            true => (&one, &other),
            false => (&other, &one),
        };
        let (ky, kt) = (counted_one.public_key(), tablet.public_key());
        assert!(counts(ky) && !counts(kt));
        // The one that counts adds a third key, and the tablet says that
        // it syncs a name of its own.
        let mut personal = base.clone();
        personal.push(record_by(counted_one, third, "third"));
        // It signs a record for the tablet too. It may not add, so that
        // record fails for that, and not for the bound: the tablet's row
        // is by the record that fails only for the bound, which the
        // desktop signed, whichever of the two keys is the lower.
        personal.push(record_by(counted_one, kt, "the tablet, by another"));
        let word = names::word_name("theirs");
        let personal_channel = derive::personal_secret(&s[0].secret()).unwrap();
        personal.push(entry_by(
            tablet,
            &personal_channel,
            band + 1,
            &word,
            text("it syncs this"),
            &[],
        ));
        let read = reads(&personal);

        // Both devices, the 30 that count, the tablet, and the third.
        let counted = cordelia_core::protocol::MAX_COUNTED_DEVICES;
        assert_eq!(read.rows.len(), counted + 2);
        assert!(read.rows[..counted].iter().all(|row| row.counts));
        let place = |key: [u8; 32]| read.rows.iter().position(|row| row.key == key).unwrap();
        let (x_at, t_at, third_at) = (place(kx), place(kt), place(third));
        // The desktop is a row that counts, under device 0, and so comes
        // before every row that does not count: it is asked about before
        // the tablet is reached.
        assert_eq!(read.rows[x_at].added_by, Some((k0, AT)));
        assert!(x_at < counted && place(ky) == x_at + 1);
        assert_eq!((t_at, third_at), (counted, counted + 1));
        let of_the_tablet = &read.rows[t_at];
        assert!(!of_the_tablet.counts);
        assert_eq!(of_the_tablet.added_by, Some((kx, AT)));
        let tablet_label = if kt == one.public_key() {
            "one"
        } else {
            "another"
        };
        assert_eq!(of_the_tablet.label, tablet_label);
        assert_eq!(of_the_tablet.no_room, [(kx, AT, tablet_label.into())]);
        // The third: its adder counts, and was added by a device added
        // since, so it may not add. The record fails for that, and not
        // for the bound: nothing is asked of it, whatever was said.
        let of_the_third = &read.rows[third_at];
        assert_eq!(of_the_third.added_by, Some((ky, AT)));
        assert!(!of_the_third.counts && of_the_third.no_room.is_empty());
        assert_eq!(
            room(&statement, &[], &read.rows, &[9; 32]).asked,
            counted + 1
        );

        // What was said of device 0, of the desktop, and then of the
        // tablet: every other row is lost.
        let said = |of_0: Answer, of_x: Answer, of_t: Option<Answer>| -> Vec<Answer> {
            let mut answers = vec![Lost; counted];
            (answers[0], answers[x_at]) = (of_0, of_x);
            answers.extend(of_t);
            answers
        };
        let asked =
            |of_0: Answer, of_x: Answer| asked_for_room(&read.rows, &said(of_0, of_x, None), t_at);
        // Asked about: the desktop may add, and neither it nor the
        // device that added it may be in someone else's hands.
        for (of_0, of_x) in [(Lost, Lost), (Have, Lost), (Lost, Have), (Have, Have)] {
            assert_eq!(asked(of_0, of_x), Some((kx, AT)), "{of_0:?} {of_x:?}");
        }
        // Its adder may be in someone else's hands: not asked.
        for of_0 in [Have, Lost, OtherHands] {
            assert_eq!(asked(of_0, OtherHands), None, "{of_0:?}");
        }
        // The device that added its adder may be: not asked.
        for of_x in [Have, Lost] {
            assert_eq!(asked(OtherHands, of_x), None, "{of_x:?}");
        }
        // Nor before its adder was asked about.
        assert_eq!(asked_for_room(&read.rows, &[Lost, Lost], t_at), None);
        // The third is asked about in none of them.
        let all_lost = vec![Lost; counted + 2];
        assert_eq!(asked_for_room(&read.rows, &all_lost, third_at), None);
        assert!(!gone(&read.rows, &all_lost).contains(&third));

        // In each of the three, the look takes nothing from the tablet,
        // whatever is said of it: and it is a removed key only where it
        // was asked about and said to be gone.
        for (of_0, of_x, is_asked) in [
            (Lost, Lost, true),
            (Lost, OtherHands, false),
            (OtherHands, Lost, false),
        ] {
            for of_t in [Have, Lost, OtherHands, NotAsked] {
                let answers = said(of_0, of_x, Some(of_t));
                let why = format!("{of_0:?} {of_x:?} {of_t:?}");
                assert!(!takes(&read.rows, &answers).contains(&kt), "{why}");
                let goes = is_asked && matches!(of_t, Lost | OtherHands);
                assert_eq!(gone(&read.rows, &answers).contains(&kt), goes, "{why}");
            }
        }

        // A name that only the tablet listed: its word is not taken,
        // since its key does not count. The recovery does not carry the
        // name, and names it among those it left: where the tablet was
        // asked about and said to be lost, and where it was not asked.
        assert!(read.names.contains(&("theirs".to_string(), Vec::new())));
        assert!(!first.names.iter().any(|(name, _)| name == "theirs"));
        for (of_x, of_t) in [(Lost, Lost), (Lost, Have), (OtherHands, NotAsked)] {
            let mut answers = said(Lost, of_x, Some(of_t));
            answers.push(NotAsked);
            let names = names_in_order(&read, &answers, &[], RECOVERY_MAX_NAMES);
            assert!(!names.carried.contains(&"theirs".to_string()), "{names:?}");
            assert_eq!(names.only_other_hands, ["theirs"], "{of_x:?} {of_t:?}");
            assert!(names.over_the_bound.is_empty());
        }
    }

    /// **A recovery counts the keys that a record of an addition was read
    /// for and that have no row at all** (decision 2026-10-04 §9, step
    /// 3). A reader keeps 256 records that do not count, in the order of
    /// keeping (decision 2026-10-17 §2.2): where more were written, a
    /// record that was read is not among those it kept, and its key has
    /// no row, shown or not.
    ///
    /// A statement lists device 0 and device 1, and removes device 2.
    /// Device 0 signed 30 additions, which are read first and count, and
    /// a record for device 1. Device 1 added a phone since, which only
    /// the bound of 32 keeps out, and signed a record for the key that
    /// the statement removes. One of the 30 then signed records for keys
    /// of nobody's: each fails for the bound alone, and is read after
    /// those three.
    ///
    /// With no more records that do not count than a reader keeps, each
    /// key has a row and the count is 0. With more, the records for keys
    /// that count or are removed go first, and then the last of the keys
    /// of nobody's that the one of the 30 dealt itself: the phone, device
    /// 1's first, keeps its row. The count says how many keys have no
    /// row, and neither a device of the statement nor a key that it
    /// removes is counted.
    #[test]
    fn test_a_recovery_counts_the_keys_whose_record_was_read_and_that_have_no_row() {
        const AT: u64 = 1_800_000_000;
        let mut s = Several::of_one_person(3);
        s.change(0, &[0, 1], &[2]);
        let (k0, k1, removed) = (s.key(0), s.key(1), s.key(2));
        let from = candidate(&s[0].latest());
        let statement = from.statement.statement.clone();
        assert!(statement.lists(&k0) && statement.lists(&k1) && statement.removes(&removed));
        let band = statement.number << cordelia_core::protocol::REV_COUNT_BITS;
        let personal = s[0].personal();
        let record_by = |adder: &NodeIdentity, key: [u8; 32], label: &str| {
            let device = Device::new(key, label).unwrap();
            let record = Addition::under(&statement, device, adder.public_key(), AT)
                .unwrap()
                .sign(adder)
                .unwrap();
            entry_by(
                adder,
                &personal,
                band + 1,
                &added_name(&key).unwrap(),
                Value::Other(record.to_bytes().unwrap()),
                &[],
            )
        };
        let phone = identity_of(500).public_key();
        let not_read = identity_of(600).public_key();
        let (counted, kept) = (
            cordelia_core::protocol::MAX_COUNTED_DEVICES,
            cordelia_core::protocol::MAX_NOT_COUNTED_RECORDS,
        );
        assert_eq!((counted, kept, RECOVERY_MAX_DEVICES_SHOWN), (32, 256, 256));
        let base = {
            let mut handed = s[0].stored_in(&personal);
            for n in 0..30u16 {
                let key = identity_of(1_000 + n).public_key();
                handed.push(record_by(&s[0].identity, key, &format!("added {n}")));
            }
            handed.push(record_by(&s[0].identity, k1, "device 1, again"));
            handed.push(record_by(&s[1].identity, phone, "phone"));
            handed.push(record_by(&s[1].identity, removed, "removed"));
            // An entry of device 1's that holds a record which device 0
            // signed, for a key of nobody's: it is not its signer's own
            // word, and is taken as no record. Its key has no row, and
            // is not counted: no record was read for it.
            let device = Device::new(not_read, "not read").unwrap();
            let record = Addition::under(&statement, device, k0, AT)
                .unwrap()
                .sign(&s[0].identity)
                .unwrap();
            handed.push(entry_by(
                &s[1].identity,
                &personal,
                band + 1,
                &added_name(&not_read).unwrap(),
                Value::Other(record.to_bytes().unwrap()),
                &[],
            ));
            handed
        };
        // One of the 30 signs `more` records, for keys of nobody's.
        let nobodys = |n: usize| identity_of(2_000 + n as u16).public_key();
        let statement_key = *phrase().statement_key().unwrap();
        let reads = |more: usize| {
            let mut handed = base.clone();
            for n in 0..more {
                handed.push(record_by(&identity_of(1_000), nobodys(n), "nobody's"));
            }
            read_generation(&from, &statement_key, &s[0].secret(), &handed, s.now).unwrap()
        };
        let has_a_row = |read: &Generation, key: [u8; 32]| {
            let rows = read.rows.iter().chain(&read.not_shown);
            rows.filter(|row| row.key == key).count() == 1
        };
        // How many of the keys that a record was handed for have no row,
        // and are in neither list of the statement: counted here from
        // the keys themselves.
        let with_no_row = |read: &Generation, more: usize| {
            let mut keys: Vec<[u8; 32]> = (0..30u16)
                .map(|n| identity_of(1_000 + n).public_key())
                .collect();
            keys.extend([k1, phone, removed]);
            keys.extend((0..more).map(nobodys));
            let in_no_list = |key: &&[u8; 32]| !statement.lists(key) && !statement.removes(key);
            let listed = keys.iter().filter(in_no_list);
            listed.filter(|key| !has_a_row(read, **key)).count()
        };

        // Three records that do not count, and 253 more: as many as a
        // reader keeps. Each key has a row, and the count is 0. The
        // phone is one that only the bound of 32 kept out, under the
        // device that added it.
        let within = reads(kept - 3);
        assert_eq!(within.no_row, 0);
        assert_eq!(with_no_row(&within, kept - 3), 0);
        assert!(has_a_row(&within, phone) && has_a_row(&within, removed));
        assert!(!has_a_row(&within, not_read));
        // (The record for device 1 is one of those kept, and is no row
        // of its own: device 1 has its row as a device of the statement.)
        assert_eq!(within.rows.len(), RECOVERY_MAX_DEVICES_SHOWN);
        assert_eq!(within.not_shown.len(), counted - 1);
        assert!(within.rows[..counted].iter().all(|row| row.counts));
        let of_the_phone = &within.rows[counted..];
        let of_the_phone = of_the_phone.iter().find(|row| row.key == phone).unwrap();
        assert_eq!(of_the_phone.no_room, [(k1, AT, "phone".into())]);
        // With no record but those of the 30, and with none at all.
        let few = read_generation(&from, &statement_key, &s[0].secret(), &base, s.now).unwrap();
        assert_eq!((few.no_row, few.rows.len()), (0, counted + 2));
        let none = read_generation(&from, &statement_key, &s[0].secret(), &[], s.now).unwrap();
        assert_eq!((none.no_row, none.rows.len()), (0, 2));

        // The keys of nobody's that `more` records add, in the order in
        // which the one of the 30 that signed them keeps them: each says
        // the same time, so by key.
        let in_its_order = |more: usize| {
            let mut keys: Vec<[u8; 32]> = (0..more).map(nobodys).collect();
            keys.sort_unstable();
            keys
        };

        // Three more than a reader keeps: three are let go. The record
        // for device 1, which has its row as a device of the statement;
        // the record for the key that the statement removes, which is not
        // counted; and the last key of nobody's. The count is 1, and that
        // key is the one with no row: it is not among the rows that are
        // shown, nor among those that are not. The phone keeps its row.
        let over = reads(kept);
        assert_eq!(over.no_row, 1);
        assert_eq!(with_no_row(&over, kept), 1);
        assert!(has_a_row(&over, phone) && !has_a_row(&over, removed));
        assert!(has_a_row(&over, k1));
        let dealt = in_its_order(kept);
        let (dealt_last, before) = dealt.split_last().unwrap();
        assert!(!has_a_row(&over, *dealt_last));
        assert!(before.iter().all(|key| has_a_row(&over, *key)));
        assert_eq!(over.rows.len(), RECOVERY_MAX_DEVICES_SHOWN);
        assert_eq!(over.not_shown.len(), counted);
        // Nothing is asked of a key with no row, and nothing is taken
        // from it or removed: only the rows are answered.
        let all_lost = vec![Answer::Lost; over.rows.len()];
        assert!(!gone(&over.rows, &all_lost).contains(dealt_last));
        assert!(!takes(&over.rows, &all_lost).contains(dealt_last));

        // One more: a second key of nobody's has no row either, and the
        // count is 2.
        let further = reads(kept + 1);
        assert_eq!(further.no_row, 2);
        assert_eq!(with_no_row(&further, kept + 1), 2);
        assert!(has_a_row(&further, phone));
        let dealt = in_its_order(kept + 1);
        assert!(
            dealt[kept - 1..]
                .iter()
                .all(|key| !has_a_row(&further, *key))
        );
        assert!(
            dealt[..kept - 1]
                .iter()
                .all(|key| has_a_row(&further, *key))
        );
    }

    /// **A recovery says of each row whether a record that was read for
    /// its key is not among the records kept** (decision 2026-10-04 §9,
    /// step 3). A reader keeps 256 records that do not count, in the order
    /// of keeping (decision 2026-10-17 §2.2): where a record of a key goes
    /// and another record of the key is kept, the key has a row, by that
    /// other record, and the count of keys with no row does not tell of
    /// it.
    ///
    /// A statement lists device 0 and device 1, and removes device 2.
    /// Device 0 added 29 keys, which count. The first of them, in order
    /// of key, added a key that counts as the 32nd, and may not add; and
    /// it signed a record for the key that the statement removes. The
    /// second, which may add, signed a record for a tablet: it fails only
    /// for the bound of 32. The key that may not add signed a record for
    /// a watch, then one for the tablet too, and one for the removed key:
    /// each fails for another reason than the bound. Others of the 29
    /// signed records for keys of nobody's, which fail only for the bound.
    ///
    /// With as many records that do not count as a reader keeps, no row
    /// is flagged. The records for the removed key are the last in the
    /// order, and go first: that key stays removed whatever a record says
    /// of it, and its row is not flagged. Then the tablet's record by the
    /// key that may not add, which is the later of that key's two. The
    /// tablet's row is by the record that fails only for the bound, as it
    /// was, and is flagged. The watch's row, none of whose records went,
    /// is not. Every key that is not removed has a row, and the count of
    /// keys with none is 0.
    #[test]
    fn test_a_row_says_that_a_record_read_for_its_key_was_not_kept() {
        const AT: u64 = 1_800_000_000;
        let mut s = Several::of_one_person(3);
        s.change(0, &[0, 1], &[2]);
        let (k0, k1, removed) = (s.key(0), s.key(1), s.key(2));
        let from = candidate(&s[0].latest());
        let statement = from.statement.statement.clone();
        assert!(statement.lists(&k0) && statement.lists(&k1) && statement.removes(&removed));
        let band = statement.number << cordelia_core::protocol::REV_COUNT_BITS;
        let personal = s[0].personal();
        let record_at = |adder: &NodeIdentity, key: [u8; 32], label: &str, at: u64| {
            let device = Device::new(key, label).unwrap();
            let record = Addition::under(&statement, device, adder.public_key(), at)
                .unwrap()
                .sign(adder)
                .unwrap();
            entry_by(
                adder,
                &personal,
                band + 1,
                &added_name(&key).unwrap(),
                Value::Other(record.to_bytes().unwrap()),
                &[],
            )
        };
        let record_by =
            |adder: &NodeIdentity, key: [u8; 32], label: &str| record_at(adder, key, label, AT);
        // The 29 that device 0 added, in order of key: the entries of a
        // key that the statement does not list are read in that order.
        let mut added: Vec<NodeIdentity> = (0..29u16).map(|n| identity_of(1_000 + n)).collect();
        added.sort_by_key(NodeIdentity::public_key);
        let (first, second) = (&added[0], &added[1]);
        // The key that the first of them adds: it counts as the 32nd,
        // and may not add. Its entries are read after the second's.
        let may_not_add = (2_000..2_100u16)
            .map(identity_of)
            .find(|one| one.public_key() > second.public_key())
            .unwrap();
        let (tablet, watch) = (identity_of(500).public_key(), identity_of(501).public_key());
        let counted = cordelia_core::protocol::MAX_COUNTED_DEVICES;
        let kept = cordelia_core::protocol::MAX_NOT_COUNTED_RECORDS;
        let base = {
            let mut handed = s[0].stored_in(&personal);
            for one in &added {
                handed.push(record_by(&s[0].identity, one.public_key(), "added"));
            }
            handed.push(record_by(first, may_not_add.public_key(), "the 32nd"));
            handed.push(record_by(first, removed, "removed"));
            handed.push(record_by(second, tablet, "tablet"));
            handed.push(record_by(&may_not_add, watch, "watch"));
            let later = "the tablet, by another";
            handed.push(record_at(&may_not_add, tablet, later, AT + 1));
            handed.push(record_by(&may_not_add, removed, "removed, by another"));
            handed
        };
        // Records for keys of nobody's, signed by the others of the 29,
        // which may add: each fails only for the bound, and is kept
        // before every record above but the tablet's by the second.
        let fillers: Vec<CheckedEntry> = (0..kept)
            .map(|n| {
                let nobodys = identity_of(3_000 + n as u16).public_key();
                record_by(&added[2 + n % 27], nobodys, "nobody's")
            })
            .collect();
        let statement_key = *phrase().statement_key().unwrap();
        let reads = |more: usize| {
            let mut handed = base.clone();
            handed.extend(fillers[..more].iter().cloned());
            read_generation(&from, &statement_key, &s[0].secret(), &handed, s.now).unwrap()
        };
        let row_of = |read: &Generation, key: [u8; 32]| -> Option<Row> {
            let mut rows = read.rows.iter().chain(&read.not_shown);
            rows.find(|row| row.key == key).cloned()
        };
        let flagged = |read: &Generation| -> Vec<[u8; 32]> {
            let rows = read.rows.iter().chain(&read.not_shown);
            rows.filter(|row| row.record_let_go)
                .map(|row| row.key)
                .collect()
        };

        // Five records that do not count, and 251 more: as many as a
        // reader keeps. The tablet's row is by the record that fails only
        // for the bound, under the key that may add.
        let within = reads(kept - 5);
        assert!(within.rows[..counted].iter().all(|row| row.counts));
        let of_the_tablet = row_of(&within, tablet).unwrap();
        assert_eq!(of_the_tablet.added_by, Some((second.public_key(), AT)));
        let tablet_by = (second.public_key(), AT, "tablet".into());
        assert_eq!(of_the_tablet.no_room, [tablet_by]);
        assert!(!of_the_tablet.counts && !of_the_tablet.record_let_go);
        let of_the_removed = row_of(&within, removed).unwrap();
        assert_eq!(of_the_removed.added_by, Some((first.public_key(), AT)));
        assert!(flagged(&within).is_empty());
        assert_eq!(within.no_row, 0);

        // One more: the last record in the order is let go, which is the
        // record for the key that the statement removes by the key that
        // may not add. That key stays removed whatever a record says of
        // it: its row, by its other record, is not flagged.
        let one_over = reads(kept - 4);
        assert_eq!(row_of(&one_over, removed), Some(of_the_removed));
        assert_eq!(row_of(&one_over, tablet).unwrap(), of_the_tablet);
        assert!(flagged(&one_over).is_empty());

        // Two more: the other record for the removed key goes, and then
        // the tablet's record by the key that may not add. The tablet has
        // a row all the same, by the record of the key that may add, as
        // it had, and it is flagged.
        let over = reads(kept - 2);
        assert_eq!(row_of(&over, removed), None);
        let of_the_tablet_now = row_of(&over, tablet).unwrap();
        assert_eq!(
            of_the_tablet_now,
            Row {
                record_let_go: true,
                ..of_the_tablet.clone()
            }
        );
        assert_eq!(of_the_tablet_now.label, "tablet");
        assert_eq!(flagged(&over), [tablet]);
        // The watch's row is as it was: none of its records went.
        let of_the_watch = row_of(&over, watch).unwrap();
        assert_eq!(Some(&of_the_watch), row_of(&within, watch).as_ref());
        assert!(!of_the_watch.counts && !of_the_watch.record_let_go);
        assert!(of_the_watch.no_room.is_empty());
        // Every key has a row: the count of keys with none does not
        // tell of the tablet, and a removed key is not counted.
        assert_eq!(over.no_row, 0);
        // Nothing else has changed for it: it is asked about as it was,
        // and the same is taken from it and removed.
        let asked = |read: &Generation| {
            let at = read.rows.iter().position(|row| row.key == tablet).unwrap();
            let all_lost = vec![Answer::Lost; read.rows.len()];
            (
                asked_for_room(&read.rows, &all_lost, at),
                gone(&read.rows, &all_lost).contains(&tablet),
                takes(&read.rows, &all_lost).contains(&tablet),
            )
        };
        assert_eq!(asked(&over), asked(&within));
    }

    /// The entry in which `adder` signs, in the personal channel whose
    /// secret is `personal`, the record that it adds `key` under
    /// `statement` as `label`, saying that it was made at `at`.
    fn record_in(
        statement: &Statement,
        personal: &[u8; 32],
        adder: &NodeIdentity,
        key: [u8; 32],
        label: &str,
        at: u64,
    ) -> CheckedEntry {
        let device = Device::new(key, label).unwrap();
        let record = Addition::under(statement, device, adder.public_key(), at)
            .unwrap()
            .sign(adder)
            .unwrap();
        entry_by(
            adder,
            personal,
            (statement.number << cordelia_core::protocol::REV_COUNT_BITS) + 1,
            &added_name(&key).unwrap(),
            Value::Other(record.to_bytes().unwrap()),
            &[],
        )
    }

    /// **Each adder that may add has a row for its first three keys that
    /// the 64 kept out, whatever another key signs** (decision 2026-10-17
    /// §1, property 1, §2.2): a recovery shows the rows of records that do
    /// not count in the order a reader keeps them, each adder's first key
    /// before any adder's second.
    ///
    /// A statement lists 64 devices, so any key added since is kept out
    /// by the 64. Device 1 adds three keys, and device 0 signs 300 more
    /// records, of 300 keys. Device 1's keys are higher than every key of
    /// the flood, so a sort by key would put them last and cut them from
    /// the 256 rows. With device 0 listed first, and with device 1 listed
    /// first, each of device 1's three keys has a row, in the first three
    /// turns.
    #[test]
    fn test_a_recovery_shows_each_adders_first_three_kept_out_rows() {
        use cordelia_core::protocol::KEPT_OUT_PER_ADDER;
        const AT: u64 = 1_800_000_000;
        let counted = cordelia_core::protocol::MAX_COUNTED_DEVICES;
        let mut keys: Vec<[u8; 32]> = (0..300 + KEPT_OUT_PER_ADDER as u16)
            .map(|n| identity_of(5_000 + n).public_key())
            .collect();
        keys.sort_unstable();
        let of_device_1 = keys.split_off(300);
        let flood = keys;
        for first in [0, 1] {
            let mut s = Several::new(counted as u16);
            s.make_phrase(0);
            let mut list: Vec<usize> = (0..counted).collect();
            list.swap(0, first);
            s.change(0, &list, &[]);
            let from = candidate(&s[0].latest());
            let statement = from.statement.statement.clone();
            assert_eq!(statement.devices.len(), counted);
            assert_eq!(statement.devices[0].key, s.key(first));
            let personal = s[0].personal();
            let mut handed = s[0].stored_in(&personal);
            for key in &of_device_1 {
                let record = record_in(&statement, &personal, &s[1].identity, *key, "one", AT);
                handed.push(record);
            }
            for (n, key) in flood.iter().enumerate() {
                let at = AT + n as u64;
                let record = record_in(&statement, &personal, &s[0].identity, *key, "flood", at);
                handed.push(record);
            }
            let statement_key = *phrase().statement_key().unwrap();
            let read =
                read_generation(&from, &statement_key, &s[0].secret(), &handed, s.now).unwrap();
            assert_eq!(read.rows.len(), RECOVERY_MAX_DEVICES_SHOWN);
            assert!(read.rows[..counted].iter().all(|row| row.counts));
            // Device 1's keys, each in its turn: the first two adders'
            // first three keys are the first six rows after the 64.
            let turns = 2 * KEPT_OUT_PER_ADDER;
            for key in &of_device_1 {
                let at = read.rows.iter().position(|row| row.key == *key);
                assert!(at.is_some_and(|at| at < counted + turns), "{first} {at:?}");
            }
            // The rest are device 0's, the oldest by the time each says
            // first; and in each turn, the device listed first.
            let rest: Vec<[u8; 32]> = read.rows[counted + turns..]
                .iter()
                .map(|row| row.key)
                .collect();
            let flood_from = flood[KEPT_OUT_PER_ADDER..].iter().copied();
            assert_eq!(rest, flood_from.take(rest.len()).collect::<Vec<_>>());
            let first_turn = [read.rows[counted].key, read.rows[counted + 1].key];
            match first {
                0 => assert_eq!(first_turn, [flood[0], of_device_1[0]]),
                _ => assert_eq!(first_turn, [of_device_1[0], flood[0]]),
            }
        }
    }

    /// **A row of a key that the 32 kept out shows the label that each
    /// adder that may add gave it, each beside that adder, in the order of
    /// the adders' rows** (decision 2026-10-17 §1, property 3, §2.4), and
    /// the row stands at the best place that any of its records gives it
    /// (§2.2).
    ///
    /// A statement lists device 0 and device 1. Device 0 adds 30 keys, and
    /// 32 count: X and Y, the lowest two of those keys, are among them, and
    /// each may add. Device 1 adds a watch, and then a phone. X adds the
    /// phone too, under another label, and Y adds a tablet. In the first
    /// turn device 1 is dealt the watch, X the phone and Y the tablet; the
    /// phone's row is there, and not at device 1's second turn. It holds
    /// both labels, device 1's first, since device 1's row is before X's,
    /// though X's key is the lower: and it is asked about under device 1
    /// where device 1 is not in someone else's hands, and under X where it
    /// may be. Device 1 signs a second record for the phone, later by its
    /// time: device 1 is shown once, by the older (§2.2: an adder has one
    /// place for each key).
    #[test]
    fn test_a_row_kept_out_by_the_64_shows_every_label_its_adders_gave() {
        use Answer::{Have, OtherHands};
        const AT: u64 = 1_800_000_000;
        let mut s = Several::of_one_person(2);
        s.change(0, &[0, 1], &[]);
        let k1 = s.key(1);
        let from = candidate(&s[0].latest());
        let statement = from.statement.statement.clone();
        let personal = s[0].personal();
        let mut added: Vec<NodeIdentity> = (0..30u16).map(|n| identity_of(1_000 + n)).collect();
        added.sort_by_key(NodeIdentity::public_key);
        let (x, y) = (&added[0], &added[1]);
        let kx = x.public_key();
        assert!(kx < k1 && kx < y.public_key());
        let [watch, phone, tablet] = [700, 701, 702].map(|n| identity_of(n).public_key());
        let record = |adder: &NodeIdentity, key: [u8; 32], label: &str, at: u64| {
            record_in(&statement, &personal, adder, key, label, at)
        };
        let mut handed = s[0].stored_in(&personal);
        for one in &added {
            handed.push(record(&s[0].identity, one.public_key(), "added", AT));
        }
        let by_1 = &s[1].identity;
        handed.push(record(by_1, watch, "watch", AT));
        handed.push(record(by_1, phone, "phone", AT + 60));
        // A second record of device 1's for the phone, later by its time,
        // as `cordelia add` run again writes it, over the first: the older
        // takes device 1's place, and is the one shown.
        let mut again = record(by_1, phone, "phone again", AT + 120);
        let inside = again.open(&personal).unwrap();
        again = entry_by(
            by_1,
            &personal,
            again.rev + 1,
            &inside.name,
            inside.value,
            &[],
        );
        handed.push(again);
        handed.push(record(x, phone, "kitchen tablet", AT));
        handed.push(record(y, tablet, "tablet", AT));
        let statement_key = *phrase().statement_key().unwrap();
        let read = read_generation(&from, &statement_key, &s[0].secret(), &handed, s.now).unwrap();

        let counted = cordelia_core::protocol::MAX_COUNTED_DEVICES;
        assert_eq!(read.rows.len(), counted + 3);
        let after: Vec<[u8; 32]> = read.rows[counted..].iter().map(|row| row.key).collect();
        assert_eq!(after, [watch, phone, tablet]);
        let of_the_phone = &read.rows[counted + 1];
        assert_eq!(
            of_the_phone.no_room,
            [
                (k1, AT + 60, "phone".to_string()),
                (kx, AT, "kitchen tablet".to_string())
            ]
        );
        assert_eq!(of_the_phone.added_by, Some((k1, AT + 60)));
        assert_eq!(of_the_phone.label, "phone");
        assert!(!of_the_phone.counts && !of_the_phone.signed_a_record);

        // Asked about under the first adder, in the order of the rows,
        // that is not in someone else's hands.
        let place = |key: [u8; 32]| read.rows.iter().position(|row| row.key == key).unwrap();
        let mut answers = vec![Have; counted];
        assert_eq!(
            asked_for_room(&read.rows, &answers, counted + 1),
            Some((k1, AT + 60))
        );
        answers[place(k1)] = OtherHands;
        assert_eq!(
            asked_for_room(&read.rows, &answers, counted + 1),
            Some((kx, AT))
        );
        answers[place(kx)] = OtherHands;
        assert_eq!(asked_for_room(&read.rows, &answers, counted + 1), None);
    }

    /// **A key that a key the 32 kept out added has no row, and is
    /// counted nowhere** (decision 2026-10-17 §2.3): its record is signed
    /// by a key that does not count, so no reader takes it. The row of the
    /// key that added it says that it signed a record, which is looked for
    /// in what the relays handed: an entry under an `added/` name, signed
    /// by that key, that opens and holds a record whose signature holds by
    /// that key.
    ///
    /// A statement lists device 0 and device 1. Device 0 adds 30 keys, and
    /// 32 count. Device 1 adds a tablet and a watch, which the 32 keep out.
    /// The tablet adds a phone. The watch signs a delete under an `added/`
    /// name, a word under a name's place, an entry that does not open, and
    /// entries that hold no record that it signed; device 0 signs records,
    /// and is no key of a row that the 32 kept out.
    #[test]
    fn test_a_key_added_by_a_key_the_64_kept_out_has_no_row() {
        use Answer::{Lost, NotAsked};
        const AT: u64 = 1_800_000_000;
        let mut s = Several::of_one_person(2);
        s.change(0, &[0, 1], &[]);
        let k1 = s.key(1);
        let from = candidate(&s[0].latest());
        let statement = from.statement.statement.clone();
        let personal = s[0].personal();
        let band = statement.number << cordelia_core::protocol::REV_COUNT_BITS;
        let (tablet, watch) = (identity_of(700), identity_of(701));
        let phone = identity_of(702).public_key();
        let record = |adder: &NodeIdentity, key: [u8; 32], label: &str| {
            record_in(&statement, &personal, adder, key, label, AT)
        };
        let mut handed = s[0].stored_in(&personal);
        for n in 0..30u16 {
            let key = identity_of(1_000 + n).public_key();
            handed.push(record(&s[0].identity, key, "added"));
        }
        let by_1 = &s[1].identity;
        let (kt, kw) = (tablet.public_key(), watch.public_key());
        handed.push(record(by_1, kt, "tablet"));
        handed.push(record(by_1, kw, "watch"));
        handed.push(record(&tablet, phone, "phone"));
        let added = added_name(&phone).unwrap();
        let delete = entry_by(&watch, &personal, band + 2, &added, Value::Delete, &[]);
        handed.push(delete);
        let word = names::word_name("theirs");
        handed.push(entry_by(&watch, &personal, band + 1, &word, text("x"), &[]));
        // Under `added/` names: plain text; bytes that are no record; a
        // record that another key signed; and one of the watch's own whose
        // signature does not hold. And a record of the watch's own, whole,
        // under a name's place. None is a record that the watch signed.
        let watch_as = |key: [u8; 32], value: Value| {
            entry_by(
                &watch,
                &personal,
                band + 1,
                &added_name(&key).unwrap(),
                value,
                &[],
            )
        };
        let [some, other, third] = [703, 704, 705].map(|n| identity_of(n).public_key());
        handed.push(watch_as(phone, text("a device of mine")));
        handed.push(watch_as(some, Value::Other(vec![1; 300])));
        let device = |key: [u8; 32]| Device::new(key, "a device").unwrap();
        let by = |adder: &NodeIdentity, key: [u8; 32]| {
            let record = Addition::under(&statement, device(key), adder.public_key(), AT);
            record.unwrap().sign(adder).unwrap().to_bytes().unwrap()
        };
        handed.push(watch_as(other, Value::Other(by(&s[0].identity, other))));
        let mut forged = by(&watch, third);
        *forged.last_mut().unwrap() ^= 1;
        handed.push(watch_as(third, Value::Other(forged)));
        let elsewhere = names::word_name("a record");
        let whole = Value::Other(by(&watch, third));
        handed.push(entry_by(
            &watch,
            &personal,
            band + 1,
            &elsewhere,
            whole,
            &[],
        ));
        let no_content = vec![7; cordelia_core::protocol::MIN_ENTRY_CONTENT_BYTES];
        let not_opened =
            crate::several::signed_in(&personal, &watch, [3; 32], band + 3, no_content);
        assert!(not_opened.open(&personal).is_err());
        handed.push(not_opened);
        let statement_key = *phrase().statement_key().unwrap();
        let read = read_generation(&from, &statement_key, &s[0].secret(), &handed, s.now).unwrap();

        // The phone has no row, shown or not, and is not counted among
        // the keys whose record was read and that have no row.
        let counted = cordelia_core::protocol::MAX_COUNTED_DEVICES;
        assert_eq!(read.rows.len(), counted + 2);
        let all = || read.rows.iter().chain(&read.not_shown);
        assert!(!all().any(|row| row.key == phone));
        assert_eq!(read.no_row, 0);
        let row_of = |key: [u8; 32]| all().find(|row| row.key == key).unwrap();
        // The tablet's row says that it signed a record; the watch's, and
        // every other, does not.
        assert!(row_of(kt).signed_a_record);
        assert!(!row_of(kw).signed_a_record);
        assert_eq!(all().filter(|row| row.signed_a_record).count(), 1);
        // The tablet is asked about under device 1, and said to be gone
        // its key is removed: the phone never is.
        let t_at = read.rows.iter().position(|row| row.key == kt).unwrap();
        let mut answers = vec![Lost; read.rows.len()];
        assert_eq!(asked_for_room(&read.rows, &answers, t_at), Some((k1, AT)));
        assert!(gone(&read.rows, &answers).contains(&kt));
        assert!(!gone(&read.rows, &answers).contains(&phone));
        answers[t_at] = NotAsked;
        assert!(!gone(&read.rows, &answers).contains(&phone));
    }

    /// Whether the answers of a recovery could all be kept is worked out
    /// before anything is asked (decision 2026-10-04 §9, step 3): a
    /// statement has room for 256 removed keys, and lists every key
    /// removed so far, also those of a statement made apart. A record
    /// that does not count is not asked about, and nor is the machine
    /// itself, or a key that is removed already.
    #[test]
    fn test_whether_every_answer_could_be_kept_is_known_before_anything_is_asked() {
        let (s, handed) = six_devices();
        let from = candidate(&s[0].latest());
        let statement_key = *phrase().statement_key().unwrap();
        let read = read_generation(&from, &statement_key, &s[0].secret(), &handed, s.now).unwrap();
        let mut statement = from.statement.statement.clone();
        let own = [9u8; 32];
        let all = room(&statement, &[], &read.rows, &own);
        assert_eq!(
            all,
            Room {
                removed: 0,
                asked: 6,
                can_go: MAX_STATEMENT_REMOVED
            }
        );
        assert!(all.for_every_answer());
        // The machine itself is not asked about, and nor is a record
        // that does not count.
        assert_eq!(room(&statement, &[], &read.rows, &s.key(0)).asked, 5);
        let mut rows = read.rows.clone();
        rows[5].counts = false;
        assert_eq!(room(&statement, &[], &rows, &own).asked, 5);

        // 251 keys are removed already: five of the six can go.
        statement.removed = (0..251u16)
            .map(|n| identity_of(2_000 + n).public_key())
            .collect();
        let tight = room(&statement, &[], &read.rows, &own);
        assert_eq!((tight.removed, tight.asked, tight.can_go), (251, 6, 5));
        assert!(!tight.for_every_answer());
        statement.removed.pop();
        assert!(room(&statement, &[], &read.rows, &own).for_every_answer());
        // A statement made apart removed two keys more, one of them a
        // key that the other removed too: each is counted once. One is a
        // device that is shown here: it is removed whatever is said.
        let mut apart = from.statement.statement.clone();
        apart.removed = vec![statement.removed[0], [7; 32], s.key(5)];
        let both = room(&statement, &[&apart], &read.rows, &own);
        assert_eq!((both.removed, both.asked, both.can_go), (252, 5, 4));
        assert!(!both.for_every_answer());
    }

    fn clone(made: &Made) -> Made {
        Made {
            entry: made.entry.clone(),
            statement_key: made.statement_key,
            left: made.left.clone(),
            shown: made.shown.clone(),
            word: made.word.clone(),
            names: made.names.clone(),
            cut_short: made.cut_short,
            shared_lists: made.shared_lists.clone(),
        }
    }

    /// **What a device set that was removed long before the recovery comes back too**
    /// (decision 2026-12-22 (native lock), rule 6): the person replaced a laptop and removed
    /// it, and its values went along since. Whatever they say of the devices that are gone
    /// now, and whoever signed the entry. What it set and only a change before its removal
    /// has stays out: that is what the cut is for.
    #[actix_web::test]
    async fn a_recovery_brings_back_what_a_laptop_set_that_was_replaced_long_before() {
        use cordelia_core::protocol::{SECRET_ASKS_NOTHING, SECRET_KEEPER_TPM};
        use cordelia_crypto::native_lock::{Native, Opener, Whose, Word as OpenersWord};
        for (one_more_change, answers) in [
            (false, [Answer::Lost, Answer::Lost]),
            (true, [Answer::Lost, Answer::Lost]),
            (false, [Answer::Have, Answer::Lost]),
            (true, [Answer::Lost, Answer::OtherHands]),
        ] {
            let mut gone = two_gone_and(1);
            if one_more_change {
                gone.s.now += 86_400;
                let entry = gone.s.change(0, &[0, 1], &[2]);
                let (one, now) = (&gone.s[1], gone.s.now);
                crate::take::take(&one.conn, &one.identity, &entry, now).unwrap();
                for secret in [gone.s[0].personal(), gone.s[0].own(LAB)] {
                    let sent = sent_by(&gone.s, &[0, 1], &secret);
                    gone.at_the_relay.insert(1, (secret, sent));
                }
            }
            let from = candidate(&gone.s[0].latest());
            let (_, for_phrase) = read_with(&phrase(), &from.entry).unwrap();
            let secret_of = |person: &[u8; 32]| derive::own_secret(person, SECRETS_CHANNEL_NAME);
            let now_it_is = secret_of(&for_phrase.secret).unwrap();
            let before = secret_of(&for_phrase.earlier[0].secret).unwrap();
            let (signing, by_phrase) =
                (phrase().signing_key().unwrap(), phrase().opener().unwrap());
            let (key, at) = (signing.public_key(), now() as u64 - 100);
            let word = OpenersWord::by(&signing, at, Whose::ThePhrase, &by_phrase.public_key());
            let of_the_phrase =
                Opener::record(&word, &by_phrase.signed_kem_key().unwrap()).unwrap();
            let to = [Opener::read(&key, "opener/phrase", &of_the_phrase).unwrap()];
            let opener = identity_of(77);
            let whose = Whose::Device {
                key: gone.s.key(2),
                keeper: SECRET_KEEPER_TPM,
                asks: SECRET_ASKS_NOTHING,
            };
            let word = OpenersWord::by(&signing, at, whose, &opener.public_key());
            let by = |n: usize, secret: &[u8; 32], name: &str| {
                let value = Native::set(&opener, &word, name, at, b"the old laptop's", &to);
                let value = Value::Other(value.unwrap());
                entry_by(&gone.s[n].identity, secret, 1, name, value, &[])
            };
            let node = new_machine(9, &gone);
            node.state.sync_control.agreed();
            let there = [by(0, &now_it_is, "value/a"), by(1, &now_it_is, "value/b")];
            node.relay_holds(&now_it_is, &there);
            let there = ["value/a", "value/only-before"].map(|name| by(0, &before, name));
            node.relay_holds(&before, &there);
            let made = makes(&node, &from, &gone.at_the_relay[1].1, &answers);
            let (number, to_look, read) = recovered(&node, &made).await;
            the_look(&node.state, number, &to_look, read);
            let conn = db(&node.state);
            let has = |name: &str| crate::native_lock::record(&conn, name).unwrap().is_some();
            assert_eq!(
                ["value/a", "value/b", "value/only-before"].map(has),
                [true, true, false],
                "{one_more_change}, {answers:?}"
            );
        }
    }

    /// **What a device that was removed before the recovery once wrote comes back**
    /// (decision 2026-10-24 (removal), rule 6). Another device carried it past that
    /// removal, or wrote over it since, so the change that the recovery is made from
    /// has it. The new machine never followed that change, and has to note it to know
    /// whom it removed. So does the index of the folder, whose chain is taken to name
    /// every removed device. A version in a generation from before the removal has no
    /// time of arrival, and stays out, as does all of that device's where the change
    /// is not at hand.
    #[actix_web::test]
    async fn a_recovery_brings_back_what_a_device_removed_before_it_wrote() {
        let gone = two_gone_and(1);
        let s = &gone.s;
        let from = candidate(&s[0].latest());
        let phone = |said: &str| link(said, s.key(2));
        let (lab, first_lab) = (s[0].own(LAB), gone.at_the_relay[0].0);
        let by = |secret: &[u8; 32], number: u64, name: &str, said: &str, chain: &[Link]| {
            entry_by(&s[0].identity, secret, number, name, text(said), chain)
        };
        let of_the_change = [
            by(
                &lab,
                2,
                "carried.md",
                "of the phone",
                &[phone("of the phone")],
            ),
            by(
                &lab,
                2,
                "edited.md",
                "edited since",
                &[phone("its first text")],
            ),
            by(&lab, 2, "MEMORY.md", "- the index", &[]),
        ];
        let before_it = by(&first_lab, 1, "before.md", "over it", &[phone("late")]);
        let recovers = async |noted: Vec<CheckedEntry>| {
            let node = new_machine(9, &gone);
            let mut there = gone.at_the_relay[2].1.clone();
            there.extend(of_the_change.iter().cloned());
            node.relay_holds(&lab, &there);
            let mut there = gone.at_the_relay[0].1.clone();
            // The generation before has the first of these as well: as it is.
            let as_it_is = [phone("of the phone")];
            there.push(by(&first_lab, 2, "carried.md", "of the phone", &as_it_is));
            there.push(before_it.clone());
            node.relay_holds(&first_lab, &there);
            let lost = [Answer::Lost, Answer::Lost];
            let mut made = makes(&node, &from, &gone.at_the_relay[1].1, &lost);
            made.shown.from = noted;
            let (number, to_look, read) = recovered(&node, &made).await;
            let found = the_look(&node.state, number, &to_look, read);
            let has = [
                "a.md",
                "old.md",
                "carried.md",
                "edited.md",
                "MEMORY.md",
                "before.md",
            ]
            .map(|name| node.text(LAB, name).is_some());
            (has, found["cut"].as_u64().unwrap())
        };
        // `before.md` alone is said to be left out, and not the older copy of a file that
        // came in.
        assert_eq!(
            recovers(vec![from.entry.clone()]).await,
            ([true, true, true, true, true, false], 1)
        );
        let only_the_others = [true, true, false, false, false, false];
        assert_eq!(recovers(Vec::new()).await.0, only_the_others);
        // One that is no change at all is passed over.
        let no_change = vec![of_the_change[0].clone()];
        assert_eq!(recovers(no_change).await.0, only_the_others);
    }

    /// **What names a device in someone else's hands stays out,** also beside what names
    /// one that was removed before, and so does what it wrote. The index stays out with
    /// it: its chain is taken to name every removed device.
    #[actix_web::test]
    async fn a_recovery_notes_who_was_removed_and_leaves_out_other_hands() {
        let gone = two_gone_and(1);
        let s = &gone.s;
        let from = candidate(&s[0].latest());
        let lab = s[0].own(LAB);
        let by = |name: &str, said: &str, chain: &[Link]| {
            entry_by(&s[0].identity, &lab, 2, name, text(said), chain)
        };
        let (phone, thief) = (s.key(2), s.key(1));
        let mut there = gone.at_the_relay[2].1.clone();
        there.extend([
            by("phone.md", "p", &[link("p", phone)]),
            by("hands.md", "h", &[link("h", thief)]),
            by("both.md", "b", &[link("x", phone), link("b", thief)]),
            by("MEMORY.md", "- the index", &[link("p", phone)]),
            entry_by(&s[1].identity, &lab, 9, "its.md", text("its"), &[]),
        ]);
        let node = new_machine(9, &gone);
        node.relay_holds(&lab, &there);
        let answers = [Answer::Lost, Answer::OtherHands];
        let made = makes(&node, &from, &gone.at_the_relay[1].1, &answers);
        let (number, to_look, read) = recovered(&node, &made).await;
        the_look(&node.state, number, &to_look, read);
        let has = ["phone.md", "hands.md", "both.md", "MEMORY.md", "its.md"]
            .map(|name| node.text(LAB, name).is_some());
        assert_eq!(has, [true, false, false, false, false]);
    }

    /// **Of two changes made apart, each gives back what was carried past its own
    /// removal** (rule 6), whichever the person recovers from. Device 0 removed the
    /// tablet, and device 1 the phone, and neither had heard of the other. What names a
    /// device that the other change removed stays out: it held that generation's secret.
    #[actix_web::test]
    async fn a_recovery_that_settles_two_changes_notes_both() {
        for first in [0, 1] {
            let mut s = Several::of_one_person(4);
            s.hold(&[0, 1], LAB);
            s.now += 86_400;
            let changes = [s.change(0, &[0, 1, 3], &[2]), s.change(1, &[0, 1, 2], &[3])];
            let lab = [s[0].own(LAB), s[1].own(LAB)];
            let by = |n: usize, at: usize, name: &str, names: usize| {
                let said = format!("{name} text");
                let chain = [link(&said, s.key(names))];
                entry_by(&s[n].identity, &lab[at], 2, name, text(&said), &chain)
            };
            let node = Node::of(Machine::new(9));
            node.relay_holds(
                &lab[0],
                &[
                    by(0, 0, "past the tablet.md", 2),
                    by(0, 0, "of the phone.md", 3),
                    by(3, 0, "by the phone.md", 3),
                ],
            );
            node.relay_holds(
                &lab[1],
                &[
                    by(1, 1, "past the phone.md", 3),
                    by(1, 1, "of the tablet.md", 2),
                    by(2, 1, "by the tablet.md", 2),
                ],
            );
            let (from, apart) = (candidate(&changes[first]), candidate(&changes[1 - first]));
            s.pass(first, first);
            let personal = s[first].personal();
            for n in [0, 1] {
                names::hold_for_a_carry(&s[n].conn, &s[n].identity, LAB, s.now).unwrap();
            }
            let both = [s.key(0), s.key(1)];
            let handed = s[first].stored_in(&personal);
            let made = makes_settling(&node, &from, &apart, &handed, |row, _| {
                match both.contains(&row.key) {
                    true => Answer::Lost,
                    false => Answer::OtherHands,
                }
            });
            let (number, to_look, read) = recovered(&node, &made).await;
            the_look(&node.state, number, &to_look, read);
            let has = [
                "past the tablet.md",
                "past the phone.md",
                "of the phone.md",
                "by the phone.md",
                "of the tablet.md",
                "by the tablet.md",
            ]
            .map(|name| node.text(LAB, name).is_some());
            assert_eq!(has, [true, true, false, false, false, false], "{first}");
        }
    }

    /// [`makes_as`], of a recovery that settles `apart` too, as the command makes it:
    /// every key that either change removed is removed, and both are handed over.
    fn makes_settling(
        node: &Node,
        from: &Candidate,
        apart: &Candidate,
        handed: &[CheckedEntry],
        answer: impl Fn(&Row, usize) -> Answer,
    ) -> Made {
        let phrase = phrase();
        let own = node.state.identity.public_key();
        let mut made = makes_as(node, from, handed, answer);
        let gone: Vec<[u8; 32]> = made.shown.gone.iter().map(|(key, _)| *key).collect();
        let entry = prepare_recovery(
            &from.statement,
            Some(&apart.statement),
            &[&from.statement.statement, &apart.statement.statement],
            Device::new(own, "new machine").unwrap(),
            &gone,
            crate::several::all_kem(),
        )
        .unwrap()
        .sign(&phrase, &from.entry, &[&apart.entry])
        .unwrap();
        let (_, of_apart) = read_with(&phrase, &apart.entry).unwrap();
        let secret = (apart.statement.statement.number, of_apart.secret);
        made.left.insert(1, secret);
        made.left.dedup_by_key(|(_, secret)| *secret);
        made.word = Word::give(&phrase, &own, &entry.id(), made.word.what.clone(), now()).unwrap();
        made.entry = entry;
        made.shown.from.push(apart.entry.clone());
        made
    }

    /// A device that the person still has is in neither list of the
    /// recovery's statement (decision 2026-10-04 §9, steps 3 and 6): the
    /// look takes what it wrote, and the new machine shows it as not in
    /// the last change, by its label, until it is added again.
    #[actix_web::test]
    async fn test_a_device_that_the_person_still_has_is_in_no_list_and_is_shown_as_that() {
        let gone = two_gone();
        let s = &gone.s;
        let (k0, k1) = (s.key(0), s.key(1));
        let from = candidate(&s[0].latest());
        let node = new_machine(9, &gone);
        let made = makes(
            &node,
            &from,
            &gone.at_the_relay[1].1,
            &[Answer::Lost, Answer::Have],
        );
        assert_eq!(made.names.carried, ["desk", LAB]);
        let (number, to_look, read) = recovered(&node, &made).await;
        assert_eq!(to_look.takes, [k0, k1]);
        {
            let conn = db(&node.state);
            let statement = person::held(&conn).unwrap().unwrap().statement.statement;
            assert!(statement.removes(&k0));
            assert!(!statement.removes(&k1) && !statement.lists(&k1));
            let seen = crate::look::look(&conn, &node.state.identity, &AtRelays::default(), now())
                .unwrap();
            let left_out: Vec<&str> = seen.left_out.iter().map(|k| k.label.as_str()).collect();
            assert_eq!(left_out, ["device 1"]);
            // It was shown, and the person said that they still have it:
            // its key is the one that it prints, and is not said here.
            assert_eq!(seen.left_out[0].key, None);
            let notice = seen.notices.iter().find(|notice| notice.kind == "left_out");
            let says = &notice.unwrap().says;
            assert!(
                says.ends_with(
                    "is not in the last change. If you did not mean to remove it, add it again"
                ),
                "{says}"
            );
            assert_eq!(seen.removed.len(), 1);
            assert_eq!(seen.removed[0].label, "device 0");
        }
        let found = the_look(&node.state, number, &to_look, read);
        // Both names, from both devices: a.md, b.md and old.md in the
        // one, and d.md in the other.
        assert_eq!(found["carried"], 4, "{found}");
        assert_eq!(found["carried_names"], 2);
        assert_eq!(found["lacking"], json!([]));
        assert_eq!(node.text(LAB, "b.md").as_deref(), Some("of device 1"));
        assert_eq!(node.text("desk", "d.md").as_deref(), Some("on the desk"));
    }

    /// A recovery that is cut short, and the one after it (decision
    /// 2026-10-04 §9). The first machine carried what the two devices
    /// had written and sent only a part of it before it was lost. The
    /// next recovery starts from the first machine's statement, under
    /// which it alone counts: it brings back what that machine had sent,
    /// by the names that it listed, and says that the earlier recovery
    /// was cut short. What the two devices wrote in the files that it
    /// had not sent is still at the relay, in the generation before, and
    /// comes in by the command that names both keys in one run, with the
    /// phrase.
    #[actix_web::test]
    async fn test_a_recovery_cut_short_is_recovered_from_and_the_rest_comes_by_both_keys() {
        let gone = two_gone();
        let s = &gone.s;
        let (k0, k1) = (s.key(0), s.key(1));
        let from = candidate(&s[0].latest());
        let first = new_machine(9, &gone);
        let first_key = first.state.identity.public_key();
        let made = makes(
            &first,
            &from,
            &gone.at_the_relay[1].1,
            &[Answer::Lost, Answer::Lost],
        );
        let (number, to_look, read) = recovered(&first, &made).await;
        let found = the_look(&first.state, number, &to_look, read);
        assert_eq!(found["carried"], 4, "{found}");

        // What the first machine had sent when it was lost: its change
        // entry, its personal channel, and of what it carried only a.md.
        let (personal, lab) = {
            let conn = db(&first.state);
            let held = person::held(&conn).unwrap().unwrap();
            let secret = person::applied_secret(&conn, &held.statement.statement).unwrap();
            (
                derive::personal_secret(&secret).unwrap(),
                derive::own_secret(&secret, LAB).unwrap(),
            )
        };
        let stored_in = |secret: &[u8; 32]| -> Vec<CheckedEntry> {
            let id = derive::channel_id(secret).unwrap();
            cordelia_storage::entries::channel_entries_after(&db(&first.state), &id, 0, 10_000)
                .unwrap()
                .into_iter()
                .map(|held| held.entry.check().unwrap())
                .collect()
        };
        let sent_of_lab: Vec<CheckedEntry> = stored_in(&lab)
            .into_iter()
            .filter(|entry| entry.open(&lab).is_ok_and(|inside| inside.name == "a.md"))
            .collect();
        assert_eq!(sent_of_lab.len(), 1);
        let firsts_entry = person::followed_entry(&db(&first.state)).unwrap();

        // The second machine: the relay holds what it held, and what the
        // first machine had sent.
        let second = new_machine(10, &gone);
        second.relay_holds(&personal, &stored_in(&personal));
        second.relay_holds(&lab, &sent_of_lab);
        let from = candidate(&firsts_entry);
        assert_eq!(from.statement.statement.number, 3);
        let made = makes(&second, &from, &stored_in(&personal), &[Answer::Lost]);
        // It starts from the first machine's statement, under which that
        // machine alone counts, and which never wrote that it had sent
        // what it carried.
        assert_eq!(made.cut_short, Some(first_key));
        assert_eq!(made.names.carried, ["desk", LAB]);
        assert_eq!(made.left.len(), 3);
        let (number, to_look, read) = recovered(&second, &made).await;
        assert_eq!(number, 4);
        assert_eq!(to_look.takes, [first_key]);
        let found = the_look(&second.state, number, &to_look, read);
        // What the first machine had sent is its carry of what device 0
        // wrote, and its chain names device 0. The first machine's change
        // removed that one, and this machine notes that change: what is in it
        // was brought past the removal, and comes in (decision 2026-10-24
        // (removal), rule 6, amended 30 December 2026).
        assert_eq!(
            (&found["carried"], &found["cut"]),
            (&json!(1), &json!(0)),
            "{found}"
        );
        assert_eq!(second.text(LAB, "a.md").as_deref(), Some("of device 0"));
        assert_eq!(second.text(LAB, "b.md"), None);
        assert_eq!(second.text("desk", "d.md"), None);
        // And it says, for each removed key, how much the new channels
        // lack of what that key signed in what was read.
        let lacking = found["lacking"].as_array().unwrap();
        let lacks = |key: &[u8; 32]| -> (u64, Vec<String>) {
            let of = lacking
                .iter()
                .find(|of| of["key"] == hex::encode(key))
                .unwrap();
            let names = of["names"].as_array().unwrap();
            (
                of["versions"].as_u64().unwrap(),
                names
                    .iter()
                    .map(|n| n.as_str().unwrap().to_string())
                    .collect(),
            )
        };
        // The first machine is not among them: what it carried came in.
        assert_eq!(lacking.len(), 2, "{found}");
        assert_eq!(lacks(&k0), (1, vec![LAB.to_string()]));
        assert_eq!(lacks(&k1), (2, vec!["desk".to_string(), LAB.to_string()]));

        // Both gone devices are named in one run, each by the first six
        // words of its key's fingerprint: the second machine never knew
        // either by a label.
        let named = [carry::naming_words(&k0), carry::naming_words(&k1)];
        let said = carrying::look_from(&second.state, LAB, &named)
            .await
            .unwrap();
        assert_eq!(said["empty"], 2, "{said}");
        assert_eq!(said["above"], json!([]));
        let by_label = carrying::look_from(&second.state, LAB, &["device 0".to_string()]).await;
        assert!(matches!(by_label, Err(PersonError::NotCarried(_))));
        let word = second.word(
            &phrase(),
            &Allows::From {
                name: LAB.into(),
                keys: vec![hex::encode(k0), hex::encode(k1)],
                above: vec![],
            },
        );
        let done = carrying::take_from(&second.state, &word).await.unwrap();
        assert_eq!(done["carried"], 2, "{done}");
        assert_eq!(second.text(LAB, "a.md").as_deref(), Some("of device 0"));
        assert_eq!(second.text(LAB, "b.md").as_deref(), Some("of device 1"));
        assert_eq!(second.text(LAB, "old.md").as_deref(), Some("from before"));
        // A third recovery would bring back what the first machine had
        // sent in the same way: its key is a removed key here too.
        let firsts = carrying::look_from(&second.state, LAB, &[carry::naming_words(&first_key)])
            .await
            .unwrap();
        assert_eq!(firsts["keys"][0]["key"], hex::encode(first_key));
    }

    /// **The look takes nothing written after its change was shown**
    /// (decision 2026-10-24 (removal), the third read of slice 8, its third
    /// finding). The person answers device 0 lost, so the look takes what
    /// it signed, by their word. Whoever holds device 0 reads the new
    /// statement once it is at a relay (a removed device reads each later
    /// statement, property 1's limit), and writes into the old generation's
    /// channel while the look runs. The look reads the old generations
    /// before the change is shown, and brings from that read alone: what
    /// device 0 wrote before is brought, and what it wrote after is not.
    #[actix_web::test]
    async fn test_the_look_takes_nothing_written_after_its_change_is_shown() {
        let gone = two_gone();
        let from = candidate(&gone.s[0].latest());
        let node = new_machine(9, &gone);
        let answers = [Answer::Lost, Answer::Lost];
        let made = makes(&node, &from, &gone.at_the_relay[1].1, &answers);
        let (number, to_look, read) = recovered(&node, &made).await;
        assert!(to_look.takes.contains(&gone.s.key(0)));

        // Once the change is shown, device 0 writes again in the
        // generation recovered from: a new file, and over its own.
        let (lab, mut there) = gone.at_the_relay[2].clone();
        let by_it = there
            .iter()
            .find(|entry| entry.author == gone.s.key(0))
            .unwrap()
            .clone();
        let identity = &gone.s[0].identity;
        let late = entry_by(identity, &lab, by_it.rev, "late.md", text("after"), &[]);
        let over = entry_by(identity, &lab, by_it.rev + 1, "a.md", text("after"), &[]);
        there.extend([late, over]);
        node.relay_holds(&lab, &there);

        let found = the_look(&node.state, number, &to_look, read);
        assert_eq!(found["finished"], true, "{found}");
        assert_eq!(node.text(LAB, "late.md"), None, "{found}");
        assert_eq!(node.text(LAB, "a.md").as_deref(), Some("of device 0"));
        assert_eq!(node.text(LAB, "b.md").as_deref(), Some("of device 1"));
    }

    /// The look says which names it could not read to their end, and
    /// where (decision 2026-10-04 §9, step 5): a relay that handed a
    /// channel in part, by its name and the generation; and a name for
    /// which no relay was reached. What was handed is carried all the
    /// same.
    #[actix_web::test]
    async fn test_the_look_says_which_names_it_could_not_read_to_their_end() {
        let gone = two_gone();
        let from = candidate(&gone.s[0].latest());
        let node = new_machine(9, &gone);
        let answers = [Answer::Lost, Answer::Lost];
        let made = makes(&node, &from, &gone.at_the_relay[1].1, &answers);
        node.in_part
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let (number, to_look, read) = recovered(&node, &made).await;
        let found = the_look(&node.state, number, &to_look, read);
        assert_eq!(found["carried"], 4, "{found}");
        // The relay holds `desk` in the generation recovered from, and
        // `lab` in that one and in the one before.
        let not_read = |name: &str, change: u64| {
            json!({
                "name": name, "change": change, "relay": "relay", "read": "part",
                "whole_at_another": false,
            })
        };
        assert_eq!(
            found["not_read"],
            json!([not_read(LAB, 2), not_read(LAB, 1), not_read("desk", 2)])
        );

        // A machine with no network reaches no relay.
        let mut alone = crate::several::state_of(Machine::new(10));
        alone.networked = false;
        let alone = Node {
            state: std::sync::Arc::new(alone),
            relay: Default::default(),
            asked: Default::default(),
            did: Default::default(),
            slow: Default::default(),
            in_part: Default::default(),
            per_read: Default::default(),
            short_passes: Default::default(),
            wanted: Default::default(),
            not_connected: Default::default(),
            away_for: Default::default(),
            no_room: Default::default(),
            remade: Default::default(),
            remake_takes: Default::default(),
            held_back_at_reads: Default::default(),
            own_relays: Default::default(),
            own_rounds: Default::default(),
            own_round_waits: Default::default(),
        };
        let made = makes(&alone, &from, &gone.at_the_relay[1].1, &answers);
        let (number, to_look, read) = recovered(&alone, &made).await;
        let found = the_look(&alone.state, number, &to_look, read);
        assert_eq!(found["carried"], 0);
        let missed = found["not_read"].as_array().unwrap();
        assert_eq!(missed.len(), 4, "{found}");
        assert!(
            missed
                .iter()
                .all(|one| one["read"] == "no relay was reached")
        );
    }

    /// **A recovery brings back the names of the person's secrets** (decision
    /// 2026-12-22 (secrets), rule 8), from each generation and by the keys that
    /// it takes anything from: nothing of a device in someone else's hands. No
    /// list has them, and what the look found says nothing of them, nor counts
    /// them. Only where some were there and were not read to their end does it
    /// say so. A name that comes back runs as it is, since nothing ran here.
    #[actix_web::test]
    async fn the_look_brings_back_the_names_of_secrets_and_counts_none() {
        use cordelia_core::secrets::{Kept, Reference, SecretName};
        let gone = two_gone();
        let from = candidate(&gone.s[0].latest());
        let (_, for_phrase) = read_with(&phrase(), &from.entry).unwrap();
        let secret_of = |person: &[u8; 32]| derive::own_secret(person, SECRETS_CHANNEL_NAME);
        let to = |path: &str| Reference::of("work", "secret", path, "token").unwrap();
        let set = |n: usize, person: &[u8; 32], name: &str, path: &str| {
            let (secret, value) = (
                secret_of(person).unwrap(),
                Value::Other(to(path).to_entry()),
            );
            entry_by(&gone.s[n].identity, &secret, 1, name, value, &[])
        };
        let (now_it_is, before) = (for_phrase.secret, for_phrase.earlier[0].secret);
        let there = [
            (
                now_it_is,
                vec![
                    set(0, &now_it_is, "github", "a"),
                    set(1, &now_it_is, "planted", "b"),
                ],
            ),
            (
                before,
                vec![
                    set(0, &before, "older", "c"),
                    set(0, &before, "github", "old"),
                ],
            ),
        ];
        let points = |node: &Node, name: &str| {
            let name = SecretName::of(name).unwrap();
            let one = crate::secret_names::of(&db(&node.state), &name).unwrap()?;
            assert!(!one.waits());
            match one.kept() {
                Ok(Kept::Vault(to)) => Some(to),
                other => panic!("{other:?}"),
            }
        };
        let answers = [Answer::Lost, Answer::OtherHands];
        let mut said = Vec::new();
        for (secrets, in_part) in [(false, false), (true, false), (true, true), (false, true)] {
            let node = new_machine(9, &gone);
            if secrets {
                for (person, entries) in &there {
                    node.relay_holds(&secret_of(person).unwrap(), entries);
                }
            }
            node.in_part
                .store(in_part, std::sync::atomic::Ordering::SeqCst);
            let made = makes(&node, &from, &gone.at_the_relay[1].1, &answers);
            assert!(
                !made
                    .names
                    .carried
                    .iter()
                    .any(|name| name == SECRETS_CHANNEL_NAME)
            );
            let (number, to_look, read) = recovered(&node, &made).await;
            assert!(to_look.secrets && !to_look.names.iter().any(|name| name.starts_with(':')));
            let waits_for =
                |node: &Node| cordelia_storage::secret_devices::waits(&db(&node.state)).unwrap();
            let mut reminded = match secrets {
                true => vec![gone.s.key(0), gone.s.key(1)],
                false => Vec::new(),
            };
            reminded.sort_unstable();
            assert_eq!(
                waits_for(&node),
                reminded,
                "{secrets} {in_part}: before the look"
            );
            // The person can say yes though the look never runs.
            let lists = crate::secret_devices::to_do(&db(&node.state), now()).unwrap();
            assert_eq!(lists.len(), reminded.len());
            assert!(lists.iter().all(|of| of.asks));
            let found = the_look(&node.state, number, &to_look, read);
            assert_eq!(found["secrets_not_read"], secrets && in_part, "{found}");
            assert_eq!(points(&node, "github"), secrets.then(|| to("a")));
            assert_eq!(points(&node, "older"), secrets.then(|| to("c")));
            assert_eq!(points(&node, "planted"), None);
            // Each device that it removes, where a relay had any secret: from before the
            // look began, so also where that never ends.
            assert_eq!(waits_for(&node), reminded, "{secrets} {in_part}");
            assert_eq!(found["cut_short"], secrets && in_part);
            let mut found = found;
            found["secrets_not_read"].take();
            found["cut_short"].take();
            said.push((in_part, found));
        }
        // With them and without them, it says the same.
        assert_eq!(said[0], said[1]);
        assert_eq!(said[2], said[3]);
    }

    /// **A recovery brings back the values, sealed, by the native lock's one judge**
    /// (decision 2026-12-22 (native lock), rules 4 and 6): from each generation, by
    /// the keys that it takes anything from, the one that counts under each name,
    /// also below an old one and below junk. Of the openers only the phrase comes
    /// back: the devices of the others are removed. Who set a value decides,
    /// and not who signed its entry: nothing that a device in someone else's hands set
    /// comes in by itself, also where the phrase sealed it again since. What the lost
    /// device set does, also where the other one alone signed it.
    ///
    /// **What the person is told of is what went** (rule 6): each value that is nowhere now, and
    /// each name that has an older one. Not a name that either device had removed since. And what
    /// is named as gone comes back by the line that they are given, name by name.
    #[actix_web::test]
    async fn the_look_brings_back_the_values_that_count() {
        use cordelia_core::protocol::{SECRET_ASKS_NOTHING, SECRET_KEEPER_TPM};
        use cordelia_crypto::native_lock::{Native, Opener, Whose, Word as OpenersWord};
        let gone = two_gone();
        let from = candidate(&gone.s[0].latest());
        let (_, for_phrase) = read_with(&phrase(), &from.entry).unwrap();
        let (now_it_is, before) = (for_phrase.secret, for_phrase.earlier[0].secret);
        let secret_of = |person: &[u8; 32]| derive::own_secret(person, SECRETS_CHANNEL_NAME);
        let (signing, by_phrase) = (phrase().signing_key().unwrap(), phrase().opener().unwrap());
        let key = signing.public_key();
        let at = now() as u64 - 100;
        let word = OpenersWord::by(&signing, at, Whose::ThePhrase, &by_phrase.public_key());
        let of_the_phrase = Opener::record(&word, &by_phrase.signed_kem_key().unwrap()).unwrap();
        let to = [Opener::read(&key, "opener/phrase", &of_the_phrase).unwrap()];
        let opener = identity_of(77);
        let whose = Whose::Device {
            key: gone.s.key(0),
            keeper: SECRET_KEEPER_TPM,
            asks: SECRET_ASKS_NOTHING,
        };
        let word = OpenersWord::by(&signing, at, whose, &opener.public_key());
        let of_a_device = (
            word.entry_name(&key).unwrap(),
            Opener::record(&word, &opener.signed_kem_key().unwrap()).unwrap(),
        );
        let value = |name: &str, date: u64, said: &str| {
            Native::set(&opener, &word, name, date, said.as_bytes(), &to).unwrap()
        };
        // By the opener of the device in someone else's hands.
        let its_opener = identity_of(78);
        let whose = Whose::Device {
            key: gone.s.key(1),
            keeper: SECRET_KEEPER_TPM,
            asks: SECRET_ASKS_NOTHING,
        };
        let its_word = OpenersWord::by(&signing, at, whose, &its_opener.public_key());
        let theirs = |name: &str, date: u64| {
            Native::set(&its_opener, &its_word, name, date, b"theirs", &to).unwrap()
        };
        // As `setup` seals it again.
        let new = OpenersWord::by(&signing, at + 1, Whose::ThePhrase, &by_phrase.public_key());
        let again = |name: &str, record: Vec<u8>| {
            let old = Native::read(&key, name, &record).unwrap();
            old.sealed_again(&by_phrase, &new, name, &to).unwrap()
        };
        let entry = |n: usize, person: &[u8; 32], rev: u64, name: &str, record: Vec<u8>| {
            let secret = secret_of(person).unwrap();
            let value = Value::Other(record);
            entry_by(&gone.s[n].identity, &secret, rev, name, value, &[])
        };
        let gone_by = |name: &str, date| Native::removed(&opener, &word, name, date).unwrap();
        let wiped = |name: &str| Native::removed(&its_opener, &its_word, name, at + 9).unwrap();
        let node = new_machine(9, &gone);
        node.state.sync_control.agreed();
        let newest = [
            entry(0, &now_it_is, 9, "value/a", value("value/a", at, "old")),
            entry(1, &now_it_is, 30, "value/a", theirs("value/a", at + 9)),
            entry(
                0,
                &now_it_is,
                1,
                "value/d",
                value("value/d", at + 9, "later"),
            ),
            entry(1, &now_it_is, 1, "value/d", theirs("value/d", at)),
            entry(
                1,
                &now_it_is,
                1,
                "value/c",
                value("value/c", at, "by it alone"),
            ),
            entry(0, &now_it_is, 1, "opener/phrase", of_the_phrase),
            entry(0, &now_it_is, 1, &of_a_device.0, of_a_device.1.clone()),
            entry(0, &now_it_is, 1, "value/b", b"junk".to_vec()),
            // The lost device removed this one since, and this one before the other set it.
            entry(1, &now_it_is, 1, "value/gone", theirs("value/gone", at)),
            entry(
                0,
                &now_it_is,
                2,
                "value/gone",
                gone_by("value/gone", at + 5),
            ),
            entry(0, &now_it_is, 1, "value/over", gone_by("value/over", at)),
            entry(1, &now_it_is, 2, "value/over", theirs("value/over", at + 5)),
            // The other device removed these itself: one that it had set, and one of the lost
            // device's, whose value is there again then.
            entry(1, &now_it_is, 1, "value/wiped", wiped("value/wiped")),
            entry(
                0,
                &now_it_is,
                1,
                "value/back",
                value("value/back", at, "it"),
            ),
            entry(1, &now_it_is, 2, "value/back", wiped("value/back")),
        ];
        let older = [
            entry(0, &before, 2, "value/a", value("value/a", at + 5, "later")),
            entry(
                0,
                &before,
                1,
                "value/b",
                value("value/b", at, "only before"),
            ),
            entry(1, &before, 1, "value/wiped", theirs("value/wiped", at)),
        ];
        // The lost device had both of these from the other. The one it had set
        // itself. The other was set by the opener of that device: it stays out.
        let secret = secret_of(&now_it_is).unwrap();
        let through = |name: &str, record: Vec<u8>| {
            let value = Value::Other(record);
            let link = Link::of(&value, gone.s.key(1));
            entry_by(&gone.s[0].identity, &secret, 1, name, value, &[link])
        };
        let both = [
            through("value/through", value("value/through", at, "its own")),
            through("value/its", theirs("value/its", at)),
            through(
                "value/again",
                again("value/again", theirs("value/again", at)),
            ),
            through(
                "value/again-lost",
                again("value/again-lost", value("value/again-lost", at, "its own")),
            ),
        ];
        node.relay_holds(&secret, &[&newest[..], &both].concat());
        node.relay_holds(&secret_of(&before).unwrap(), &older);
        let answers = [Answer::Lost, Answer::OtherHands];
        let made = makes(&node, &from, &gone.at_the_relay[1].1, &answers);
        let (number, to_look, read) = recovered(&node, &made).await;
        let found = the_look(&node.state, number, &to_look, read);
        // Each that is nowhere here is named, with the device that set it.
        let named = [("again", None), ("its", None), ("over", Some(at))];
        let hands = hex::encode(gone.s.key(1));
        let left = found["secrets_left"].as_array().unwrap().iter();
        let left: Vec<(&str, &str)> = left
            .map(|one| (one["name"].as_str().unwrap(), one["key"].as_str().unwrap()))
            .collect();
        assert_eq!(left, named.map(|(name, _)| (name, &*hands)));
        assert_eq!(found["secrets_older"], json!(["a"]));
        let conn = db(&node.state);
        let says = |name: &str| {
            let record = crate::native_lock::record(&conn, name).unwrap()?;
            let value = Native::read(&key, name, &record).unwrap();
            Some(String::from_utf8(value.open(&by_phrase).unwrap().to_vec()).unwrap())
        };
        assert_eq!(says("value/a").as_deref(), Some("later"));
        assert_eq!(says("value/b").as_deref(), Some("only before"));
        assert_eq!(says("value/c").as_deref(), Some("by it alone"));
        assert_eq!(says("value/through").as_deref(), Some("its own"));
        assert_eq!(says("value/its"), None);
        assert_eq!(says("value/d").as_deref(), Some("later"));
        assert_eq!(says("value/again"), None);
        assert_eq!(says("value/again-lost").as_deref(), Some("its own"));
        // Both devices are removed, and both could open the secrets: each that came in is to be
        // changed, and each that did not. So is what the other one removed.
        let to_change = to_change::list(&conn, &node.state.identity.public_key());
        let to_change = to_change.unwrap().unwrap();
        let of: Vec<[u8; 32]> = to_change.devices.iter().map(|(key, _)| *key).collect();
        let mut both = [gone.s.key(0), gone.s.key(1)];
        both.sort();
        assert_eq!(of, both);
        let names = to_change.names.iter().map(|(name, is_here)| match is_here {
            true => name.to_string(),
            false => format!("-{name}"),
        });
        let is = [
            "a",
            "-again",
            "again-lost",
            "b",
            "back",
            "c",
            "d",
            "-its",
            "-over",
            "through",
        ];
        assert_eq!(names.collect::<Vec<_>>(), is);
        let removed: Vec<&str> = to_change
            .removed_there
            .iter()
            .map(SecretName::as_str)
            .collect();
        assert_eq!(removed, ["gone", "wiped"]);
        // Nobody had a name in a vault: there is nothing to do at one.
        let reminds = cordelia_storage::secret_devices::waits(&conn).unwrap();
        assert!(reminds.is_empty(), "{reminds:?}");
        let openers = crate::native_lock::openers(&conn).unwrap();
        assert!(openers.len() == 1 && openers[0].is_the_phrase());
        let held = crate::native_lock::record(&conn, &of_a_device.0).unwrap();
        assert_eq!(held, None, "its device is removed");
        let there = |conn: &rusqlite::Connection, name: &str| {
            let name = SecretName::of(name).unwrap();
            let under = native_lock::values::under(conn, &name).unwrap();
            under.map(|it| (it.date, it.is_removed))
        };
        for (name, removed_at) in named {
            assert_eq!(
                there(&conn, name),
                removed_at.map(|at| (at, true)),
                "{name}"
            );
        }
        for (name, is) in [("gone", Some((at + 5, true))), ("wiped", None)] {
            assert_eq!(there(&conn, name), is, "{name}: not named");
        }
        assert_eq!(says("value/back").as_deref(), Some("it"));
        drop(conn);

        // The line that the person is given brings back each that was named, and no other.
        let allows = Allows::From {
            name: SECRETS_CHANNEL_NAME.into(),
            keys: vec![hands],
            above: Vec::new(),
        };
        let word = node.word(&phrase(), &allows);
        let done = carrying::take_from(&node.state, &word).await.unwrap();
        assert_eq!(done["carried"], named.len(), "{done}");
        let conn = db(&node.state);
        for (name, _) in named {
            assert!(
                there(&conn, name).is_some_and(|(_, removed)| !removed),
                "{name}"
            );
        }
        assert_eq!(there(&conn, "gone"), Some((at + 5, true)));
        assert_eq!(there(&conn, "wiped"), None);
    }

    /// **What the devices that a recovery removes used at a vault is on the new
    /// machine, which reminds the person** (decision 2026-12-22 (secrets), rule 9): the
    /// word of one that is lost, and of one in someone else's hands. Each list has the
    /// vaults and the names that the lost one knew of, with where each value is, also
    /// one that the other device pointed elsewhere, and whatever that says of itself.
    /// Of that one nothing is copied in: the names that it alone set are in its list
    /// with their places. A key that is no device's adds nothing.
    #[actix_web::test]
    async fn a_recovery_reminds_of_the_devices_that_it_removes() {
        use crate::secret_devices::{AtAPlace, to_do};
        use cordelia_core::secrets::Reference;
        let gone = two_gone();
        let from = candidate(&gone.s[0].latest());
        let (_, for_phrase) = read_with(&phrase(), &from.entry).unwrap();
        let secret_of = |person: &[u8; 32]| derive::own_secret(person, SECRETS_CHANNEL_NAME);
        let (now_it_is, before) = (for_phrase.secret, for_phrase.earlier[0].secret);
        let key = |n: usize| cordelia_crypto::bech32::encode_public_key(&gone.s.key(n)).unwrap();
        let by = |id: &NodeIdentity, person: &[u8; 32], rev: u64, name: &str, value: Value| {
            let secret = secret_of(person).unwrap();
            entry_by(id, &secret, rev, name, value, &[])
        };
        let entry = |n: usize, person: &[u8; 32], rev: u64, name: &str, value: Value| {
            by(&gone.s[n].identity, person, rev, name, value)
        };
        let word = |text: &str| Value::Other([b"\x01", text.as_bytes()].concat());
        let to = |vault: &str| Reference::of(vault, "secret", "a", "token").unwrap();
        let set = |vault: &str| Value::Other(to(vault).to_entry());
        let (lost, hands) = (format!("device/{}", key(0)), format!("device/{}", key(1)));
        let ends = "9999999999";
        let fakes: String = (0..8)
            .map(|n| format!("vault a{n}\nlogin Fake{n} {ends}\n"))
            .collect();
        let stolen = word(&format!("vault work\nlogin Stolen {ends}\n"));
        for (says, latest) in [
            ("its login", Some(stolen)),
            ("nothing", Some(Value::Delete)),
            ("eight vaults", Some(word(&fakes))),
            ("never a word", None),
        ] {
            let node = new_machine(9, &gone);
            let nobodys = NodeIdentity::generate().unwrap();
            let its = format!("vault work\nlogin Lost1 {ends}\nran github\n");
            let mut there = vec![
                entry(0, &now_it_is, 1, "github", set("work")),
                // The thief points a name of the lost device elsewhere.
                entry(1, &now_it_is, 2, "github", set("evil")),
                entry(0, &now_it_is, 1, "db", set("work")),
                entry(1, &now_it_is, 1, "planted", set("evil")),
                entry(0, &now_it_is, 1, &lost, word(&its)),
            ];
            there.extend((0..20).map(|n| {
                let vault = format!("b{n:02}");
                by(&nobodys, &now_it_is, 1, &format!("n{n}"), set(&vault))
            }));
            let is_there = latest.is_some();
            there.extend(latest.map(|latest| entry(1, &now_it_is, 9, &hands, latest)));
            node.relay_holds(&secret_of(&now_it_is).unwrap(), &there);
            if is_there {
                let older = word(&format!("vault home\nlogin Older {ends}\nran blog\n"));
                let older = entry(1, &before, 1, &hands, older);
                node.relay_holds(&secret_of(&before).unwrap(), &[older]);
            }
            let answers = [Answer::Lost, Answer::OtherHands];
            let made = makes(&node, &from, &gone.at_the_relay[1].1, &answers);
            let (number, to_look, read) = recovered(&node, &made).await;
            let found = the_look(&node.state, number, &to_look, read);
            assert_eq!(found["secrets_not_read"], false, "{found}");
            let db = db(&node.state);
            let every = to_do(&db, now()).unwrap();
            assert!(every.len() == 2 && every.iter().all(|of| of.asks), "{says}");
            let list = |n: usize| every.iter().find(|of| of.device == gone.s.key(n)).unwrap();
            let vaults = |n: usize| -> Vec<&str> {
                list(n).vaults.iter().map(|at| at.vault.as_str()).collect()
            };
            let logins = |n: usize, vault: &str| -> Vec<&str> {
                let at = list(n).vaults.iter().find(|at| at.vault.as_str() == vault);
                let logins = at.unwrap().logins.iter();
                logins.map(|one| one.accessor.as_str()).collect()
            };
            let places = |all: &[AtAPlace]| -> Vec<_> {
                let all = all.iter().map(|one| (one.name.to_string(), one.at.clone()));
                all.collect()
            };
            // The lost one: the person takes its word, so nothing is to be checked.
            let work = &list(0).vaults[0];
            assert_eq!(vaults(0)[0], "work", "{says}");
            assert_eq!(logins(0, "work"), ["Lost1"], "{says}");
            assert_eq!(places(&work.ran), [("github".into(), Some(to("work")))]);
            assert_eq!(places(&work.others), [("db".into(), Some(to("work")))]);
            assert!(list(0).check.is_empty() && !work.ran[0].gone, "{says}");
            // The one in someone else's hands: what it used first, and then what the
            // lost one knew of, whatever its word says.
            let first: &[&str] = match says {
                "never a word" => &["work", "evil"],
                "its login" => &["home", "work", "evil"],
                "nothing" => &["home", "work", "evil"],
                _ => &[
                    "home", "a0", "a1", "a2", "a3", "a4", "a5", "a6", "work", "evil",
                ],
            };
            assert_eq!(vaults(1), first, "{says}");
            if is_there {
                assert_eq!(logins(1, "home"), ["Older"], "{says}");
                assert_eq!(places(&list(1).vaults[0].ran), [("blog".into(), None)]);
            }
            let stolen: &[&str] = if says == "its login" {
                &["Stolen"]
            } else {
                &[]
            };
            assert_eq!(logins(1, "work"), stolen, "{says}");
            // The name that it alone set, with its place, not copied in.
            let planted = SecretName::of("planted").unwrap();
            assert_eq!(list(1).not_copied, [(planted.clone(), to("evil"))]);
            assert!(crate::secret_names::of(&db, &planted).unwrap().is_none());
            assert!(
                !vaults(0).iter().any(|vault| vault.starts_with('b')),
                "{says}"
            );

            // Done for the one, and for the other not.
            cordelia_storage::secret_devices::done(&db, &gone.s.key(0), now()).unwrap();
            let left = to_do(&db, now()).unwrap();
            assert!(left.len() == 1 && left[0].device == gone.s.key(1));
        }
    }

    /// **A recovery reminds of no device that was removed before it** (rule 9), though
    /// an older generation has its word. A name that is no secret's goes with its maker, also where the lost
    /// device signed it again.
    #[actix_web::test]
    async fn a_recovery_reminds_of_no_device_that_was_removed_long_before() {
        use cordelia_core::secrets::Reference;
        // The phone, device 2, was removed at the change that is recovered from.
        let gone = two_gone_and(1);
        let from = candidate(&gone.s[0].latest());
        let (_, for_phrase) = read_with(&phrase(), &from.entry).unwrap();
        let secret_of = |person: &[u8; 32]| derive::own_secret(person, SECRETS_CHANNEL_NAME);
        let (now_it_is, before) = (for_phrase.secret, for_phrase.earlier[0].secret);
        let to = |vault: &str| Reference::of(vault, "secret", "a", "token").unwrap();
        let set = |vault: &str| Value::Other(to(vault).to_entry());
        let key = |n: usize| cordelia_crypto::bech32::encode_public_key(&gone.s.key(n)).unwrap();
        let entry = |n: usize, person: &[u8; 32], name: &str, value: Value, chain: &[Link]| {
            let secret = secret_of(person).unwrap();
            entry_by(&gone.s[n].identity, &secret, 1, name, value, chain)
        };
        let node = new_machine(9, &gone);
        let flood = Value::Other(vec![9]);
        let of_it = Link::of(&flood, gone.s.key(1));
        node.relay_holds(
            &secret_of(&now_it_is).unwrap(),
            &[
                entry(0, &now_it_is, "github", set("work"), &[]),
                entry(0, &now_it_is, "later/one", Value::Other(vec![8]), &[]),
                entry(0, &now_it_is, "x/flood", flood, &[of_it]),
            ],
        );
        let said = Value::Other(b"\x01vault work\nlogin Phone1 9999999999\n".to_vec());
        let older = [
            entry(2, &before, "gone", set("old"), &[]),
            entry(2, &before, &format!("device/{}", key(2)), said, &[]),
        ];
        node.relay_holds(&secret_of(&before).unwrap(), &older);
        let answers = [Answer::Lost, Answer::OtherHands];
        let made = makes(&node, &from, &gone.at_the_relay[1].1, &answers);
        let (number, to_look, read) = recovered(&node, &made).await;
        the_look(&node.state, number, &to_look, read);
        let db = db(&node.state);
        let mut both = vec![gone.s.key(0), gone.s.key(1)];
        both.sort_unstable();
        let waits = cordelia_storage::secret_devices::waits(&db).unwrap();
        assert_eq!(waits, both);
        let channel = crate::secret_names::Channel::of(&db).unwrap().unwrap();
        let has = |name: &str| channel.under(&db, name).unwrap().is_some();
        assert!(has("github") && has("later/one") && !has("x/flood") && !has("gone"));
    }

    /// **A name that only a generation before lists is held only where the
    /// look brings something into it** (decision 2026-10-17 (recovery), rule
    /// 14.14). Of five such names, one holds a file of a device that is lost,
    /// and one a delete of it: each is held and listed. One holds what a
    /// device in other hands wrote, one what the lost device wrote over a text
    /// of that one, which the cut leaves out, and one nothing: none of them is
    /// held, those that are not are counted for the person, and what was left
    /// is said with the device that wrote it. A name that the generation
    /// recovered from lists is held whatever came into it.
    ///
    /// Where no relay showed a name, that is said of it, held or not.
    #[actix_web::test]
    async fn test_a_name_of_before_is_held_only_where_something_comes_in() {
        use std::sync::atomic::Ordering::SeqCst;
        let gone = two_gone();
        let from = candidate(&gone.s[0].latest());
        let (_, for_phrase) = read_with(&phrase(), &from.entry).unwrap();
        let first = for_phrase.earlier[0].secret;
        let wrote = |n: usize, name: &str, value: Value, chain: &[Link]| {
            let secret = derive::own_secret(&first, name).unwrap();
            let entry = entry_by(&gone.s[n].identity, &secret, 1, "f.md", value, chain);
            (secret, vec![entry])
        };
        let of_theirs = link("of device 1", gone.s.key(1));
        let there = [
            wrote(0, "found", text("of device 0"), &[]),
            wrote(0, "over", text("over it"), &[of_theirs]),
            wrote(0, "undone", Value::Delete, &[]),
            wrote(1, "theirs", text("of device 1"), &[]),
        ];
        let before = ["found", "over", "planted", "theirs", "undone"].map(String::from);
        let makes = |node: &Node| {
            let answers = [Answer::Lost, Answer::OtherHands];
            let handed = &gone.at_the_relay[1].1;
            let before = [vec![(gone.s.key(0), before.to_vec())]];
            makes_with(node, &from, handed, |_, at| answers[at], &before)
        };
        let held = |node: &Node| -> Vec<String> {
            let names = held_rows::names(&db(&node.state)).unwrap();
            names.into_iter().map(|held| held.name).collect()
        };
        let node = new_machine(9, &gone);
        for (secret, entries) in &there {
            node.relay_holds(secret, entries);
        }
        let made = makes(&node);
        assert_eq!(made.names.carried[..1], [LAB]);
        assert_eq!(made.names.carried[1..], before);
        assert_eq!(made.names.only_before, 5);
        let (number, to_look, read) = recovered(&node, &made).await;
        assert_eq!(held(&node), [LAB], "none of them before the look");
        // A folder that is mapped to one while the look goes on waits for it,
        // as for a name that is held.
        let waits = |node: &Node| node.state.own_channels.carried_into(Instant::now()).len();
        assert_eq!(waits(&node), 6);
        let found = the_look(&node.state, number, &to_look, read);
        assert_eq!(held(&node), ["found", LAB, "undone"], "{found}");
        assert_eq!(waits(&node), 0);
        assert_eq!(node.text("found", "f.md").as_deref(), Some("of device 0"));
        let not_held = json!(["over", "planted", "theirs"]);
        assert_eq!(found["not_held"], not_held, "{found}");
        assert_eq!(found["not_read"], json!([]));
        // What is not held is not listed, and what is held is.
        let listed: Vec<String> = names::listed(&db(&node.state))
            .unwrap()
            .into_iter()
            .map(|listed| listed.name)
            .collect();
        assert_eq!(listed, ["found", LAB, "undone"]);
        // What is left is said, with who wrote it.
        let lacks = |n: usize| {
            let key = hex::encode(gone.s.key(n));
            let lacking = found["lacking"].as_array().unwrap();
            let of = lacking.iter().find(|of| of["key"] == key.as_str());
            of.map(|of| of["names"].clone()).unwrap_or_default()
        };
        assert_eq!(lacks(0), json!(["over"]), "{found}");
        assert_eq!(lacks(1), json!([LAB, "theirs"]), "{found}");

        // No relay shows any: none is held, and each is said to be not
        // read.
        let node = new_machine(10, &gone);
        node.not_connected.store(true, SeqCst);
        node.away_for.store(1_000, SeqCst);
        let (number, to_look, read) = recovered(&node, &makes(&node)).await;
        let found = the_look(&node.state, number, &to_look, read);
        assert_eq!(held(&node), [LAB]);
        assert_eq!(found["not_held"], json!(before), "{found}");
        let not_read: BTreeSet<&str> = found["not_read"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|missed| missed["name"].as_str())
            .collect();
        assert_eq!(
            not_read.into_iter().collect::<Vec<_>>(),
            ["found", LAB, "over", "planted", "theirs", "undone"]
        );
    }

    /// **Where no relay answers after the yes, nothing is made** (decision
    /// 2026-10-17 (recovery), rule 14.5): it is refused with each relay
    /// named. One that says that it holds none of a name has answered. Where
    /// there is no name to look for, one that is connected has.
    #[actix_web::test]
    async fn test_a_recovery_that_no_relay_answers_is_refused() {
        use std::sync::atomic::Ordering::SeqCst;
        let gone = two_gone();
        let from = candidate(&gone.s[0].latest());
        let node = new_machine(9, &gone);
        let answers = [Answer::Lost, Answer::Lost];
        let made = makes(&node, &from, &gone.at_the_relay[1].1, &answers);
        let looked = to_look(&node.state, &made.entry, &made.word).unwrap();
        let reads = |looked: ToLook| {
            let (node, left) = (&node, &made.left);
            async move {
                let read = read_where_one_answers(&node.state, &looked, left).await;
                read.map(|_| ()).map_err(|e| e.to_string())
            }
        };
        // It is away, and was not connected lately: it is asked once.
        node.not_connected.store(true, SeqCst);
        node.away_for.store(1_000, SeqCst);
        let refused = reads(looked.clone()).await.unwrap_err();
        assert_eq!(
            refused,
            "no relay answered after your yes. This one did not: relay. With no relay, this \
             recovery brings back nothing, and stops no device of yours. Run `cordelia recover` \
             again when a relay answers."
        );
        assert!(person::held(&db(&node.state)).unwrap().is_none());
        node.away_for.store(0, SeqCst);
        reads(looked.clone()).await.unwrap();
        // It holds none of any name: that is an answer.
        node.relay.lock().unwrap().clear();
        reads(looked.clone()).await.unwrap();
        // With no name nothing is read: a relay that is connected will do.
        let no_name = ToLook {
            names: Vec::new(),
            ..looked
        };
        let soon = Instant::now() + Duration::from_secs(1);
        let none = carrying::none_connected_until(&node.state, soon).await;
        assert_eq!(none, Some(vec!["relay".to_string()]));
        node.not_connected.store(false, SeqCst);
        reads(no_name).await.unwrap();
    }

    /// **A folder's first cycle in a name of the look waits until the
    /// look has read that name** (decision 2026-10-04 §7.3, §9): a machine
    /// that recovers may map folders already, and what a folder publishes
    /// is to be written over what the look carried. The wait begins when
    /// the statement is applied, for each name of the look and for no
    /// other. While the look reads a name, that name and each one after
    /// it are held back afresh, so that a look which takes long holds
    /// them for as long; a name that was read is let go.
    #[actix_web::test]
    async fn test_a_folders_first_cycle_waits_until_the_look_has_read_its_name() {
        use cordelia_core::protocol::CARRY_FIRST_MAX_SECS;
        let gone = two_gone();
        let from = candidate(&gone.s[0].latest());
        let answers = [Answer::Lost, Answer::Lost];
        // Whether a folder with no record in the channel would have its
        // first cycle there now: the relay has handed the channel.
        let cycles = |node: &Node, channel: &[u8; 32]| {
            let now = Instant::now();
            node.state.own_channels.fetched_from(channel, "relay", now);
            node.state.own_channels.first_fetch_done(channel, now)
        };
        let channel = |node: &Node, name: &str| {
            held_rows::channel_of_name(&db(&node.state), name)
                .unwrap()
                .unwrap()
        };

        let node = new_machine(9, &gone);
        node.state.own_channels.set_up_with(1);
        let made = makes(&node, &from, &gone.at_the_relay[1].1, &answers);
        let (number, to_look, read) = recovered(&node, &made).await;
        assert_eq!(to_look.names, [LAB, "desk"]);
        let (desk, lab) = (channel(&node, "desk"), channel(&node, LAB));
        // From the moment the statement is applied, neither name's
        // folder has its first cycle. A name that is not of the look
        // does not wait.
        assert!(!cycles(&node, &desk) && !cycles(&node, &lab));
        let other = person::hold_name(&db(&node.state), "other", now()).unwrap();
        assert!(cycles(&node, &other));
        // The wait lasts as long as a carry may take, from when it was
        // last said: a second on, what was said when the statement was
        // applied would end a second sooner than what the look says.
        let nearly = Duration::from_secs(CARRY_FIRST_MAX_SECS - 1);
        let held_back = |node: &Node, at: Instant| node.state.own_channels.carried_into(at);
        assert_eq!(
            held_back(&node, Instant::now() + nearly),
            BTreeSet::from([desk, lab])
        );
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert!(held_back(&node, Instant::now() + nearly).is_empty());

        let found = the_look(&node.state, number, &to_look, read);
        assert_eq!(found["carried"], 4, "{found}");
        // The look read `lab` in two generations, and then `desk` in two,
        // and the names of secrets in both, before the statement was applied,
        // when no name was held (the third read of slice 8, its third
        // finding).
        let at_reads = node.held_back_at_reads.lock().unwrap().clone();
        assert_eq!(at_reads, vec![BTreeSet::new(); 6]);
        // Once the look has ended, each folder has its first cycle.
        assert!(cycles(&node, &desk) && cycles(&node, &lab));
        assert!(held_back(&node, Instant::now()).is_empty());

        // A recovery that is refused holds nothing back: here on a
        // machine that follows the phrase already, and holds the names.
        assert!(follows(&node, &made).is_err());
        assert!(held_back(&node, Instant::now()).is_empty());
    }

    /// **A name that the look of a recovery brought versions into while a
    /// folder was mapped to it is a carried name** (decision 2026-10-17
    /// §4.3, §1 property 7): the folder's unmapping does not let go of
    /// it, and it is held from then as a carry holds a name. A look that
    /// brings nothing into a mapped name sets no mark, and the folder's
    /// unmapping then stops the name.
    #[actix_web::test]
    async fn test_a_name_the_look_brought_versions_into_under_a_folder_is_held_after_the_folders_unmapping()
     {
        let gone = two_gone();
        let from = candidate(&gone.s[0].latest());
        let answers = [Answer::Lost, Answer::Lost];
        let desk = BTreeSet::from(["desk".to_string()]);
        let unmaps_desk = |node: &Node| {
            let db = db(&node.state);
            meta::set(&db, meta::SYNC_CLAUDE_MAPPINGS, "[]").unwrap();
            crate::sync::names_follow(&node.state, &db, &["desk".to_string()]);
            held_rows::channel_of_name(&db, "desk").unwrap().is_some()
        };

        let node = new_machine(9, &gone);
        node.state.own_channels.set_up_with(1);
        node.maps_a_folder("desk");
        let made = makes(&node, &from, &gone.at_the_relay[1].1, &answers);
        let (number, to_look, read) = recovered(&node, &made).await;
        let found = the_look(&node.state, number, &to_look, read);
        assert_eq!(found["carried"], 4, "{found}");
        {
            let db = db(&node.state);
            assert_eq!(names::brought_in(&db).unwrap(), desk);
            assert!(!names::carried(&db).unwrap().contains("desk"));
        }
        assert!(unmaps_desk(&node));
        assert!(names::carried(&db(&node.state)).unwrap().contains("desk"));

        // A look that brings nothing: the folder's name is the folder's.
        let node = new_machine(10, &gone);
        node.state.own_channels.set_up_with(1);
        node.maps_a_folder("desk");
        let made = makes(&node, &from, &gone.at_the_relay[1].1, &answers);
        let (number, to_look, _) = recovered(&node, &made).await;
        let nothing = ReadBefore::nothing();
        let found = the_look(&node.state, number, &to_look, nothing);
        assert_eq!(found["carried"], 0, "{found}");
        assert!(names::brought_in(&db(&node.state)).unwrap().is_empty());
        assert!(!unmaps_desk(&node));
    }

    /// **The look asks no relay for the new channels, and waits for none**
    /// (decision 2026-10-17 (recovery), rule 14.3): this machine made their
    /// secret, and nobody else has written there. Where no relay gives the
    /// machine leave, or none is reached any more, everything that was read
    /// before the change comes in all the same, and the look is noted as
    /// ended.
    #[actix_web::test]
    async fn test_the_look_takes_what_was_read_where_no_relay_gives_leave() {
        use std::sync::atomic::Ordering::SeqCst;
        let gone = two_gone();
        let from = candidate(&gone.s[0].latest());
        let node = new_machine(9, &gone);
        let answers = [Answer::Lost, Answer::Lost];
        let made = makes(&node, &from, &gone.at_the_relay[1].1, &answers);
        let (number, to_look, read) = recovered(&node, &made).await;
        node.short_passes.store(usize::MAX, SeqCst);
        node.not_connected.store(true, SeqCst);
        node.asked.lock().unwrap().clear();
        let began = Instant::now();
        let found = the_look(&node.state, number, &to_look, read);
        assert!(began.elapsed() < Duration::from_secs(5));
        assert_eq!(
            (&found["finished"], &found["carried"]),
            (&json!(true), &json!(4)),
            "{found}"
        );
        assert_eq!(node.state.own_channels.look(), Some(found.clone()));
        assert!(node.asked.lock().unwrap().is_empty());
        assert!(node.text(LAB, "a.md").is_some());
        let conn = db(&node.state);
        let pending = meta::get(&conn, meta::PERSON_LOOK_PENDING).unwrap();
        assert!(pending.is_none());
    }

    /// **A statement made on a remaining device while a recovery is made
    /// from the statement before it** (decision 2026-10-04 §4.5, §9). The
    /// person still has device 0, and recovers on a new machine all the
    /// same, from the change that the relays hold. Before the recovery's
    /// statement is made, device 0 makes a statement of its own: the two
    /// have one number, and neither is on the other's chain.
    ///
    /// **Whichever of the two is answered with the other's is in a
    /// fork,** and keeps both entries. **The settlement, made with the
    /// phrase on either of them, ends it:** that device applies it, and
    /// so does the other when it is shown it. The key that both removed
    /// stays removed.
    #[actix_web::test]
    async fn test_a_statement_made_while_a_recovery_is_made_is_a_fork_and_is_settled() {
        use crate::change::make_settlement;
        use crate::person::{Applied, Shown as Answered, shown};
        for settled_on_the_new_machine in [true, false] {
            let gone = two_gone();
            let from = candidate(&gone.s[0].latest());
            let node = new_machine(9, &gone);
            let new = &node.state;
            // The recovery is prepared from change 2: device 0 is one
            // that the person still has, and device 1 is lost.
            let answers = [Answer::Have, Answer::Lost];
            let made = makes(&node, &from, &gone.at_the_relay[1].1, &answers);
            // Meanwhile device 0, which remains, makes a statement: it
            // removes device 1 itself.
            let mut s = gone.s;
            let theirs = s.change(0, &[0], &[1]);
            // The recovery is made, from the statement before that one.
            let (number, _) = follows(&node, &made).unwrap();
            assert_eq!((number, s[0].number()), (3, 3));
            assert_ne!(made.entry.id(), theirs.id());

            // The new machine is answered with device 0's, and device 0
            // with the new machine's: each is clear, so each sets the other
            // aside and goes on (decision 2026-10-24 (removal), rules 8 and
            // 11), and keeps both.
            let at = s.tick();
            let answered = shown(&db(new), &new.identity, &theirs, at).unwrap();
            assert_eq!(answered, Answered::SetAside);
            let on = &s[0];
            let answered = shown(&on.conn, &on.identity, &made.entry, at).unwrap();
            assert_eq!(answered, Answered::SetAside);
            let stands = || person::held(&db(new)).unwrap().unwrap();
            let kept = |which: Kept| {
                let entry = crate::several::change_entry(&db(new), which).unwrap();
                entry.map(|entry| entry.check().unwrap())
            };
            assert_eq!(
                (stands().state, on.state()),
                (State::Applied, State::Applied)
            );
            assert_eq!(
                (
                    kept(Kept::Latest).unwrap().id(),
                    kept(Kept::Apart).unwrap().id()
                ),
                (made.entry.id(), theirs.id())
            );
            assert_eq!(
                (on.latest().id(), on.apart().unwrap().id()),
                (theirs.id(), made.entry.id())
            );

            // The settlement, with the phrase, on the one or on the
            // other: both devices stay.
            let own = new.identity.public_key();
            let stay = vec![on.listed(), Device::new(own, "new machine").unwrap()];
            let settlement = match settled_on_the_new_machine {
                true => make_settlement(
                    &phrase(),
                    &stands().statement,
                    &kept(Kept::Latest).unwrap(),
                    &[&kept(Kept::Apart).unwrap()],
                    &own,
                    stay,
                    &[],
                    crate::several::all_kem(),
                ),
                false => make_settlement(
                    &phrase(),
                    &on.held().statement,
                    &on.latest(),
                    &[&on.apart().unwrap()],
                    &on.key(),
                    stay,
                    &[],
                    crate::several::all_kem(),
                ),
            }
            .unwrap();
            assert_eq!(settlement.rev, 4);
            let applied = |answered: Answered| {
                assert!(
                    matches!(
                        answered,
                        Answered::Applied(Applied {
                            number: 4,
                            left: Some(3),
                            ..
                        })
                    ),
                    "{answered:?}"
                );
            };
            let at = s.tick();
            let on = &s[0];
            applied(shown(&db(new), &new.identity, &settlement, at).unwrap());
            applied(shown(&on.conn, &on.identity, &settlement, at).unwrap());
            // Neither is in a fork, each keeps the settlement alone, and
            // the key that both had removed is removed still.
            assert_eq!(
                (stands().state, on.state()),
                (State::Applied, State::Applied)
            );
            assert_eq!((kept(Kept::Apart), on.apart()), (None, None));
            assert_eq!(kept(Kept::Latest).unwrap().id(), settlement.id());
            assert_eq!(on.latest().id(), settlement.id());
            let listed = stands().statement.statement;
            assert!(listed.removes(&s.key(1)));
            assert!(listed.lists(&s.key(0)) && listed.lists(&own));
        }
    }

    /// A recovery whose look was interrupted was cut short (decision
    /// 2026-10-04 §8, §9): the machine never writes, under that
    /// statement, that it has sent what it carried, however much it has
    /// sent. Under a later statement it carries what it holds as any
    /// device does, and says so as any device does.
    #[actix_web::test]
    async fn test_a_machine_whose_look_was_interrupted_never_says_that_it_sent() {
        let gone = two_gone();
        let from = candidate(&gone.s[0].latest());
        let node = new_machine(9, &gone);
        let made = makes(
            &node,
            &from,
            &gone.at_the_relay[1].1,
            &[Answer::Lost, Answer::Lost],
        );
        follows(&node, &made).unwrap();
        // No look is made: the node was stopped. Everything that the
        // machine holds is sent to its relay.
        let relay = [7u8; 32];
        let conn = db(&node.state);
        let identity = &node.state.identity;
        let sent_everything = || {
            let far = i64::MAX / 2;
            for channel in crate::at_relays::channels(&conn, identity).unwrap() {
                kept_rows::sent(&conn, &relay, &channel.id, far).unwrap();
                kept_rows::carried(&conn, &relay, &channel.id, far).unwrap();
            }
        };
        sent_everything();
        assert!(!crate::at_relays::say_sent(&conn, identity, &[relay], now()).unwrap());
        assert!(
            meta::get(&conn, meta::PERSON_LOOK_PENDING)
                .unwrap()
                .is_some()
        );

        // A later change, made on this machine.
        let held = person::held(&conn).unwrap().unwrap();
        let entry = make_change(
            &phrase(),
            &held.statement,
            &person::followed_entry(&conn).unwrap(),
            &identity.public_key(),
            held.statement.statement.devices.clone(),
            &[],
            crate::several::all_kem(),
        )
        .unwrap();
        let shown = person::shown(&conn, identity, &entry, now()).unwrap();
        assert!(matches!(shown, person::Shown::Applied(_)), "{shown:?}");
        assert_eq!(meta::get(&conn, meta::PERSON_LOOK_PENDING).unwrap(), None);
        sent_everything();
        assert!(crate::at_relays::say_sent(&conn, identity, &[relay], now()).unwrap());
    }

    /// A machine that was recovered from, and that had written that it
    /// sent what it carried, was not cut short (decision 2026-10-04 §8,
    /// §9).
    #[test]
    fn test_a_machine_that_wrote_that_it_sent_what_it_carried_was_not_cut_short() {
        let mut s = Several::of_one_person(2);
        s.change(0, &[0], &[1]);
        let from = candidate(&s[0].latest());
        let statement_key = *phrase().statement_key().unwrap();
        let personal = s[0].personal();
        let mut handed = s[0].stored_in(&personal);
        let read = read_generation(&from, &statement_key, &s[0].secret(), &handed, s.now).unwrap();
        assert_eq!(read.cut_short, Some(s.key(0)));
        // Its word that it has sent what it carried under that change.
        handed.push(entry_by(
            &s[0].identity,
            &personal,
            (2u64 << cordelia_core::protocol::REV_COUNT_BITS) + 2,
            &applied_name(&s.key(0)).unwrap(),
            text(&applied_word(2, true)),
            &[],
        ));
        let read = read_generation(&from, &statement_key, &s[0].secret(), &handed, s.now).unwrap();
        assert_eq!(read.cut_short, None);
        // A first statement was made after no other: nothing was carried.
        let mut alone = Several::new(1);
        alone.make_phrase(0);
        let from = candidate(&alone[0].latest());
        let handed = alone[0].stored_in(&alone[0].personal());
        let read = read_generation(
            &from,
            &statement_key,
            &alone[0].secret(),
            &handed,
            alone.now,
        )
        .unwrap();
        assert_eq!(read.cut_short, None);
    }

    /// A recovery judges the one device of the statement it recovers from
    /// by that device's words (decision 2026-10-19 §4, rule 10), one of
    /// four cases: it wrote `sent`, and is not cut short; it wrote the
    /// carried word, and one of the relays that the word names is a relay
    /// that this recovery read to its end, by the key of the connection
    /// that it read on, and is not cut short; it wrote the carried word,
    /// and this recovery read none of those relays; neither word was
    /// found. The carried word is read by the reader of rule 5, over what
    /// was handed: a word of another number is no word.
    #[test]
    fn a_recovery_reads_the_carried_word_of_the_one_device() {
        use cordelia_crypto::reached::CarriedWord;
        let mut s = Several::of_one_person(2);
        s.change(0, &[0], &[1]);
        let from = candidate(&s[0].latest());
        let statement_key = *phrase().statement_key().unwrap();
        let personal = s[0].personal();
        let band = 2u64 << cordelia_core::protocol::REV_COUNT_BITS;
        let (a, b, c) = ([0xa1; 32], [0xa2; 32], [0xa3; 32]);
        let written = |key: &[u8; 32]| cordelia_crypto::bech32::encode_public_key(key).unwrap();
        let mut handed = s[0].stored_in(&personal);
        handed.push(entry_by(
            &s[0].identity,
            &personal,
            band + 3,
            &applied_name(&s.key(0)).unwrap(),
            text(&applied_word(2, false)),
            &[],
        ));
        let read = |handed: &[CheckedEntry]| {
            read_generation(&from, &statement_key, &s[0].secret(), handed, s.now).unwrap()
        };

        // 4. Neither word was found.
        let neither = read(&handed);
        assert_eq!(neither.cut_short, Some(s.key(0)));
        assert_eq!(neither.carried_word, None);
        assert_eq!(neither.judged(&[written(&a)]), Judged::NoWord);
        assert_eq!(neither.judged(&[]), Judged::NoWord);

        // Its carried word, naming relays A and B, with one relay more at
        // which what it carried may still wait.
        let word = |number: u64| CarriedWord {
            number,
            keys: vec![a, b],
            more: 0,
            not_yet: 1,
        };
        let carried = |number: u64, rev: u64| {
            let value = word(number).to_value().unwrap();
            entry_by(
                &s[0].identity,
                &personal,
                band + rev,
                &crate::person::reached_name(&s.key(0)).unwrap(),
                cordelia_crypto::entry::Value::Other(value),
                &[],
            )
        };
        let mut with_word = handed.clone();
        with_word.push(carried(2, 4));
        let generation = read(&with_word);
        assert_eq!(generation.cut_short, Some(s.key(0)));
        let looked = CarriedWordLook {
            keys: vec![written(&a), written(&b)],
            more: 0,
            not_yet: 1,
        };
        assert_eq!(generation.carried_word, Some(looked.clone()));
        // 2. One of the relays that it names was read: not cut short.
        for read_by in [vec![written(&a)], vec![written(&c), written(&b)]] {
            assert_eq!(generation.judged(&read_by), Judged::CarriedToARelayRead);
        }
        // 3. None of them was read: another relay, or none.
        for read_by in [vec![written(&c)], vec![]] {
            assert_eq!(
                generation.judged(&read_by),
                Judged::CarriedElsewhere(looked.clone())
            );
        }
        // A word of another number is no word: read as the fourth case.
        let mut of_another = handed.clone();
        of_another.push(carried(3, 4));
        let generation = read(&of_another);
        assert_eq!(generation.carried_word, None);
        assert_eq!(generation.judged(&[written(&a)]), Judged::NoWord);

        // 1. It wrote `sent`: not cut short, whatever was read, and its
        //    carried word, if it had one, is not read beside it.
        let mut sent = with_word.clone();
        sent.push(entry_by(
            &s[0].identity,
            &personal,
            band + 5,
            &applied_name(&s.key(0)).unwrap(),
            text(&applied_word(2, true)),
            &[],
        ));
        let generation = read(&sent);
        assert_eq!(generation.cut_short, None);
        assert_eq!(generation.carried_word, None);
        assert_eq!(generation.judged(&[]), Judged::Sent);
        assert_eq!(generation.judged(&[written(&c)]), Judged::Sent);
    }
}
