//! The native lock at each door where an entry comes in (decision 2026-12-22
//! (native lock), rule 4).
//!
//! The values that Cordelia keeps itself stand in the channel `:secrets` under
//! `value/`, and the openers that they are sealed to under `opener/`. **What
//! counts there is what [`judge`] says,** and nothing here decides beside it.
//! It goes by the records' own dates and by the phrase's public key. So it is the
//! same on every device, with no chip too, and whichever key signed the entry.
//!
//! - **At the door** (`take.rs`): an entry that does not stand, or that is
//!   earlier than what the device holds, is refused, an ordinary delete among
//!   them ([`Lock::at_the_door`]).
//! - **At a change of devices** (`person.rs`): each value goes along whoever
//!   signed it, and each opener whose device stays ([`goes_along`]).
//! - **A carry by command, and the look of a recovery** (`carry.rs`): what a relay
//!   has of an earlier change comes in where it counts ([`brought`]).
//!
//! **A revision says nothing here but which entry of one key is its last.** A
//! relay keeps that one, and so does the store. So a device writes above what it
//! wrote itself, and above nothing else. And of what others signed in a slot its
//! store keeps only what says the value that counts ([`Lock::settles`]): so
//! whatever reads the slot by its revisions reads that value.
//!
//! **A device writes what counts again once at most.** An entry that is refused
//! here can have taken the place, at a relay, of the one that said the value. The
//! device then writes the value as its own entry, which no other key can take the
//! place of. Where it has such an entry already, it writes nothing, and has the
//! relays sent that one, if it was passed over for the other ([`Lock::stays`]).
//! Were it to write above each entry that it refuses, two devices whose clocks
//! differ could go on for as long as they do: each would hold another value, and
//! refuse the other's for its date.
//!
//! Plain functions over the node's database and the device's own key. Nothing
//! here opens a value, and nothing here sends anything.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicI64, Ordering};

use rusqlite::Connection;

use cordelia_core::protocol::{
    SECRET_OPENER_PREFIX, SECRET_OPENERS_MAX, SECRET_VALUE_PREFIX, SECRETS_CHANNEL_NAME,
    SECRETS_HELD_MAX, SECRETS_LOCKED_MAX, SECRETS_MAX,
};
use cordelia_core::revision::{may_be_under, next_under};
use cordelia_crypto::entry::{CheckedEntry, Inside, Link, Value};
use cordelia_crypto::identity::NodeIdentity;
use cordelia_crypto::native_lock::{Judged, Native, Opener, is_judged, judge, which_counts};
use cordelia_crypto::slots::slot_id;
use cordelia_crypto::statement::Statement;
use cordelia_crypto::version::{Version, VersionEntry};
use cordelia_crypto::{chain, derive};
use cordelia_storage::arrivals::{Dropped, Stored};
use cordelia_storage::at_relays as kept_rows;
use cordelia_storage::entries::{self, Outcome};

use crate::arrivals::{self, Before, FileCut};
use crate::carry::{Brought, Rule};
use crate::carrying::Generation;
use crate::cut::{Change, Cuts};
use crate::person::{Counting, PersonError, carried_entry_at, held, in_one};
use crate::publish::Standing;
use crate::state::AppState;
use crate::take::NotTaken;

/// When something comes in: `now` by this node's clock, and `agreed` by the time
/// that another node agreed to (`SyncControl::by_age`), which the date of a value
/// is judged by. A caller that has none gives none, and then no value and no
/// opener comes in by it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct When {
    pub now: i64,
    pub agreed: Option<i64>,
}

impl When {
    /// Now, on this node.
    pub(crate) fn of(state: &AppState) -> Self {
        Self {
            now: chrono::Utc::now().timestamp(),
            agreed: state.sync_control.by_age(),
        }
    }
}

impl From<i64> for When {
    fn from(now: i64) -> Self {
        Self { now, agreed: None }
    }
}

/// What the channel `:secrets` is judged with: the phrase that the device
/// follows, the channel's secret, the number of the statement applied, and who
/// counts.
pub(crate) struct Lock<'a> {
    pub(crate) phrase_key: [u8; 32],
    pub(crate) secret: &'a [u8; 32],
    pub(crate) number: u64,
    pub(crate) counting: &'a Counting,
}

/// What the store has in one slot under a name of the lock's.
struct InSlot {
    /// Each entry of a key that counts, as a version of its own.
    all: Vec<Version>,
    /// Which of them counts, where one stands.
    counts: Option<usize>,
}

impl InSlot {
    fn held(&self) -> Option<&Version> {
        self.all.get(self.counts?)
    }

    /// The entry of `author` that says what counts.
    fn said_by(&self, author: &[u8; 32]) -> Option<&Version> {
        let held = self.held()?;
        let says_it = |one: &&Version| one.value == held.value;
        let mut of_it = self.all.iter().filter(says_it);
        of_it.find(|one| one.entries[0].author == *author)
    }
}

/// The version that `entry` is, which opens to `inside`: `None` where it stands
/// at a revision that no entry may have.
fn version_of(entry: &CheckedEntry, inside: Inside, number: u64) -> Option<Version> {
    may_be_under(entry.rev, number).then(|| Version {
        rev: entry.rev,
        name: inside.name,
        value: inside.value,
        entries: vec![VersionEntry {
            id: entry.id(),
            author: entry.author,
            chain: inside.chain,
        }],
    })
}

/// What [`Lock::at_the_door`] says of an entry.
pub(crate) enum AtTheDoor {
    /// It is under no name of the lock's: the channel's other rules are asked.
    NotOurs,
    /// It is stored ([`Lock::stores`]), and then [`Lock::settles`] is asked.
    Takes,
    Refused(NotTaken),
}

impl<'a> Lock<'a> {
    fn of(standing: &'a Standing, secret: &'a [u8; 32]) -> Self {
        Self {
            phrase_key: standing.held.following.phrase_key,
            secret,
            number: standing.number(),
            counting: &standing.counting,
        }
    }

    fn channel(&self) -> Result<[u8; 32], PersonError> {
        Ok(derive::channel_id(self.secret)?)
    }

    fn slot_of(&self, name: &str) -> Result<[u8; 32], PersonError> {
        Ok(slot_id(&derive::slot_key(self.secret)?, name))
    }

    fn judges(&self, one: &Version, held: Option<&Version>, agreed: Option<i64>) -> Judged {
        let held = held.map(|held| &held.value);
        judge(&self.phrase_key, &one.name, &one.value, held, agreed)
    }

    fn in_slot(&self, conn: &Connection, slot: &[u8; 32]) -> Result<InSlot, PersonError> {
        let stored = entries::slot_entries(conn, &self.channel()?, slot)?;
        let all: Vec<Version> = stored
            .iter()
            .filter(|entry| self.counting.counts(&entry.author))
            .filter_map(|entry| version_of(entry, entry.open(self.secret).ok()?, self.number))
            .filter(|one| is_judged(&one.name))
            .collect();
        let counts = all.first().and_then(|first| {
            let values = all.iter().map(|one| &one.value);
            which_counts(&self.phrase_key, &first.name, values)
        });
        Ok(InSlot { all, counts })
    }

    /// Judge `entry`, of a key that counts, before the store has it. What is
    /// refused is not stored, and [`Self::stays`] sees to what the device holds.
    ///
    /// **An entry of the very value that is held is stored:** so the store knows
    /// that another device has sent it, and a copy that this one carried is not
    /// sent as well ([`crate::at_relays`]).
    pub(crate) fn at_the_door(
        &self,
        conn: &Connection,
        identity: &NodeIdentity,
        entry: &CheckedEntry,
        when: When,
    ) -> Result<AtTheDoor, PersonError> {
        let opened = entry.open(self.secret).ok();
        if opened.as_ref().is_some_and(|it| !is_judged(&it.name)) {
            return Ok(AtTheDoor::NotOurs);
        }
        let there = self.in_slot(conn, &entry.slot)?;
        if opened.is_none() && there.held().is_none() {
            // Nobody can say which name it is under.
            return Ok(AtTheDoor::NotOurs);
        }
        let came = opened.and_then(|inside| version_of(entry, inside, self.number));
        let judged = match &came {
            Some(came) => self.judges(came, there.held(), when.agreed),
            None => Judged::DoesNotStand,
        };
        if judged == Judged::Later {
            let has_place = there.held().is_some() || self.has_place(conn, &entry.slot)?;
            return Ok(match has_place {
                true => AtTheDoor::Takes,
                false => AtTheDoor::Refused(NotTaken::SecretsFull),
            });
        }
        if let Some(held) = there.held() {
            if came.is_some_and(|came| came.value == held.value) {
                return Ok(AtTheDoor::Takes);
            }
            self.stays(conn, identity, &there, entry, when.now)?;
        }
        say_in_the_log(&judged, entry, when.now);
        Ok(AtTheDoor::Refused(NotTaken::OfTheLock(judged)))
    }

    /// The door refused `entry` for the band that it stands in, whatever it says.
    pub(crate) fn refused(
        &self,
        conn: &Connection,
        identity: &NodeIdentity,
        entry: &CheckedEntry,
        now: i64,
    ) -> Result<(), PersonError> {
        let there = self.in_slot(conn, &entry.slot)?;
        self.stays(conn, identity, &there, entry, now)
    }

    /// `refused` came in with another value than what counts in `there`. See to it
    /// that each relay has what counts (see the module's documentation).
    fn stays(
        &self,
        conn: &Connection,
        identity: &NodeIdentity,
        there: &InSlot,
        refused: &CheckedEntry,
        now: i64,
    ) -> Result<(), PersonError> {
        let Some(held) = there.held() else {
            return Ok(());
        };
        let (channel, own) = (self.channel()?, identity.public_key());
        let mine = entries::author_entry(conn, &channel, &refused.slot, &own)?;
        let by_own_key = refused.author == own;
        let took_the_place = match by_own_key {
            // Another entry than this device's last, and no older one.
            true => mine.as_ref().is_none_or(|mine| {
                refused.rev >= mine.entry.rev && refused.id() != mine.entry.id()
            }),
            false => {
                let its_last = there.said_by(&refused.author);
                its_last.is_some_and(|its| refused.rev >= its.rev)
            }
        };
        if !took_the_place {
            return Ok(());
        }
        if !by_own_key && there.said_by(&own).is_some() {
            // It can be one that was carried, and passed over at each relay for
            // the entry that is gone from there.
            if let Some(mine) = mine
                && mine.seq <= kept_rows::carried_up_to(conn)?
            {
                kept_rows::sent_after_all(conn, &channel, mine.seq, true)?;
            }
            return Ok(());
        }
        // A relay takes nothing of this key's below what it has of it.
        let above = by_own_key.then_some(refused.rev);
        self.writes(conn, identity, held, above, now)?;
        Ok(())
    }

    /// Store `entry`, which [`Self::at_the_door`] takes. The store keeps the last
    /// entry of each key. Where that key's last one here says another thing, it
    /// makes way: there are two that write with one key, and what counts goes by
    /// no revision. Of this device's own key, which a relay takes nothing of below
    /// the last, the device writes it above.
    pub(crate) fn stores(
        &self,
        conn: &Connection,
        identity: &NodeIdentity,
        entry: &CheckedEntry,
        now: i64,
    ) -> Result<Outcome, PersonError> {
        let (channel, slot) = (self.channel()?, &entry.slot);
        let last = entries::author_entry(conn, &channel, slot, &entry.author)?;
        let came = version_of(entry, entry.open(self.secret)?, self.number);
        if let (Some(last), Some(came)) = (last, came)
            && last.entry.rev >= entry.rev
        {
            let says = last.entry.check()?.open(self.secret).ok();
            if says.is_none_or(|says| says.value != came.value) {
                if entry.author == identity.public_key() {
                    self.writes(conn, identity, &came, None, now)?;
                    return Ok(Outcome::Stored);
                }
                entries::remove_author_row(conn, &channel, slot, &entry.author, &[])?;
            }
        }
        Ok(entries::store(conn, entry, now)?)
    }

    /// The store took `entry`: it is noted as an arrival from the device whose
    /// opener wrote it, for the cut of a removal ([`cut_of`]). An opener's record,
    /// and what the phrase wrote, come from no device that can be removed.
    pub(crate) fn arrives(
        &self,
        conn: &Connection,
        entry: &CheckedEntry,
        generation: &Change,
        before: &Before,
        now: i64,
    ) -> Result<(), PersonError> {
        let inside = entry.open(self.secret)?;
        match writer(&self.phrase_key, &inside.name, &inside.value) {
            Some(from) => arrivals::noted_by_its_word(
                conn,
                &from,
                entry,
                self.secret,
                generation,
                before,
                now,
            ),
            None => Ok(()),
        }
    }

    /// The store has something new in `slot` that counts there. What others signed
    /// that says another thing goes from it. Where this device's own last entry
    /// says another, and is read above, the device writes what counts over it.
    pub(crate) fn settles(
        &self,
        conn: &Connection,
        identity: &NodeIdentity,
        slot: &[u8; 32],
        now: i64,
    ) -> Result<(), PersonError> {
        let (channel, own) = (self.channel()?, identity.public_key());
        let there = self.in_slot(conn, slot)?;
        let Some(held) = there.held() else {
            return Ok(());
        };
        let (mut top, mut own_other) = (0, None);
        for entry in entries::slot_entries(conn, &channel, slot)? {
            if there.said_by(&entry.author).is_some() {
                top = top.max(entry.rev);
            } else if entry.author == own {
                own_other = Some(entry.rev);
            } else {
                entries::remove_author_row(conn, &channel, slot, &entry.author, &[])?;
            }
        }
        if own_other.is_some_and(|own| own >= top)
            && !self.writes(conn, identity, held, None, now)?
        {
            // Nothing goes above it. No relay takes anything of this key's there
            // until the next change, and the store reads what counts.
            entries::remove_author_row(conn, &channel, slot, &own, &[])?;
        }
        Ok(())
    }

    /// Write what `version` says as this device's own entry, above what it wrote
    /// there before, and above `above`. Returns whether there was a revision for
    /// it: where a band has none, it is for the next change of devices.
    fn writes(
        &self,
        conn: &Connection,
        identity: &NodeIdentity,
        version: &Version,
        above: Option<u64>,
        now: i64,
    ) -> Result<bool, PersonError> {
        let (channel, slot) = (self.channel()?, self.slot_of(&version.name)?);
        let own = entries::author_entry(conn, &channel, &slot, &identity.public_key())?;
        let above = above.max(own.map(|own| own.entry.rev));
        let Some(rev) = next_under(above, self.number) else {
            return Ok(false);
        };
        let entry = carried_entry_at(identity, self.secret, version, rev)?;
        if entries::store(conn, &entry, now)? != Outcome::Stored {
            return Err(PersonError::Held(
                "the store holds an entry of this device's above its last one".into(),
            ));
        }
        Ok(true)
    }

    /// Whether there is a place for one more name of the lock's, in `slot`: they
    /// have `SECRETS_LOCKED_MAX` above those that any name can have, so no flood
    /// of others keeps one out.
    fn has_place(&self, conn: &Connection, slot: &[u8; 32]) -> Result<bool, PersonError> {
        let channel = self.channel()?;
        Ok(entries::slot_is_held(conn, &channel, slot)?
            || entries::slots_held(conn, &channel)? < SECRETS_HELD_MAX + SECRETS_LOCKED_MAX)
    }
}

/// Said once a minute at most: a device that was taken over can sign thousands.
fn say_in_the_log(judged: &Judged, entry: &CheckedEntry, now: i64) {
    static SAID: AtomicI64 = AtomicI64::new(0);
    let why = match judged {
        Judged::Later | Judged::NotLater => return,
        Judged::NotYet { .. } => "is dated more than a day ahead, and does not count yet",
        Judged::DoesNotStand => "was signed by nobody who may set one, and is not kept",
    };
    if now.saturating_sub(SAID.swap(now, Ordering::Relaxed)) >= 60 {
        tracing::warn!(
            by = %hex::encode(&entry.author[..4]),
            "secrets: a value or an opener that another device sent {why}"
        );
    }
}

/// The device whose opener wrote the value `value`, by its own word.
fn writer(phrase_key: &[u8; 32], name: &str, value: &Value) -> Option<[u8; 32]> {
    stands_by(phrase_key, name, value)?
}

/// Whether `value` stands under `name`, and then the device whose opener wrote it:
/// `None` for an opener's record, and for what the phrase wrote.
fn stands_by(phrase_key: &[u8; 32], name: &str, value: &Value) -> Option<Option<[u8; 32]>> {
    if name.starts_with(SECRET_OPENER_PREFIX) {
        return Opener::read(phrase_key, name, value.bytes()).map(|_| None);
    }
    let native = Native::read(phrase_key, name, value.bytes())?;
    Some(native.writer().device().copied())
}

/// Whose opener wrote what the entries of a channel say, for the channel of the
/// lock's names. Of any other it says nothing.
pub(crate) struct Writers(Option<[u8; 32]>);

impl Writers {
    /// `name` is the channel's.
    pub(crate) fn of(conn: &Connection, name: Option<&str>) -> Result<Self, PersonError> {
        let held = match name {
            Some(SECRETS_CHANNEL_NAME) => held(conn)?,
            _ => None,
        };
        Ok(Self(held.map(|held| held.following.phrase_key)))
    }

    /// The device whose opener wrote the value in `entry`.
    pub(crate) fn writer(&self, secret: &[u8; 32], entry: &CheckedEntry) -> Option<[u8; 32]> {
        let phrase_key = self.0.as_ref()?;
        let inside = entry.open(secret).ok()?;
        writer(phrase_key, &inside.name, &inside.value)
    }

    /// Add to `versions`, which a command or a recovery read in the change `read` by
    /// the signers of the entries, what stands there under the lock's names **whoever
    /// signed the entry.** `takes` says whether it is wanted, by the device whose
    /// opener wrote it: `None` for an opener's record, and for what the phrase wrote.
    ///
    /// At a change the first device to carry a value signs it, and the others hold
    /// theirs back. So the only entry of an honest value can be that of a thief, and
    /// the only entry of his that of an honest device.
    ///
    /// It checks signatures, for thousands of entries where a thief wrote them, and
    /// needs no store for it.
    pub(crate) fn adds(
        &self,
        read: &Generation,
        versions: &mut Vec<Version>,
        takes: impl Fn(Option<&[u8; 32]>) -> bool,
    ) {
        let Some(phrase_key) = &self.0 else {
            return;
        };
        for one in also_there(&read.entries, &read.secret, read.number, |_| true, None) {
            let is_it = |it: &Version| it.name == one.name && it.value == one.value;
            if versions.iter().any(is_it) {
                continue;
            }
            let stands = stands_by(phrase_key, &one.name, &one.value);
            if stands.is_some_and(|by| takes(by.as_ref())) {
                versions.push(one);
            }
        }
    }
}

/// The keys that the cut judges, and the chains that it reads.
type BroughtBy<'a> = (Vec<[u8; 32]>, Vec<Option<&'a [Link]>>);

/// Who brought `version`, of the channel of `name`, for the cut of a carry by
/// command ([`Cuts::leaves_out`]): the keys that signed its entries, and their
/// chains. **Of a value of the lock's it is the device whose opener wrote it,** and
/// no chain.
pub(crate) fn brought_by<'a>(
    conn: &Connection,
    name: &str,
    version: &'a Version,
) -> Result<BroughtBy<'a>, PersonError> {
    let held = match is_of(name, version) {
        true => held(conn)?,
        false => None,
    };
    if let Some(held) = held {
        let writer = writer(&held.following.phrase_key, &version.name, &version.value);
        return Ok((writer.into_iter().collect(), Vec::new()));
    }
    let entries = version.entries.iter();
    let chains = entries.clone().map(|one| one.chain.as_deref());
    Ok((entries.map(|one| one.author).collect(), chains.collect()))
}

// ── At a change of devices ───────────────────────────────────────────

/// What the cut of a removal leaves of `slot`, of the channel whose secret is
/// `secret`, where it holds a value or an opener (decision 2026-10-24 (removal),
/// rule 7). `None` for any other slot, and `Some(None)` where nothing is cut.
///
/// **It goes by whose opener wrote the value,** and by no signature on an entry
/// ([`arrivals::noted_by_its_word`]). What the removed device's opener set in its
/// last ten minutes is taken back, to the value from before it. What another set
/// over that stays: a person who loses a laptop sets new values first, and then
/// removes it.
pub(crate) fn cut_of(
    conn: &Connection,
    cuts: &Cuts,
    secret: &[u8; 32],
    slot: &[u8; 32],
    (events, dropped): (&[Stored], &[Dropped]),
) -> Result<Option<Option<FileCut>>, PersonError> {
    let Some(held) = held(conn)? else {
        return Ok(None);
    };
    let phrase_key = held.following.phrase_key;
    let mut there: Vec<Version> = Vec::new();
    for entry in entries::slot_entries(conn, &derive::channel_id(secret)?, slot)? {
        there.extend(arrivals::version_of(&entry, secret)?.filter(is_the_locks));
    }
    let values = there.iter().map(|one| &one.value);
    let name = there.first().map(|one| one.name.as_str());
    let Some(at) = name.and_then(|name| which_counts(&phrase_key, name, values)) else {
        return Ok(None);
    };
    let by = |version: &Version| writer(&phrase_key, &version.name, &version.value);
    // Whether what the device `by` wrote, and came here so, is cut.
    let is_cut = |by: Option<[u8; 32]>, generation: Change, at: i64| {
        let cut = by.and_then(|by| cuts.of_key(&by));
        cut.is_some_and(|cut| cuts.cuts(cut, &generation, at))
    };
    // Back from what counts, one value at a time, for as long as each is cut.
    let mut writer = by(&there[at]);
    let mut left = None;
    let kept = events.iter().map(|event| {
        let signed = |by: &[u8; 32]| {
            let signer = Link::signer_of(by);
            event.arrivals.iter().any(|one| one.signer == signer)
        };
        let (place, change) = (Some(event.place), (event.number, event.hash));
        (Some(signed), place, change, event.stored_at, &event.before)
    });
    let kept: Vec<_> = kept.collect();
    let went = dropped.iter().map(|went| {
        let change = (went.number, went.hash);
        (None, None, change, went.newest_at, &went.before)
    });
    for (signed, place, change, at, before) in went.chain(kept).rev() {
        let is_its = match (&signed, &writer) {
            (Some(signed), Some(by)) => signed(by),
            (None, _) => true,
            (_, None) => false,
        };
        if !is_its || !is_cut(writer, change, at) {
            break;
        }
        let target = match before {
            Some(before) => arrivals::version_of(before, secret)?,
            None => None,
        };
        writer = target.as_ref().and_then(by);
        left = Some(FileCut { place, at, target });
    }
    Ok(Some(left))
}

/// What of the lock's goes along to the change of `statement`, as the carry asks
/// of each version (`Carry::channel`), those held longest first. `None` for a
/// name that is not the lock's.
///
/// - **A value goes along whoever signed it,** also a device that is removed now:
///   it stands by the phrase's key alone (rule 1). What such a device's opener set
///   in its last ten minutes is cut ([`cut_of`]). At most `SECRETS_MAX`, removed
///   ones among them.
/// - **An opener goes along where its device stays,** and the person's own always
///   does (rule 3). This is where a removal takes one out.
pub(crate) fn goes_along(statement: &Statement) -> impl Fn(&Version) -> Option<bool> + '_ {
    let (values, openers) = (Cell::new(0), Cell::new(0));
    let one_more = |of: &Cell<usize>, most: usize| {
        of.set(of.get() + 1);
        of.get() <= most
    };
    move |version| {
        if !is_judged(&version.name) {
            return None;
        }
        let bytes = version.value.bytes();
        let phrase_key = &statement.phrase_key;
        Some(match version.name.starts_with(SECRET_OPENER_PREFIX) {
            true => {
                let opener = Opener::read(phrase_key, &version.name, bytes);
                let stays = |device: &[u8; 32]| statement.lists(device);
                opener.is_some_and(|one| one.word().device().is_none_or(stays))
                    && one_more(&openers, SECRET_OPENERS_MAX)
            }
            false => {
                Native::read(phrase_key, &version.name, bytes).is_some()
                    && one_more(&values, SECRETS_MAX)
            }
        })
    }
}

// ── A carry by command, and the look of a recovery ───────────────────

/// What else than `current` stands under a name of the lock's among `held`, entries
/// that a relay handed. A slot is read by its revisions, and
/// what counts can stand below an old value, or below what nobody signed. So a
/// carry judges each ([`brought`]).
pub(crate) fn also_there(
    held: &[CheckedEntry],
    secret: &[u8; 32],
    number: u64,
    reads: impl Fn(&[u8; 32]) -> bool,
    current: Option<&Version>,
) -> Vec<Version> {
    let mut others: Vec<Version> = held
        .iter()
        .filter(|entry| reads(&entry.author))
        .filter_map(|entry| version_of(entry, entry.open(secret).ok()?, number))
        .filter(is_the_locks)
        .collect();
    // Those of the current version are in it.
    others.retain(|one| {
        let is_it = |it: &Version| it.rev == one.rev && it.value == one.value;
        !current.is_some_and(is_it)
    });
    others
}

/// Whether `version` can be one of the lock's: no text and no delete is. A memory
/// file can be under such a name, and is a text.
fn is_the_locks(version: &Version) -> bool {
    is_judged(&version.name) && matches!(version.value, Value::Other(_))
}

/// Whether `version`, of the channel of `name`, is one that the lock judges.
pub(crate) fn is_of(name: &str, version: &Version) -> bool {
    name == SECRETS_CHANNEL_NAME && is_judged(&version.name)
}

/// Whether `entry`, of the channel whose secret is `secret`, is under a name that is
/// not the lock's. So is one that nobody can read.
pub(crate) fn is_another(secret: &[u8; 32], entry: &CheckedEntry) -> bool {
    let inside = entry.open(secret).ok();
    inside.is_none_or(|inside| !is_judged(&inside.name))
}

/// Whether this device has such an entry in the channel whose secret is `secret`.
pub(crate) fn has_another(conn: &Connection, secret: &[u8; 32]) -> Result<bool, PersonError> {
    let channel = derive::channel_id(secret)?;
    for slot in entries::channel_slots(conn, &channel)? {
        let there = entries::slot_entries(conn, &channel, &slot)?;
        if there.iter().any(|entry| is_another(secret, entry)) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// What sets two versions of one name apart where a carry takes the newest of each
/// name: under a name of the lock's nothing but the judge says which that is.
pub(crate) fn apart(version: &Version) -> Option<[u8; 32]> {
    is_the_locks(version)
        .then(|| version.value.hash())
        .flatten()
}

/// Of `versions`, read of the channel of `name`, those that a person is shown and
/// that are taken for them: under each name of the lock's the one that counts.
/// Everything else is as it was.
pub(crate) fn one_of_each<T>(
    conn: &Connection,
    name: &str,
    versions: Vec<(Version, T)>,
    agreed: Option<i64>,
) -> Result<Vec<(Version, T)>, PersonError> {
    let Some(held) = held(conn)?.filter(|_| name == SECRETS_CHANNEL_NAME) else {
        return Ok(versions);
    };
    let phrase_key = held.following.phrase_key;
    let comes = |(one, _): &(Version, T)| {
        judge(&phrase_key, &one.name, &one.value, None, agreed) == Judged::Later
    };
    let mut of_a_name: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (at, one) in versions.iter().enumerate() {
        if is_judged(&one.0.name) && comes(one) {
            of_a_name.entry(&one.0.name).or_default().push(at);
        }
    }
    let counts = |(name, all): (&str, Vec<usize>)| {
        let values = all.iter().map(|at| &versions[*at].0.value);
        Some(all[which_counts(&phrase_key, name, values)?])
    };
    let counts: BTreeSet<usize> = of_a_name.into_iter().filter_map(counts).collect();
    let mut at = 0..versions.len();
    Ok(versions
        .into_iter()
        .filter(|(one, _)| {
            let counts = at.next().is_some_and(|at| counts.contains(&at));
            counts || !is_judged(&one.name)
        })
        .collect())
}

/// Judge `version`, which a carry read in the channel of `name`, in an earlier
/// change at a relay, and bring it in where it counts, as this device's own
/// entry; or with no `identity` only say what would become of it. `None` where
/// that is not the lock's to say.
///
/// **It goes by the judge, and not by whether the channel has the name:** a value
/// that is later than the one held comes in. But what a removed device signed,
/// which a person asks for with the phrase, comes in only where there is nothing
/// ([`Rule::EmptySlots`]). An opener whose device does not count stays out.
pub(crate) fn brought(
    conn: &Connection,
    identity: Option<&NodeIdentity>,
    (name, version, rule): (&str, &Version, Rule),
    (standing, secret): (&Standing, &[u8; 32]),
    when: When,
) -> Result<Option<Brought>, PersonError> {
    if !is_of(name, version) {
        return Ok(None);
    }
    let lock = Lock::of(standing, secret);
    let slot = lock.slot_of(&version.name)?;
    let there = lock.in_slot(conn, &slot)?;
    if lock.judges(version, there.held(), when.agreed) != Judged::Later {
        return Ok(Some(Brought::Held));
    }
    let opener = Opener::read(&lock.phrase_key, &version.name, version.value.bytes());
    let device = opener
        .as_ref()
        .and_then(|opener| opener.word().device().copied());
    if device.is_some_and(|device| !standing.counting.counts(&device)) {
        return Ok(Some(Brought::Held));
    }
    if there.held().is_some() && rule == Rule::EmptySlots {
        return Ok(Some(Brought::Above));
    }
    if there.held().is_none() && !lock.has_place(conn, &slot)? {
        return Ok(Some(Brought::Held));
    }
    let Some(identity) = identity else {
        return Ok(Some(Brought::Carried));
    };
    if !lock.writes(conn, identity, version, None, when.now)? {
        return Ok(Some(Brought::Higher));
    }
    lock.settles(conn, identity, &slot, when.now)?;
    Ok(Some(Brought::Carried))
}

/// A value that the cut kept out of a recovery, since the opener of a device that it
/// takes nothing from wrote it: who stole an opener can date a value as they like.
/// `cordelia sync carry :secrets --from` that device brings it in, on the person's
/// yes, where there is no other under its name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LeftOut {
    pub(crate) name: String,
    /// When it says that it was set.
    pub(crate) date: u64,
    pub(crate) by: [u8; 32],
    /// Whether an earlier one, of another device, came in.
    pub(crate) has_another: bool,
}

/// Of `cut`, which the cut kept out of a recovery, what a person is to hear of, once
/// the rest came in: of each device the last value that it wrote under each name,
/// where that would count beside what is held here.
pub(crate) fn left_out(
    conn: &Connection,
    cut: Vec<Version>,
    when: When,
) -> Result<Vec<LeftOut>, PersonError> {
    let standing = Standing::to_write(conn)?;
    let secret = standing.name_secret(conn, SECRETS_CHANNEL_NAME)?;
    let lock = Lock::of(&standing, &secret);
    let mut of_each: BTreeMap<[u8; 32], Vec<(Version, ())>> = BTreeMap::new();
    for one in cut {
        if let Some(by) = writer(&lock.phrase_key, &one.name, &one.value) {
            of_each.entry(by).or_default().push((one, ()));
        }
    }
    // By this machine's clock where no other is known: it is only told.
    let agreed = when.agreed.or(Some(when.now));
    let mut left = Vec::new();
    for (by, wrote) in of_each {
        for (one, ()) in one_of_each(conn, SECRETS_CHANNEL_NAME, wrote, agreed)? {
            let there = lock.in_slot(conn, &lock.slot_of(&one.name)?)?;
            let native = Native::read(&lock.phrase_key, &one.name, one.value.bytes());
            if let Some(native) = native
                && lock.judges(&one, there.held(), agreed) == Judged::Later
            {
                left.push(LeftOut {
                    date: native.date(),
                    name: one.name,
                    by,
                    has_another: there.held().is_some(),
                });
            }
        }
    }
    left.sort_by(|one, other| (&one.name, one.by).cmp(&(&other.name, other.by)));
    Ok(left)
}

// ── What the commands call ───────────────────────────────────────────

/// What became of a record that this device was to keep ([`keep`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kept {
    Yes,
    /// It does not count here, and nothing was written.
    Not(Judged),
    /// There are as many values, or as many openers, as there can be.
    NoRoom,
    /// No revision is left under the name until the next change of devices.
    OutOfReach,
}

/// Keep `record` under `name` in the channel, as this device's own entry: a
/// value's, or a removed one's, or an opener's (`cordelia_crypto::native_lock`).
/// Whoever made it held the opener's seed or the phrase. This device judges it as
/// one that comes from anywhere.
pub fn keep(
    conn: &Connection,
    identity: &NodeIdentity,
    name: &str,
    record: Vec<u8>,
    when: When,
) -> Result<Kept, PersonError> {
    in_one(conn, || {
        let standing = Standing::to_write(conn)?;
        let secret = standing.name_secret(conn, SECRETS_CHANNEL_NAME)?;
        let lock = Lock::of(&standing, &secret);
        let slot = lock.slot_of(name)?;
        let there = lock.in_slot(conn, &slot)?;
        let mut version = Version {
            rev: 0,
            name: name.into(),
            value: Value::Other(record),
            entries: vec![VersionEntry {
                id: [0; 32],
                author: identity.public_key(),
                chain: Some(Vec::new()),
            }],
        };
        match lock.judges(&version, there.held(), when.agreed) {
            Judged::Later => {}
            judged => return Ok(Kept::Not(judged)),
        }
        match there.held() {
            Some(over) => {
                let from = &over.entries[0];
                let chain = chain::written_over(&over.value, &from.author, from.chain.as_deref());
                version.entries[0].chain = Some(chain);
            }
            None => {
                let (prefix, most) = match name.starts_with(SECRET_OPENER_PREFIX) {
                    true => (SECRET_OPENER_PREFIX, SECRET_OPENERS_MAX),
                    false => (SECRET_VALUE_PREFIX, SECRETS_MAX),
                };
                if under(conn, &lock, prefix)?.len() >= most {
                    return Ok(Kept::NoRoom);
                }
            }
        }
        if !lock.writes(conn, identity, &version, None, when.now)? {
            return Ok(Kept::OutOfReach);
        }
        lock.settles(conn, identity, &slot, when.now)?;
        Ok(Kept::Yes)
    })
}

/// What counts under each name of the lock's that begins with `prefix`. Of an
/// opener only one whose device counts, or that is the person's own.
fn under(
    conn: &Connection,
    lock: &Lock<'_>,
    prefix: &str,
) -> Result<BTreeMap<String, Vec<u8>>, PersonError> {
    let mut all = BTreeMap::new();
    for slot in entries::channel_slots(conn, &lock.channel()?)? {
        let there = lock.in_slot(conn, &slot)?;
        let Some(held) = there.held().filter(|held| held.name.starts_with(prefix)) else {
            continue;
        };
        let opener = Opener::read(&lock.phrase_key, &held.name, held.value.bytes());
        let counts = |device: &[u8; 32]| lock.counting.counts(device);
        if opener.is_none_or(|one| one.word().device().is_none_or(counts)) {
            all.insert(held.name.clone(), held.value.bytes().to_vec());
        }
    }
    Ok(all)
}

/// The record that counts under `name`, as this device holds it.
pub fn record(conn: &Connection, name: &str) -> Result<Option<Vec<u8>>, PersonError> {
    let standing = Standing::of(conn)?;
    let secret = standing.name_secret(conn, SECRETS_CHANNEL_NAME)?;
    let lock = Lock::of(&standing, &secret);
    let there = lock.in_slot(conn, &lock.slot_of(name)?)?;
    Ok(there.held().map(|held| held.value.bytes().to_vec()))
}

/// The secret of the channel `:secrets`, in the generation applied: for a test
/// that writes there as another program would.
#[doc(hidden)]
pub fn channel_secret(conn: &Connection) -> Result<[u8; 32], PersonError> {
    Standing::of(conn)?.name_secret(conn, SECRETS_CHANNEL_NAME)
}

/// Whom a value is sealed to now (rule 3): the phrase, and each opener whose
/// device counts under the change that this device applied.
pub fn openers(conn: &Connection) -> Result<Vec<Opener>, PersonError> {
    let standing = Standing::of(conn)?;
    let secret = standing.name_secret(conn, SECRETS_CHANNEL_NAME)?;
    let lock = Lock::of(&standing, &secret);
    let records = under(conn, &lock, SECRET_OPENER_PREFIX)?;
    Ok(records
        .iter()
        .filter_map(|(name, record)| Opener::read(&lock.phrase_key, name, record))
        .collect())
}

#[cfg(test)]
mod tests;
