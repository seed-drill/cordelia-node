//! The native lock at each door where an entry comes in (decision 2026-12-22
//! (native lock), rule 4).
//!
//! The values that Cordelia keeps itself stand in the channel `:secrets` under
//! `value/`, and the openers that they are sealed to under `opener/`. **What
//! counts there is what [`judge`] says.** It goes by the records' own dates and by
//! the phrase's public key: so it is the same on every device, with no chip too.
//! **And whose a value is, is what the record says of who set it** ([`Stands`]),
//! and never who signed the entry. A device can sign the value of another again.
//!
//! - **At the door** (`take.rs`): an entry that does not stand, or that is no later
//!   than what the device holds, is not stored, an ordinary delete among them
//!   ([`Lock::at_the_door`]).
//! - **At a change of devices** (`person.rs`, [`Lock::goes_along`]): what a removed
//!   device set, where it came in its last ten minutes, is taken back. Every other value
//!   goes along, and each opener whose device stays.
//! - **A carry by command, and the look of a recovery** (`carry.rs`): what the
//!   relays have of an earlier change ([`last_set`]) comes in where it counts
//!   ([`brought`]).
//!
//! **A revision says nothing here but which entry of one key is its last.** A relay
//! keeps that one, and so does the store. The store of a device holds an entry in a slot
//! that says what counts, and at most this device's own last one beside it, which says
//! the same or stands below it: so whatever reads the slot by its revisions reads what
//! counts.
//!
//! Plain functions over the node's database and the device's own key. Nothing
//! here opens a value, and nothing here sends anything.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Deref;
use std::sync::atomic::{AtomicI64, Ordering};

use rusqlite::Connection;

use cordelia_core::protocol::{
    SECRET_ASKS_NOTHING, SECRET_OPENERS_CARRIED_MAX, SECRET_OPENERS_MAX, SECRET_VALUE_PREFIX,
    SECRETS_CHANNEL_NAME, SECRETS_HELD_MAX, SECRETS_LOCKED_MAX, SECRETS_MAX,
};
use cordelia_core::revision::{may_be_under, next_under};
use cordelia_core::secrets::SecretName;
use cordelia_crypto::derive;
use cordelia_crypto::entry::{CheckedEntry, Entry, Inside, Link, Value};
use cordelia_crypto::identity::NodeIdentity;
use cordelia_crypto::native_lock::{Judged, Native, Opener, Stands, What, is_judged, judge};
use cordelia_crypto::slots::slot_id;
use cordelia_crypto::statement::Statement;
use cordelia_crypto::version::{Version, VersionEntry};
use cordelia_storage::entries::{self, Outcome};

use crate::arrivals::{self, FileCut};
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

/// What counts in one slot, as the store has it.
struct Held {
    entry: CheckedEntry,
    version: Version,
    stands: Stands,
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

/// What stands in `entry`, under one of the lock's names in the channel whose secret
/// is `secret`, under the statement numbered `number`.
fn read(
    phrase_key: &[u8; 32],
    secret: &[u8; 32],
    number: u64,
    entry: &CheckedEntry,
) -> Option<(Version, Stands)> {
    let inside = entry.open(secret).ok().filter(|it| is_judged(&it.name))?;
    let version = version_of(entry, inside, number)?;
    let stands = Stands::read(phrase_key, &version.name, &version.value)?;
    Some((version, stands))
}

/// What [`Lock::at_the_door`] says of an entry.
pub(crate) enum AtTheDoor {
    /// It is under no name of the lock's: the channel's other rules are asked.
    NotOurs,
    /// It counts: [`Lock::takes`] stores it.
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

    fn read(&self, entry: &CheckedEntry) -> Option<(Version, Stands)> {
        read(&self.phrase_key, self.secret, self.number, entry)
    }

    fn channel(&self) -> Result<[u8; 32], PersonError> {
        Ok(derive::channel_id(self.secret)?)
    }

    fn slot_of(&self, name: &str) -> Result<[u8; 32], PersonError> {
        Ok(slot_id(&derive::slot_key(self.secret)?, name))
    }

    /// What counts in `slot`, by the order of [`judge`]. Each was judged when it
    /// came, so no time is asked.
    fn held(&self, conn: &Connection, slot: &[u8; 32]) -> Result<Option<Held>, PersonError> {
        let stored = entries::slot_entries(conn, &self.channel()?, slot)?.into_iter();
        let all = stored
            .filter(|entry| self.counting.counts(&entry.author))
            .filter_map(|entry| {
                let (version, stands) = self.read(&entry)?;
                Some(Held {
                    entry,
                    version,
                    stands,
                })
            });
        Ok(all.max_by_key(|one| one.stands.place))
    }

    /// Judge `entry`, of a key that counts, before the store has it.
    ///
    /// **What says only what is held is not stored either.** So this device sends
    /// its own copy after a change, whoever sent one before: a value stands nowhere
    /// but in this channel, and the one copy at a relay could be a thief's, who
    /// writes over it.
    ///
    /// **An entry of this device's own key** can be one that the device does not have: it
    /// was put back from a backup, or two machines have one key. A relay takes nothing of a
    /// key below the last that it has of it. So what counts is what the last entry of this
    /// key says, wherever it is:
    ///
    /// - it says what is held: it is stored, and nothing is written. (Two machines with one
    ///   key would else write above each other for ever.)
    /// - it counts over what is held: it is stored, and where its revision is too low for
    ///   that, the device writes it above its last one ([`Self::takes`]);
    /// - it says anything else, above this device's last one: the device writes what is held
    ///   above it. Not where it is only dated ahead: it counts when its day comes.
    pub(crate) fn at_the_door(
        &self,
        conn: &Connection,
        identity: &NodeIdentity,
        entry: &CheckedEntry,
        when: When,
    ) -> Result<AtTheDoor, PersonError> {
        let inside = entry.open(self.secret).ok();
        if inside.as_ref().is_some_and(|it| !is_judged(&it.name)) {
            return Ok(AtTheDoor::NotOurs);
        }
        let held = self.held(conn, &entry.slot)?;
        if inside.is_none() && held.is_none() {
            // Nobody can say which name it is under.
            return Ok(AtTheDoor::NotOurs);
        }
        let came = self.read(entry);
        let came = came.as_ref().map(|(_, stands)| stands);
        let judged = judge(came, held.as_ref().map(|held| &held.stands), when.agreed);
        if judged == Judged::Later {
            let what = came.map(|came| came.what);
            let has_place = held.is_some() || self.has_place(conn, &entry.slot, what)?;
            return Ok(match has_place {
                true => AtTheDoor::Takes,
                false => AtTheDoor::Refused(NotTaken::SecretsFull),
            });
        }
        let own = identity.public_key();
        if entry.author == own
            && !matches!(judged, Judged::NotYet { .. })
            && let Some(held) = &held
        {
            let mine = entries::author_entry(conn, &entry.channel, &entry.slot, &own)?;
            let is_above = |mine: &Entry| entry.rev >= mine.rev && entry.id() != mine.id();
            if came.is_some_and(|came| came.place == held.stands.place) {
                entries::store(conn, entry, when.now)?;
            } else if mine.is_none_or(|mine| is_above(&mine.entry)) {
                self.writes(conn, identity, &held.version, Some(entry.rev), when.now)?;
            }
        }
        say_in_the_log(&judged, entry, when.now);
        Ok(AtTheDoor::Refused(NotTaken::OfTheLock(judged)))
    }

    /// Store `entry`, which [`Self::at_the_door`] takes, in the generation
    /// `generation`, and note that it came from the device that set the value, for the
    /// cut of a removal ([`Self::cut_of`]).
    ///
    /// **A value that is only sealed again is no arrival.** After a theft a person adds a
    /// new machine, sets it up, and removes the lost one within the same ten minutes. What
    /// that one set long before would else go back on every device to a seal that the new
    /// machine cannot open. Only the phrase can seal so, and what it seals it has opened.
    pub(crate) fn takes(
        &self,
        conn: &Connection,
        identity: &NodeIdentity,
        entry: &CheckedEntry,
        generation: &Change,
        now: i64,
    ) -> Result<Outcome, PersonError> {
        let held = self.held(conn, &entry.slot)?;
        let stored = entries::store(conn, entry, now)?;
        let Some((version, stands)) = self.read(entry) else {
            return Ok(stored);
        };
        if stored == Outcome::Stored {
            self.settles(conn, identity, &entry.slot, &version, now)?;
        } else if entry.author != identity.public_key()
            || !self.writes_over(conn, identity, &version, held.as_ref(), now)?
        {
            return Ok(stored);
        }
        let again = |held: &Held| stands.is_sealed_again(&held.stands);
        if !held.as_ref().is_some_and(again) {
            let before = held.as_ref().map(|held| &*held.entry);
            arrivals::noted_by_who_set_it(conn, &stands.by, entry, generation, before, now)?;
        }
        Ok(Outcome::Stored)
    }

    /// The store has `version` in `slot`, and it counts there. What others signed
    /// before goes from the store. Where this device's own last entry is read above
    /// it, the device writes `version` over that.
    fn settles(
        &self,
        conn: &Connection,
        identity: &NodeIdentity,
        slot: &[u8; 32],
        version: &Version,
        now: i64,
    ) -> Result<(), PersonError> {
        let (channel, own) = (self.channel()?, identity.public_key());
        for entry in entries::slot_entries(conn, &channel, slot)? {
            let is_own = entry.author == own;
            if entry.author == version.entries[0].author || (is_own && entry.rev < version.rev) {
                continue;
            }
            // Where nothing goes above its own, it goes too: no relay takes anything
            // of this key's there until the next change.
            if !is_own || !self.writes(conn, identity, version, None, now)? {
                entries::remove_author_row(conn, &channel, slot, &entry.author, &[])?;
            }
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

    /// Write `version`, which counts over what is `held` under its name, **above
    /// that**: so no other device has an entry of its own that is read above it, and none
    /// writes it once more. Above this device's own last entry alone where the other stands
    /// at the top of the band. Returns whether there was a revision for it.
    fn writes_over(
        &self,
        conn: &Connection,
        identity: &NodeIdentity,
        version: &Version,
        held: Option<&Held>,
        now: i64,
    ) -> Result<bool, PersonError> {
        let slot = self.slot_of(&version.name)?;
        let above = held.map(|held| held.version.rev);
        let written = self.writes(conn, identity, version, above, now)?
            || self.writes(conn, identity, version, None, now)?;
        if written && let Some(mine) = self.held(conn, &slot)? {
            self.settles(conn, identity, &slot, &mine.version, now)?;
        }
        Ok(written)
    }

    /// Whether there is a place for one more name of the lock's, in `slot`, which says `what`:
    /// they have `SECRETS_LOCKED_MAX` above those that any name can have, so no flood
    /// of others keeps one out.
    ///
    /// **An opener's record asks for no place, and nor does that of one that is gone.** Only
    /// the phrase makes either, so nobody can fill a device with them. Else a thief with a
    /// stolen opener would fill all places with values, and this device would never learn of a
    /// new opener: what it sets would have no copy for that one.
    fn has_place(
        &self,
        conn: &Connection,
        slot: &[u8; 32],
        what: Option<What>,
    ) -> Result<bool, PersonError> {
        if matches!(what, Some(What::Opener | What::Gone)) {
            return Ok(true);
        }
        let channel = self.channel()?;
        Ok(entries::slot_is_held(conn, &channel, slot)?
            || entries::slots_held(conn, &channel)? < SECRETS_HELD_MAX + SECRETS_LOCKED_MAX)
    }

    /// Everything that counts under a name of the lock's, as it came here. **Not where only the
    /// first count** ([`Self::in_order`]).
    fn all(&self, conn: &Connection) -> Result<Vec<Held>, PersonError> {
        let mut all = Vec::new();
        for slot in entries::channel_slots(conn, &self.channel()?)? {
            all.extend(self.held(conn, &slot)?);
        }
        Ok(all)
    }

    /// The same, in the one order that says which values are the first `SECRETS_MAX` on the
    /// device whose key is `own` ([`is_behind`]).
    fn in_order(&self, conn: &Connection, own: &[u8; 32]) -> Result<Vec<Held>, PersonError> {
        let mut all = self.all(conn)?;
        all.sort_by_key(|held| is_behind(&held.stands, own));
        Ok(all)
    }

    /// Whom a value that asks `asks` is sealed to now, of `all` ([`Opener::for_what_asks`]):
    /// of the openers that are the person's own or of a device that counts, and are not gone.
    fn openers(&self, all: &[Held], asks: u8) -> Vec<Opener> {
        let counts = |stands: &Stands| stands.is_the_persons || self.counting.counts(&stands.by);
        let read = |one: &Held| {
            let bytes = one.version.value.bytes();
            Opener::read(&self.phrase_key, &one.version.name, bytes)
        };
        let of_one = all.iter().filter(|one| counts(&one.stands));
        Opener::for_what_asks(asks, of_one.filter_map(read))
    }
}

/// **Which values are the first, wherever there can be more than `SECRETS_MAX`:** what the
/// device whose key is `own` set itself goes first, and then what was held longest. Whether
/// `stands` is behind what the device set. A change of devices goes by it, `cordelia secret
/// setup` and `list`, and the line that a session starts with.
///
/// What is held longest is no order by itself. A value that is set again, or sealed again, comes
/// to stand behind all others. So a thief who planted names would push out each that the person
/// sets after. Who set a value nobody but the phrase can say of another.
fn is_behind(stands: &Stands, own: &[u8; 32]) -> bool {
    stands.what == What::Value && stands.by != *own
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

/// Whether the door refused an entry for a date more than a day ahead.
pub(crate) fn is_dated_ahead(taken: &crate::take::Taken) -> bool {
    use crate::take::Taken::Refused;
    matches!(taken, Refused(NotTaken::OfTheLock(Judged::NotYet { .. })))
}

// ── At a change of devices ───────────────────────────────────────────

/// What a change of devices takes of the values that this device holds. **A value stands nowhere
/// else,** so a person is told of it before they say yes, and after ([`Lock::goes_along`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Takes {
    /// What the cut of a removal takes back.
    pub back: Vec<TakenBack>,
    /// The values for which there is no place among the `SECRETS_MAX` that go along, and who set
    /// each. No name is in both.
    pub past: Vec<(SecretName, [u8; 32])>,
    /// The openers of devices that count, and that the change does not list: they go with it.
    pub openers: Vec<GoneOpener>,
    /// Each name that one of those devices removed: it had the value too.
    pub removed_there: Vec<SecretName>,
}

/// An opener that is gone with its device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GoneOpener {
    pub device: [u8; 32],
    /// The opener's own key, which a value has a copy for. `None` where only a value says that
    /// the device was one.
    pub key: Option<[u8; 32]>,
}

/// What the cut of a removal takes back under one name ([`Lock::cut_of`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TakenBack {
    pub name: SecretName,
    /// The removed device that set the value, or that removed the name.
    pub by: [u8; 32],
    pub then: Then,
    /// Whether the same change, made ten minutes later, takes nothing back here
    /// ([`Cuts::leaves_later`]).
    pub stays_later: bool,
}

/// What is under a name once the cut took back what was there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Then {
    /// Nothing, and a carry by command can bring the value in again.
    Nothing,
    /// An older value.
    AnOlderValue,
    /// That the name was removed, which was there before the value.
    ThatItWasRemoved,
    /// The value from before a removal: that is what was taken back.
    TheValueAgain,
}

impl Then {
    /// Where `was` counted and `left` does now. `None` where nothing changes for a person.
    fn of(was: What, left: Option<What>) -> Option<Self> {
        match (was, left) {
            (What::Value, None) => Some(Self::Nothing),
            (What::Value, Some(What::Value)) => Some(Self::AnOlderValue),
            (What::Value, Some(_)) => Some(Self::ThatItWasRemoved),
            (What::Removed, Some(What::Value)) => Some(Self::TheValueAgain),
            _ => None,
        }
    }
}

/// What the cut of a removal comes to in one slot ([`Lock::cut_of`]).
struct OfTheCut {
    /// `None` where it takes nothing back.
    cut: Option<FileCut>,
    /// What counts there then.
    left: Option<Stands>,
    /// Whether the same change, made ten minutes later, takes nothing back.
    stays_later: bool,
}

/// The name of the secret whose value the entry `name` holds.
fn secret_of(name: &str) -> Option<SecretName> {
    SecretName::of(name.strip_prefix(SECRET_VALUE_PREFIX)?).ok()
}

impl Lock<'_> {
    /// The names of the lock's that go along to the change of `statement`, from the channel
    /// that this device leaves, and what the change takes of the values. In `cut`, which has
    /// what the rule of files says of them, is then what the cut leaves of each
    /// ([`Self::cut_of`]).
    ///
    /// - **A value goes along whoever set it,** also a device that is removed now: it
    ///   stands by the phrase's key alone (rule 1). At most `SECRETS_MAX`. What a removed
    ///   device set goes last, and else what this one, whose key is `own`, set itself goes
    ///   first ([`is_behind`]). So a stolen device that filled the places pushes out nothing
    ///   of the person's: each device brings its own, and they meet after.
    /// - **Of the removed names, as many, the last ones go first,** and so of the openers
    ///   that are gone. A device that was off can have what was taken away last, and would
    ///   bring it back.
    /// - **An opener goes along where its device stays,** and the person's own always
    ///   does (rule 3). This is where a removal takes one out. The phrase goes first, and
    ///   then those with the earliest words, as in [`Self::openers`].
    pub(crate) fn goes_along(
        &self,
        conn: &Connection,
        own: &[u8; 32],
        statement: &Statement,
        cuts: &Cuts,
        cut: &mut BTreeMap<[u8; 32], FileCut>,
    ) -> Result<(BTreeSet<String>, Takes), PersonError> {
        let link = statement.link()?;
        let this = (link.number, link.hash);
        let mut takes = Takes::default();
        let mut all = Vec::new();
        for slot in entries::channel_slots(conn, &self.channel()?)? {
            let Some(held) = self.held(conn, &slot)? else {
                continue;
            };
            cut.remove(&slot);
            let was = held.stands;
            takes
                .openers
                .extend(self.goes_with_its_device(&held, statement));
            if was.what == What::Removed && self.leaves(&was.by, statement) {
                takes.removed_there.extend(secret_of(&held.version.name));
            }
            let of_the_cut = self.cut_of(conn, (cuts, &this), &slot, was)?;
            let left = of_the_cut.left;
            if let Some(its) = of_the_cut.cut {
                cut.insert(slot, its);
                let then = Then::of(was.what, left.map(|left| left.what));
                let of = then.zip(secret_of(&held.version.name));
                takes.back.extend(of.map(|(then, name)| TakenBack {
                    name,
                    by: was.by,
                    then,
                    stays_later: of_the_cut.stays_later,
                }));
            }
            all.extend(left.map(|stands| (held.version.name, stands)));
        }
        // The lower first, and of two that are equal the one that came first.
        let in_its_kind = |stands: &Stands| match stands.what {
            What::Removed | What::Gone => u64::MAX - stands.place.1,
            What::Opener if stands.by != self.phrase_key => stands.place.1,
            What::Opener | What::Value => 0,
        };
        all.sort_by_key(|(_, stands)| {
            let is_removed = statement.removes(&stands.by);
            (is_removed, is_behind(stands, own), in_its_kind(stands))
        });
        let mut goes: BTreeMap<What, BTreeSet<String>> = BTreeMap::new();
        for (name, stands) in all {
            let goes = goes.entry(stands.what).or_default();
            let has_room = match stands.what {
                What::Opener => {
                    (stands.is_the_persons || statement.lists(&stands.by))
                        && goes.len() < SECRET_OPENERS_CARRIED_MAX
                }
                What::Gone => goes.len() < SECRET_OPENERS_MAX,
                What::Value | What::Removed => goes.len() < SECRETS_MAX,
            };
            if has_room {
                goes.insert(name);
            } else if stands.what == What::Value {
                takes
                    .past
                    .extend(secret_of(&name).map(|name| (name, stands.by)));
            }
        }
        // A value from before that finds no place either is said once, as that.
        let past: BTreeSet<&SecretName> = takes.past.iter().map(|(name, _)| name).collect();
        takes.back.retain(|one| !past.contains(&one.name));
        Ok((goes.into_values().flatten().collect(), takes))
    }

    /// Whether the device whose key is `device` counts, and the change of `statement` does not list
    /// it. **One that counted no more before is not said again:** what it was can come back here
    /// from any device that still has it.
    fn leaves(&self, device: &[u8; 32], statement: &Statement) -> bool {
        self.counting.counts(device) && !statement.lists(device)
    }

    /// The opener that `held` is the record of, where that one goes with its device at the change
    /// of `statement`.
    fn goes_with_its_device(&self, held: &Held, statement: &Statement) -> Option<GoneOpener> {
        let stands = &held.stands;
        let goes = stands.what == What::Opener
            && !stands.is_the_persons
            && self.leaves(&stands.by, statement);
        let record = held.version.value.bytes();
        let read = || Opener::read(&self.phrase_key, &held.version.name, record);
        goes.then(|| GoneOpener {
            device: stands.by,
            key: read().map(|opener| *opener.word().opener()),
        })
    }

    /// Every one of those, for a change whose carry failed, which so says none
    /// ([`Self::goes_along`]).
    pub(crate) fn openers_that_go(
        &self,
        conn: &Connection,
        statement: &Statement,
    ) -> Result<Vec<GoneOpener>, PersonError> {
        let all = self.all(conn)?;
        let goes = |held: &Held| self.goes_with_its_device(held, statement);
        Ok(all.iter().filter_map(goes).collect())
    }

    /// What the cut of a removal takes back in `slot`, where `counts` counts (decision
    /// 2026-10-24 (removal), rule 7), and what counts there then.
    ///
    /// **It goes by who set the value,** and by no signature on an entry. What a removed
    /// device set, where it came here in its last ten minutes, is taken back, to the value
    /// from before it. What another device set over that stays.
    ///
    /// Whether the change `this` would leave all of it, made ten minutes later, goes by the last
    /// that came.
    fn cut_of(
        &self,
        conn: &Connection,
        (cuts, this): (&Cuts, &Change),
        slot: &[u8; 32],
        counts: Stands,
    ) -> Result<OfTheCut, PersonError> {
        let (events, _) = cordelia_storage::arrivals::of_file(conn, &self.channel()?, slot)?;
        // Back from what counts, one value at a time, for as long as each is cut.
        let (mut cut, mut left) = (None, Some(counts));
        let mut stays_later = true;
        for event in events.iter().rev() {
            let its = left.map(|stands| stands.by).filter(|by| {
                let signer = Link::signer_of(by);
                event.arrivals.iter().any(|one| one.signer == signer)
            });
            let removed = its.and_then(|by| cuts.of_key(&by));
            let (change, at) = ((event.number, event.hash), event.stored_at);
            let Some(key) = removed.filter(|key| cuts.cuts(key, &change, at)) else {
                break;
            };
            if cut.is_none() {
                stays_later = cuts.leaves_later(key, &change, this);
            }
            let target = match &event.before {
                Some(before) => arrivals::version_of(before, self.secret)?,
                None => None,
            };
            let stands = |it: &Version| Stands::read(&self.phrase_key, &it.name, &it.value);
            left = target.as_ref().and_then(stands);
            let place = Some(event.place);
            cut = Some(FileCut { place, at, target });
        }
        Ok(OfTheCut {
            cut,
            left,
            stays_later,
        })
    }
}

// ── A carry by command, and the look of a recovery ───────────────────

/// Whether `version`, of the channel of `name`, is one that the lock judges.
pub(crate) fn is_of(name: &str, version: &Version) -> bool {
    name == SECRETS_CHANNEL_NAME && is_judged(&version.name)
}

/// A value that a device set, or an opener, as a relay had it ([`last_set`]).
pub(crate) struct Set {
    pub(crate) version: Version,
    pub(crate) stands: Stands,
    /// The change that it was read in.
    pub(crate) read_in: Option<Change>,
}

impl Set {
    /// The name of the secret whose value this is, or whose removal.
    pub(crate) fn secret(&self) -> Option<SecretName> {
        secret_of(&self.version.name)
    }
}

/// What `read_there` has under the lock's names, where that is the channel of `name`, which a
/// command or a recovery read at the relays in changes that were left: of each device
/// the last value that it set under each name in each change, **whoever signed the
/// entry.** The latest first, so each that comes in stands over the ones behind it. What
/// does not stand, or is dated ahead, is left.
///
/// A slot is read by its revisions anywhere else. What counts here can stand below an
/// old value, or below what nobody signed. The store is let go before the signatures are
/// checked: a thief can have written thousands.
pub(crate) fn last_set(
    conn: impl Deref<Target = Connection>,
    name: &str,
    read_there: &[Generation],
    agreed: Option<i64>,
) -> Result<Vec<Set>, PersonError> {
    let Some(held) = held(&conn)?.filter(|_| name == SECRETS_CHANNEL_NAME) else {
        return Ok(Vec::new());
    };
    drop(conn);
    let phrase_key = held.following.phrase_key;
    let mut all = Vec::new();
    for of in read_there {
        for entry in &of.entries {
            let stands = read(&phrase_key, &of.secret, of.number, entry);
            all.extend(stands.map(|(version, stands)| Set {
                version,
                stands,
                read_in: of.change,
            }));
        }
    }
    all.retain(|one| judge(Some(&one.stands), None, agreed) == Judged::Later);
    all.sort_by_key(|one| std::cmp::Reverse(one.stands.place));
    let mut seen = BTreeSet::new();
    all.retain(|one| seen.insert((one.version.name.clone(), one.stands.by, one.read_in)));
    Ok(all)
}

/// The openers of `devices`, by `read_there`, what the relays handed of the secrets in changes
/// that were left: each that has a record by the phrase whose key is `phrase_key`. And each of
/// `devices` that set or removed a value, which nobody but an opener can.
pub(crate) fn openers_among(
    phrase_key: &[u8; 32],
    read_there: &[Generation],
    devices: &[[u8; 32]],
) -> Vec<GoneOpener> {
    let mut all = BTreeSet::new();
    for of in read_there {
        for entry in &of.entries {
            let Some((version, stands)) = read(phrase_key, &of.secret, of.number, entry) else {
                continue;
            };
            if stands.what != What::Gone && devices.contains(&stands.by) {
                let opener = Opener::read(phrase_key, &version.name, version.value.bytes());
                all.insert((stands.by, opener.map(|opener| *opener.word().opener())));
            }
        }
    }
    let all = all.into_iter();
    all.map(|(device, key)| GoneOpener { device, key })
        .collect()
}

/// Judge `version`, which a carry read in the channel of `name`, in an earlier
/// change at a relay, and bring it in where it counts, as this device's own
/// entry; or with no `identity` only say what would become of it. `None` where
/// that is not the lock's to say.
///
/// - **What a removed device set stays out by itself** ([`Rule::Counts`]): the cut goes
///   by who set it, but for the devices `named`. A person asks for it with the phrase,
///   and then it comes in only where there is nothing ([`Rule::EmptySlots`]): no value, also
///   where the name was removed before this one was set. That such a device removed a name is
///   a delete of its own, and is never taken.
/// - Else the judge says it, and not whether the channel has the name: a value that is
///   later than the one held comes in.
/// - An opener whose device does not count stays out.
pub(crate) fn brought(
    conn: &Connection,
    identity: Option<&NodeIdentity>,
    (name, version, rule): (&str, &Version, Rule),
    named: &[[u8; 32]],
    when: When,
) -> Result<Option<Brought>, PersonError> {
    if !is_of(name, version) {
        return Ok(None);
    }
    let standing = Standing::to_write(conn)?;
    let secret = standing.name_secret(conn, name)?;
    let lock = Lock::of(&standing, &secret);
    let Some(stands) = Stands::read(&lock.phrase_key, &version.name, &version.value) else {
        return Ok(Some(Brought::Held));
    };
    if let Rule::Counts(read_in) = rule {
        let (cuts, by) = (Cuts::read(conn)?, [stands.by]);
        if cuts.leaves_out(&by, &version.name, &[], read_in.as_ref(), when.now, named) {
            return Ok(Some(Brought::Cut));
        }
    }
    if !matches!(rule, Rule::Counts(_)) && stands.what == What::Removed {
        return Ok(Some(Brought::Delete));
    }
    let slot = lock.slot_of(&version.name)?;
    let held = lock.held(conn, &slot)?;
    let of_none =
        stands.what == What::Opener && !stands.is_the_persons && !lock.counting.counts(&stands.by);
    let judged = judge(
        Some(&stands),
        held.as_ref().map(|held| &held.stands),
        when.agreed,
    );
    let has_place = lock.has_place(conn, &slot, Some(stands.what))?;
    if of_none || judged != Judged::Later || !has_place {
        return Ok(Some(Brought::Held));
    }
    let is_there = |held: &Held| held.stands.what != What::Removed;
    if held.as_ref().is_some_and(is_there) && rule == Rule::EmptySlots {
        return Ok(Some(Brought::Above));
    }
    let Some(identity) = identity else {
        return Ok(Some(Brought::Carried));
    };
    match lock.writes_over(conn, identity, version, held.as_ref(), when.now)? {
        true => Ok(Some(Brought::Carried)),
        false => Ok(Some(Brought::Higher)),
    }
}

// ── What a removal reminds of ────────────────────────────────────────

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

// ── What the commands call ───────────────────────────────────────────

/// What became of a record that this device was to keep ([`keep`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kept {
    Yes,
    /// It does not count here, and nothing was written.
    Not(Judged),
    /// There are as many values, or as many openers that ask the same, as there can be.
    NoRoom,
    /// It has a copy for an opener that [`openers`] does not name now: a device was
    /// removed since they were asked for.
    ForAnother,
    /// A newer version of Cordelia set what is held, a value or its removal, and it asks
    /// for something before it opens that this version does not know (rule 5).
    OfALaterVersion,
    /// No revision is left under the name until the next change of devices.
    OutOfReach,
}

/// Keep `record` under `name` in the channel, as this device's own entry: a
/// value's, or a removed one's, or an opener's (`cordelia_crypto::native_lock`).
/// Whoever made it held the opener's seed or the phrase. This device judges it as
/// one that comes from anywhere.
///
/// Values are counted alone: a name that was removed makes room for another. So are the
/// openers that ask the same, and the phrase has its place among those always.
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
        Keeping::over(&lock, conn)?.keeps(conn, identity, name, record, when)
    })
}

/// What counts under the lock's names on this device, read once for all that is then to be
/// kept there ([`keep`], and [`setup::keep`]). The caller has one transaction around it.
struct Keeping<'a> {
    lock: &'a Lock<'a>,
    all: Vec<Held>,
    /// Whom a value that asks so much is sealed to now, once a value was asked about.
    named: Option<(u8, BTreeSet<[u8; 32]>)>,
}

impl<'a> Keeping<'a> {
    fn over(lock: &'a Lock<'a>, conn: &Connection) -> Result<Self, PersonError> {
        let all = lock.all(conn)?;
        let named = None;
        Ok(Self { lock, all, named })
    }

    /// Whether each of `to` is one that a value which asks `asks` is sealed to now.
    fn names<'k>(&mut self, asks: u8, mut to: impl Iterator<Item = &'k [u8; 32]>) -> bool {
        let of_those = self.named.take().filter(|(those, _)| *those == asks);
        let (_, named) = self.named.insert(of_those.unwrap_or_else(|| {
            let openers = self.lock.openers(&self.all, asks);
            let keys = openers.iter().map(|one| *one.word().opener());
            (asks, keys.collect())
        }));
        to.all(|to| named.contains(to))
    }

    /// Keep one record, as [`keep`] says.
    fn keeps(
        &mut self,
        conn: &Connection,
        identity: &NodeIdentity,
        name: &str,
        record: Vec<u8>,
        when: When,
    ) -> Result<Kept, PersonError> {
        let lock = self.lock;
        let place = self.all.iter().position(|one| one.version.name == name);
        let held = place.map(|place| &self.all[place]);
        if held.is_some_and(|held| held.stands.is_of_a_later_version()) {
            return Ok(Kept::OfALaterVersion);
        }
        let value = Value::Other(record);
        let stands = Stands::read(&lock.phrase_key, name, &value);
        let judged = judge(stands.as_ref(), held.map(|held| &held.stands), when.agreed);
        let (Judged::Later, Some(stands)) = (judged, stands) else {
            return Ok(Kept::Not(judged));
        };
        let is_another_kind = held.is_none_or(|held| held.stands.what != stands.what);
        if let Some(native) = Native::read(&lock.phrase_key, name, value.bytes())
            && !self.names(stands.place.0, native.sealed_to())
        {
            return Ok(Kept::ForAnother);
        }
        let most = match stands.what {
            What::Value => SECRETS_MAX,
            // One place is the phrase's, also where its record comes later.
            What::Opener => SECRET_OPENERS_MAX - 1,
            What::Removed | What::Gone => usize::MAX,
        };
        let of_its_kind = match stands.what {
            What::Opener => {
                let openers = lock.openers(&self.all, stands.place.0);
                openers.iter().filter(|one| !one.is_the_phrase()).count()
            }
            what => {
                let others = self.all.iter().filter(|one| one.version.name != name);
                others.filter(|one| one.stands.what == what).count()
            }
        };
        if is_another_kind && of_its_kind >= most {
            return Ok(Kept::NoRoom);
        }
        let version = Version {
            rev: 0,
            name: name.into(),
            value,
            entries: vec![VersionEntry {
                id: [0; 32],
                author: identity.public_key(),
                chain: Some(Vec::new()),
            }],
        };
        let held = place.map(|place| &self.all[place]);
        if !lock.writes_over(conn, identity, &version, held, when.now)? {
            return Ok(Kept::OutOfReach);
        }
        // What counts there now, for the next.
        let now = lock.held(conn, &lock.slot_of(name)?)?;
        match (place, now) {
            (Some(place), Some(now)) => self.all[place] = now,
            (None, now) => self.all.extend(now),
            (Some(_), None) => {}
        }
        if matches!(stands.what, What::Opener | What::Gone) {
            self.named = None;
        }
        Ok(Kept::Yes)
    }
}

/// The record that counts under `name`, as this device holds it.
pub fn record(conn: &Connection, name: &str) -> Result<Option<Vec<u8>>, PersonError> {
    let standing = Standing::of(conn)?;
    let secret = standing.name_secret(conn, SECRETS_CHANNEL_NAME)?;
    let lock = Lock::of(&standing, &secret);
    let held = lock.held(conn, &lock.slot_of(name)?)?;
    Ok(held.map(|held| held.version.value.bytes().to_vec()))
}

/// Whom a value that asks nothing is sealed to now (rule 3): the phrase, and each opener
/// that opens unasked, whose device counts under the change that this device applied.
pub fn openers(conn: &Connection) -> Result<Vec<Opener>, PersonError> {
    let standing = Standing::of(conn)?;
    let secret = standing.name_secret(conn, SECRETS_CHANNEL_NAME)?;
    let lock = Lock::of(&standing, &secret);
    Ok(lock.openers(&lock.all(conn)?, SECRET_ASKS_NOTHING))
}

/// The secret of the channel `:secrets`, in the generation applied: for a test
/// that writes there as another program would.
#[doc(hidden)]
pub fn channel_secret(conn: &Connection) -> Result<[u8; 32], PersonError> {
    Standing::of(conn)?.name_secret(conn, SECRETS_CHANNEL_NAME)
}

pub mod setup;
pub mod to_change;
pub mod values;

#[cfg(test)]
mod tests;
