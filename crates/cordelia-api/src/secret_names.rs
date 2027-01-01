//! The names of a person's secrets, in a channel of their own (decision
//! 2026-12-22 (secrets), rule 8).
//!
//! **The channel is the person's own channel by the name `:secrets`**
//! (`SECRETS_CHANNEL_NAME`), a name that no folder can have. Every device holds
//! it by what it is, with secrets on or off: no row says so, and no device says
//! so to another. So a list of the names that a device holds
//! (`cordelia_storage::person::names`) never has it, and whatever goes through
//! a device's channels takes it beside them: the pass, the door, the sweep, the
//! carry at a change, the look of a recovery and `cordelia sync carry`.
//!
//! **Each secret is one entry,** under the secret's name: a form byte and a
//! reference ([`cordelia_core::secrets`]), and never a value. A delete is an
//! ordinary delete. A name that is no secret's, as one with a `/` in it is, is
//! passed over here, and is carried and swept as any entry.
//!
//! **A name can be in no channel** ([`kept::apart`]): on a device that follows
//! no phrase, and until one that does has read `:secrets` at a relay. Then it
//! moves in, once ([`move_in`]), where the channel has nothing under it. Until
//! then it is read here as if it were there.
//!
//! **A name that was repointed waits for a yes.** This device keeps what each
//! name stood for when it last ran or was last added here ([`kept::here`]).
//! While the channel says another thing, whoever signed it, the name does not
//! run here ([`Named::waits`]) until a person accepts it. A carry signs every
//! name again, so the key that it was first seen under is kept too ([`took`]).
//!
//! Plain functions over the node's database and the device's own key. Nothing
//! here sends anything.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicI64, Ordering};

use rusqlite::Connection;

use cordelia_core::protocol::{
    SECRET_VALUE_PREFIX, SECRETS_CHANNEL_NAME, SECRETS_HELD_MAX, SECRETS_MAX,
    SECRETS_OTHERS_CARRIED_MAX,
};
use cordelia_core::secrets::{Kept, NotOfItsSet, Reference, SecretName};
use cordelia_crypto::derive;
use cordelia_crypto::entry::{CheckedEntry, Value};
use cordelia_crypto::identity::NodeIdentity;
use cordelia_crypto::version::{Version, VersionEntry};
use cordelia_storage::entries;
use cordelia_storage::meta;
use cordelia_storage::secrets::{self as kept, Here};

use crate::person::{PersonError, in_one};
use crate::publish::{self, PlannedAgainst, Published, Standing, Write};
use crate::state::AppState;

/// One secret's name, as this device reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Named {
    pub name: SecretName,
    /// The bytes of its entry.
    entry: Vec<u8>,
    /// When this device first held it as it is, in seconds.
    pub set_at: i64,
    /// The key that signed it. After a change of the person's devices, that of
    /// the device that carried it. `None` for a name that is in no channel.
    pub set_by: Option<[u8; 32]>,
    /// Whether that key brought it along from elsewhere, at a change or by a
    /// command, and so did not set it.
    pub brought: bool,
    /// What this device alone knows of it, where it ran or was added here.
    pub here: Option<Here>,
}

impl Named {
    /// What its entry holds, or that this version cannot read it.
    pub fn kept(&self) -> Result<Kept, NotOfItsSet> {
        Kept::read(&self.entry)
    }

    /// Whether it stands for another thing than when it last ran or was last
    /// added here: it does not run until a person says yes.
    pub fn waits(&self) -> bool {
        self.here
            .as_ref()
            .is_some_and(|here| here.entry != self.entry)
    }

    /// Whom this device has what it stands for now from. **Only a key whose own
    /// entry says that:** where a later change of it was cut, the key that this
    /// device saw last set another thing, and the one that signs it now brought
    /// it along.
    pub fn from(&self) -> Option<From> {
        let seen = self.here.as_ref().and_then(|here| here.new.as_ref());
        match seen.filter(|seen| seen.entry == self.entry) {
            Some(seen) => Some(From {
                device: seen.by,
                at: seen.at,
                brought: seen.brought,
            }),
            None => self.set_by.map(|device| From {
                device,
                at: self.set_at,
                brought: self.brought,
            }),
        }
    }
}

/// The device that this one has something from, and when it came.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct From {
    pub device: [u8; 32],
    pub at: i64,
    /// Whether that device brought it along, and did not set it.
    pub brought: bool,
}

/// Whether `entry` brings `value` along from another entry, and did not set it:
/// the chain of an entry that is carried begins with the value that it carries
/// (decision 2026-10-04 §7.3).
fn brings_along(entry: &VersionEntry, value: &Value) -> bool {
    let first = entry.chain.iter().flatten().next();
    first.is_some_and(|link| link.hash == value.chain_hash())
}

/// The secrets that a reader takes, and how many it passed over (rule 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    pub secrets: Vec<Named>,
    pub passed_over: usize,
}

/// What became of what a person or a run asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Done {
    Yes,
    /// There are `SECRETS_MAX` secrets, and the name is no one of them.
    NoRoom,
    /// What is under the name is not what was shown, or was given to a run.
    NotAsShown,
    /// The name is of a form that this version does not know, and is not
    /// written over.
    Newer,
    NoSuchSecret,
    /// No revision is left under the name until the next change of devices.
    OutOfReach,
}

/// What the channel holds in one slot.
pub(crate) struct InChannel {
    pub(crate) version: Version,
    /// The first entry of the version that this device took: when, and under
    /// which key.
    pub(crate) at: i64,
    pub(crate) by: [u8; 32],
    /// Whether that key brought it along ([`brings_along`]).
    brought: bool,
}

/// The channel as this device stands in it, or `None` where it follows no
/// phrase.
pub(crate) struct Channel {
    standing: Standing,
    pub(crate) secret: [u8; 32],
    pub(crate) id: [u8; 32],
}

impl Channel {
    pub(crate) fn of(conn: &Connection) -> Result<Option<Self>, PersonError> {
        let standing = match Standing::of(conn) {
            Ok(standing) => standing,
            Err(PersonError::FollowsNoPhrase) => return Ok(None),
            Err(e) => return Err(e),
        };
        let secret = standing.name_secret(conn, SECRETS_CHANNEL_NAME)?;
        let id = derive::channel_id(&secret)?;
        Ok(Some(Self {
            standing,
            secret,
            id,
        }))
    }

    fn read(&self, conn: &Connection, slot: &[u8; 32]) -> Result<Option<InChannel>, PersonError> {
        let mut stored: Vec<(CheckedEntry, i64)> = Vec::new();
        for held in entries::slot_stored(conn, &self.id, slot)? {
            if let Ok(entry) = held.entry.check() {
                stored.push((entry, held.stored_at));
            }
        }
        let held: Vec<CheckedEntry> = stored.iter().map(|(entry, _)| entry.clone()).collect();
        let Some(version) = self.standing.read_slot(&held, &self.secret)?.current else {
            return Ok(None);
        };
        // They are in the order in which the store took them.
        let first = stored.iter().find_map(|(entry, at)| {
            let id = entry.id();
            let one = version.entries.iter().find(|one| one.id == id)?;
            Some((one.author, *at, brings_along(one, &version.value)))
        });
        Ok(first.map(|(by, at, brought)| InChannel {
            version,
            at,
            by,
            brought,
        }))
    }

    pub(crate) fn slot_of(&self, name: &str) -> Result<[u8; 32], PersonError> {
        let key = derive::slot_key(&self.secret)?;
        Ok(cordelia_crypto::slots::slot_id(&key, name))
    }

    /// What stands under `name`: a delete too.
    pub(crate) fn under(
        &self,
        conn: &Connection,
        name: &str,
    ) -> Result<Option<InChannel>, PersonError> {
        self.read(conn, &self.slot_of(name)?)
    }

    /// What stands under each secret's name, deletes among them. Any other name
    /// is passed over.
    pub(crate) fn every(
        &self,
        conn: &Connection,
    ) -> Result<BTreeMap<SecretName, InChannel>, PersonError> {
        self.every_but(conn, &BTreeSet::new())
    }

    /// The same, with no read of the slots `but`, whose names the caller knows to be no
    /// secret's.
    fn every_but(
        &self,
        conn: &Connection,
        but: &BTreeSet<[u8; 32]>,
    ) -> Result<BTreeMap<SecretName, InChannel>, PersonError> {
        let mut every = BTreeMap::new();
        let slots = entries::channel_slots(conn, &self.id)?.into_iter();
        for slot in slots.filter(|slot| !but.contains(slot)) {
            if let Some(held) = self.read(conn, &slot)?
                && let Ok(name) = SecretName::of(&held.version.name)
            {
                every.insert(name, held);
            }
        }
        Ok(every)
    }
}

impl InChannel {
    /// The secret that stands there: `None` for a delete.
    fn named(self, name: SecretName, here: Option<Here>) -> Option<Named> {
        (!self.version.value.is_delete()).then(|| Named {
            name,
            entry: self.version.value.bytes().to_vec(),
            set_at: self.at,
            set_by: Some(self.by),
            brought: self.brought,
            here,
        })
    }
}

fn of_apart(apart: kept::Apart, here: Option<Here>) -> Named {
    Named {
        name: apart.name,
        entry: apart.entry,
        set_at: apart.set_at,
        set_by: None,
        brought: false,
        here,
    }
}

/// Every secret of the person, as this device holds them, in order of name, with no read of
/// the slots `but` ([`Channel::every_but`]).
fn all(conn: &Connection, but: &BTreeSet<[u8; 32]>) -> Result<Vec<Named>, PersonError> {
    let mut known = kept::all_here(conn)?;
    let mut here = |name: &SecretName| known.remove(name.as_str());
    let in_channel = match Channel::of(conn)? {
        Some(channel) => channel.every_but(conn, but)?,
        None => BTreeMap::new(),
    };
    let mut all: BTreeMap<SecretName, Named> = BTreeMap::new();
    for apart in kept::apart(conn)? {
        // One that the channel has a word on, a delete too, stands there.
        if !in_channel.contains_key(&apart.name) {
            let here = here(&apart.name);
            all.insert(apart.name.clone(), of_apart(apart, here));
        }
    }
    for (name, held) in in_channel {
        let here = here(&name);
        if let Some(named) = held.named(name.clone(), here) {
            all.insert(name, named);
        }
    }
    Ok(all.into_values().collect())
}

/// The secrets that this device reads, at most `SECRETS_MAX` (rule 1): first
/// those that ran here, the latest first, then those that were added here, and
/// then the rest, the newest first.
///
/// `but` is the slots that the caller has read already and that hold none
/// ([`crate::native_lock::values::Seen::slots`]): a thief can have filled some 1,800.
pub fn list(conn: &Connection, but: &BTreeSet<[u8; 32]>) -> Result<Listed, PersonError> {
    let mut secrets = all(conn, but)?;
    secrets.sort_by_key(|one| {
        let ran_at = one.here.as_ref().and_then(|here| here.ran_at);
        let place = match (ran_at, &one.here) {
            (Some(_), _) => 0,
            (None, Some(_)) => 1,
            (None, None) => 2,
        };
        // A name sorts before a longer one, and each stands once.
        let newest = std::cmp::Reverse((ran_at, one.set_at));
        (place, newest, one.name.clone())
    });
    let passed_over = secrets.len().saturating_sub(SECRETS_MAX);
    secrets.truncate(SECRETS_MAX);
    Ok(Listed {
        secrets,
        passed_over,
    })
}

/// The secret of that name, where there is one.
pub fn of(conn: &Connection, name: &SecretName) -> Result<Option<Named>, PersonError> {
    let here = kept::here(conn, name)?;
    if let Some(channel) = Channel::of(conn)?
        && let Some(held) = channel.under(conn, name.as_str())?
    {
        return Ok(held.named(name.clone(), here));
    }
    let mut apart = kept::apart(conn)?.into_iter();
    Ok(apart
        .find(|one| one.name == *name)
        .map(|one| of_apart(one, here)))
}

/// Write `value` under `name` in the channel, over what it holds there. **No
/// value of a secret is looked for in it** (rule 7): what is written is where a
/// value lives, and `secret add` has read the vault there; or a delete; or a
/// mark, which holds nothing.
pub(crate) fn writes(
    conn: &Connection,
    identity: &NodeIdentity,
    name: &str,
    value: Value,
    now: i64,
) -> Result<Done, PersonError> {
    let read = publish::read(conn, SECRETS_CHANNEL_NAME, name)?;
    let write = Write {
        name: SECRETS_CHANNEL_NAME,
        file: name,
        value,
        planned: PlannedAgainst::what_is_in(&read.slot),
        merge: None,
    };
    match publish::publish(conn, identity, &write, now)? {
        Published::Made(_) => {
            let own = identity.public_key();
            crate::secret_devices::saw(conn, &own, (name, &write.value, None))?;
            Ok(Done::Yes)
        }
        Published::OutOfReach => Ok(Done::OutOfReach),
        other => Err(PersonError::Held(format!(
            "a secret's name was read and written in one transaction: {other:?}"
        ))),
    }
}

/// Undo what `work` wrote where it came to anything but [`Done::Yes`].
pub(crate) fn or_nothing(
    conn: &Connection,
    work: impl FnOnce() -> Result<Done, PersonError>,
) -> Result<Done, PersonError> {
    let mut came_to = None;
    let done = in_one(conn, || match work()? {
        Done::Yes => Ok(Done::Yes),
        not => {
            came_to = Some(not);
            Err(PersonError::Held("undone".into()))
        }
    });
    came_to.map_or(done, Ok)
}

/// Set `name` to `reference` at `now`, in the place of `over`: what the person
/// was shown, and said yes to writing over, or nothing where the name was a new
/// one. What was set meanwhile, here or on another device, is not written over.
pub fn add(
    conn: &Connection,
    identity: &NodeIdentity,
    name: &SecretName,
    reference: &Reference,
    over: Option<&Reference>,
    short: bool,
    now: i64,
) -> Result<Done, PersonError> {
    or_nothing(conn, || {
        match of(conn, name)?.map(|secret| secret.kept()) {
            Some(Ok(Kept::Newer(_))) => return Ok(Done::Newer),
            Some(Ok(Kept::Vault(kept))) if Some(&kept) != over => return Ok(Done::NotAsShown),
            None if over.is_some() => return Ok(Done::NotAsShown),
            None if all(conn, &BTreeSet::new())?.len() >= SECRETS_MAX => return Ok(Done::NoRoom),
            // As it was shown; or damaged, which nothing could show.
            None | Some(_) => {}
        }
        let entry = reference.to_entry();
        kept::stands_for(conn, name, &entry, short)?;
        match Channel::of(conn)? {
            Some(_) => {
                kept::drop_apart(conn, name)?;
                writes(conn, identity, name.as_str(), Value::Other(entry), now)
            }
            None => {
                kept::keep_apart(conn, name, &entry, now)?;
                Ok(Done::Yes)
            }
        }
    })
}

/// Delete `name` (rule 1): not one of a form that this version does not know.
/// What this device knows of it stays, so a name that somebody sets again
/// elsewhere waits for a yes here.
pub fn remove(
    conn: &Connection,
    identity: &NodeIdentity,
    name: &SecretName,
    now: i64,
) -> Result<Done, PersonError> {
    or_nothing(conn, || {
        let secret = match of(conn, name)? {
            None => return Ok(Done::NoSuchSecret),
            Some(secret) if matches!(secret.kept(), Ok(Kept::Newer(_))) => return Ok(Done::Newer),
            Some(secret) => secret,
        };
        kept::drop_apart(conn, name)?;
        match secret.set_by {
            Some(_) => writes(conn, identity, name.as_str(), Value::Delete, now),
            None => Ok(Done::Yes),
        }
    })
}

/// `name` runs here at `now`, with the value that `reference` led to, which is
/// or is not too short to be looked for. **Not where the name stands for
/// another thing by now, or waits for a yes:** the run then starts nothing.
pub fn ran(
    conn: &Connection,
    name: &SecretName,
    reference: &Reference,
    short: bool,
    now: i64,
) -> Result<Done, PersonError> {
    let entry = reference.to_entry();
    match of(conn, name)? {
        None => Ok(Done::NoSuchSecret),
        Some(secret) if secret.entry != entry || secret.waits() => Ok(Done::NotAsShown),
        Some(_) => {
            kept::ran(conn, name, &entry, short, now)?;
            Ok(Done::Yes)
        }
    }
}

/// A person accepts what `name` stands for now, which they were shown as `to`.
/// From here on it runs so on this device.
pub fn accept(conn: &Connection, name: &SecretName, to: &Reference) -> Result<Done, PersonError> {
    match of(conn, name)? {
        None => Ok(Done::NoSuchSecret),
        Some(secret) if secret.entry != to.to_entry() || !secret.waits() => Ok(Done::NotAsShown),
        Some(secret) => {
            // The next run says whether its value is short.
            kept::stands_for(conn, name, &secret.entry, false)?;
            Ok(Done::Yes)
        }
    }
}

/// The door just stored `entry` in the channel. Where a name that this device
/// knows stands for another thing by it, that is noted with the key that this
/// device sees it under. **The first is kept,** so it is asked here, at the door:
/// a carry signs every name again, with the key of the device that carries. What
/// the entry says for a removal is kept too ([`crate::secret_devices::heard`]).
pub(crate) fn took(
    conn: &Connection,
    identity: &NodeIdentity,
    entry: &CheckedEntry,
    now: i64,
) -> Result<(), PersonError> {
    let Some(channel) = Channel::of(conn)? else {
        return Ok(());
    };
    if entry.author != identity.public_key() {
        crate::secret_devices::heard(conn, &channel.secret, entry, now)?;
    }
    let Some(held) = channel.read(conn, &entry.slot)? else {
        return Ok(());
    };
    match SecretName::of(&held.version.name) {
        Ok(name) if !held.version.value.is_delete() => {
            let from = (&held.by, held.brought);
            kept::saw(conn, &name, held.version.value.bytes(), from, now)?;
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Move each name that is in no channel into `:secrets`, where that has nothing
/// under it: a word that it has, a delete too, stands. It is once: the name is
/// kept apart no longer. Returns how many were written.
///
/// **It is for a device that has just read the channel at a relay to its end,**
/// so that a name of the person's other devices is not written beside. A
/// machine that recovers waits for the end of its look.
pub fn move_in(conn: &Connection, identity: &NodeIdentity, now: i64) -> Result<usize, PersonError> {
    let apart = kept::apart(conn)?;
    if apart.is_empty() || meta::get(conn, meta::PERSON_LOOK_PENDING)?.is_some() {
        return Ok(0);
    }
    if Standing::to_write(conn).is_err() {
        return Ok(0);
    }
    in_one(conn, || {
        let mut moved = 0;
        for one in apart {
            let there = Channel::of(conn)?.map(|channel| channel.under(conn, one.name.as_str()));
            if there.transpose()?.flatten().is_none() {
                let value = Value::Other(one.entry);
                if writes(conn, identity, one.name.as_str(), value, now)? != Done::Yes {
                    continue;
                }
                moved += 1;
            }
            kept::drop_apart(conn, &one.name)?;
        }
        Ok(moved)
    })
}

/// The device leaves its phrase, and the channel with it: each name in it is
/// kept apart from then, as `cordelia init --new-key` says.
pub(crate) fn keep_as_it_leaves(conn: &Connection) -> Result<(), PersonError> {
    let Some(channel) = Channel::of(conn)? else {
        return Ok(());
    };
    for (name, held) in channel.every(conn)? {
        match held.named(name.clone(), None) {
            Some(named) => kept::keep_apart(conn, &name, &named.entry, named.set_at)?,
            None => drop(kept::drop_apart(conn, &name)?),
        }
    }
    Ok(())
}

/// A carry by command, or the look of a recovery, brings in `version`, which
/// another key signed, as this device's own: that key is noted, as at the door
/// ([`took`]).
pub(crate) fn note_brought(
    conn: &Connection,
    version: &Version,
    now: i64,
) -> Result<(), PersonError> {
    for entry in &version.entries {
        let of_it = (
            version.name.as_str(),
            &version.value,
            entry.chain.as_deref(),
        );
        crate::secret_devices::saw(conn, &entry.author, of_it)?;
    }
    if let Ok(name) = SecretName::of(&version.name)
        && !version.value.is_delete()
        && let Some(from) = version.entries.first()
    {
        let from = (&from.author, brings_along(from, &version.value));
        kept::saw(conn, &name, version.value.bytes(), from, now)?;
    }
    Ok(())
}

/// Whether this device has a name of a secret, or a delete of one: in the
/// channel, whose ID is `channel`, or in none yet.
pub fn has_any(conn: &Connection, channel: &[u8; 32]) -> Result<bool, PersonError> {
    Ok(
        !entries::channel_entries_after(conn, channel, 0, 1)?.is_empty()
            || !kept::apart(conn)?.is_empty(),
    )
}

/// How many names, and deletes of one, this device wrote in the channel that no
/// relay was sent: none of the person's other devices has them. What a relay had
/// no room for is among them, and so are the values that Cordelia keeps itself. This
/// device's word is not counted, and nor is an opener's record.
pub fn sent_nowhere(conn: &Connection, identity: &NodeIdentity) -> Result<usize, PersonError> {
    sent_nowhere_of(conn, identity, |name| {
        SecretName::of(name).is_ok() || name.starts_with(SECRET_VALUE_PREFIX)
    })
}

/// [`sent_nowhere`], of the names that `counts` says.
pub(crate) fn sent_nowhere_of(
    conn: &Connection,
    identity: &NodeIdentity,
    counts: impl Fn(&str) -> bool,
) -> Result<usize, PersonError> {
    let Some(channel) = Channel::of(conn)? else {
        return Ok(0);
    };
    let own = identity.public_key();
    let mut names = 0;
    for place in cordelia_storage::at_relays::places_sent_to_no_relay(conn, &channel.id, &own)? {
        let stored = entries::channel_entries_after(conn, &channel.id, place - 1, 1)?;
        let inside = stored.first().and_then(|stored| {
            let entry = stored.entry.clone().check().ok()?;
            entry.open(&channel.secret).ok()
        });
        names += usize::from(inside.is_some_and(|inside| counts(&inside.name)));
    }
    Ok(names)
}

/// Whether this device follows a phrase: then the names sync.
pub fn sync(conn: &Connection) -> Result<bool, PersonError> {
    Ok(Channel::of(conn)?.is_some())
}

/// What goes along with the names at a change of devices that removes
/// `removes`, as the carry asks of each version, those held longest first
/// (`Carry::channel`): **what came first is never pushed out by what came later.**
///
/// - Of the names of secrets, as many as a reader takes: `SECRETS_MAX`. And as
///   many deletes, so that no device that was off brings a name back.
/// - Of what stands under any other name, which a later version of Cordelia can
///   have written, at most `SECRETS_OTHERS_CARRIED_MAX`.
/// - No device's word ([`crate::secret_devices::is_a_word`]).
///
/// **What a device that goes now wrote under a name that is no secret's goes with
/// it,** whoever signed it again since ([`crate::secret_devices::goes_with`]):
/// nothing here could delete it.
pub(crate) fn goes_along(removes: &[[u8; 32]]) -> impl Fn(&Version) -> bool + '_ {
    let (names, deletes, others) = (Cell::new(0), Cell::new(0), Cell::new(0));
    let one_more = |of: &Cell<usize>, most: usize| {
        of.set(of.get() + 1);
        of.get() <= most
    };
    move |version| {
        if crate::secret_devices::is_a_word(&version.name) {
            return false;
        }
        if SecretName::of(&version.name).is_ok() {
            let of_its_kind = match version.value.is_delete() {
                true => &deletes,
                false => &names,
            };
            return one_more(of_its_kind, SECRETS_MAX);
        }
        !crate::secret_devices::goes_with(version, removes)
            && one_more(&others, SECRETS_OTHERS_CARRIED_MAX)
    }
}

/// Whether the store takes one more name into the channel whose ID is `channel`,
/// in `slot`: it holds something there already, or fewer than `SECRETS_HELD_MAX`
/// names in all. A device that was taken over can sign as many as it likes, and
/// each costs every reader. What came first is never pushed out.
///
/// It counts names and not entries: at a change every device signs each name
/// again, so ten devices with a hundred names have a thousand entries.
pub(crate) fn has_room(
    conn: &Connection,
    channel: &[u8; 32],
    slot: &[u8; 32],
) -> Result<bool, PersonError> {
    if entries::slot_is_held(conn, channel, slot)?
        || entries::slots_held(conn, channel)? < SECRETS_HELD_MAX
    {
        return Ok(true);
    }
    // Once a minute: there can be thousands.
    static SAID: AtomicI64 = AtomicI64::new(0);
    let now = chrono::Utc::now().timestamp();
    if now.saturating_sub(SAID.swap(now, Ordering::Relaxed)) >= 60 {
        tracing::warn!(
            most = SECRETS_HELD_MAX,
            "secrets: another device wrote more names than this one takes: what is above that is not kept. Run cordelia devices, and remove a device that is not yours"
        );
    }
    Ok(false)
}

/// What a node does as it starts: see to this device's word
/// ([`crate::secret_devices::says_its_word`]).
pub fn at_start(state: &AppState) {
    let conn = state.db.lock().unwrap_or_else(|e| e.into_inner());
    let now = chrono::Utc::now().timestamp();
    match crate::secret_devices::says_its_word(&conn, &state.identity, now) {
        Ok(true) => state.own_channels.written(),
        Ok(false) => {}
        Err(e) => {
            tracing::warn!(error = %e, "secrets: could not write what this device used");
        }
    }
}

#[cfg(test)]
mod tests;
