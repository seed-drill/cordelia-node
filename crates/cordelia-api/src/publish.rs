//! Publishing in a name a device holds, and reading one (decision
//! 2026-10-04 §2.3, §7.3).
//!
//! Plain functions over the node's database and the device's own key, as
//! [`crate::person`] is. Nothing here sends or fetches anything. The sync
//! adapter reads and publishes its memory files through these, and so
//! does the local API: one path for every entry that a node writes in a
//! name.
//!
//! ## Reading
//!
//! [`read`] reads the slot of a file in a name: its current version with
//! every entry that is it, the versions that lost a tie, and the next
//! revision. It is read under the statement the device has applied, with
//! its word on who counts, and that word is given back with the slot
//! ([`Read`]): both are of one moment.
//!
//! Whether a version is known to follow a text is asked of what was read
//! ([`Read::follows`], [`follows`]), and of nothing else: only if each
//! entry held of the version shows so. A caller that asks, and then
//! plans against the version it asked about, writes over that version or
//! not at all. There is no way here to ask of whatever the slot holds by
//! then.
//!
//! ## Publishing
//!
//! [`publish`] writes a value under a file's name, as this device's own
//! entry, and only over what the caller planned against:
//!
//! - It is made only where the slot's current version is still the one
//!   the caller read: the same kind of value, with the same bytes, at the
//!   same revision, and the same entries held of it ([`PlannedAgainst`]).
//!   Otherwise nothing is written, and it says so.
//! - Its chain is that of an entry written over one entry of that version
//!   ([`chain::written_over`]): this device's own where it holds one, and
//!   otherwise the one whose signer has the lowest key. A merged index is
//!   written over the channel's version with its other source woven in
//!   ([`chain::merged`]). Over no version the chain is empty.
//! - Its revision is the slot's next. Where there is none until the next
//!   statement, the name is out of reach, and it says so.
//! - A name and a value over their bound are refused, and never cut.
//!
//! A device that follows no phrase has no secret, and publishes nothing.
//! Nor does one that has stopped, or is in a fork (§4.3, §4.5).

use std::collections::HashMap;

use rusqlite::Connection;

use cordelia_core::protocol::{
    ENTRY_LINK_HASH_BYTES, MAX_ENTRY_LINKS, MAX_ENTRY_NAME_AND_VALUE_BYTES, SECRETS_CHANNEL_NAME,
};
use cordelia_core::revision::next_under;
use cordelia_crypto::bech32::encode_channel_id;
use cordelia_crypto::chain;
use cordelia_crypto::derive;
use cordelia_crypto::entry::{CheckedEntry, Entry, Inside, Link, Value};
use cordelia_crypto::identity::NodeIdentity;
use cordelia_crypto::slots::slot_id;
use cordelia_crypto::version::{self, Slot, Unread, Version, VersionEntry};
use cordelia_storage::entries::{self, Outcome};
use cordelia_storage::person::{self as held_rows, State};
use cordelia_storage::sync_state;

use crate::person::{Counting, Held, PersonError, applied_secret, held, in_one};

/// What a caller planned against: what it read in a slot before it wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlannedAgainst {
    /// The slot held no version.
    NoVersion,
    /// The slot's current version was this one: a value at a revision,
    /// and the entries that the device held of it. The value is said by
    /// which of the three it is, and by its hash ([`value_hash`]). Each
    /// entry is said by what it is named by
    /// ([`cordelia_crypto::entry::Entry::id`]), in any order.
    ///
    /// What a caller asks of a version, it asks of every entry held of
    /// it: whether it is known to follow a text is so only if each entry
    /// shows it ([`follows`]). An entry of that version that arrives
    /// later may say less. So the version with another entry, or without
    /// one of these, is not what was planned against: the caller reads
    /// again, and asks again.
    Version {
        rev: u64,
        kind: Kind,
        hash: [u8; 32],
        entries: Vec<[u8; 32]>,
    },
}

/// Which of the three a value is. A text and bytes that are no text are
/// two values though their bytes are the same, and two versions at one
/// revision: where they tie, the text wins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A text: what a file holds.
    Text,
    /// Nothing: the name was deleted.
    Delete,
    /// Bytes that are not a text.
    Other,
}

impl Kind {
    /// Which of the three `value` is.
    pub fn of(value: &Value) -> Self {
        match value {
            Value::Text(_) => Self::Text,
            Value::Delete => Self::Delete,
            Value::Other(_) => Self::Other,
        }
    }
}

impl PlannedAgainst {
    /// What a caller that read `slot` plans against.
    pub fn what_is_in(slot: &Slot) -> Self {
        match &slot.current {
            None => Self::NoVersion,
            Some(version) => Self::Version {
                rev: version.rev,
                kind: Kind::of(&version.value),
                hash: value_hash(&version.value),
                entries: version.entries.iter().map(|one| one.id).collect(),
            },
        }
    }

    /// Whether `current` is still what was planned against: the same
    /// kind of value, with the same bytes, at the same revision, and the
    /// same entries held of it, no more and no fewer.
    fn is_still(&self, current: Option<&Version>) -> bool {
        match (self, current) {
            (Self::NoVersion, None) => true,
            (
                Self::Version {
                    rev,
                    kind,
                    hash,
                    entries,
                },
                Some(version),
            ) => {
                version.rev == *rev
                    && Kind::of(&version.value) == *kind
                    && value_hash(&version.value) == *hash
                    && version.entries.len() == entries.len()
                    && version.entries.iter().all(|one| entries.contains(&one.id))
            }
            _ => false,
        }
    }
}

/// What a version's value is named by where versions are compared
/// (decision 2026-10-04 §7.3): SHA-256 of the text's bytes, or of the
/// bytes that are no text, and zeros for a delete. A chain names a value
/// by the first 16 bytes of this.
pub fn value_hash(value: &Value) -> [u8; 32] {
    value.hash().unwrap_or([0u8; 32])
}

/// The other source of a merged index (decision 2026-10-04 §7.3): the
/// version that the folder's own file held, as the folder's record keeps
/// it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtherSource {
    /// The hash of that version's value ([`value_hash`]).
    pub hash: [u8; 32],
    /// The key that signed the entry the folder agreed.
    pub signer: [u8; 32],
    /// That entry's chain, or `None` where it lacked what it should say.
    pub chain: Option<Vec<Link>>,
}

impl OtherSource {
    /// The other source as a chain names it.
    fn link(&self) -> Link {
        Link {
            hash: named(&self.hash),
            signer: Link::signer_of(&self.signer),
        }
    }
}

/// What a device is asked to publish.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Write<'a> {
    /// The name, which the device holds: its channel is where the entry
    /// goes.
    pub name: &'a str,
    /// The file's name, which is the entry's.
    pub file: &'a str,
    /// What the file holds: a text, a delete, or bytes that are no text.
    pub value: Value,
    /// What the caller read in the slot before it wrote.
    pub planned: PlannedAgainst,
    /// The other source of a merged index; or the version that a file was
    /// written after, where an entry that is no version took its place in the
    /// slot (decision 2026-10-04 §2.3). `None` for anything else.
    pub merge: Option<&'a OtherSource>,
}

/// What became of a value that a device was asked to publish.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Published {
    /// It was made, as this device's own entry, and the store holds it.
    Made(Box<CheckedEntry>),
    /// The slot's current version is not what the caller planned against.
    /// Nothing was written.
    Changed,
    /// There is no next revision in the slot until the next statement
    /// (decision 2026-10-04 §2.3): the name is out of reach. Nothing was
    /// written.
    OutOfReach,
    /// The file is a conflict copy whose text's history was not known when
    /// a folder made it ([`copy_made`] with no chain): it is kept on this
    /// device, and never published (decision 2026-10-24 (removal), rule 7;
    /// the third read of slice 8, its second low finding). Nothing was
    /// written.
    KeptHere,
}

/// Publish a value under a file's name in a name that this device holds,
/// over what the caller planned against (see the module's documentation).
///
/// Refused, with nothing written: on a device that follows no phrase, or
/// has stopped; a name the device does not hold, or whose folder the
/// never-sync list holds; a file's name of no bytes; and a name and a value
/// over their bound together.
pub fn publish(
    conn: &Connection,
    identity: &NodeIdentity,
    write: &Write,
    now: i64,
) -> Result<Published, PersonError> {
    in_one(conn, || {
        // Nothing of a folder that the never-sync list holds is sealed: this
        // is the one path of every entry in a name.
        let mut held = crate::never::held(conn)?.into_iter();
        if let Some(held) = held.find(|held| held.name == write.name) {
            return Err(PersonError::NeverSyncs(held.name, held.says));
        }
        let standing = Standing::to_write(conn)?;
        let channel = standing.name_secret(conn, write.name)?;
        let slot = standing.slot(conn, &channel, write.file)?;
        if !write.planned.is_still(slot.current.as_ref()) {
            return Ok(Published::Changed);
        }
        let id = derive::channel_id(&channel)?;
        let file = slot_id(&derive::slot_key(&channel)?, write.file);
        if cordelia_storage::arrivals::copy_held(conn, &id, &file)? {
            return Ok(Published::KeptHere);
        }
        let over = Over {
            channel: &channel,
            slot: &slot,
            merge: write.merge,
        };
        let written = written_over(conn, identity, &over, write.file, &write.value, now)?;
        Ok(written.map_or(Published::OutOfReach, |entry| {
            Published::Made(Box::new(entry))
        }))
    })
}

/// What a device read in a slot, at one moment: the slot, and who counted
/// for the device then. What a caller asks next, it asks of this.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Read {
    /// The slot as it was read: its current version with every entry
    /// that is it, the versions that lost a tie, and the next revision.
    pub slot: Slot,
    /// Who counted, as the device knew them at that read: what the slot
    /// was read with.
    pub counting: Counting,
}

impl Read {
    /// Whether the current version that was read is known to follow the
    /// value whose hash is `agreed` ([`value_hash`]): what a folder agreed
    /// (decision 2026-10-04 §7.3).
    ///
    /// It is, where the hash is in the chain of every entry that the
    /// device held of the version, and in each every newer link was
    /// signed by a key that counted ([`follows`]). A slot that held no
    /// version follows nothing.
    pub fn follows(&self, agreed: &[u8; 32]) -> bool {
        self.slot
            .current
            .as_ref()
            .is_some_and(|version| follows(version, agreed, &self.counting))
    }
}

/// Read the slot of `file` in the name `name`, which this device holds:
/// under the statement it has applied, with its word on who counts. The
/// slot and that word are read in one transaction, and given together.
///
/// A device that has stopped reads what it holds as any device does: it
/// takes nothing by reading.
pub fn read(conn: &Connection, name: &str, file: &str) -> Result<Read, PersonError> {
    in_one(conn, || {
        let standing = Standing::of(conn)?;
        let channel = standing.name_secret(conn, name)?;
        let slot = standing.slot(conn, &channel, file)?;
        Ok(Read {
            slot,
            counting: standing.counting,
        })
    })
}

/// What a device read of a whole name, at one moment: every slot of its
/// channel that holds a version, and who counted for the device then.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameRead {
    /// The ID of the name's channel in the generation applied.
    pub channel: [u8; 32],
    /// Each slot that holds a version, in the order in which the store
    /// took each slot's oldest entry. A slot that holds no version has no
    /// name that could be read, and is not among them: it is read by the
    /// name of a file ([`read`]).
    pub slots: Vec<Slot>,
    /// What this device cannot read there at a file's current version or
    /// above it ([`Slot::unread`]), with the file's name where it knows one.
    pub unread: Vec<(Option<String>, Vec<Unread>)>,
    /// Who counted, as the device knew them at that read.
    pub counting: Counting,
}

/// Read every slot of the name `name`, which this device holds: under the
/// statement it has applied, with its word on who counts. The slots and
/// that word are read in one transaction, and given together.
pub fn read_name(conn: &Connection, name: &str) -> Result<NameRead, PersonError> {
    in_one(conn, || {
        let standing = Standing::of(conn)?;
        let secret = standing.name_secret(conn, name)?;
        let channel = derive::channel_id(&secret)?;
        let (mut slots, mut unread) = (Vec::new(), Vec::new());
        // Worked out once, and only where a slot needs it: there can be a
        // flood of slots that nobody can read.
        let mut known = None;
        for slot in entries::channel_slots(conn, &channel)? {
            let held = entries::slot_entries(conn, &channel, &slot)?;
            let mut read = standing.read_slot(&held, &secret)?;
            if !read.unread.is_empty() {
                let name = match &read.current {
                    Some(version) => Some(version.name.clone()),
                    None => {
                        if known.is_none() {
                            known = Some(files_by_slot(conn, &secret)?);
                        }
                        known.as_ref().and_then(|files| files.get(&slot).cloned())
                    }
                };
                unread.push((name, std::mem::take(&mut read.unread)));
            }
            if read.current.is_some() {
                slots.push(read);
            }
        }
        let Standing { counting, .. } = standing;
        Ok(NameRead {
            channel,
            slots,
            unread,
            counting,
        })
    })
}

/// Each file that a folder of this device agreed in the channel whose secret is
/// `secret`, by its slot: a slot that holds no version does not say its name.
pub(crate) fn files_by_slot(
    conn: &Connection,
    secret: &[u8; 32],
) -> Result<HashMap<[u8; 32], String>, PersonError> {
    let slot_key = derive::slot_key(secret)?;
    let channel = encode_channel_id(&derive::channel_id(secret)?)?;
    let files = sync_state::files_at(conn, &channel)?.into_iter();
    Ok(files
        .map(|(_, file, _)| (slot_id(&slot_key, &file), file))
        .collect())
}

/// How many entries the slot of `file` in the name `name` holds that this
/// device cannot read, at the current version's revision or above it
/// ([`Slot::unread`], decision 2026-10-04 §2.3).
///
/// The slot's current version says nothing of them, and the next
/// revision is above them all the same. Whoever is about to publish over
/// that version unasked looks here first: what it writes would go above
/// an entry that it has not read.
pub fn not_read(conn: &Connection, name: &str, file: &str) -> Result<usize, PersonError> {
    Ok(read(conn, name, file)?.slot.unread.len())
}

/// Whether a value can be published under the file's name `file` at all:
/// whether the name and the value are within their bound together
/// (decision 2026-10-04 §2.3). [`publish`] refuses what is over it, and
/// never cuts it.
pub fn fits(file: &str, value: &Value) -> bool {
    file.len() + value.bytes().len() <= MAX_ENTRY_NAME_AND_VALUE_BYTES
}

/// Whether `version` is known to follow the value whose hash is `agreed`,
/// where `counting` says who counts.
///
/// A version of which a device holds several entries is known to follow
/// only if each of them shows it (decision 2026-10-04 §2.3): two devices
/// that made the same edit apart say two things of it, and the one that
/// says less decides.
pub fn follows(version: &Version, agreed: &[u8; 32], counting: &Counting) -> bool {
    let agreed = named(agreed);
    !version.entries.is_empty()
        && version.entries.iter().all(|one| {
            cordelia_crypto::entry::known_to_follow(one.chain.as_deref(), &agreed, |signer| {
                counting.signer_counts(signer)
            })
        })
}

/// What a chain names a value by: the first 16 bytes of its hash.
fn named(hash: &[u8; 32]) -> [u8; ENTRY_LINK_HASH_BYTES] {
    let mut named = [0u8; ENTRY_LINK_HASH_BYTES];
    named.copy_from_slice(&hash[..ENTRY_LINK_HASH_BYTES]);
    named
}

/// Where a device stands in its own channels: the statement it has
/// applied, that statement's secret, and who counts under it.
pub(crate) struct Standing {
    pub(crate) held: Held,
    /// The person secret of the statement applied.
    pub(crate) secret: [u8; 32],
    pub(crate) counting: Counting,
}

impl Standing {
    /// Where this device stands, in whatever state it is. A device that
    /// follows no phrase has no secret, and stands nowhere.
    pub(crate) fn of(conn: &Connection) -> Result<Self, PersonError> {
        let held = held(conn)?.ok_or(PersonError::FollowsNoPhrase)?;
        let secret = applied_secret(conn, &held.statement.statement)?;
        let counting = crate::person::counting(
            conn,
            &held.statement.statement,
            &held_rows::additions(conn)?,
        )?;
        Ok(Self {
            held,
            secret,
            counting,
        })
    }

    /// Where this device stands, as one that may write in its own
    /// channels: it has applied a statement, and has not stopped since
    /// (decision 2026-10-04 §4.3, §4.5); and the change it follows is
    /// clear (decision 2026-10-24 (removal), rule 4). Every seal outside an
    /// apply takes its secret here: an entry in a channel of its own, a
    /// record of an addition and its hand-over, a name's word, a word that
    /// it left, the carried word, a message, and what an agent read.
    pub(crate) fn to_write(conn: &Connection) -> Result<Self, PersonError> {
        let standing = Self::of(conn)?;
        if standing.held.state != State::Applied {
            return Err(PersonError::Stopped(standing.held.state));
        }
        if !crate::person::follows_a_clear_change(conn)? {
            return Err(PersonError::NotClear);
        }
        Ok(standing)
    }

    /// The number of the statement applied.
    pub(crate) fn number(&self) -> u64 {
        self.held.statement.statement.number
    }

    /// The secret of the channel of `name`, in the generation applied. A
    /// name that the device does not hold is refused. Every device holds
    /// `:secrets`, and no row says so (decision 2026-12-22 (secrets), rule 8).
    pub(crate) fn name_secret(
        &self,
        conn: &Connection,
        name: &str,
    ) -> Result<[u8; 32], PersonError> {
        if name == SECRETS_CHANNEL_NAME {
            return Ok(derive::own_secret(&self.secret, name)?);
        }
        let held = held_rows::channel_of_name(conn, name)?
            .ok_or_else(|| PersonError::NameNotHeld(name.to_string()))?;
        let secret = derive::own_secret(&self.secret, name)?;
        if derive::channel_id(&secret)? != held {
            return Err(PersonError::Held(format!(
                "the channel kept for the name {name} is not its channel in the generation applied"
            )));
        }
        Ok(secret)
    }

    /// What `held`, every entry that the store holds in one slot of the
    /// channel whose secret is `channel`, is read as: under the statement
    /// applied, with the device's word on who counts.
    pub(crate) fn read_slot(
        &self,
        held: &[CheckedEntry],
        channel: &[u8; 32],
    ) -> Result<Slot, PersonError> {
        let counts = |key: &[u8; 32]| self.counting.counts(key);
        Ok(version::current(held, channel, self.number(), counts)?)
    }

    /// The slot of `file` in the channel whose secret is `channel`, as
    /// the device's store has it.
    ///
    /// **Its next revision is above what a sweep took from it** (decision
    /// 2026-10-04 §2.3, "What a sweep keeps"): a file made again starts
    /// above the delete that went, and above every older text of it that
    /// a device which was off may still hold.
    pub(crate) fn slot(
        &self,
        conn: &Connection,
        channel: &[u8; 32],
        file: &str,
    ) -> Result<Slot, PersonError> {
        let id = derive::channel_id(channel)?;
        let slot = slot_id(&derive::slot_key(channel)?, file);
        let held = entries::slot_entries(conn, &id, &slot)?;
        let mut read = version::current(&held, channel, self.number(), |key| {
            self.counting.counts(key)
        })?;
        let swept = entries::swept_up_to(conn, &id, &slot)?;
        if swept > read.highest {
            read.highest = swept;
            read.next = next_under(swept, self.number());
        }
        Ok(read)
    }
}

/// What an entry is written over: a slot of a channel, as the device
/// reads it now, inside the caller's transaction.
struct Over<'a> {
    /// The channel's secret.
    channel: &'a [u8; 32],
    slot: &'a Slot,
    /// The other source, where the entry is a merged index.
    merge: Option<&'a OtherSource>,
}

/// Write `value` under `file` over what a slot holds, as this device's
/// own entry at the slot's next revision. `None`, with nothing written,
/// where the slot has no next revision.
fn written_over(
    conn: &Connection,
    identity: &NodeIdentity,
    over: &Over,
    file: &str,
    value: &Value,
    now: i64,
) -> Result<Option<CheckedEntry>, PersonError> {
    let current = over.slot.current.as_ref();
    let mut chain = chain_over(current, &identity.public_key(), over.merge)?;
    // A conflict copy's first version is written after the text it keeps
    // (decision 2026-10-24 (removal), rule 7; the second read of slice 8, its
    // first finding): a device that takes it then makes an arrival of each
    // key that wrote that text, as it would of the file it was copied from.
    // **Whatever its slot held before** (the third read of slice 8, its
    // first finding): a copy's name is fixed for its file and device, so a
    // copy made again after a person deleted the last one is written over
    // that delete. The links of the text it keeps come first, and then what
    // its slot held.
    let channel = derive::channel_id(over.channel)?;
    let slot = slot_id(&derive::slot_key(over.channel)?, file);
    let copy = match over.merge {
        None => cordelia_storage::arrivals::copy_chain(conn, &channel, &slot)?,
        Some(_) => None,
    };
    if let Some(kept) = &copy {
        let kept = kept.iter().map(|link| {
            let (hash, signer) = link.split_at(16);
            Link {
                hash: hash.try_into().unwrap_or_default(),
                signer: signer.try_into().unwrap_or_default(),
            }
        });
        chain = kept.chain(chain).take(MAX_ENTRY_LINKS).collect();
    }
    let Some(rev) = over.slot.next else {
        return Ok(None);
    };
    let inside = Inside {
        name: file.to_string(),
        value: value.clone(),
        chain: Some(chain),
    };
    let entry = Entry::seal(over.channel, identity, rev, &inside)?.check()?;
    if entries::store(conn, &entry, now)? != Outcome::Stored {
        return Err(PersonError::Held(
            "the store holds an entry of this device's at or above the slot's next revision".into(),
        ));
    }
    if copy.is_some() {
        cordelia_storage::arrivals::copy_done(conn, &channel, &slot)?;
    }
    Ok(Some(entry))
}

/// A folder (`folder`) is about to make `copy` a conflict copy of `file`,
/// in the name `name`, keeping a text written after `chain` (decision
/// 2026-10-24 (removal), rule 7; the second read of slice 8, its first
/// finding). The copy is a new name, published as this device's own, and
/// this device's own versions make no arrivals: so every event of `file`
/// becomes the copy's too, and the copy's first version is written after
/// `chain`. A carry before it is published judges it as any file
/// (`person::move_records`). Called before the copy is written: a copy that
/// is then not written leaves events that cut nothing honest.
///
/// **`None`: the folder does not know what the text was written after**
/// (its record names no signer, or no chain; the third read of slice 8,
/// its second low finding). Its first version would name nothing, so a
/// device that took it would make no arrival of a removed key whose text
/// it keeps, and a carry made before this device knew of the removal
/// judges nothing of it either. So it is never published
/// ([`Published::KeptHere`]): it stays in the folder, on this device alone,
/// and a carry that leaves it out puts it back to none.
pub fn copy_made(
    conn: &Connection,
    name: &str,
    folder: &str,
    file: &str,
    copy: &str,
    chain: Option<&[Link]>,
) -> Result<(), PersonError> {
    let standing = Standing::of(conn)?;
    let secret = standing.name_secret(conn, name)?;
    let channel = derive::channel_id(&secret)?;
    let slot_key = derive::slot_key(&secret)?;
    let links: Option<Vec<[u8; 32]>> = chain.map(|chain| {
        chain
            .iter()
            .take(MAX_ENTRY_LINKS)
            .map(|link| {
                let mut both = [0u8; 32];
                both[..16].copy_from_slice(&link.hash);
                both[16..].copy_from_slice(&link.signer);
                both
            })
            .collect()
    });
    Ok(cordelia_storage::arrivals::copy_file(
        conn,
        &channel,
        &slot_id(&slot_key, file),
        &slot_id(&slot_key, copy),
        folder,
        copy,
        links.as_deref(),
    )?)
}

/// The chain of an entry that the device whose key is `own` writes over
/// `current` (decision 2026-10-04 §7.3).
///
/// Over no version it is empty: a new file's entry. Over a version it is
/// built from one entry of that version ([`the_one_entry`]), with that
/// entry's signer and that entry's chain: one entry's chain is never put
/// behind another entry's signer. Where the slot holds no version and the
/// folder's file was written after one, it is written over that.
fn chain_over(
    current: Option<&Version>,
    own: &[u8; 32],
    merge: Option<&OtherSource>,
) -> Result<Vec<Link>, PersonError> {
    let Some(version) = current else {
        return Ok(merge.map_or_else(Vec::new, |other| {
            let before = other.chain.iter().flatten().copied();
            let all = std::iter::once(other.link()).chain(before);
            all.take(MAX_ENTRY_LINKS).collect()
        }));
    };
    let from = the_one_entry(version, own)?;
    Ok(match merge {
        None => chain::written_over(&version.value, &from.author, from.chain.as_deref()),
        Some(other) => chain::merged(
            &version.value,
            &from.author,
            from.chain.as_deref(),
            &other.link(),
            other.chain.as_deref(),
        ),
    })
}

/// The one entry of a version that a device writes over (decision
/// 2026-10-04 §2.3): its own where it holds one, and otherwise the one
/// whose signer has the lowest key. A version's entries are in order of
/// their signers' keys.
pub fn the_one_entry<'a>(
    version: &'a Version,
    own: &[u8; 32],
) -> Result<&'a VersionEntry, PersonError> {
    version
        .entries
        .iter()
        .find(|entry| entry.author == *own)
        .or(version.entries.first())
        .ok_or_else(|| PersonError::Held("a version with no entry".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::several::{Machine, Several, entry_by, link, signed_in, text};
    use cordelia_core::protocol::{
        MAX_ENTRY_NAME_AND_VALUE_BYTES, REV_BAND_HALF, REV_BAND_SIZE, REV_COUNT_BITS,
    };
    use cordelia_crypto::entry::EntryError;

    /// The revision at `count` in `band`.
    fn at(band: u64, count: u64) -> u64 {
        (band << REV_COUNT_BITS) + count
    }

    fn hash(said: &str) -> [u8; 32] {
        value_hash(&text(said))
    }

    /// One device, alone under its phrase, which holds the name `notes`.
    fn alone() -> Several {
        let mut s = Several::new(1);
        s.make_phrase(0);
        s.hold(&[0], "notes");
        s
    }

    /// Device `n` publishes `value` under `file` in `notes`, over what it
    /// reads there.
    fn published(s: &mut Several, n: usize, file: &str, value: Value) -> Published {
        let now = s.tick();
        let on = &s[n];
        let write = Write {
            name: "notes",
            file,
            value,
            planned: PlannedAgainst::what_is_in(&on.slot("notes", file)),
            merge: None,
        };
        publish(&on.conn, &on.identity, &write, now).unwrap()
    }

    fn made(published: Published) -> CheckedEntry {
        match published {
            Published::Made(entry) => *entry,
            other => panic!("{other:?}"),
        }
    }

    /// The one entry of the current version of `file` in `notes`, as
    /// device `n` reads it: its chain.
    fn chain_of(s: &Several, n: usize, file: &str) -> Vec<Link> {
        let version = s[n].slot("notes", file).current.unwrap();
        let own = s.key(n);
        let one = version.entries.iter().find(|one| one.author == own);
        one.unwrap().chain.clone().unwrap()
    }

    /// The store of device `n` is given `entry`, past the door: what it
    /// holds is what it holds, however it came by it.
    fn holds(s: &Several, n: usize, entry: &CheckedEntry) {
        assert_eq!(
            entries::store(&s[n].conn, entry, s.now).unwrap(),
            Outcome::Stored
        );
    }

    /// A new file's entry is this device's own, at revision 1, with an
    /// empty chain, and the store holds it. What is written over it says
    /// what it was written over: a text, a delete, bytes that are no text.
    #[test]
    fn test_a_value_is_published_as_this_devices_own_entry_over_what_the_slot_holds() {
        let mut s = alone();
        let own = s.key(0);
        let channel = s[0].own("notes");

        let first = made(published(&mut s, 0, "a.md", text("one")));
        assert_eq!(first.channel, derive::channel_id(&channel).unwrap());
        assert_eq!((first.author, first.rev, first.delete), (own, 1, false));
        assert_eq!(
            first.open(&channel).unwrap(),
            Inside {
                name: "a.md".to_string(),
                value: text("one"),
                chain: Some(Vec::new()),
            }
        );
        // The store holds it, and it is what the slot is read as.
        let slot = read(&s[0].conn, "notes", "a.md").unwrap().slot;
        let version = slot.current.clone().unwrap();
        assert_eq!((version.value, version.rev), (text("one"), 1));
        assert_eq!(version.entries.len(), 1);
        assert_eq!(version.entries[0].id, first.id());
        assert_eq!((slot.lost.len(), slot.next), (0, Some(2)));

        // A delete over it, and a text over the delete, and bytes that are
        // no text over that: each at the slot's next revision, each with
        // the link of what it was written over put first.
        let delete = made(published(&mut s, 0, "a.md", Value::Delete));
        assert_eq!((delete.rev, delete.delete), (2, true));
        assert_eq!(chain_of(&s, 0, "a.md"), [link("one", own)]);
        let again = made(published(&mut s, 0, "a.md", text("two")));
        assert_eq!(again.rev, 3);
        assert_eq!(
            chain_of(&s, 0, "a.md"),
            [Link::of(&Value::Delete, own), link("one", own)]
        );
        let bytes = made(published(&mut s, 0, "a.md", Value::Other(vec![0, 0xff])));
        assert_eq!(bytes.rev, 4);
        assert_eq!(
            chain_of(&s, 0, "a.md"),
            [
                link("two", own),
                Link::of(&Value::Delete, own),
                link("one", own)
            ]
        );
        // Another file of the name is another slot.
        let other = made(published(&mut s, 0, "b.md", text("one")));
        assert_eq!(other.rev, 1);
        assert_ne!(other.slot, first.slot);
        assert_eq!(s[0].stored_in(&channel).len(), 2);
    }

    /// What a caller plans against is a value at a revision, or no
    /// version. A value is named by the hash of its text or of its bytes,
    /// and a delete by zeros.
    #[test]
    fn test_what_is_planned_against_is_a_value_at_a_revision() {
        assert_eq!(hash("one"), cordelia_crypto::sha256(b"one"));
        assert_eq!(
            value_hash(&Value::Other(vec![1, 2])),
            cordelia_crypto::sha256(&[1, 2])
        );
        assert_eq!(value_hash(&Value::Delete), [0u8; 32]);
        // A chain names a value by the start of that hash.
        assert_eq!(named(&hash("one")), text("one").chain_hash());
        assert_eq!(named(&[0u8; 32]), Value::Delete.chain_hash());

        let mut s = alone();
        let on = |s: &Several| PlannedAgainst::what_is_in(&s[0].slot("notes", "a.md"));
        assert_eq!(on(&s), PlannedAgainst::NoVersion);
        // With the one entry that the device holds of it.
        let entry = made(published(&mut s, 0, "a.md", text("one")));
        assert_eq!(
            on(&s),
            PlannedAgainst::Version {
                rev: 1,
                kind: Kind::Text,
                hash: hash("one"),
                entries: vec![entry.id()],
            }
        );
        let entry = made(published(&mut s, 0, "a.md", Value::Delete));
        assert_eq!(
            on(&s),
            PlannedAgainst::Version {
                rev: 2,
                kind: Kind::Delete,
                hash: [0u8; 32],
                entries: vec![entry.id()],
            }
        );
        let entry = made(published(&mut s, 0, "a.md", Value::Other(b"one".to_vec())));
        assert_eq!(
            on(&s),
            PlannedAgainst::Version {
                rev: 3,
                kind: Kind::Other,
                hash: hash("one"),
                entries: vec![entry.id()],
            }
        );
    }

    /// An entry is made only where the slot's current version is still
    /// the one that was planned against. Otherwise nothing is written.
    #[test]
    fn test_an_entry_is_made_only_over_the_version_that_was_planned_against() {
        let mut s = alone();
        let attempt = |s: &mut Several, file: &str, planned: PlannedAgainst| {
            let now = s.tick();
            let on = &s[0];
            let write = Write {
                name: "notes",
                file,
                value: text("an edit"),
                planned,
                merge: None,
            };
            let before = on.everything();
            let outcome = publish(&on.conn, &on.identity, &write, now).unwrap();
            if !matches!(outcome, Published::Made(_)) {
                assert_eq!(on.everything(), before);
            }
            outcome
        };
        let read =
            |rev: u64, kind: Kind, hash: [u8; 32], entries: &[[u8; 32]]| PlannedAgainst::Version {
                rev,
                kind,
                hash,
                entries: entries.to_vec(),
            };

        // The slot holds no version: a caller that read one finds it
        // changed.
        let none = read(1, Kind::Text, hash("one"), &[[7; 32]]);
        assert_eq!(attempt(&mut s, "a.md", none), Published::Changed);
        let one = made(published(&mut s, 0, "a.md", text("one"))).id();
        let two = made(published(&mut s, 0, "a.md", text("two"))).id();
        let version = |rev: u64, said: &str| read(rev, Kind::Text, hash(said), &[two]);

        // It holds "two" at revision 2. A caller that read no version,
        // the version before, that text at another revision, or another
        // text at that revision, finds it changed.
        for planned in [
            PlannedAgainst::NoVersion,
            read(1, Kind::Text, hash("one"), &[one]),
            version(1, "two"),
            version(3, "two"),
            version(2, "one"),
            read(2, Kind::Delete, [0u8; 32], &[two]),
            // That text's bytes at that revision, as bytes that are no
            // text, and as a delete.
            read(2, Kind::Other, hash("two"), &[two]),
            read(2, Kind::Delete, hash("two"), &[two]),
            // That text at that revision, with another entry than the
            // one the device holds of it, with none, with one more, and
            // with the one twice.
            read(2, Kind::Text, hash("two"), &[one]),
            read(2, Kind::Text, hash("two"), &[]),
            read(2, Kind::Text, hash("two"), &[two, one]),
            read(2, Kind::Text, hash("two"), &[two, two]),
        ] {
            assert_eq!(
                attempt(&mut s, "a.md", planned.clone()),
                Published::Changed,
                "{planned:?}"
            );
        }
        assert_eq!(s[0].text("notes", "a.md").as_deref(), Some("two"));

        // The version it holds: the edit is made.
        let entry = made(attempt(&mut s, "a.md", version(2, "two")));
        assert_eq!(entry.rev, 3);
        assert_eq!(s[0].text("notes", "a.md").as_deref(), Some("an edit"));
        // And over no version, in a slot that holds none.
        let entry = made(attempt(&mut s, "b.md", PlannedAgainst::NoVersion));
        assert_eq!(entry.rev, 1);
    }

    /// What was planned against holds the entries the version was judged
    /// by. A second device's entry of the same text at the same revision
    /// is the same version, and may say less of it: a version that was
    /// known to follow a text is then not known to. What was planned
    /// against the version with one entry is not made over it with two.
    #[test]
    fn test_an_entry_more_of_the_version_planned_against_is_a_change() {
        let mut s = Several::of_one_person(2);
        s.hold(&[0, 1], "notes");
        s.write(0, "notes", "a.md", "before");
        let own = s.write(0, "notes", "a.md", "the same edit");
        let was = read(&s[0].conn, "notes", "a.md").unwrap();
        assert!(was.follows(&hash("before")));
        let planned = PlannedAgainst::what_is_in(&was.slot);

        // Device 1 made the same edit apart, over nothing.
        let same = entry_by(
            &s[1].identity,
            &s[0].own("notes"),
            2,
            "a.md",
            text("the same edit"),
            &[],
        );
        holds(&s, 0, &same);
        let is = read(&s[0].conn, "notes", "a.md").unwrap();
        let version = is.slot.current.as_ref().unwrap();
        assert_eq!((version.rev, &version.value), (2, &text("the same edit")));
        assert_eq!(version.entries.len(), 2);
        // One of the two entries does not show that the version follows
        // what the caller asked about.
        assert!(!is.follows(&hash("before")));

        let now = s.tick();
        let on = &s[0];
        let write = |planned: PlannedAgainst| Write {
            name: "notes",
            file: "a.md",
            value: text("over both"),
            planned,
            merge: None,
        };
        let before = on.everything();
        assert_eq!(
            publish(&on.conn, &on.identity, &write(planned), now).unwrap(),
            Published::Changed
        );
        assert_eq!(on.everything(), before);

        // Planned against the version with both entries, it is made: in
        // whichever order the caller says them.
        let mut read_again = PlannedAgainst::what_is_in(&is.slot);
        let PlannedAgainst::Version { entries, .. } = &mut read_again else {
            panic!("the slot holds a version");
        };
        assert_eq!(entries.len(), 2);
        assert!(entries.contains(&same.id()) && entries.contains(&own.id()));
        entries.reverse();
        assert_ne!(read_again, PlannedAgainst::what_is_in(&is.slot));
        assert!(matches!(
            publish(&on.conn, &on.identity, &write(read_again), now).unwrap(),
            Published::Made(_)
        ));

        // Another text at that revision is another version: where it wins
        // the tie, what was planned against is no longer current.
        let mut s = Several::of_one_person(2);
        s.hold(&[0, 1], "notes");
        s.write(0, "notes", "b.md", "one text");
        let planned = PlannedAgainst::what_is_in(&s[0].slot("notes", "b.md"));
        let (mut n, mut other) = (0u8, String::new());
        while other.is_empty() || hash(&other) < hash("one text") {
            other = format!("another text {n}");
            n += 1;
        }
        let tie = entry_by(
            &s[1].identity,
            &s[0].own("notes"),
            1,
            "b.md",
            text(&other),
            &[],
        );
        holds(&s, 0, &tie);
        let slot = s[0].slot("notes", "b.md");
        assert_eq!(slot.current.unwrap().value, text(&other));
        assert_eq!(slot.lost.len(), 1);
        let now = s.tick();
        let on = &s[0];
        let write = Write {
            name: "notes",
            file: "b.md",
            value: text("over the loser"),
            planned,
            merge: None,
        };
        assert_eq!(
            publish(&on.conn, &on.identity, &write, now).unwrap(),
            Published::Changed
        );
    }

    /// A text and bytes that are no text are two versions though their
    /// bytes are the same. A caller read the bytes, and a text of those
    /// very bytes then wins the tie at that revision: what was planned
    /// against is no longer current, and nothing is written.
    #[test]
    fn test_a_text_and_other_bytes_with_the_same_bytes_are_two_versions() {
        let mut s = Several::of_one_person(2);
        s.hold(&[0, 1], "notes");
        let channel = s[0].own("notes");
        let bytes = Value::Other(b"the same bytes".to_vec());
        made(published(&mut s, 0, "a.md", bytes.clone()));
        let planned = PlannedAgainst::what_is_in(&s[0].slot("notes", "a.md"));
        let a_text = entry_by(
            &s[1].identity,
            &channel,
            1,
            "a.md",
            text("the same bytes"),
            &[],
        );
        holds(&s, 0, &a_text);
        let slot = s[0].slot("notes", "a.md");
        assert_eq!(slot.current.unwrap().value, text("the same bytes"));
        assert_eq!(slot.lost[0].value, bytes);

        let on = &s[0];
        let write = |planned: PlannedAgainst| Write {
            name: "notes",
            file: "a.md",
            value: text("over what was read"),
            planned,
            merge: None,
        };
        let before = on.everything();
        assert_eq!(
            publish(&on.conn, &on.identity, &write(planned), s.now).unwrap(),
            Published::Changed
        );
        assert_eq!(on.everything(), before);
        // The control: planned against the text, which is current.
        let planned = PlannedAgainst::what_is_in(&on.slot("notes", "a.md"));
        assert!(matches!(
            publish(&on.conn, &on.identity, &write(planned), s.now).unwrap(),
            Published::Made(_)
        ));
    }

    /// A device writes over a version from one of its entries: its own
    /// where it holds one, and otherwise the one whose signer has the
    /// lowest key. That entry's signer and that entry's chain are what
    /// the new chain is built from.
    #[test]
    fn test_an_entry_is_written_over_this_devices_own_entry_or_the_lowest_keys() {
        let mut s = Several::of_one_person(3);
        s.hold(&[0, 1, 2], "notes");
        // The device that writes is the one with the highest key, so that
        // its own entry is not the first of a version's entries.
        let mut by_key = [0, 1, 2];
        by_key.sort_by_key(|n| s.key(*n));
        let (lowest, between, writer) = (by_key[0], by_key[1], by_key[2]);
        let keys = [s.key(lowest), s.key(between), s.key(writer)];
        let channel = s[writer].own("notes");
        let of = |n: usize, file: &str, chain: &[Link]| {
            entry_by(&s[n].identity, &channel, 5, file, text("the same"), chain)
        };

        // One version in two entries, neither of them this device's.
        let chains = [
            vec![link("x", keys[0])],
            vec![link("y", keys[1]), link("z", keys[2])],
        ];
        holds(&s, writer, &of(lowest, "a.md", &chains[0]));
        holds(&s, writer, &of(between, "a.md", &chains[1]));
        // And in three, of which one is this device's own.
        let own_chain = [link("w", keys[2])];
        holds(&s, writer, &of(lowest, "b.md", &chains[0]));
        holds(&s, writer, &of(between, "b.md", &chains[1]));
        holds(&s, writer, &of(writer, "b.md", &own_chain));

        let over_anothers = made(published(&mut s, writer, "a.md", text("an edit")));
        assert_eq!(over_anothers.rev, 6);
        assert_eq!(
            chain_of(&s, writer, "a.md"),
            [link("the same", keys[0]), link("x", keys[0])]
        );
        let over_its_own = made(published(&mut s, writer, "b.md", text("an edit")));
        assert_eq!(over_its_own.rev, 6);
        assert_eq!(
            chain_of(&s, writer, "b.md"),
            [link("the same", keys[2]), link("w", keys[2])]
        );
    }

    /// **A forged chain in a twin entry** (decision 2026-10-04 §2.3). Two
    /// entries are one version: one text at one revision, each signed by
    /// a device that counts. One of them has a chain that claims that the
    /// version follows a folder's text; the other, which is honest, says
    /// nothing of that text.
    ///
    /// A device that holds both does not take the version as following
    /// that text: it is known to follow only if each entry shows it. And
    /// a device that writes over the version builds its chain from one
    /// entry of it, with that entry's signer and that entry's chain: the
    /// forged chain is put behind the honest signer in neither case,
    /// whichever of the two has the lower key.
    #[test]
    fn test_a_forged_chain_in_a_twin_entry_is_put_behind_no_other_signer() {
        for forger_is_lower in [true, false] {
            let mut s = Several::of_one_person(3);
            s.hold(&[0, 1, 2], "notes");
            // The device that reads and writes has the highest key: it
            // holds no entry of the version, and the entry it writes over
            // is the one whose signer has the lowest.
            let mut by_key = [0, 1, 2];
            by_key.sort_by_key(|n| s.key(*n));
            let (low, between, writer) = (by_key[0], by_key[1], by_key[2]);
            let (forger, honest) = match forger_is_lower {
                true => (low, between),
                false => (between, low),
            };
            let channel = s[writer].own("notes");
            let folder = hash("what the folder holds");
            let honest_chain = vec![link("something else", s.key(honest))];
            let forged_chain = vec![link("what the folder holds", s.key(writer))];
            let of = |n: usize, chain: &[Link]| {
                entry_by(&s[n].identity, &channel, 5, "a.md", text("the same"), chain)
            };
            let follows_the_folder = |s: &Several| {
                let read = read(&s[writer].conn, "notes", "a.md").unwrap();
                read.follows(&folder)
            };

            // The honest entry alone: the version does not follow the
            // folder's text.
            holds(&s, writer, &of(honest, &honest_chain));
            assert!(!follows_the_folder(&s));
            // The twin arrives. Its chain alone would show it; held with
            // the honest entry, the version is not known to follow.
            holds(&s, writer, &of(forger, &forged_chain));
            let version = s[writer].slot("notes", "a.md").current.unwrap();
            assert_eq!(version.entries.len(), 2);
            let counting = crate::person::who_counts(&s[writer].conn).unwrap();
            let mut the_twin_alone = version.clone();
            the_twin_alone
                .entries
                .retain(|one| one.author == s.key(forger));
            assert!(follows(&the_twin_alone, &folder, &counting));
            assert!(!follows(&version, &folder, &counting));
            assert!(!follows_the_folder(&s));

            // The device writes over the version: from the entry whose
            // signer has the lowest key, with that entry's chain.
            made(published(&mut s, writer, "a.md", text("an edit")));
            let chain = chain_of(&s, writer, "a.md");
            let (first, rest) = match forger_is_lower {
                true => (s.key(forger), &forged_chain),
                false => (s.key(honest), &honest_chain),
            };
            let mut expected = vec![link("the same", first)];
            expected.extend(rest.iter().copied());
            assert_eq!(
                chain, expected,
                "the forger's key is lower: {forger_is_lower}"
            );
            // The forged chain stands behind the honest signer in
            // neither case.
            let mut behind_the_honest = vec![link("the same", s.key(honest))];
            behind_the_honest.extend(forged_chain.iter().copied());
            assert_ne!(chain, behind_the_honest);
            // What was written over the honest entry is not known to
            // follow the folder's text. What was written over the twin
            // says so through the twin's own link: a device that counts
            // signed that.
            assert_eq!(follows_the_folder(&s), forger_is_lower);
        }
    }

    /// Where the slot holds no version, what a file was written after is the
    /// other source alone: an entry that is no version took its place.
    #[test]
    fn test_over_no_version_an_entry_is_written_after_the_other_source() {
        let s = alone();
        let on = &s[0];
        let other = OtherSource {
            hash: hash("what the file held"),
            signer: on.key(),
            chain: Some(Vec::new()),
        };
        let write = Write {
            name: "notes",
            file: "MEMORY.md",
            value: text("merged"),
            planned: PlannedAgainst::NoVersion,
            merge: Some(&other),
        };
        let entry = made(publish(&on.conn, &on.identity, &write, s.now).unwrap());
        let written = entry.open(&on.own("notes")).unwrap();
        assert_eq!(written.chain, Some(vec![other.link()]));
        // The other source as a chain names it: the start of its hash, and
        // of its signer's key.
        assert_eq!(other.link(), link("what the file held", on.key()));
    }

    /// An entry's revision is the slot's next: one above the highest that
    /// counts for it, an entry that is no version among them. Where there
    /// is none until the next statement, the name is out of reach, and
    /// nothing is written.
    #[test]
    fn test_the_revision_is_the_slots_next_and_a_name_out_of_reach_is_said_to_be() {
        let mut s = Several::of_one_person(2);
        s.hold(&[0, 1], "notes");
        let channel = s[0].own("notes");
        // Device 1, which counts: its key signs what device 0 comes to hold.
        let other = &Machine::new(1).identity;
        assert_eq!(other.public_key(), s.key(1));
        let top = at(1, REV_BAND_SIZE - 1);

        // At the top of the statement's band nothing can be written above.
        holds(
            &s,
            0,
            &entry_by(other, &channel, top, "a.md", text("at the top"), &[]),
        );
        let before = s[0].everything();
        assert_eq!(
            published(&mut s, 0, "a.md", text("above it")),
            Published::OutOfReach
        );
        assert_eq!(s[0].everything(), before);
        // One below the top, the last revision is still there to write.
        let below = entry_by(other, &channel, top - 1, "b.md", text("below the top"), &[]);
        holds(&s, 0, &below);
        assert_eq!(
            made(published(&mut s, 0, "b.md", text("the last"))).rev,
            top
        );

        // An entry that does not open is no version: the slot holds none,
        // and the next revision is above it all the same.
        let slot = slot_id(&derive::slot_key(&channel).unwrap(), "c.md");
        let elsewhere = entry_by(
            other,
            &[0xee; 32],
            40,
            "c.md",
            text("sealed elsewhere"),
            &[],
        );
        let unread = signed_in(&channel, other, slot, 40, elsewhere.content.clone());
        holds(&s, 0, &unread);
        assert_eq!(s[0].slot("notes", "c.md").current, None);
        let over = made(published(
            &mut s,
            0,
            "c.md",
            text("over what does not open"),
        ));
        assert_eq!(over.rev, 41);
        assert_eq!(chain_of(&s, 0, "c.md"), []);

        // An entry in the top half of a lower band is no version either,
        // and the next revision is moved as a move would move it.
        let jumped = at(0, REV_BAND_HALF + 5);
        holds(
            &s,
            0,
            &entry_by(other, &channel, jumped, "d.md", text("jumped"), &[]),
        );
        assert_eq!(
            made(published(&mut s, 0, "d.md", text("after a jump"))).rev,
            at(1, 6)
        );
        // One in a band above the statement's counts for nothing.
        holds(
            &s,
            0,
            &entry_by(other, &channel, at(2, 7), "e.md", text("above"), &[]),
        );
        assert_eq!(made(published(&mut s, 0, "e.md", text("the first"))).rev, 1);

        // Nor does this device's own entry up there. The store holds it
        // above the slot's next revision, and takes no entry of this
        // device's below it: nothing is written, and it is said so.
        let own = &Machine::new(0).identity;
        let above = entry_by(own, &channel, at(2, 7), "f.md", text("its own"), &[]);
        holds(&s, 0, &above);
        let on = &s[0];
        let write = Write {
            name: "notes",
            file: "f.md",
            value: text("below its own"),
            planned: PlannedAgainst::NoVersion,
            merge: None,
        };
        let before = on.everything();
        assert!(matches!(
            publish(&on.conn, &on.identity, &write, s.now),
            Err(PersonError::Held(_))
        ));
        assert_eq!(on.everything(), before);
    }

    #[test]
    fn test_a_name_and_a_value_over_their_bound_are_refused() {
        let mut s = alone();
        let room = MAX_ENTRY_NAME_AND_VALUE_BYTES - "a.md".len();
        let before = s[0].everything();
        let attempt = |s: &Several, file: &str, value: Value| {
            let on = &s[0];
            let write = Write {
                name: "notes",
                file,
                value,
                planned: PlannedAgainst::NoVersion,
                merge: None,
            };
            publish(&on.conn, &on.identity, &write, s.now)
        };
        for value in [text(&"x".repeat(room + 1)), Value::Other(vec![7; room + 1])] {
            assert!(matches!(
                attempt(&s, "a.md", value),
                Err(PersonError::Entry(EntryError::OverTheBound(61_441)))
            ));
        }
        // A file's name of no bytes.
        assert!(matches!(
            attempt(&s, "", text("a text")),
            Err(PersonError::Entry(EntryError::NameEmpty))
        ));
        assert_eq!(s[0].everything(), before);

        // The control: at the bound it is made, whole.
        let whole = made(published(&mut s, 0, "a.md", text(&"x".repeat(room))));
        let inside = whole.open(&s[0].own("notes")).unwrap();
        assert_eq!(inside.value.bytes().len(), room);
    }

    /// A device that follows no phrase has no secret, and publishes
    /// nothing. Nor does one that has stopped, or is in a fork, though it
    /// reads what it holds. And a name that the device does not hold has
    /// no channel here.
    #[test]
    fn test_a_device_with_no_phrase_or_that_has_stopped_publishes_nothing() {
        let new = Machine::new(7);
        let write = Write {
            name: "notes",
            file: "a.md",
            value: text("one"),
            planned: PlannedAgainst::NoVersion,
            merge: None,
        };
        assert!(matches!(
            publish(&new.conn, &new.identity, &write, 5),
            Err(PersonError::FollowsNoPhrase)
        ));
        assert!(matches!(
            read(&new.conn, "notes", "a.md"),
            Err(PersonError::FollowsNoPhrase)
        ));
        assert!(new.stored().is_empty());

        let mut s = alone();
        published(&mut s, 0, "a.md", text("one"));
        let on = &s[0];
        // A name it does not hold.
        let elsewhere = Write {
            name: "other",
            ..write.clone()
        };
        assert!(matches!(
            publish(&on.conn, &on.identity, &elsewhere, s.now),
            Err(PersonError::NameNotHeld(name)) if name == "other"
        ));
        assert!(matches!(
            read(&on.conn, "other", "a.md"),
            Err(PersonError::NameNotHeld(_))
        ));

        let over = Write {
            planned: PlannedAgainst::what_is_in(&on.slot("notes", "a.md")),
            ..write.clone()
        };
        for state in [
            State::Fork,
            State::Removed,
            State::NotListed,
            State::NotOpened,
        ] {
            held_rows::set_state(&on.conn, state).unwrap();
            let before = on.everything();
            assert!(matches!(
                publish(&on.conn, &on.identity, &over, s.now),
                Err(PersonError::Stopped(stopped)) if stopped == state
            ));
            assert_eq!(on.everything(), before);
            // It reads what it holds.
            assert_eq!(on.text("notes", "a.md").as_deref(), Some("one"));
        }
        // The control: it has not stopped, and the entry is made.
        held_rows::set_state(&on.conn, State::Applied).unwrap();
        assert!(matches!(
            publish(&on.conn, &on.identity, &over, s.now).unwrap(),
            Published::Made(_)
        ));

        // A name whose channel, as it is kept, is not the name's channel
        // in the generation applied: what is held does not hold together,
        // and nothing is read or written there.
        held_rows::move_name(&on.conn, "notes", &[0x44; 32]).unwrap();
        let before = on.everything();
        assert!(matches!(
            publish(&on.conn, &on.identity, &write, s.now),
            Err(PersonError::Held(_))
        ));
        assert!(matches!(
            read(&on.conn, "notes", "a.md"),
            Err(PersonError::Held(_))
        ));
        assert_eq!(on.everything(), before);
    }

    /// What is read is the slot and who counted, of one moment. A caller
    /// asks whether the version it was given follows a text, whatever has
    /// arrived since: and what it plans against that version is not made
    /// where another is current by then.
    #[test]
    fn test_what_is_read_is_the_slot_and_who_counted_at_one_moment() {
        let mut s = Several::of_one_person(2);
        s.hold(&[0, 1], "notes");
        s.write(0, "notes", "a.md", "one");
        s.write(0, "notes", "a.md", "two");
        let was = read(&s[0].conn, "notes", "a.md").unwrap();
        assert_eq!(was.slot.current.as_ref().unwrap().value, text("two"));
        assert_eq!(was.counting, crate::person::who_counts(&s[0].conn).unwrap());
        assert!(was.follows(&hash("one")) && !was.follows(&hash("another")));

        // A version that was written apart arrives, and a key comes to
        // count.
        let channel = s[0].own("notes");
        let apart = entry_by(&s[1].identity, &channel, 3, "a.md", text("apart"), &[]);
        holds(&s, 0, &apart);
        let on = &s[0];
        let new = Machine::new(7);
        crate::adding::add_device(&on.conn, &on.identity, &new.key(), "device 7", s.now).unwrap();
        let is = read(&on.conn, "notes", "a.md").unwrap();
        assert_eq!(is.slot.current.as_ref().unwrap().value, text("apart"));
        assert!(!is.follows(&hash("one")));
        assert!(is.counting.counts(&new.key()));
        // What was read says what it said, of the version that was read
        // and of who counted then.
        assert_ne!(was.slot, is.slot);
        assert!(!was.counting.counts(&new.key()));
        assert!(was.follows(&hash("one")));
        assert_eq!(was.slot.current.as_ref().unwrap().value, text("two"));
        // An edit that is planned against it is not made.
        let write = Write {
            name: "notes",
            file: "a.md",
            value: text("over two"),
            planned: PlannedAgainst::what_is_in(&was.slot),
            merge: None,
        };
        assert_eq!(
            publish(&on.conn, &on.identity, &write, s.now).unwrap(),
            Published::Changed
        );
    }

    /// A slot is read under the statement applied, with the device's word
    /// on who counts: an entry of a key that does not count is nothing
    /// there, and a version that lost a tie is given as that.
    #[test]
    fn test_a_slot_is_read_under_the_statement_applied_with_who_counts() {
        let mut s = Several::of_one_person(2);
        s.hold(&[0, 1], "notes");
        let channel = s[0].own("notes");
        s.write(0, "notes", "a.md", "by a device that counts");
        let stranger = Machine::new(9);
        let late = entry_by(
            &stranger.identity,
            &channel,
            9,
            "a.md",
            text("a stranger's"),
            &[],
        );
        holds(&s, 0, &late);
        let slot = read(&s[0].conn, "notes", "a.md").unwrap().slot;
        assert_eq!(slot.current.unwrap().value, text("by a device that counts"));
        assert_eq!((slot.highest, slot.next), (Some(1), Some(2)));

        // A tie between two devices that count: the loser is given.
        let tie = entry_by(
            &s[1].identity,
            &channel,
            1,
            "a.md",
            text("at the same revision"),
            &[],
        );
        holds(&s, 0, &tie);
        let slot = read(&s[0].conn, "notes", "a.md").unwrap().slot;
        let (won, lost) = (slot.current.unwrap(), slot.lost);
        assert_eq!(lost.len(), 1);
        assert_eq!((won.rev, lost[0].rev), (1, 1));
        assert!(value_hash(&won.value) > value_hash(&lost[0].value));
        let authors = [won.entries[0].author, lost[0].entries[0].author];
        assert!(authors.contains(&s.key(0)) && authors.contains(&s.key(1)));
    }

    /// A version is known to follow a text where the text's hash is in
    /// the chain of every entry held of the version, and in each every
    /// newer link was signed by a key that counts.
    #[test]
    fn test_a_version_is_known_to_follow_only_if_each_entry_held_of_it_shows_it() {
        let mut s = Several::of_one_person(3);
        s.hold(&[0, 1, 2], "notes");
        let keys = [s.key(0), s.key(1), s.key(2)];
        let stranger = Machine::new(9).key();
        let channel = s[0].own("notes");
        let put = |n: usize, file: &str, chain: &[Link]| {
            let entry = entry_by(&s[n].identity, &channel, 5, file, text("the same"), chain);
            holds(&s, 0, &entry);
        };
        let agreed = link("agreed", keys[0]);
        let follows_agreed = |file: &str| {
            read(&s[0].conn, "notes", file)
                .unwrap()
                .follows(&hash("agreed"))
        };

        // One entry, which shows it.
        put(1, "one.md", &[agreed]);
        assert!(follows_agreed("one.md"));
        // Two entries, and each shows it: one through a newer link that a
        // key which counts signed.
        put(1, "both.md", &[agreed]);
        put(2, "both.md", &[link("between", keys[1]), agreed]);
        assert!(follows_agreed("both.md"));
        // Two entries, and one does not show it.
        put(1, "one of two.md", &[agreed]);
        put(2, "one of two.md", &[link("another", keys[0])]);
        assert!(!follows_agreed("one of two.md"));
        // One entry, where a key that does not count signed a version
        // between.
        put(1, "between.md", &[link("between", stranger), agreed]);
        assert!(!follows_agreed("between.md"));
        // An entry with an empty chain, and a slot with no version.
        put(1, "new.md", &[]);
        assert!(!follows_agreed("new.md"));
        assert!(!follows_agreed("none.md"));

        // What a folder agreed can be a delete, which a chain names by
        // zeros.
        put(1, "deleted.md", &[Link::of(&Value::Delete, keys[0])]);
        let deleted = read(&s[0].conn, "notes", "deleted.md").unwrap();
        assert!(deleted.follows(&[0u8; 32]));
        assert!(!follows_agreed("deleted.md"));

        // An entry that lacks its chain shows nothing, and a version with
        // one such entry is known to follow nothing.
        let counting = crate::person::who_counts(&s[0].conn).unwrap();
        let mut version = s[0].slot("notes", "both.md").current.unwrap();
        assert!(follows(&version, &hash("agreed"), &counting));
        version.entries[1].chain = None;
        assert!(!follows(&version, &hash("agreed"), &counting));
        version.entries.clear();
        assert!(!follows(&version, &hash("agreed"), &counting));
    }

    thread_local! {
        /// How often the files that the folders agreed were read, while
        /// [`traced`] was the connection's.
        static FILES_READ: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    fn traced(sql: &str) {
        if sql.contains("FROM sync_files") {
            FILES_READ.with(|read| read.set(read.get() + 1));
        }
    }

    /// A slot that holds no version has the name that a folder agreed there. The
    /// files that the folders know are gone through once for a whole read, however
    /// many such slots there are, and not at all where there is none.
    #[test]
    fn the_files_known_here_are_gone_through_once_for_all_that_cannot_be_read() {
        use crate::several::{EACH_UNREADABLE, no_version};
        let mut s = Several::of_one_person(2);
        s.hold(&[0, 1], "notes");
        s.write(0, "notes", "a.md", "read");
        let of = s[0].own("notes");
        let channel = encode_channel_id(&derive::channel_id(&of).unwrap()).unwrap();
        for file in ["b.md", "c.md"] {
            let agreed = sync_state::Agreed {
                hash: None,
                rev: 1,
                signer: None,
                chain: None,
            };
            sync_state::save(&s[0].conn, "folder", &channel, file, &agreed).unwrap();
        }
        let reads = |s: &mut Several| {
            FILES_READ.with(|read| read.set(0));
            s.machines[0].conn.trace(Some(traced));
            let read = read_name(&s[0].conn, "notes").unwrap();
            s.machines[0].conn.trace(None);
            let mut names: Vec<_> = read.unread.into_iter().map(|(name, _)| name).collect();
            names.sort();
            (names, FILES_READ.with(std::cell::Cell::get))
        };
        assert_eq!(reads(&mut s), (vec![], 0));
        for file in ["b.md", "c.md", "none.md", "nor this.md"] {
            let entry = no_version(&of, &s[1].identity, file, 9, EACH_UNREADABLE[0]);
            let now = s.tick();
            crate::take::take(&s[0].conn, &s[0].identity, &entry, now).unwrap();
        }
        let named = |name: &str| Some(name.to_string());
        let names = vec![None, None, named("b.md"), named("c.md")];
        assert_eq!(reads(&mut s), (names, 1));
    }

    /// A whole name is read as a slot is: every slot that holds a
    /// version, and who counted, of one moment. A slot that holds no
    /// version has no name that could be read, and is not among them.
    #[test]
    fn test_a_whole_name_is_read_with_who_counted_at_that_moment() {
        let mut s = Several::of_one_person(2);
        s.hold(&[0, 1], "notes");
        made(published(&mut s, 0, "a.md", text("one")));
        made(published(&mut s, 0, "b.md", text("two")));
        made(published(&mut s, 0, "b.md", Value::Delete));
        // An entry that does not open: its slot holds no version.
        let channel = s[0].own("notes");
        let elsewhere = entry_by(&s[1].identity, &[0xee; 32], 1, "c.md", text("x"), &[]);
        let slot = slot_id(&derive::slot_key(&channel).unwrap(), "c.md");
        let sealed = signed_in(&channel, &s[1].identity, slot, 1, elsewhere.content.clone());
        holds(&s, 0, &sealed);

        let read = read_name(&s[0].conn, "notes").unwrap();
        assert_eq!(read.channel, derive::channel_id(&channel).unwrap());
        let mut held: Vec<(String, u64, Kind)> = read
            .slots
            .iter()
            .map(|slot| {
                let version = slot.current.as_ref().unwrap();
                (version.name.clone(), version.rev, Kind::of(&version.value))
            })
            .collect();
        held.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(
            held,
            [
                ("a.md".to_string(), 1, Kind::Text),
                ("b.md".to_string(), 2, Kind::Delete)
            ]
        );
        assert!(read.counting.counts(&s.key(0)) && read.counting.counts(&s.key(1)));
        // Each slot is what a read of that one file gives.
        for slot in &read.slots {
            let name = &slot.current.as_ref().unwrap().name;
            assert_eq!(*slot, s[0].slot("notes", name));
        }
        // A name that the device does not hold, and a device with no
        // phrase.
        assert!(matches!(
            read_name(&s[0].conn, "another"),
            Err(PersonError::NameNotHeld(_))
        ));
        let none = Machine::new(9);
        assert!(matches!(
            read_name(&none.conn, "notes"),
            Err(PersonError::FollowsNoPhrase)
        ));
    }

    /// The entries of a slot that this device cannot read: those of keys
    /// that count, at the current version's revision or above it, that
    /// are no version. What is below the current version, or by a key
    /// that does not count, is none of them.
    #[test]
    fn test_the_entries_a_device_cannot_read_are_counted_from_the_current_revision_up() {
        let mut s = Several::of_one_person(3);
        s.hold(&[0, 1, 2], "notes");
        let channel = s[0].own("notes");
        let slot = slot_id(&derive::slot_key(&channel).unwrap(), "a.md");
        let unreadable = |s: &Several, n: usize, rev: u64| {
            let elsewhere = entry_by(&s[n].identity, &[0xee; 32], rev, "a.md", text("x"), &[]);
            signed_in(
                &channel,
                &s[n].identity,
                slot,
                rev,
                elsewhere.content.clone(),
            )
        };
        let not_read = |s: &Several| not_read(&s[0].conn, "notes", "a.md").unwrap();
        assert_eq!(not_read(&s), 0);

        // With no version in the slot, each such entry is one.
        holds(&s, 0, &unreadable(&s, 1, 1));
        assert_eq!(not_read(&s), 1);
        // The device publishes: the entry below its version is passed.
        made(published(&mut s, 0, "a.md", text("one")));
        assert_eq!(s[0].slot("notes", "a.md").current.unwrap().rev, 2);
        assert_eq!(not_read(&s), 0);
        // One at the current revision, and one above it.
        holds(&s, 0, &unreadable(&s, 2, 2));
        assert_eq!(not_read(&s), 1);
        holds(&s, 0, &unreadable(&s, 1, 7));
        assert_eq!(not_read(&s), 2);
        // An entry of a key that does not count is none, wherever it is.
        let stranger = Machine::new(9);
        let elsewhere = entry_by(&stranger.identity, &[0xee; 32], 9, "a.md", text("x"), &[]);
        let theirs = signed_in(
            &channel,
            &stranger.identity,
            slot,
            9,
            elsewhere.content.clone(),
        );
        holds(&s, 0, &theirs);
        assert_eq!(not_read(&s), 2);
        // Another file's slot is another matter.
        assert_eq!(super::not_read(&s[0].conn, "notes", "b.md").unwrap(), 0);
    }

    /// Whether a value can be published under a name at all is one bound
    /// (decision 2026-10-04 §2.3): the name and the value together.
    #[test]
    fn test_a_name_and_a_value_fit_within_their_one_bound_together() {
        let name = "notes.md";
        let most = MAX_ENTRY_NAME_AND_VALUE_BYTES - name.len();
        assert!(fits(name, &Value::Text("x".repeat(most))));
        assert!(!fits(name, &Value::Text("x".repeat(most + 1))));
        assert!(fits(name, &Value::Other(vec![0; most])));
        assert!(!fits(name, &Value::Other(vec![0; most + 1])));
        // A longer name leaves less room, byte for byte.
        assert!(!fits("notes2.md", &Value::Text("x".repeat(most))));
        assert!(fits(name, &Value::Delete));
        // What fits is what a publish takes, and what does not is what
        // it refuses.
        let mut s = alone();
        made(published(&mut s, 0, name, Value::Text("x".repeat(most))));
        let now = s.tick();
        let over = Write {
            name: "notes",
            file: "other.md",
            value: Value::Text("x".repeat(most + 1)),
            planned: PlannedAgainst::NoVersion,
            merge: None,
        };
        assert!(publish(&s[0].conn, &s[0].identity, &over, now).is_err());
    }
}
