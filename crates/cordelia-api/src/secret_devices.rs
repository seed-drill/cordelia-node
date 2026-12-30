//! What each of a person's devices used at a vault, and what is to be done
//! there once one of them is removed (decision 2026-12-22 (secrets), rule 9).
//!
//! **Each device writes one word of itself** in the channel of the names of
//! secrets ([`says_its_word`]): each login that it has, by its accessor, and
//! each name that ran on it. A device that never had one writes none.
//!
//! **Every other device keeps what it sees there** ([`heard`]), first seen
//! first, so that a thief who writes the word again hides nothing. Only a
//! device's own entry under its own key is its word.
//!
//! **What a removal asks is worked out, and not noted** ([`to_do`]): what is
//! kept of a device that the applied change lists as removed, at each vault that
//! no mark says is done. So no step at the removal has to go right for it, and a
//! mark that a later removal cuts brings it back.
//!
//! **A mark is of one device and one vault** ([`done`]): an entry that every
//! device reads. One counts only where it was made after the removal: the carry
//! takes none along of a device that the change it leaves did not list as
//! removed ([`is_carried`]). So no device marks its own removal as done before
//! it.
//!
//! Plain functions over the node's database and the device's own key. Nothing
//! here sends anything.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::Connection;

use cordelia_core::protocol::{
    REMOVAL_TAKEN_MARGIN_SECS, SECRET_DEVICE_ACCESSORS_MAX, SECRET_DEVICE_VAULTS_MAX,
    SECRET_FORM_DEVICE, SECRETS_MAX,
};
use cordelia_core::revision::next_under;
use cordelia_core::secrets::{DeviceWord, Kept as Points, Reference, SecretName, VaultName};
use cordelia_crypto::bech32::{decode_public_key, encode_public_key};
use cordelia_crypto::entry::{CheckedEntry, Entry, Inside, Value};
use cordelia_crypto::identity::NodeIdentity;
use cordelia_storage::entries;
use cordelia_storage::secret_devices::{self as kept, Used};

use crate::carry;
use crate::carrying;
use crate::person::{Counting, PersonError, held, in_one};
use crate::publish::Standing;
use crate::secret_names::{self, Channel, Done};

/// What the name of a device's word starts with, before its key.
const WORD: &str = "device/";

/// What the name of a mark starts with, before the key of the device that was
/// removed, a `/`, and the vault.
const MARK: &str = "done/";

fn word_name(device: &[u8; 32]) -> Result<String, PersonError> {
    Ok(format!("{WORD}{}", encode_public_key(device)?))
}

fn mark_name(device: &[u8; 32], vault: &VaultName) -> Result<String, PersonError> {
    Ok(format!("{MARK}{}/{vault}", encode_public_key(device)?))
}

/// The device whose word is under `name`.
fn whose_word(name: &str) -> Option<[u8; 32]> {
    decode_public_key(name.strip_prefix(WORD)?).ok()
}

/// The device and the vault that a mark under `name` is of.
fn marked(name: &str) -> Option<([u8; 32], VaultName)> {
    let (device, vault) = name.strip_prefix(MARK)?.split_once('/')?;
    Some((decode_public_key(device).ok()?, VaultName::of(vault).ok()?))
}

/// Whether what stands under `name` goes into another generation with the names.
/// **No device's word does:** each device writes its own again. **A mark does
/// where `was_removed` says that its device was removed already** in the
/// generation that is left: one made before is no mark. Whatever else there is
/// goes along, also what this version does not know.
pub(crate) fn is_carried(name: &str, was_removed: impl Fn(&[u8; 32]) -> bool) -> bool {
    match marked(name) {
        Some((device, _)) => was_removed(&device),
        None => whose_word(name).is_none(),
    }
}

// ── This device's own word ───────────────────────────────────────────

/// This device has a login to `vault`, with this accessor, that lasts until
/// `ends`: its word says so from here on.
pub fn logged_in(
    conn: &Connection,
    vault: &VaultName,
    accessor: &str,
    ends: i64,
    now: i64,
) -> Result<(), PersonError> {
    Ok(kept::keep_own_login(conn, vault, accessor, ends, now)?)
}

/// What this device's word says at `now`: each login that has not ended, and
/// each name that ran here, with the vault that it ran from last. Past a bound,
/// what was used longest ago is left out: first a vault, then a name.
fn own_word(conn: &Connection, now: i64) -> Result<DeviceWord, PersonError> {
    let mut ran: Vec<(i64, VaultName, SecretName)> = Vec::new();
    for (name, here) in cordelia_storage::secrets::all_here(conn)? {
        if let (Some(at), Ok(name), Ok(Points::Vault(from))) = (
            here.ran_at,
            SecretName::of(&name),
            Points::read(&here.entry),
        ) {
            ran.push((at, from.vault().clone(), name));
        }
    }
    let mut logins = Vec::new();
    for one in kept::all(conn)? {
        if let (None, Used::Login { accessor, ends }) = (one.device, one.used)
            && ends > now
        {
            logins.push((one.at, one.vault, accessor, ends));
        }
    }
    let mut used: BTreeMap<&VaultName, i64> = BTreeMap::new();
    let of_logins = logins.iter().map(|(at, vault, ..)| (vault, *at));
    for (vault, at) in of_logins.chain(ran.iter().map(|(at, vault, _)| (vault, *at))) {
        let last = used.entry(vault).or_insert(at);
        *last = (*last).max(at);
    }
    let mut latest: Vec<(i64, &VaultName)> = used.into_iter().map(|(v, at)| (at, v)).collect();
    latest.sort_unstable_by_key(|(at, vault)| (std::cmp::Reverse(*at), *vault));
    let within: BTreeSet<VaultName> = latest
        .into_iter()
        .take(SECRET_DEVICE_VAULTS_MAX)
        .map(|(_, vault)| vault.clone())
        .collect();

    let mut word = DeviceWord::default();
    for (_, vault, accessor, ends) in logins {
        if within.contains(&vault) {
            let at = word.vaults.entry(vault).or_default();
            at.logins.insert(accessor, ends);
            debug_assert!(at.logins.len() <= SECRET_DEVICE_ACCESSORS_MAX);
        }
    }
    ran.retain(|(_, vault, _)| within.contains(vault));
    ran.sort_unstable_by(|a, b| (b.0, &a.2).cmp(&(a.0, &b.2)));
    for (_, vault, name) in ran.into_iter().take(SECRETS_MAX) {
        word.vaults.entry(vault).or_default().ran.insert(name);
    }
    Ok(word)
}

/// Write this device's word, where it is another than the one that the channel
/// has from it. Returns whether one was written. **A device that has nothing to
/// say, and never did, writes none:** most people have no secrets. One that
/// follows no phrase, or has stopped, writes nothing.
///
/// It goes by this device's own entry alone, one revision above it, whatever
/// another key wrote in the slot.
pub(crate) fn says_its_word(
    conn: &Connection,
    identity: &NodeIdentity,
    now: i64,
) -> Result<bool, PersonError> {
    in_one(conn, || {
        let Ok(standing) = Standing::to_write(conn) else {
            return Ok(false);
        };
        let Some(channel) = Channel::of(conn)? else {
            return Ok(false);
        };
        let own = identity.public_key();
        let name = word_name(&own)?;
        let slot = channel.slot_of(&name)?;
        let word = own_word(conn, now)?;
        let before = entries::author_entry(conn, &channel.id, &slot, &own)?;
        let said = before.as_ref().and_then(|before| {
            let entry = before.entry.clone().check().ok()?;
            Some(entry.open(&channel.secret).ok()?.value)
        });
        let entry = word.to_entry();
        let is_said = match (&before, &said) {
            (Some(_), Some(Value::Other(said))) => *said == entry,
            (Some(_), _) => false,
            (None, _) => word.vaults.is_empty(),
        };
        if is_said {
            return Ok(false);
        }
        let before = before.map(|before| before.entry.rev);
        let before = before.max(entries::swept_rev(conn, &channel.id, &slot, &own)?);
        let rev = next_under(before, standing.number()).ok_or_else(|| {
            PersonError::Held("this device's word is at its last revision".into())
        })?;
        let inside = Inside {
            name,
            value: Value::Other(entry),
            chain: Some(Vec::new()),
        };
        let sealed = Entry::seal(&channel.secret, identity, rev, &inside)?.check()?;
        entries::store(conn, &sealed, now)?;
        Ok(true)
    })
}

// ── What is kept of another device ───────────────────────────────────

/// The word in `entry`, where that is the word of the device that signed it.
/// `Some(None)` is one that says nothing that this version reads.
fn word_in(entry: &CheckedEntry, secret: &[u8; 32]) -> Option<Option<DeviceWord>> {
    let inside = entry.open(secret).ok()?;
    (whose_word(&inside.name)? == entry.author).then(|| match &inside.value {
        Value::Other(bytes) => DeviceWord::read(bytes),
        _ => None,
    })
}

/// The door just stored `entry` in the channel: what a word of another device
/// says is kept, where it was not seen before.
pub(crate) fn heard(
    conn: &Connection,
    identity: &NodeIdentity,
    channel: &Channel,
    entry: &CheckedEntry,
    now: i64,
) -> Result<(), PersonError> {
    if entry.author != identity.public_key()
        && let Some(Some(word)) = word_in(entry, &channel.secret)
    {
        keep(conn, &entry.author, &word, now)?;
    }
    Ok(())
}

/// Keep what `word`, of `device`, says. A login that has ended goes: it makes
/// room for the next.
fn keep(
    conn: &Connection,
    device: &[u8; 32],
    word: &DeviceWord,
    now: i64,
) -> Result<(), PersonError> {
    kept::drop_ended(conn, Some(device), now)?;
    for (vault, at) in &word.vaults {
        for (accessor, ends) in at.logins.iter().filter(|(_, ends)| **ends > now) {
            let (accessor, ends) = (accessor.clone(), *ends);
            let login = Used::Login { accessor, ends };
            kept::keep(conn, Some(device), vault, &login, now)?;
        }
        for name in &at.ran {
            kept::keep(conn, Some(device), vault, &Used::Ran(name.clone()), now)?;
        }
    }
    Ok(())
}

// ── At a change of the person's devices ──────────────────────────────

/// A name that a device was the last to set, and what it set it to.
pub(crate) struct SetBy {
    device: [u8; 32],
    name: SecretName,
    entry: Vec<u8>,
}

/// The names that one of `removed` was the last to set, in the generation that
/// this device is leaving, by who counted there (`counting`): the device knows
/// already that those keys are removed. It is asked before the carry, which
/// signs every name again.
pub(crate) fn set_by(
    conn: &Connection,
    removed: &[[u8; 32]],
    counting: &Counting,
) -> Result<Vec<SetBy>, PersonError> {
    let Some(channel) = Channel::of(conn)?.filter(|_| !removed.is_empty()) else {
        return Ok(Vec::new());
    };
    let channel = channel.read_by(counting.clone());
    let mut set = Vec::new();
    for (name, held) in channel.every(conn)? {
        if removed.contains(&held.by) && !held.version.value.is_delete() {
            set.push(SetBy {
                device: held.by,
                name,
                entry: held.version.value.bytes().to_vec(),
            });
        }
    }
    Ok(set)
}

/// The device has applied a change that removes `removed`: note what each of
/// them was the last to set (`set`), where the cut left it as it was, and write
/// this device's word in the new generation.
///
/// A login that ended before the removal goes now: nobody could use it since.
/// One that ends later stays in the list until a person says that it is done.
pub(crate) fn after_a_change(
    conn: &Connection,
    identity: &NodeIdentity,
    removed: &[[u8; 32]],
    set: Vec<SetBy>,
    now: i64,
) -> Result<(), PersonError> {
    for device in removed {
        kept::drop_ended(conn, Some(device), now)?;
    }
    if let Some(channel) = Channel::of(conn)?.filter(|_| !set.is_empty()) {
        for SetBy {
            device,
            name,
            entry,
        } in set
        {
            let is = channel.under(conn, name.as_str())?;
            if is.is_some_and(|is| is.version.value.bytes() == entry)
                && let Ok(Points::Vault(at)) = Points::read(&entry)
            {
                let set = Used::Set { name, entry };
                kept::keep(conn, Some(&device), at.vault(), &set, now)?;
            }
        }
    }
    says_its_word(conn, identity, now)?;
    Ok(())
}

// ── The look of a recovery ───────────────────────────────────────────

/// A recovery has applied its change, which lists `removed` as removed: keep
/// what each of those devices used, by what the relays had of the channel before
/// the change, in `read`. The machine saw none of it while they counted.
///
/// **It is for the list alone.** Of a device that is none of `takes`, which is
/// one in someone else's hands, nothing is copied in: so the list has the names
/// that it set too, with where each pointed. And its word can have been emptied:
/// then the list has each vault that is known, for a login that nobody saw.
///
/// What a mark says is done stays done: by the newest generation, and of a
/// device that wrote nothing there, since one that did was removed only now.
pub(crate) fn read_by_a_recovery(
    conn: &Connection,
    read: &[carrying::Generation],
    removed: &[[u8; 32]],
    takes: &[[u8; 32]],
    now: i64,
) -> Result<(), PersonError> {
    let mut newest_first: Vec<&carrying::Generation> = read.iter().collect();
    newest_first.sort_by_key(|generation| std::cmp::Reverse(generation.number));
    let Some(newest) = newest_first.first() else {
        return Ok(());
    };
    let counted: BTreeSet<[u8; 32]> = newest.entries.iter().map(|entry| entry.author).collect();
    let marks = carry::read(&newest.entries, &newest.secret, newest.number, |key| {
        takes.contains(key)
    })?;
    let done: BTreeSet<([u8; 32], VaultName)> = marks
        .versions
        .iter()
        .filter(|version| is_a_mark(&version.value))
        .filter_map(|version| marked(&version.name))
        .filter(|(device, _)| !counted.contains(device))
        .collect();
    let mut vaults: BTreeSet<VaultName> = secret_names::references(conn)?
        .into_values()
        .map(|at| at.vault().clone())
        .collect();
    let channel = Channel::of(conn)?;

    for device in removed {
        // Its latest word in each generation, the newest generation first.
        let words: Vec<Option<DeviceWord>> = newest_first
            .iter()
            .filter_map(|generation| {
                let own = generation
                    .entries
                    .iter()
                    .filter(|entry| entry.author == *device);
                let words =
                    own.filter_map(|entry| Some((entry.rev, word_in(entry, &generation.secret)?)));
                words.max_by_key(|(rev, _)| *rev).map(|(_, word)| word)
            })
            .collect();
        for word in words.iter().flatten() {
            keep(conn, device, word, now)?;
        }
        if !takes.contains(device) {
            for version in carrying::newest_of(read, std::slice::from_ref(device))? {
                let (Ok(name), Ok(Points::Vault(at))) = (
                    SecretName::of(&version.name),
                    Points::read(version.value.bytes()),
                ) else {
                    continue;
                };
                let here = match &channel {
                    Some(channel) => channel.under(conn, name.as_str())?,
                    None => None,
                };
                // Every device signs every name at a change. What came in from
                // another as it is needs no look.
                if here.is_some_and(|here| here.version.value == version.value) {
                    continue;
                }
                vaults.insert(at.vault().clone());
                let entry = version.value.bytes().to_vec();
                let set = Used::NotCopied { name, entry };
                kept::keep(conn, Some(device), at.vault(), &set, now)?;
            }
            let says_nothing =
                |word: &Option<DeviceWord>| word.as_ref().is_none_or(|word| word.vaults.is_empty());
            if words.first().is_some_and(says_nothing) {
                for vault in &vaults {
                    kept::keep(conn, Some(device), vault, &Used::MayHaveLogin, now)?;
                }
            }
        }
    }
    for (device, vault) in &done {
        kept::forget(conn, device, vault)?;
    }
    Ok(())
}

// ── What a removal asks ──────────────────────────────────────────────

fn is_a_mark(value: &Value) -> bool {
    matches!(value, Value::Other(bytes) if bytes.as_slice() == [SECRET_FORM_DEVICE])
}

/// When this device first saw the mark that `vault` is done for `device`.
fn marked_at(
    conn: &Connection,
    channel: &Channel,
    device: &[u8; 32],
    vault: &VaultName,
) -> Result<Option<i64>, PersonError> {
    let mark = channel.under(conn, &mark_name(device, vault)?)?;
    Ok(mark
        .filter(|mark| is_a_mark(&mark.version.value))
        .map(|mark| mark.at))
}

/// Each vault that a removed device used, and that no mark says is done, with
/// those devices.
///
/// It costs one look at a small table where no removed device used one, which is
/// nearly always: every status asks it.
pub fn to_do(conn: &Connection) -> Result<BTreeMap<VaultName, Vec<[u8; 32]>>, PersonError> {
    let mut to_do: BTreeMap<VaultName, Vec<[u8; 32]>> = BTreeMap::new();
    let others = kept::others(conn)?;
    if others.is_empty() {
        return Ok(to_do);
    }
    let (Some(held), Some(channel)) = (held(conn)?, Channel::of(conn)?) else {
        return Ok(to_do);
    };
    for (device, vault) in others {
        if held.statement.statement.removes(&device)
            && marked_at(conn, &channel, &device, &vault)?.is_none()
        {
            to_do.entry(vault).or_default().push(device);
        }
    }
    Ok(to_do)
}

/// A login to end at a vault.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ToEnd {
    pub accessor: String,
    /// The devices that are not removed and wrote the same accessor: `None` is
    /// this one.
    pub also: Vec<Option<[u8; 32]>>,
}

/// What there is to do at one vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AtAVault {
    pub vault: VaultName,
    /// The removed devices that used it.
    pub devices: Vec<[u8; 32]>,
    /// Each login of theirs that can work still.
    pub logins: Vec<ToEnd>,
    /// Each name that ran on one of them, with where its value is, where the
    /// name still points into this vault.
    pub ran: Vec<(SecretName, Option<Reference>)>,
    /// Each other name in this vault.
    pub others: Vec<(SecretName, Reference)>,
    /// Each name that one of them was the last to set, and that nobody changed
    /// since.
    pub check: Vec<(SecretName, Reference)>,
    /// Each name that one of them had, and that a recovery did not copy in.
    pub not_copied: Vec<(SecretName, Reference)>,
}

/// [`to_do`], with everything that there is to do at each vault, at `now`.
pub fn everything_to_do(conn: &Connection, now: i64) -> Result<Vec<AtAVault>, PersonError> {
    let to_do = to_do(conn)?;
    if to_do.is_empty() {
        return Ok(Vec::new());
    }
    let (all, names) = (kept::all(conn)?, secret_names::references(conn)?);
    let mut every = Vec::new();
    for (vault, devices) in to_do {
        let of_them = all.iter().filter(|one| {
            one.vault == vault && one.device.is_some_and(|device| devices.contains(&device))
        });
        let at = names.iter().filter(|(_, to)| *to.vault() == vault);
        let at: BTreeMap<&SecretName, &Reference> = at.collect();
        let (mut logins, mut ran) = (BTreeSet::new(), BTreeSet::new());
        let (mut check, mut not_copied) = (BTreeMap::new(), BTreeMap::new());
        for one in of_them {
            match &one.used {
                Used::Login { accessor, ends } if *ends > now => {
                    let the_same = all.iter().filter(|other| {
                        matches!(&other.used, Used::Login { accessor: a, .. } if a == accessor)
                    });
                    let also: BTreeSet<Option<[u8; 32]>> = the_same
                        .map(|other| other.device)
                        .filter(|device| device.is_none_or(|device| !devices.contains(&device)))
                        .collect();
                    logins.insert(ToEnd {
                        accessor: accessor.clone(),
                        also: also.into_iter().collect(),
                    });
                }
                Used::Ran(name) => {
                    ran.insert(name.clone());
                }
                Used::Set { name, entry } => {
                    if let Some(to) = at.get(name).filter(|to| to.to_entry() == *entry) {
                        check.insert(name.clone(), (*to).clone());
                    }
                }
                Used::NotCopied { name, entry } => {
                    if let (false, Ok(Points::Vault(to))) =
                        (names.contains_key(name), Points::read(entry))
                    {
                        not_copied.insert(name.clone(), to);
                    }
                }
                Used::Login { .. } | Used::MayHaveLogin => {}
            }
        }
        let others = at
            .iter()
            .filter(|(name, _)| !ran.contains(**name))
            .map(|(name, to)| ((*name).clone(), (*to).clone()))
            .collect();
        let ran = ran.into_iter().map(|name| {
            let to = at.get(&name).map(|to| (*to).clone());
            (name, to)
        });
        every.push(AtAVault {
            ran: ran.collect(),
            others,
            logins: logins.into_iter().collect(),
            check: check.into_iter().collect(),
            not_copied: not_copied.into_iter().collect(),
            vault,
            devices,
        });
    }
    Ok(every)
}

/// A person says that all is done at `vault` for each of `devices`: a mark of
/// each, where it was to do. All of them or none.
pub fn done(
    conn: &Connection,
    identity: &NodeIdentity,
    vault: &VaultName,
    devices: &[[u8; 32]],
    now: i64,
) -> Result<Done, PersonError> {
    secret_names::or_nothing(conn, || {
        let to_do = to_do(conn)?.remove(vault).unwrap_or_default();
        for device in to_do.iter().filter(|device| devices.contains(*device)) {
            let mark = Value::Other(vec![SECRET_FORM_DEVICE]);
            match secret_names::writes(conn, identity, &mark_name(device, vault)?, mark, now)? {
                Done::Yes => {}
                not => return Ok(not),
            }
        }
        Ok(Done::Yes)
    })
}

/// Forget what is kept of a removed device at a vault that is done, once no
/// later removal can cut the mark that says so ([`REMOVAL_TAKEN_MARGIN_SECS`]).
pub(crate) fn forget_what_is_done(conn: &Connection, now: i64) -> Result<(), PersonError> {
    let Some(channel) = Channel::of(conn)? else {
        return Ok(());
    };
    let Some(held) = held(conn)? else {
        return Ok(());
    };
    let before = now.saturating_sub(REMOVAL_TAKEN_MARGIN_SECS as i64);
    for (device, vault) in kept::others(conn)? {
        if held.statement.statement.removes(&device)
            && marked_at(conn, &channel, &device, &vault)?.is_some_and(|at| at < before)
        {
            kept::forget(conn, &device, &vault)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
