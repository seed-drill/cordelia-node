//! What each of a person's devices used at a vault, and what is to be done
//! there once one of them is removed (decision 2026-12-22 (secrets), rule 9).
//!
//! **Each device writes one word of itself** in the channel of the names of
//! secrets ([`says_its_word`]): each login that it has, by its accessor, and
//! each name that ran on it. A device that never had one writes none.
//!
//! **The list is a help, and not the truth** ([`to_do`]). Nobody can know from
//! outside which values a stolen login read. So the words ask for what is right in
//! any case: end every login of that device, and change every value that its login
//! could read. Under that stand the logins and the names that this device knows of.
//! What a thief writes can make that help longer or shorter. It cannot make the
//! words wrong.
//!
//! **What this device knows** ([`heard`], [`saw`]): that a device had a word, what it
//! saw first of it, and each place that it saw a name stand for, also one that is
//! changed or deleted since. **Nothing that comes later pushes out what was seen
//! before:** a thief comes after the person.
//!
//! **The device where the person removed another one reminds them, and no other**
//! ([`removed_here`]), of each device that asks something, until they say yes there
//! ([`kept::done`]). The yes travels nowhere, so nothing can forge it.
//!
//! **Who set a place goes by the devices that are left.** An entry that a device
//! carried says from whom, in the chain that it signed ([`through`]). What a
//! removed device says there of others counts for nothing: it can say so of what
//! it wrote itself. One that a person called lost at a recovery is not such a
//! device: the recovery takes its word.
//!
//! Plain functions over the node's database and the device's own key. Nothing
//! here sends anything.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::Connection;

use cordelia_core::protocol::{
    MAX_CHANGE_DEVICES, SECRET_DEVICE_ACCESSORS_MAX, SECRET_DEVICE_VAULTS_MAX,
    SECRET_VAULTS_SHOWN_MAX, SECRETS_MAX,
};
use cordelia_core::revision::next_under;
use cordelia_core::secrets::{DeviceWord, Kept as Points, Reference, SecretName, VaultName};
use cordelia_crypto::bech32::{decode_public_key, encode_public_key};
use cordelia_crypto::derive;
use cordelia_crypto::entry::{CheckedEntry, Entry, Inside, Link, Value};
use cordelia_crypto::identity::NodeIdentity;
use cordelia_crypto::slots::slot_id;
use cordelia_crypto::version::Version;
use cordelia_storage::entries;
use cordelia_storage::secret_devices::{self as kept, Place, Reminder, Used};

use crate::carrying;
use crate::person::{PersonError, held, in_one};
use crate::publish::Standing;
use crate::secret_names::Channel;

/// What the name of a device's word starts with, before its key.
const WORD: &str = "device/";

fn word_name(device: &[u8; 32]) -> Result<String, PersonError> {
    Ok(format!("{WORD}{}", encode_public_key(device)?))
}

/// Whether the word of a device stands under `name`. It goes into no other
/// generation: each device writes its own again.
pub(crate) fn is_a_word(name: &str) -> bool {
    let key = name.strip_prefix(WORD);
    key.is_some_and(|key| decode_public_key(key).is_ok())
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

// ── What this device keeps ───────────────────────────────────────────

/// A key as a chain names it: its first 16 bytes.
type Signer = [u8; 16];

/// Whom an entry that `author` signed has `value` through: the author, then the
/// one that it says it brought it along from, and so on back to the one that set
/// it (`carried_from`, decision 2026-10-04 §7.3). **Each is the word of the one
/// before it.** So a key in it that is removed is where the word of those that
/// are left ends.
fn through(author: &[u8; 32], chain: Option<&[Link]>, value: &Value) -> Vec<Signer> {
    let hash = value.chain_hash();
    let brought = chain.unwrap_or_default().iter();
    let brought = brought.take_while(|link| link.hash == hash);
    std::iter::once(Link::signer_of(author))
        .chain(brought.map(|link| link.signer))
        .take(MAX_CHANGE_DEVICES)
        .collect()
}

/// Whether `version` goes with the devices `gone`, which are removed now: only
/// they signed it, or every other that did says that it has it through one of
/// them.
pub(crate) fn goes_with(version: &Version, gone: &[[u8; 32]]) -> bool {
    let signers: Vec<Signer> = gone.iter().map(Link::signer_of).collect();
    let entries = version.entries.iter();
    let mut of_the_others = entries.filter(|entry| !gone.contains(&entry.author));
    of_the_others.all(|entry| {
        let through = through(&entry.author, entry.chain.as_deref(), &version.value);
        through.iter().any(|key| signers.contains(key))
    })
}

/// An entry came for the channel whose secret is `secret`. **Any in the slot of the
/// word of one of `devices` says that this device had one,** whoever signed it,
/// whether or not it opens, and whatever the door does with it: a thief can write its
/// word so that nobody can read or take it. What the device itself says there is kept.
pub(crate) fn heard(
    conn: &Connection,
    secret: &[u8; 32],
    devices: &[[u8; 32]],
    entry: &CheckedEntry,
    now: i64,
) -> Result<(), PersonError> {
    let key = derive::slot_key(secret)?;
    for device in devices {
        if slot_id(&key, &word_name(device)?) != entry.slot {
            continue;
        }
        kept::had_a_word(conn, device)?;
        if entry.author == *device
            && let Ok(inside) = entry.open(secret)
            && let Value::Other(word) = &inside.value
            && let Some(word) = DeviceWord::read(word)
        {
            keep(conn, device, &word, now)?;
        }
    }
    Ok(())
}

/// Keep what `word`, of `device`, says, where it was not seen before. A login
/// that has ended goes: it makes room for the next.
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
            kept::keep(conn, device, vault, &Used::Login { accessor, ends }, now)?;
        }
        for name in &at.ran {
            kept::keep(conn, device, vault, &Used::Ran(name.clone()), now)?;
        }
    }
    Ok(())
}

/// This device saw that `author` signed `value` under `name`, brought along as
/// `chain` says: where that is a place that a secret's name stands for, it is
/// kept.
pub(crate) fn saw(
    conn: &Connection,
    author: &[u8; 32],
    (name, value, chain): (&str, &Value, Option<&[Link]>),
) -> Result<(), PersonError> {
    if let (Ok(name), Value::Other(entry)) = (SecretName::of(name), value)
        && matches!(Points::read(entry), Ok(Points::Vault(_)))
    {
        let through = through(author, chain, value);
        kept::saw_place(conn, &name, entry, author, &through)?;
    }
    Ok(())
}

// ── The look of a recovery ───────────────────────────────────────────

/// A recovery read `entry` in the channel of the names whose secret is `secret`, of a
/// generation before: keep what this device would have seen at the door. `gone` are
/// the devices that the recovery removes.
///
/// **It is for the list alone:** nothing is copied in here.
pub(crate) fn read_by_a_recovery(
    conn: &Connection,
    secret: &[u8; 32],
    gone: &[[u8; 32]],
    entry: &CheckedEntry,
    now: i64,
) -> Result<(), PersonError> {
    heard(conn, secret, gone, entry, now)?;
    match entry.open(secret) {
        Ok(inside) => {
            let of_it = (inside.name.as_str(), &inside.value, inside.chain.as_deref());
            saw(conn, &entry.author, of_it)
        }
        Err(_) => Ok(()),
    }
}

/// The look of a recovery is over, which removes `gone` and takes the word of
/// `takes`. Of a device that it does not take the word of, which is one in someone
/// else's hands, each name that it alone had in `read` is kept, with its place.
///
/// The person is reminded here of each device whose removal asks something. **Where
/// the look was cut (`all`), of each that the recovery removes:** what was not read
/// can be the word of any.
pub(crate) fn recovered(
    conn: &Connection,
    read: &[carrying::Generation],
    (gone, takes): (&[[u8; 32]], &[[u8; 32]]),
    all: bool,
    now: i64,
) -> Result<(), PersonError> {
    let Some(channel) = Channel::of(conn)? else {
        return Ok(());
    };
    for device in gone.iter().filter(|device| !takes.contains(device)) {
        for version in carrying::newest_of(read, std::slice::from_ref(device))? {
            // Every device signs every name at a change. What came in from another
            // needs no look, as it is or as the person has it since.
            if let Ok(name) = SecretName::of(&version.name)
                && let Ok(Points::Vault(at)) = Points::read(version.value.bytes())
                && channel.under(conn, name.as_str())?.is_none()
            {
                let entry = version.value.bytes().to_vec();
                let alone = Used::NotCopied { name, entry };
                kept::keep(conn, device, at.vault(), &alone, now)?;
            }
        }
    }
    let known = Known::of(conn)?;
    for device in gone {
        let taken = takes.contains(device);
        // What a device set whose word is taken is not to be checked.
        let asks = |known: &Known| match taken {
            true => known.words.contains(device),
            false => known.asks_about(device),
        };
        let asks = all || known.as_ref().is_some_and(asks);
        if asks || taken {
            let (device, done) = (*device, !asks);
            kept::remind(
                conn,
                &Reminder {
                    device,
                    taken,
                    done,
                },
                now,
            )?;
        }
    }
    Ok(())
}

// ── What a removal asks ──────────────────────────────────────────────

/// Everything that this device keeps for a removal, and who is removed.
struct Known {
    removed: Vec<[u8; 32]>,
    /// Those whose word stands for nothing here, as a chain names them: each
    /// that is removed, but for one that a recovery takes the word of.
    signers: BTreeSet<Signer>,
    reminders: Vec<Reminder>,
    words: Vec<[u8; 32]>,
    used: Vec<kept::Kept>,
    places: Vec<Place>,
    /// What each name stands for now, and the version that says so.
    names: BTreeMap<SecretName, (Reference, Version)>,
}

impl Known {
    /// `None` where nobody is removed.
    fn of(conn: &Connection) -> Result<Option<Self>, PersonError> {
        let (Some(held), Some(channel)) = (held(conn)?, Channel::of(conn)?) else {
            return Ok(None);
        };
        let removed = held.statement.statement.removed;
        if removed.is_empty() {
            return Ok(None);
        }
        let reminders = kept::reminders(conn)?;
        let taken = |key: &[u8; 32]| reminders.iter().any(|of| of.taken && of.device == *key);
        let mut names = BTreeMap::new();
        for (name, held) in channel.every(conn)? {
            if let Ok(Points::Vault(to)) = Points::read(held.version.value.bytes()) {
                names.insert(name, (to, held.version));
            }
        }
        let untaken = removed.iter().filter(|key| !taken(key));
        Ok(Some(Self {
            signers: untaken.map(Link::signer_of).collect(),
            removed,
            reminders,
            words: kept::with_a_word(conn)?,
            used: kept::all(conn)?,
            places: kept::places(conn)?,
            names,
        }))
    }

    /// Whether what `name` stands for now is there by the word of `device` alone, which is
    /// removed: every device that is left has it through that one, and none of them
    /// ever had the name stand there of itself.
    ///
    /// **One that never had a word is not blamed for what it says that it brought
    /// along,** where nothing speaks against that. Where a device that is left had the
    /// name stand elsewhere, that does.
    fn is_by(&self, device: &[u8; 32], name: &SecretName) -> bool {
        let Some((now, version)) = self.names.get(name) else {
            return false;
        };
        if !self.signers.contains(&Link::signer_of(device))
            || !goes_with(version, std::slice::from_ref(device))
        {
            return false;
        }
        let is_of_ours = |place: &&Place| {
            let mut through = place.through.iter();
            place.name == *name && !through.any(|one| self.signers.contains(one))
        };
        let ours: Vec<&Place> = self.places.iter().filter(is_of_ours).collect();
        let had_it_elsewhere = !ours.is_empty();
        !ours.iter().any(|place| place.to == *now)
            && (had_it_elsewhere || self.words.contains(device) || set_by(version, device))
    }

    /// The names whose place is by `device`.
    fn to_check(&self, device: &[u8; 32]) -> Vec<(SecretName, Reference)> {
        let by_it = self
            .names
            .iter()
            .filter(|(name, _)| self.is_by(device, name));
        by_it
            .map(|(name, (to, _))| (name.clone(), to.clone()))
            .collect()
    }

    /// The names that `device` alone had, and that a recovery did not copy in.
    fn not_copied(&self, device: &[u8; 32]) -> Vec<(SecretName, Reference)> {
        let of_it = self.used.iter().filter(|one| one.device == Some(*device));
        let of_it = of_it.filter_map(|one| match &one.used {
            Used::NotCopied { name, entry } if !self.names.contains_key(name) => {
                match Points::read(entry) {
                    Ok(Points::Vault(to)) => Some((name.clone(), to)),
                    _ => None,
                }
            }
            _ => None,
        });
        of_it.collect()
    }

    /// Whether the removal of `device` asks something: it had a word, whatever that
    /// said, or a name stands where it set it, or was not copied in. A device that
    /// used no vault asks nothing.
    fn asks_about(&self, device: &[u8; 32]) -> bool {
        self.words.contains(device)
            || !self.to_check(device).is_empty()
            || !self.not_copied(device).is_empty()
    }

    /// The list of `device`, at `now`.
    fn list(&self, device: [u8; 32], asks: bool, now: i64) -> ToDo {
        let its = self.used.iter().filter(|one| one.device == Some(device));
        let its: Vec<&kept::Kept> = its.collect();
        // Every place of every name, once, in the order in which they were seen.
        let mut once = BTreeSet::new();
        let seen = self.places.iter().map(|place| (&place.name, &place.to));
        let now_it_is = self.names.iter().map(|(name, (to, _))| (name, to));
        let mut places: Vec<(&SecretName, &Reference)> = seen.chain(now_it_is).collect();
        places.retain(|(name, to)| once.insert((*name, to.to_entry())));
        // The vaults that it used come first.
        let mut vaults: Vec<&VaultName> = Vec::new();
        let used = its
            .iter()
            .filter(|one| !matches!(one.used, Used::NotCopied { .. }));
        let used = used.map(|one| &one.vault);
        for vault in used.chain(places.iter().map(|(_, to)| to.vault())) {
            if !vaults.contains(&vault) {
                vaults.push(vault);
            }
        }
        let more_vaults = vaults.len().saturating_sub(SECRET_VAULTS_SHOWN_MAX);
        vaults.truncate(SECRET_VAULTS_SHOWN_MAX);
        // How many lines there are left for the names that ran, and for the others.
        let (mut of_ran, mut of_others) = (SECRETS_MAX, SECRETS_MAX);
        let at_each = vaults.into_iter().map(|vault| {
            let here = its.iter().filter(|one| one.vault == *vault);
            let that_ran: BTreeSet<&SecretName> = here
                .clone()
                .filter_map(|one| match &one.used {
                    Used::Ran(name) => Some(name),
                    _ => None,
                })
                .collect();
            let mut at = AtAVault {
                vault: vault.clone(),
                logins: self.logins(here.copied(), now),
                ran: Vec::new(),
                others: Vec::new(),
                more: 0,
            };
            let here = places.iter().filter(|(_, to)| to.vault() == vault);
            let has_a_place: BTreeSet<&SecretName> = here.clone().map(|(name, _)| *name).collect();
            let nowhere = that_ran.difference(&has_a_place).map(|name| (*name, None));
            for (name, to) in here.map(|(name, to)| (*name, Some(*to))).chain(nowhere) {
                let (lines, left) = match that_ran.contains(name) {
                    true => (&mut at.ran, &mut of_ran),
                    false => (&mut at.others, &mut of_others),
                };
                if *left == 0 {
                    at.more += 1;
                    continue;
                }
                *left -= 1;
                lines.push(AtAPlace {
                    name: name.clone(),
                    at: to.cloned(),
                    gone: self.names.get(name).map(|(is, _)| is) != to,
                });
            }
            at
        });
        ToDo {
            vaults: at_each.collect(),
            more_vaults,
            check: self.to_check(&device),
            not_copied: self.not_copied(&device),
            device,
            asks,
        }
    }

    /// The logins among `here`, what one device used at one vault, that can work at
    /// `now`, the newest first.
    fn logins<'a>(&self, here: impl Iterator<Item = &'a kept::Kept>, now: i64) -> Vec<ToEnd> {
        let mut logins: Vec<(i64, i64, &str)> = here
            .filter_map(|one| match &one.used {
                Used::Login { accessor, ends } if *ends > now => Some((one.at, *ends, &**accessor)),
                _ => None,
            })
            .collect();
        logins.sort_by(|a, b| b.cmp(a));
        let is_left = |device: &Option<[u8; 32]>| {
            !device.is_some_and(|device| self.removed.contains(&device))
        };
        let also = |accessor: &str| {
            let same = self.used.iter().filter(
                |one| matches!(&one.used, Used::Login { accessor: its, .. } if its == accessor),
            );
            let theirs: BTreeSet<_> = same.map(|one| one.device).filter(is_left).collect();
            theirs.into_iter().collect()
        };
        let to_end = |(_, _, accessor): (i64, i64, &str)| ToEnd {
            accessor: accessor.into(),
            also: also(accessor),
        };
        logins.into_iter().map(to_end).collect()
    }
}

/// Whether `device` itself signed that `version` is so, and brought it along from
/// nobody.
fn set_by(version: &Version, device: &[u8; 32]) -> bool {
    version.entries.iter().any(|entry| {
        let through = through(&entry.author, entry.chain.as_deref(), &version.value);
        through.last() == Some(&Link::signer_of(device))
    })
}

/// A login to end at a vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToEnd {
    pub accessor: String,
    /// The devices that are not removed and wrote the same accessor: `None` is
    /// this one.
    pub also: Vec<Option<[u8; 32]>>,
}

/// A secret's name, with a place that it stood for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AtAPlace {
    pub name: SecretName,
    /// `None` where this device never saw one in this vault.
    pub at: Option<Reference>,
    /// Whether the name is deleted since, or stands for another place now.
    pub gone: bool,
}

/// What this device knows of for one vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AtAVault {
    pub vault: VaultName,
    /// Each login of the device that can work still, the newest first.
    pub logins: Vec<ToEnd>,
    /// Each name that ran on it, with each place in this vault that it ever stood for.
    pub ran: Vec<AtAPlace>,
    /// Each other name that ever stood for a place in this vault, so too.
    pub others: Vec<AtAPlace>,
    /// How many lines more there would be than the list has.
    pub more: usize,
}

/// What this device knows of for one device that is removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToDo {
    pub device: [u8; 32],
    /// Whether the person removed it on this device, which asks whether all is done.
    pub asks: bool,
    /// Every vault that this device knows of, those that the other one used first.
    pub vaults: Vec<AtAVault>,
    /// How many more vaults there are than those.
    pub more_vaults: usize,
    /// Each name whose place now is by that device, with the place.
    pub check: Vec<(SecretName, Reference)>,
    /// Each name that it alone had, and that a recovery did not copy in.
    pub not_copied: Vec<(SecretName, Reference)>,
}

/// What this device knows of for each device that the person removed here and has not
/// said yes to. Where there is none, for each that they removed on another device.
pub fn to_do(conn: &Connection, now: i64) -> Result<Vec<ToDo>, PersonError> {
    let Some(known) = Known::of(conn)? else {
        return Ok(Vec::new());
    };
    let waits = kept::waits(conn)?;
    let here = |device: &[u8; 32]| known.reminders.iter().any(|of| of.device == *device);
    let elsewhere = known.removed.iter().filter(|device| !here(device));
    let (asks, devices) = match waits.is_empty() {
        false => (true, waits),
        true => (
            false,
            elsewhere
                .filter(|one| known.asks_about(one))
                .copied()
                .collect(),
        ),
    };
    Ok(devices
        .into_iter()
        .map(|one| known.list(one, asks, now))
        .collect())
}

/// This device applies its own change, which removes `devices`: the person is
/// reminded here of each whose removal asks something. **Where that cannot be worked
/// out, of each.**
///
/// It is in the transaction of the change, so the reminder is there or the change is
/// not. A person who never used secrets has none.
pub(crate) fn removed_here(
    conn: &Connection,
    devices: &[[u8; 32]],
    now: i64,
) -> Result<(), PersonError> {
    let asked = crate::person::by_itself(conn, || {
        let known = Known::of(conn)?;
        let asks =
            |device: &&[u8; 32]| known.as_ref().is_some_and(|known| known.asks_about(device));
        Ok(devices.iter().filter(asks).copied().collect::<Vec<_>>())
    })?;
    let asked = asked.unwrap_or_else(|e| {
        tracing::error!(error = %e, "secrets: could not work out what the removed devices used");
        devices.to_vec()
    });
    for device in asked {
        let of = Reminder {
            device,
            taken: false,
            done: false,
        };
        kept::remind(conn, &of, now)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
