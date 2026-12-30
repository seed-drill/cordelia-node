//! What each of a person's devices used at a vault, and what is to be done
//! there once one of them is removed (decision 2026-12-22 (secrets), rule 9).
//!
//! **Each device writes one word of itself** in the channel of the names of
//! secrets ([`says_its_word`]): each login that it has, by its accessor, and
//! each name that ran on it. A device that never had one writes none.
//!
//! **The list of a removal goes by what this person's other devices know, and
//! the removed device's word can only add to it** ([`to_do`]). A device that was
//! taken over writes what it likes, before anybody removes it. So that it has a
//! word at all says that it can have had a login, at every vault that this device
//! knows of. What it says there adds logins and names, and no silence of it takes
//! one away.
//!
//! **What this device knows** ([`heard`]): each place that it saw a name stand
//! for, also one that is changed or deleted since, and what it saw first of each
//! device's word, beside the latest.
//!
//! **Who set a thing goes by the devices that are left.** An entry that a device
//! carried says from whom, in the chain that it signed ([`through`]). What a
//! removed device said there of others counts for nothing: it can say so of what
//! it wrote itself. One that a person called lost at a recovery is not such a
//! device: the recovery takes its word.
//!
//! **What a removal asks is worked out, and not noted.** So no step at the
//! removal has to go right for it.
//!
//! **A mark is of one removed device and one vault, by one of those that are
//! left** ([`done`]), and lists the logins that the person was shown there. A
//! device that knows of another keeps its hold for that one. A mark counts only
//! where it was made after the removal: the carry takes none along of a device that
//! the change it leaves did not list as removed ([`is_carried`]). And it goes with
//! the device that made it, so that a second stolen device cannot end the list of
//! the first.
//!
//! Plain functions over the node's database and the device's own key. Nothing
//! here sends anything.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::Connection;

use cordelia_core::protocol::{
    MAX_CHANGE_DEVICES, SECRET_DEVICE_ACCESSORS_MAX, SECRET_DEVICE_VAULTS_MAX,
    SECRET_DONE_LOGINS_MAX, SECRET_VAULT_HEARD_SECS, SECRETS_MAX,
};
use cordelia_core::revision::next_under;
use cordelia_core::secrets::{
    AtVault, DeviceWord, Kept as Points, Reference, SecretName, VaultName, mark_to_entry, read_mark,
};
use cordelia_crypto::bech32::{decode_public_key, encode_public_key};
use cordelia_crypto::entry::{CheckedEntry, Entry, Inside, Link, Value};
use cordelia_crypto::identity::NodeIdentity;
use cordelia_crypto::version::Version;
use cordelia_storage::secret_devices::{self as kept, Place, Used};
use cordelia_storage::{entries, meta};

use crate::carry;
use crate::carrying;
use crate::person::{PersonError, held, in_one};
use crate::publish::Standing;
use crate::secret_names::{self, Channel, Done, InChannel};

/// What the name of a device's word starts with, before its key.
const WORD: &str = "device/";

/// What the name of a mark starts with, before the key of the device that was
/// removed, a `/`, the vault, a `/`, and the key of the device that made it.
const MARK: &str = "done/";

fn word_name(device: &[u8; 32]) -> Result<String, PersonError> {
    Ok(format!("{WORD}{}", encode_public_key(device)?))
}

fn mark_name(
    device: &[u8; 32],
    vault: &VaultName,
    maker: &[u8; 32],
) -> Result<String, PersonError> {
    let (device, maker) = (encode_public_key(device)?, encode_public_key(maker)?);
    Ok(format!("{MARK}{device}/{vault}/{maker}"))
}

/// The device whose word is under `name`.
fn whose_word(name: &str) -> Option<[u8; 32]> {
    decode_public_key(name.strip_prefix(WORD)?).ok()
}

/// The device and the vault that a mark under `name` is of, and who made it.
fn marked(name: &str) -> Option<([u8; 32], VaultName, [u8; 32])> {
    let (device, rest) = name.strip_prefix(MARK)?.split_once('/')?;
    let (vault, maker) = rest.split_once('/')?;
    let key = |text: &str| decode_public_key(text).ok();
    Some((key(device)?, VaultName::of(vault).ok()?, key(maker)?))
}

/// Whether `name` is one that a mark stands under.
pub(crate) fn is_a_mark(name: &str) -> bool {
    marked(name).is_some()
}

/// Whether what stands under `name` goes into another generation with the names.
/// **No device's word does:** each device writes its own again. **A mark does
/// where `was_removed` says that its device was removed already** in the
/// generation that is left, and its maker was not: one made before is no mark.
/// Whatever else there is goes along, also what this version does not know.
pub(crate) fn is_carried(name: &str, was_removed: impl Fn(&[u8; 32]) -> bool) -> bool {
    match marked(name) {
        Some((device, _, maker)) => was_removed(&device) && !was_removed(&maker),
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

// ── What this device keeps ───────────────────────────────────────────

/// A key as a chain names it: its first 16 bytes.
type Signer = [u8; 16];

/// Whom an entry that `author` signed has `value` through: the author, then the
/// one that it says it brought it along from, and so on back to the one that set
/// it (`carried_from`, decision 2026-10-04 §7.3). **Each is the word of the one
/// before it.** So a key in it that is removed is where the word of those that
/// are left ends.
pub(crate) fn through(author: &[u8; 32], chain: Option<&[Link]>, value: &Value) -> Vec<Signer> {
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

/// The word in `entry`, where it is under the name of the word of the device that
/// signed it: its bytes, none for a delete.
fn word_in(author: &[u8; 32], inside: &Inside) -> Option<Vec<u8>> {
    (whose_word(&inside.name)? == *author).then(|| match &inside.value {
        Value::Other(bytes) => bytes.clone(),
        _ => Vec::new(),
    })
}

/// This device saw that `author` signed `value` under `name`, brought along as
/// `chain` says: where that is a place that a secret's name stands for, it is
/// kept.
pub(crate) fn saw(
    conn: &Connection,
    author: &[u8; 32],
    (name, value, chain): (&str, &Value, Option<&[Link]>),
    now: i64,
) -> Result<(), PersonError> {
    if let (Ok(name), Value::Other(entry)) = (SecretName::of(name), value)
        && matches!(Points::read(entry), Ok(Points::Vault(_)))
    {
        let through = through(author, chain, value);
        kept::saw_place(conn, &name, entry, author, &through, now)?;
    }
    Ok(())
}

/// The door just stored `entry` in the channel, or a recovery read it: what a
/// device's own word says is kept, and each place that a name stands for.
pub(crate) fn heard(
    conn: &Connection,
    identity: &NodeIdentity,
    secret: &[u8; 32],
    entry: &CheckedEntry,
    now: i64,
) -> Result<(), PersonError> {
    let Ok(inside) = entry.open(secret) else {
        return Ok(());
    };
    let author = &entry.author;
    if *author != identity.public_key()
        && let Some(word) = word_in(author, &inside)
    {
        kept::keep_word(conn, author, &word, now)?;
        if let Some(word) = DeviceWord::read(&word) {
            keep(conn, author, &word, now)?;
        }
    }
    let of_it = (inside.name.as_str(), &inside.value, inside.chain.as_deref());
    saw(conn, author, of_it, now)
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
            let login = Used::Login { accessor, ends };
            kept::keep(conn, Some(device), vault, &login, now)?;
        }
        for name in &at.ran {
            kept::keep(conn, Some(device), vault, &Used::Ran(name.clone()), now)?;
        }
    }
    Ok(())
}

// ── The look of a recovery ───────────────────────────────────────────

/// A recovery has applied its change, which lists `removed` as removed: keep
/// what this device would have seen at the door while those counted, from what
/// the relays had of the channel before the change, in `read`.
///
/// **It is for the list alone.** Of a device that is none of `takes`, which is
/// one in someone else's hands, nothing is copied in: so the list has each name
/// that it alone had, with its place. Only of one that is removed now: it wrote
/// in the newest generation.
///
/// What a mark says is done stays done, by a mark of this device's own: one in the
/// newest generation, by a device whose word the person takes, and of a device that
/// wrote nothing there, since one that did was removed only now.
pub(crate) fn read_by_a_recovery(
    conn: &Connection,
    identity: &NodeIdentity,
    read: &[carrying::Generation],
    removed: &[[u8; 32]],
    takes: &[[u8; 32]],
    now: i64,
) -> Result<(), PersonError> {
    let taken: Vec<[u8; 32]> = removed
        .iter()
        .filter(|key| takes.contains(key))
        .copied()
        .collect();
    let taken = taken
        .iter()
        .map(encode_public_key)
        .collect::<Result<Vec<_>, _>>();
    let taken = serde_json::json!(taken?).to_string();
    meta::set(conn, meta::SECRETS_TAKEN_FROM, &taken)?;
    let is_of_a_device = |key: &[u8; 32]| takes.contains(key) || removed.contains(key);
    let mut oldest_first: Vec<&carrying::Generation> = read.iter().collect();
    oldest_first.sort_by_key(|generation| generation.number);
    let mut in_order: Vec<(&[u8; 32], &CheckedEntry)> = Vec::new();
    for generation in &oldest_first {
        // Whoever knows the secret can have signed with a key that is nobody's.
        let entries = generation.entries.iter();
        let mut entries: Vec<&CheckedEntry> =
            entries.filter(|one| is_of_a_device(&one.author)).collect();
        entries.sort_by_key(|entry| entry.rev);
        in_order.extend(entries.into_iter().map(|one| (&*generation.secret, one)));
    }
    // Each a second after the one before it, and the last one now: what an older
    // generation has was there first.
    let first = now - in_order.len() as i64;
    for (at, (secret, entry)) in (first + 1..).zip(in_order) {
        heard(conn, identity, secret, entry, at)?;
    }
    kept::removed(conn, removed, now)?;
    let Some(newest) = oldest_first.last() else {
        return Ok(());
    };
    let wrote_there = |device: &[u8; 32]| newest.entries.iter().any(|one| one.author == *device);
    let Some(channel) = Channel::of(conn)? else {
        return Ok(());
    };
    for device in removed {
        if takes.contains(device) || !wrote_there(device) {
            continue;
        }
        for version in carrying::newest_of(read, std::slice::from_ref(device))? {
            let (Ok(name), Ok(Points::Vault(at))) = (
                SecretName::of(&version.name),
                Points::read(version.value.bytes()),
            ) else {
                continue;
            };
            // Every device signs every name at a change. What came in from
            // another needs no look, as it is or as the person has it since.
            if channel.under(conn, name.as_str())?.is_none() {
                let entry = version.value.bytes().to_vec();
                let alone = Used::NotCopied { name, entry };
                kept::keep(conn, Some(device), at.vault(), &alone, now)?;
            }
        }
    }
    let marks = carry::read(&newest.entries, &newest.secret, newest.number, |key| {
        takes.contains(key)
    })?;
    let mut done: BTreeMap<([u8; 32], VaultName), BTreeSet<String>> = BTreeMap::new();
    for mark in &marks.versions {
        if let (Some((device, vault, _)), Some(logins)) = (marked(&mark.name), mark_in(&mark.value))
            && !wrote_there(&device)
        {
            done.entry((device, vault)).or_default().extend(logins);
        }
    }
    for ((device, vault), logins) in done {
        marks_as_done(conn, identity, (&device, &vault), logins, now)?;
    }
    Ok(())
}

// ── What a removal asks ──────────────────────────────────────────────

/// The logins that a mark lists, where `value` is one.
fn mark_in(value: &Value) -> Option<BTreeSet<String>> {
    match value {
        Value::Other(bytes) => read_mark(bytes),
        _ => None,
    }
}

/// The latest word of another device.
struct Said {
    /// `None` where it is none, as one that the device deleted.
    word: Option<DeviceWord>,
    /// When this device took it.
    at: i64,
    /// When this device applied the removal of that one.
    removed: Option<i64>,
}

/// Everything that this device keeps for a removal, and who is removed.
struct Known {
    channel: Channel,
    /// The devices that count.
    devices: Vec<[u8; 32]>,
    removed: BTreeSet<[u8; 32]>,
    /// Those whose word stands for nothing here, as a chain names them: each
    /// that is removed, but for one that a recovery takes the word of.
    signers: BTreeSet<Signer>,
    used: Vec<kept::Kept>,
    words: BTreeMap<[u8; 32], Said>,
    places: Vec<Place>,
}

impl Known {
    /// `None` where nobody is removed who may have used a vault, which is nearly
    /// always: every status asks it.
    fn of(conn: &Connection) -> Result<Option<Self>, PersonError> {
        let Some(held) = held(conn)?.filter(|held| !held.statement.statement.removed.is_empty())
        else {
            return Ok(None);
        };
        let (words, used) = (kept::words(conn)?, kept::all(conn)?);
        let places = kept::places(conn)?;
        if words.is_empty() && used.is_empty() && places.is_empty() {
            return Ok(None);
        }
        let Some(channel) = Channel::of(conn)? else {
            return Ok(None);
        };
        let statement = held.statement.statement;
        let removed: BTreeSet<[u8; 32]> = statement.removed.into_iter().collect();
        let read = |kept: kept::Word| {
            let word = DeviceWord::read(&kept.word);
            let (at, removed) = (kept.at, kept.removed);
            (kept.device, Said { word, at, removed })
        };
        let taken: Vec<String> = meta::get(conn, meta::SECRETS_TAKEN_FROM)?
            .and_then(|json| serde_json::from_str(&json).ok())
            .unwrap_or_default();
        let taken: Vec<[u8; 32]> = taken
            .iter()
            .flat_map(|key| decode_public_key(key))
            .collect();
        let untaken = removed.iter().filter(|key| !taken.contains(key));
        Ok(Some(Self {
            channel,
            devices: statement.devices.iter().map(|device| device.key).collect(),
            signers: untaken.map(Link::signer_of).collect(),
            removed,
            used,
            words: words.into_iter().map(read).collect(),
            places,
        }))
    }

    /// The removed device whose word a place rests on: `None` where only the
    /// person's other devices stand behind it.
    fn rests_on(&self, place: &Place) -> Option<Signer> {
        let mut through = place.through.iter();
        through.find(|key| self.signers.contains(*key)).copied()
    }

    fn is_of_ours(&self, place: &Place) -> bool {
        self.rests_on(place).is_none()
    }

    /// Each vault that this device knows of, with when it first did. First those that
    /// the person's other devices named, by a place of a name, a login or a run. Then
    /// those that only a removed device ever named, first seen first, and of each such
    /// device no more than a word has: it can name as many as it likes.
    fn vaults(&self) -> Vec<(VaultName, i64)> {
        let by = |device: &[u8; 32]| Some(Link::signer_of(device));
        let not_ours = |by: Option<Signer>| by.filter(|key| self.signers.contains(key));
        let places = self.places.iter();
        let places = places.map(|one| (one.at, self.rests_on(one), one.to.vault()));
        let used = self.used.iter();
        let used = used.map(|one| (one.at, one.device.as_ref().and_then(by), &one.vault));
        let words = self.words.iter().flat_map(|(device, said)| {
            let vaults = said.word.iter().flat_map(|word| word.vaults.keys());
            vaults.map(move |vault| (said.at, by(device), vault))
        });
        let mut ours: BTreeMap<&VaultName, i64> = BTreeMap::new();
        let mut theirs: Vec<(i64, Signer, &VaultName)> = Vec::new();
        for (at, by, vault) in places.chain(used).chain(words) {
            if let Some(by) = not_ours(by) {
                theirs.push((at, by, vault));
            } else {
                let first = ours.entry(vault).or_insert(at);
                *first = at.min(*first);
            }
        }
        theirs.sort();
        let mut of_each: BTreeMap<Signer, usize> = BTreeMap::new();
        let mut only_theirs: Vec<(&VaultName, i64)> = Vec::new();
        for (at, by, vault) in theirs {
            if let Some(first) = ours.get_mut(vault) {
                *first = at.min(*first);
                continue;
            }
            let named = of_each.entry(by).or_default();
            let is_new = !only_theirs.iter().any(|(one, _)| *one == vault);
            if is_new && *named < SECRET_DEVICE_VAULTS_MAX {
                *named += 1;
                only_theirs.push((vault, at));
            }
        }
        let every = ours.into_iter().chain(only_theirs);
        every.map(|(vault, at)| (vault.clone(), at)).collect()
    }

    /// The vaults at which something is to be done for `device`, of `vaults`.
    ///
    /// One that has a word, whatever that says, may have had a login at each that
    /// this device knew of when it applied the removal, or soon after: names come in
    /// behind the change. One that never had a word used no vault, and there is
    /// nothing: but where it set what a name stands for now, by hand, or had a name
    /// that a recovery did not copy in, that is looked at.
    fn of_device(
        &self,
        conn: &Connection,
        device: &[u8; 32],
        vaults: &[(VaultName, i64)],
    ) -> Result<BTreeSet<VaultName>, PersonError> {
        if let Some(said) = self.words.get(device) {
            let last = said
                .removed
                .map(|at| at.saturating_add(SECRET_VAULT_HEARD_SECS));
            let was_there = |first: &i64| last.is_none_or(|last| *first <= last);
            let there = vaults.iter().filter(|(_, first)| was_there(first));
            return Ok(there.map(|(vault, _)| vault.clone()).collect());
        }
        let mut of_it: BTreeSet<VaultName> = BTreeSet::new();
        for one in self.used.iter().filter(|one| one.device == Some(*device)) {
            of_it.insert(one.vault.clone());
        }
        let set = |place: &&Place| {
            let its = Link::signer_of(device);
            self.rests_on(place) == Some(its) && place.through.last() == Some(&its)
        };
        for place in self.places.iter().filter(set) {
            let is = self.channel.under(conn, place.name.as_str())?;
            let is_there = |is: &InChannel| is.version.value.bytes() == place.to.to_entry();
            if is.is_some_and(|is| is_there(&is) && self.is_by(device, &is.version, &place.to)) {
                of_it.extend(self.where_it_is_checked(&place.name, &place.to));
            }
        }
        of_it.retain(|vault| vaults.iter().any(|(one, _)| one == vault));
        Ok(of_it)
    }

    /// The logins that a person said yes to for `device` at `vault`, on any device
    /// that counts: `None` where nobody did.
    fn done(
        &self,
        conn: &Connection,
        device: &[u8; 32],
        vault: &VaultName,
    ) -> Result<Option<BTreeSet<String>>, PersonError> {
        let mut all: Option<BTreeSet<String>> = None;
        for maker in &self.devices {
            let mark = self
                .channel
                .under(conn, &mark_name(device, vault, maker)?)?;
            if let Some(logins) = mark.and_then(|mark| mark_in(&mark.version.value)) {
                all.get_or_insert_default().extend(logins);
            }
        }
        Ok(all)
    }

    /// Whether `version`, of a name that stands for `now`, is there by the word of
    /// `device`, which is removed: every device that is left has it through that one
    /// alone, and none of them ever had the name stand there of itself, last.
    ///
    /// One that never had a word is not asked about for what it brought along.
    fn is_by(&self, device: &[u8; 32], version: &Version, now: &Reference) -> bool {
        let ours = self.places.iter().rev();
        let mut ours = ours.filter(|one| one.name.as_str() == version.name);
        let last = ours.find(|place| self.is_of_ours(place));
        goes_with(version, std::slice::from_ref(device))
            && last.is_none_or(|last| last.to != *now)
            && (self.words.contains_key(device) || set_by(version, device))
    }

    /// The vaults in whose lists `name`, which stands for `now` by a removed
    /// device, is to be checked: where the person's other devices had it, and
    /// where it points now if they never did.
    fn where_it_is_checked(&self, name: &SecretName, now: &Reference) -> BTreeSet<VaultName> {
        let ours = self.places.iter();
        let ours = ours.filter(|place| place.name == *name && self.is_of_ours(place));
        let mut vaults: BTreeSet<VaultName> = ours.map(|place| place.to.vault().clone()).collect();
        if vaults.is_empty() {
            vaults.insert(now.vault().clone());
        }
        vaults
    }

    /// What the latest word of `device` says of `vault`, and when that was taken.
    fn latest(&self, device: &[u8; 32], vault: &VaultName) -> Option<(&AtVault, i64)> {
        let said = self.words.get(device)?;
        Some((said.word.as_ref()?.vaults.get(vault)?, said.at))
    }

    /// The logins of `device` at `vault` that can work at `now`, by their
    /// accessors, each with when it was seen and when it ends: those that were
    /// seen first and last, and those in its latest word.
    fn logins(&self, device: &[u8; 32], vault: &VaultName, now: i64) -> BTreeMap<&str, (i64, i64)> {
        let mut logins: BTreeMap<&str, (i64, i64)> = BTreeMap::new();
        if let Some((there, at)) = self.latest(device, vault) {
            let latest = there.logins.iter();
            logins.extend(latest.map(|(accessor, ends)| (accessor.as_str(), (at, *ends))));
        }
        for one in &self.used {
            if let Used::Login { accessor, ends } = &one.used
                && one.device == Some(*device)
                && one.vault == *vault
            {
                // The later end that either has: a device can only add.
                let latest = logins
                    .get(accessor.as_str())
                    .map_or(*ends, |(_, latest)| *latest);
                logins.insert(accessor, (one.at, latest.max(*ends)));
            }
        }
        logins.retain(|_, (_, ends)| *ends > now);
        logins
    }
}

/// What is to be done at one vault for one removed device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForADevice {
    pub device: [u8; 32],
    /// Whether this device saw it use that vault. Otherwise it can have.
    pub used: bool,
    /// Each login that is not marked as done, by its accessor, with when it was
    /// seen and when it ends.
    logins: BTreeMap<String, (i64, i64)>,
    /// Whether a mark says that the rest is done: then only those are left.
    marked: bool,
}

/// Each vault that a removed device used or may have used, and that no mark says
/// is done, with those devices, at `now`. Those that the person's other devices
/// know of come first.
pub fn to_do(
    conn: &Connection,
    now: i64,
) -> Result<Vec<(VaultName, Vec<ForADevice>)>, PersonError> {
    match Known::of(conn)? {
        Some(known) => to_do_of(conn, &known, now),
        None => Ok(Vec::new()),
    }
}

fn to_do_of(
    conn: &Connection,
    known: &Known,
    now: i64,
) -> Result<Vec<(VaultName, Vec<ForADevice>)>, PersonError> {
    let vaults = known.vaults();
    let mut of: BTreeMap<&VaultName, Vec<ForADevice>> = BTreeMap::new();
    for device in &known.removed {
        for vault in known.of_device(conn, device, &vaults)? {
            let mark = known.done(conn, device, &vault)?;
            let logins = known.logins(device, &vault, now);
            let left: BTreeMap<String, (i64, i64)> = logins
                .into_iter()
                .filter(|(one, _)| mark.as_ref().is_none_or(|mark| !mark.contains(*one)))
                .map(|(one, seen)| (one.to_string(), seen))
                .collect();
            if mark.is_some() && left.is_empty() {
                continue;
            }
            let mut uses = known.used.iter();
            let used = uses.any(|one| one.device == Some(*device) && one.vault == vault)
                || known.latest(device, &vault).is_some();
            if let Some((vault, _)) = vaults.iter().find(|(one, _)| *one == vault) {
                of.entry(vault).or_default().push(ForADevice {
                    device: *device,
                    used,
                    logins: left,
                    marked: mark.is_some(),
                });
            }
        }
    }
    let mut to_do = Vec::new();
    for (vault, _) in &vaults {
        to_do.extend(of.remove(vault).map(|of| (vault.clone(), of)));
    }
    Ok(to_do)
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

/// What there is to do at one vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AtAVault {
    pub vault: VaultName,
    /// The removed devices that used it, or may have used it.
    pub devices: Vec<ForADevice>,
    /// Each login of theirs that can work still, the newest first.
    pub logins: Vec<ToEnd>,
    /// Each name that ran on one of them, with each place in this vault that it
    /// ever stood for.
    pub ran: Vec<AtAPlace>,
    /// Each other name that ever stood for a place in this vault, those that the
    /// person's other devices set first.
    pub others: Vec<AtAPlace>,
    /// How many more there are than those.
    pub more: usize,
    /// Each name whose place now is by one of them: with that place, which can be
    /// in another vault.
    pub check: Vec<(SecretName, Reference)>,
    /// Each name that one of them alone had, and that a recovery did not copy in.
    pub not_copied: Vec<(SecretName, Reference)>,
}

/// [`to_do`], with everything that there is to do at each vault, at `now`.
pub fn everything_to_do(conn: &Connection, now: i64) -> Result<Vec<AtAVault>, PersonError> {
    let Some(known) = Known::of(conn)? else {
        return Ok(Vec::new());
    };
    let to_do = to_do_of(conn, &known, now)?;
    if to_do.is_empty() {
        return Ok(Vec::new());
    }
    // What each name stands for now, and the version that says so.
    let mut names: BTreeMap<SecretName, (Reference, Version)> = BTreeMap::new();
    for (name, held) in known.channel.every(conn)? {
        if let Ok(Points::Vault(to)) = Points::read(held.version.value.bytes()) {
            names.insert(name, (to, held.version));
        }
    }
    let mut every = Vec::new();
    for (vault, devices) in to_do {
        // Where a mark says that the rest is done, only a login is left.
        let open: Vec<&[u8; 32]> = devices
            .iter()
            .filter(|of| !of.marked)
            .map(|of| &of.device)
            .collect();
        let logins = logins_to_end(&known, &devices);
        let (ran, others, more) = match open.is_empty() {
            true => Default::default(),
            false => names_to_change(&known, &names, &vault, &open),
        };
        let mut check = Vec::new();
        for (name, (to, version)) in &names {
            let is_by_one = open.iter().any(|device| known.is_by(device, version, to));
            if is_by_one && known.where_it_is_checked(name, to).contains(&vault) {
                check.push((name.clone(), to.clone()));
            }
        }
        let mut not_copied = BTreeMap::new();
        for one in &known.used {
            if let Used::NotCopied { name, entry } = &one.used
                && one.vault == vault
                && one.device.is_some_and(|device| open.contains(&&device))
                && !names.contains_key(name)
                && let Ok(Points::Vault(to)) = Points::read(entry)
            {
                not_copied.insert(name.clone(), to);
            }
        }
        every.push(AtAVault {
            logins,
            ran,
            others,
            more,
            check,
            not_copied: not_copied.into_iter().collect(),
            vault,
            devices,
        });
    }
    Ok(every)
}

/// Whether `device` itself signed that `version` is so, and brought it along from
/// nobody.
fn set_by(version: &Version, device: &[u8; 32]) -> bool {
    version.entries.iter().any(|entry| {
        let through = through(&entry.author, entry.chain.as_deref(), &version.value);
        through.last() == Some(&Link::signer_of(device))
    })
}

/// The logins of `devices` at their vault, the newest first.
fn logins_to_end(known: &Known, devices: &[ForADevice]) -> Vec<ToEnd> {
    let mut all: BTreeMap<&str, (i64, i64)> = BTreeMap::new();
    for (accessor, seen) in devices.iter().flat_map(|of| &of.logins) {
        let last = all.entry(accessor).or_insert(*seen);
        *last = (*last).max(*seen);
    }
    let mut newest: Vec<(&str, (i64, i64))> = all.into_iter().collect();
    newest.sort_by_key(|(accessor, seen)| (std::cmp::Reverse(*seen), *accessor));
    newest.truncate(SECRET_DONE_LOGINS_MAX);
    let of_ours = |accessor: &str| -> BTreeSet<Option<[u8; 32]>> {
        let is_left = |device: &[u8; 32]| !known.removed.contains(device);
        let kept = known.used.iter().filter(|one| {
            matches!(&one.used, Used::Login { accessor: a, .. } if a == accessor)
                && one.device.as_ref().is_none_or(is_left)
        });
        let words = known.words.iter().filter(|(device, said)| {
            let mut there = said.word.iter().flat_map(|word| word.vaults.values());
            is_left(device) && there.any(|at| at.logins.contains_key(accessor))
        });
        let kept = kept.map(|one| one.device);
        kept.chain(words.map(|(device, _)| Some(*device))).collect()
    };
    newest
        .into_iter()
        .map(|(accessor, _)| ToEnd {
            accessor: accessor.into(),
            also: of_ours(accessor).into_iter().collect(),
        })
        .collect()
}

/// The names that ever stood for a place in `vault`: those that ran on one of
/// `devices`, the others, and how many more of the others there are than a list
/// has. `names` is what each stands for now.
fn names_to_change(
    known: &Known,
    names: &BTreeMap<SecretName, (Reference, Version)>,
    vault: &VaultName,
    devices: &[&[u8; 32]],
) -> (Vec<AtAPlace>, Vec<AtAPlace>, usize) {
    // Each name with its places here, those that the person's other devices set
    // first, and each of those in the order in which it was seen.
    let mut order: Vec<(&SecretName, Vec<&Reference>)> = Vec::new();
    for ours in [true, false] {
        let places = known
            .places
            .iter()
            .filter(|place| known.is_of_ours(place) == ours);
        let places = places.map(|place| (&place.name, &place.to));
        let now = names.iter().map(|(name, (to, _))| (name, to));
        // What a name stands for now is among them, or came in by no door.
        let now = now.filter(|_| !ours);
        for (name, to) in places.chain(now).filter(|(_, to)| to.vault() == vault) {
            match order.iter_mut().find(|(one, _)| *one == name) {
                Some((_, all)) if all.contains(&to) => {}
                Some((_, all)) => all.push(to),
                None => order.push((name, vec![to])),
            }
        }
    }
    let of_them = |one: &&kept::Kept| {
        one.vault == *vault && one.device.is_some_and(|device| devices.contains(&&device))
    };
    let mut ran: BTreeSet<&SecretName> = BTreeSet::new();
    for one in known.used.iter().filter(of_them) {
        if let Used::Ran(name) = &one.used {
            ran.insert(name);
        }
    }
    for device in devices {
        if let Some((there, _)) = known.latest(device, vault) {
            ran.extend(&there.ran);
        }
    }
    let at_each = |name: &SecretName, places: &[&Reference]| -> Vec<AtAPlace> {
        let now = names.get(name).map(|(to, _)| to);
        let at = |to: &&Reference| AtAPlace {
            name: name.clone(),
            at: Some((*to).clone()),
            gone: now != Some(*to),
        };
        places.iter().map(at).collect()
    };
    let (mut that_ran, mut nowhere) = (Vec::new(), Vec::new());
    for name in &ran {
        match order.iter().find(|(one, _)| one == name) {
            Some((_, places)) => that_ran.extend(at_each(name, places)),
            None => nowhere.push(AtAPlace {
                name: (*name).clone(),
                at: None,
                gone: true,
            }),
        }
    }
    that_ran.extend(nowhere);
    let (mut others, mut more) = (Vec::new(), 0);
    let rest = order.iter().filter(|(name, _)| !ran.contains(name));
    for (n, (name, places)) in rest.enumerate() {
        match n < SECRETS_MAX {
            true => others.extend(at_each(name, places)),
            false => more += 1,
        }
    }
    (that_ran, others, more)
}

/// A person says that all is done at `vault` for each of `devices`, where they
/// were shown `logins`: a mark of each, where it was to do, that lists those. All
/// of them or none.
pub fn done(
    conn: &Connection,
    identity: &NodeIdentity,
    vault: &VaultName,
    devices: &[[u8; 32]],
    logins: &BTreeSet<String>,
    now: i64,
) -> Result<Done, PersonError> {
    secret_names::or_nothing(conn, || {
        let here = to_do(conn, now)?
            .into_iter()
            .filter(|(one, _)| one == vault);
        for of in here.flat_map(|(_, of)| of) {
            if !devices.contains(&of.device) {
                continue;
            }
            match marks_as_done(conn, identity, (&of.device, vault), logins.clone(), now)? {
                Done::Yes => {}
                not => return Ok(not),
            }
        }
        Ok(Done::Yes)
    })
}

/// This device's mark that all is done for `device` at `vault`, where a person was
/// shown `logins`. What it said so of before stays in it.
fn marks_as_done(
    conn: &Connection,
    identity: &NodeIdentity,
    (device, vault): (&[u8; 32], &VaultName),
    mut logins: BTreeSet<String>,
    now: i64,
) -> Result<Done, PersonError> {
    let own = identity.public_key();
    let name = mark_name(device, vault, &own)?;
    let before = match Channel::of(conn)? {
        Some(channel) => channel.under(conn, &name)?,
        None => None,
    };
    // Any device can write under the name: only what this one wrote is its word.
    let before = before.filter(|mark| set_by(&mark.version, &own));
    for one in before
        .and_then(|mark| mark_in(&mark.version.value))
        .unwrap_or_default()
    {
        if logins.len() < SECRET_DONE_LOGINS_MAX {
            logins.insert(one);
        }
    }
    let mark = Value::Other(mark_to_entry(&logins));
    secret_names::writes(conn, identity, &name, mark, now)
}

#[cfg(test)]
mod tests;
