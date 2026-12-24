//! The ML-KEM keys a device seals to (decision 2026-12-16 (post-quantum
//! seals), rules 6, 7 and 9).
//!
//! Every seal to a device is hybrid, X25519 and ML-KEM-768, so whoever
//! seals needs the device's ML-KEM key. A device publishes its own, signed
//! by its Ed25519 key, in two places (rule 7):
//!
//! - **Its key channel** at each of its relays, which the node pushes at
//!   each connection (`cordelia_node::device_entries`): a device not yet
//!   added, and other people's devices, are read there.
//! - **The personal channel**, as `kem/<its key>`, written here at each
//!   whole pass where the device stands applied ([`at_a_whole_pass`]): the
//!   person's own devices read each other's there.
//!
//! What is read of another device is kept, as it travels, in schema step
//! 35's table (`cordelia_storage::kem_keys`), and checked each time it is
//! used ([`key_of`]): a key of another signer or form is no key. **A device
//! seals nothing to a key whose ML-KEM key it does not hold, and never
//! falls back** (rule 9): where it lacks one, a command asks for it and
//! waits a minute ([`waited_for`]), and then refuses in the words of
//! [`no_new_key`].
//!
//! **Whoever knows a key works out its key channel's ID,** so a read of it
//! names that key to the relay that is asked. Another person's key is
//! asked for only at the relays that its channel names ([`wanted_at`],
//! rule 7): a relay that no channel with that person lives at is told
//! nothing of them.

use std::collections::{HashMap, HashSet};

use rusqlite::Connection;

use cordelia_core::protocol::{KEM_KEYS_READ_PER_PASS, PERSONAL_KEM_PREFIX};
use cordelia_core::revision::next_under;
use cordelia_crypto::derive;
use cordelia_crypto::entry::{CheckedEntry, Entry, Inside, Value};
use cordelia_crypto::hybrid::{KemKeys, KemPublicKey};
use cordelia_crypto::identity::{NodeIdentity, SignedKemKey};
use cordelia_crypto::key_channel;
use cordelia_crypto::slots::slot_id;
use cordelia_storage::entries;
use cordelia_storage::kem_keys as rows;
use cordelia_storage::shared::{self as shared_rows, State};

use crate::person::{PersonError, in_one};
use crate::publish::Standing;

/// The ML-KEM key of the device whose key is `key`, checked as its own: this
/// device's own, derived from its seed; or the one kept, where its
/// signature holds. `None` where this device holds none.
pub fn key_of(
    conn: &Connection,
    identity: &NodeIdentity,
    key: &[u8; 32],
) -> Result<Option<KemPublicKey>, PersonError> {
    if *key == identity.public_key() {
        return Ok(Some(identity.kem_public_key()?));
    }
    held(conn, key)
}

/// The signed ML-KEM key of `key`, as it travels, where this device holds
/// one that is checked as its own: what a node hands a command, which
/// checks it again.
pub fn signed_of(
    conn: &Connection,
    identity: &NodeIdentity,
    key: &[u8; 32],
) -> Result<Option<SignedKemKey>, PersonError> {
    if *key == identity.public_key() {
        return Ok(Some(identity.signed_kem_key()?));
    }
    Ok(rows::signed(conn, key)?
        .and_then(|bytes| SignedKemKey::from_bytes(&bytes))
        .filter(|signed| signed.key_of(key).is_some()))
}

/// The ML-KEM keys of `keys` that this device holds, and each of `keys` it
/// holds none of, in their order.
pub fn keys_of(
    conn: &Connection,
    identity: &NodeIdentity,
    keys: &[[u8; 32]],
) -> Result<(KemKeys, Vec<[u8; 32]>), PersonError> {
    let mut held = KemKeys::new();
    let mut lacking = Vec::new();
    for key in keys {
        match key_of(conn, identity, key)? {
            Some(kem) => {
                held.insert(*key, kem);
            }
            None => lacking.push(*key),
        }
    }
    Ok((held, lacking))
}

/// Keep `signed`, read for the device whose key is `key`, where it is a
/// key that device signed (rule 6). Says whether it was kept.
pub fn found(
    conn: &Connection,
    key: &[u8; 32],
    signed: &SignedKemKey,
) -> Result<bool, PersonError> {
    if signed.key_of(key).is_none() {
        return Ok(false);
    }
    rows::keep(conn, key, &signed.to_bytes())?;
    Ok(true)
}

/// A command typed `key` at `now` and waits for its ML-KEM key (rule 9),
/// or a reset after the switch first waits for it (rule 13): the node
/// reads its key channel from its next pass, for an hour, at each relay
/// where it may ([`wanted_at`]).
pub fn ask(conn: &Connection, key: &[u8; 32], now: i64) -> Result<(), PersonError> {
    Ok(rows::ask(conn, key, true, now)?)
}

/// The relays at which a key that a command was typed may be asked for
/// (rule 7), since no channel and no list may name it yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AskAt {
    /// Each of the device's: `add-device`, whose key comes to be a device
    /// of the person's own.
    EachRelay,
    /// Those of these keys: `share`, whose key is another person's. They
    /// are the relays of the channel that it hands over.
    These(Vec<[u8; 32]>),
}

/// The keys whose key channels the node reads at `now` at one relay
/// (`KEM_KEYS_READ_PER_PASS` at most), and the place to say of each that
/// its read found none ([`not_found`]). `relay` is that relay's key, where
/// the device's configuration knows it by its key; and `typed` where each
/// key that a command was typed may be asked for. A key that nothing has
/// asked for in `KEM_KEY_WANTED_SECS` is forgotten first: it is wanted no
/// more.
///
/// **A key is asked for only where its channel lives** (rule 7; decision
/// 2026-10-10 §8.4 and §10): one that a shared channel shows, at the
/// relays of its card; and one that a repository's list names, at those of
/// its channel line. The person's own devices are asked for at each relay,
/// which carries the person's own channels.
///
/// The cost: a device that is at none of its channel's relays is not
/// found, though another relay of this device's has its key. It could not
/// use the channel either.
pub fn wanted_at(
    conn: &Connection,
    identity: &NodeIdentity,
    typed: &HashMap<[u8; 32], AskAt>,
    relay: Option<&[u8; 32]>,
    now: i64,
) -> Result<Vec<[u8; 32]>, PersonError> {
    rows::forget_unasked(conn, now)?;
    let mut wanted = rows::wanted(conn, now, usize::MAX)?;
    if wanted.is_empty() {
        return Ok(wanted);
    }
    let may_ask = askable_at(conn, identity, typed, relay)?;
    // Before the bound: a key asked for elsewhere takes no place here.
    wanted.retain(|key| may_ask.contains(key));
    wanted.truncate(KEM_KEYS_READ_PER_PASS);
    Ok(wanted)
}

/// Each key that may be asked for at `relay`, as [`wanted_at`] says.
fn askable_at(
    conn: &Connection,
    identity: &NodeIdentity,
    typed: &HashMap<[u8; 32], AskAt>,
    relay: Option<&[u8; 32]>,
) -> Result<HashSet<[u8; 32]>, PersonError> {
    let mut may_ask: HashSet<[u8; 32]> = typed
        .iter()
        .filter(|(_, at)| match at {
            AskAt::EachRelay => true,
            AskAt::These(relays) => relay.is_some_and(|relay| relays.contains(relay)),
        })
        .map(|(key, _)| *key)
        .collect();
    if crate::person::held(conn)?.is_some() {
        may_ask.extend(crate::person::who_counts(conn)?.known());
    }
    // A card and a channel line name a relay by its key alone.
    let Some(relay) = relay else {
        return Ok(may_ask);
    };
    let own = identity.public_key();
    for row in shared_rows::channels(conn)? {
        if matches!(row.state, State::Held | State::NotInForce)
            && crate::shared_anew::card_of(&row)?
                .relays()
                .keys()
                .contains(relay)
        {
            may_ask.extend(shared_rows::keys(conn, row.id)?.iter().map(|key| key.key));
            may_ask.extend(crate::shared_anew::not_moved_yet(conn, &own, &row.channel)?);
        }
    }
    for follow in cordelia_storage::follows::follows(conn)? {
        let list = follow.list.as_deref().unwrap_or_default();
        if let Ok(list) = crate::members::read(list)
            && let Some(line) = &list.channel
            && line.relays.contains(relay)
        {
            may_ask.extend(list.devices.iter().map(|device| device.key));
        }
    }
    Ok(may_ask)
}

/// The key channel of `key` was read at `now`, and held no key of it.
pub fn not_found(conn: &Connection, key: &[u8; 32], now: i64) -> Result<(), PersonError> {
    Ok(rows::tried(conn, key, now)?)
}

/// Wait for the ML-KEM key of `key`, typed at a command (decision
/// 2026-12-16 (post-quantum seals), rule 9): where this device holds none,
/// it asks for it, has the node read the key's key channel at the relays of
/// `at` from its next pass, and waits for it, up to `KEM_KEY_WAIT_SECS`.
/// Says whether it holds it then. A node with no network has nobody to ask,
/// and does not wait.
pub async fn waited_for(
    state: &crate::state::AppState,
    key: &[u8; 32],
    at: AskAt,
) -> Result<bool, PersonError> {
    let now = chrono::Utc::now().timestamp();
    state.own_channels.kem_typed(*key, at, now);
    Ok(waited_for_each(state, std::slice::from_ref(key))
        .await?
        .is_empty())
}

/// [`waited_for`], of each of `keys` at once, each a device of the person's
/// or a key that a shared channel shows, asked for where [`wanted_at`] says:
/// it asks for each key whose ML-KEM key this device holds none of, and
/// waits once, up to `KEM_KEY_WAIT_SECS`, until it holds them all (decision
/// 2026-12-19 (one model), rule 3). Returns each of `keys` it holds none of
/// then, in their order.
pub async fn waited_for_each(
    state: &crate::state::AppState,
    keys: &[[u8; 32]],
) -> Result<Vec<[u8; 32]>, PersonError> {
    use cordelia_core::protocol::KEM_KEY_WAIT_SECS;
    use std::time::{Duration, Instant};
    let lacking = || -> Result<Vec<[u8; 32]>, PersonError> {
        let conn = state.db.lock().unwrap_or_else(|e| e.into_inner());
        Ok(keys_of(&conn, &state.identity, keys)?.1)
    };
    let first = lacking()?;
    if first.is_empty() {
        return Ok(first);
    }
    {
        let conn = state.db.lock().unwrap_or_else(|e| e.into_inner());
        let now = chrono::Utc::now().timestamp();
        for key in &first {
            ask(&conn, key, now)?;
        }
    }
    if !state.networked {
        return Ok(first);
    }
    state.own_channels.ask_whole();
    let deadline = Instant::now() + Duration::from_secs(KEM_KEY_WAIT_SECS);
    loop {
        tokio::time::sleep(Duration::from_millis(250)).await;
        let still = lacking()?;
        if still.is_empty() || Instant::now() >= deadline {
            return Ok(still);
        }
    }
}

/// What a person reads where a device has no ML-KEM key at the relays
/// (decision 2026-12-16 (post-quantum seals), rule 9), with `device` as the
/// command names it: nothing is sealed to it, and nothing was done.
pub fn no_new_key(device: &str) -> String {
    format!("{device} is not updated. Nothing was done. Update and start it. Then try again.")
}

/// [`no_new_key`], of each of `devices`: one, or several.
pub fn no_new_keys(devices: &[String]) -> String {
    match devices {
        [one] => no_new_key(one),
        _ => format!(
            "{} are not updated. Nothing was done. Update and start each of them. Then try \
             again.",
            and(devices)
        ),
    }
}

/// `things`, said as one: "a", "a and b", "a, b and c".
pub(crate) fn and(things: &[String]) -> String {
    match things {
        [] => String::new(),
        [one] => one.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

/// The ML-KEM key kept of the device whose key is `key`, checked as its
/// own; `None` where none is kept. This device's own is not asked here.
pub fn held(conn: &Connection, key: &[u8; 32]) -> Result<Option<KemPublicKey>, PersonError> {
    let kept = rows::signed(conn, key)?
        .and_then(|bytes| SignedKemKey::from_bytes(&bytes))
        .and_then(|signed| signed.key_of(key));
    // The unit tests of this crate run no pass that reads a key channel:
    // a device of theirs has every key of theirs read, but in the tests of
    // rule 9 (`crate::several::only_what_was_read`).
    #[cfg(test)]
    let kept = kept.or_else(|| crate::several::kem_at_the_relays(key));
    Ok(kept)
}

/// What the node does of ML-KEM keys at a whole pass, on a device that
/// stands applied (rule 7), in one transaction:
///
/// - writes this device's own signed key as `kem/<its key>` in the personal
///   channel, where the store holds none of its own there under the change
///   applied;
/// - keeps each of the person's devices' that it finds there, under its own
///   name and checked as its own, where it holds none of that device;
/// - and wants the key of each key that a shared channel shows, where it
///   holds none, for an offer (rule 9).
///
/// Says whether it wrote this device's own: an entry waits to be sent.
pub fn at_a_whole_pass(
    conn: &Connection,
    identity: &NodeIdentity,
    now: i64,
) -> Result<bool, PersonError> {
    in_one(conn, || {
        let Ok(standing) = Standing::to_write(conn) else {
            return Ok(false);
        };
        let personal = derive::personal_secret(&standing.secret)?;
        let channel = derive::channel_id(&personal)?;
        let slot_key = derive::slot_key(&personal)?;
        let own = identity.public_key();

        // Each device's own, as it wrote it: of each device that counts or
        // that a record adds. One not written there under this change is
        // read in its key channel at the relays, as another person's is: a
        // device that stopped before it wrote it is sealed to all the same.
        for key in standing.counting.known().iter().filter(|key| **key != own) {
            if rows::signed(conn, key)?.is_some() {
                continue;
            }
            let slot = slot_id(&slot_key, &key_channel::personal_name(key)?);
            let found = entries::slot_entries(conn, &channel, &slot)?
                .iter()
                .find_map(|entry| personal_kem(entry, &personal, key));
            match found {
                Some(signed) => rows::keep(conn, key, &signed.to_bytes())?,
                None => rows::ask(conn, key, false, now)?,
            }
        }

        // Each key a shared channel shows, and each that the person named,
        // which can be in one and not have written there yet, for an offer.
        let channels = cordelia_storage::shared::channels(conn)?;
        let mut may_stay = Vec::new();
        for row in &channels {
            may_stay.extend(crate::shared::shown_keys(conn, &row.channel)?);
        }
        if !channels.is_empty() {
            let named = crate::lists::anothers(conn)?;
            may_stay.extend(named.into_iter().map(|one| one.key));
        }
        for key in may_stay {
            if key != own && rows::signed(conn, &key)?.is_none() {
                rows::ask(conn, &key, false, now)?;
            }
        }

        // This device's own, under the change applied.
        let name = key_channel::personal_name(&own)?;
        let slot = slot_id(&slot_key, &name);
        let held = entries::author_entry(conn, &channel, &slot, &own)?;
        if held.is_some() {
            return Ok(false);
        }
        let Some(rev) = next_under(None, standing.number()) else {
            return Ok(false);
        };
        let inside = Inside {
            name,
            value: Value::Other(identity.signed_kem_key()?.to_bytes()),
            chain: Some(Vec::new()),
        };
        let entry = Entry::seal(&personal, identity, rev, &inside)?.check()?;
        entries::store(conn, &entry, now)?;
        Ok(true)
    })
}

/// The signed key of the device whose key is `key` in `entry`, an entry of
/// the personal channel whose secret is `personal`: only under its own name
/// `kem/<key>`, no delete, and a key that `key` signed. Whoever wrote the
/// entry, the key is the device's own by its signature.
fn personal_kem(entry: &CheckedEntry, personal: &[u8; 32], key: &[u8; 32]) -> Option<SignedKemKey> {
    if entry.delete {
        return None;
    }
    let inside = entry.open(personal).ok()?;
    if !inside.name.starts_with(PERSONAL_KEM_PREFIX)
        || inside.name != key_channel::personal_name(key).ok()?
    {
        return None;
    }
    key_channel::signed_by(&inside.value, key)
}
