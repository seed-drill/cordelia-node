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
//! waits a minute ([`ask`]), and then refuses in the words of
//! [`no_new_key`].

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
/// reads its key channel at each relay from its next pass, for an hour.
pub fn ask(conn: &Connection, key: &[u8; 32], now: i64) -> Result<(), PersonError> {
    Ok(rows::ask(conn, key, true, now)?)
}

/// The keys whose key channels the node reads at a relay at `now`
/// (`KEM_KEYS_READ_PER_PASS` at most), and the place to say of each that
/// its read found none ([`not_found`]). A key that nothing has asked for
/// in `KEM_KEY_WANTED_SECS` is forgotten first: it is wanted no more.
pub fn wanted(conn: &Connection, now: i64) -> Result<Vec<[u8; 32]>, PersonError> {
    rows::forget_unasked(conn, now)?;
    Ok(rows::wanted(conn, now, KEM_KEYS_READ_PER_PASS)?)
}

/// The key channel of `key` was read at `now`, and held no key of it.
pub fn not_found(conn: &Connection, key: &[u8; 32], now: i64) -> Result<(), PersonError> {
    Ok(rows::tried(conn, key, now)?)
}

/// Wait for the ML-KEM key of `key`, typed at a command (decision
/// 2026-12-16 (post-quantum seals), rule 9): where this device holds none,
/// it asks for it, has the node read the key's key channel at each relay
/// from its next pass, and waits for it, up to `KEM_KEY_WAIT_SECS`. Says
/// whether it holds it then. A node with no network has nobody to ask, and
/// does not wait.
pub async fn waited_for(
    state: &crate::state::AppState,
    key: &[u8; 32],
) -> Result<bool, PersonError> {
    Ok(waited_for_each(state, std::slice::from_ref(key))
        .await?
        .is_empty())
}

/// [`waited_for`], of each of `keys` at once: it asks for each key whose
/// ML-KEM key this device holds none of, and waits once, up to
/// `KEM_KEY_WAIT_SECS`, until it holds them all (decision 2026-12-19 (one
/// model), rule 3). Returns each of `keys` it holds none of then, in their
/// order.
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
    format!(
        "{device} has no new key at your relays yet: update and start it, then try again. \
         Nothing was done."
    )
}

/// [`no_new_key`], of each of `devices`: one, or several.
pub fn no_new_keys(devices: &[String]) -> String {
    match devices {
        [one] => no_new_key(one),
        _ => format!(
            "{} have no new key at your relays yet: update and start each, then try again. \
             Nothing was done.",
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

        // Each key a shared channel shows, for an offer.
        for row in cordelia_storage::shared::channels(conn)? {
            for key in crate::shared::shown_keys(conn, &row.channel)? {
                if key != own && rows::signed(conn, &key)?.is_none() {
                    rows::ask(conn, &key, false, now)?;
                }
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
