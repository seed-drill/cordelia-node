//! The local API behind the commands a person types (decision 2026-10-04
//! §5 to §8): `cordelia phrase`, `add-device`, `accept`, `devices`,
//! `remove-device`, `renew`, `settle` and `init --new-key`.
//!
//! What each does is in the modules these handlers call: the look
//! ([`crate::look`]), adding ([`crate::adding`]), leaving
//! ([`crate::leaving`]), and applying what a command made
//! ([`crate::person`]). The handlers translate between JSON and those,
//! wake the node where something was written in a channel of the device's
//! own, and say a refusal in words that tell a person the way on.
//!
//! **No route here takes a recovery phrase, and none is given one** (§5).
//! A command that needs the phrase reads it at its own terminal, signs
//! and seals in its own process, and hands the node what it made: a
//! change entry, which any device of the person's is shown, and for a new
//! phrase the statement key, which every device that follows the phrase
//! is given. An entry and a statement travel as hex of their bytes.
//!
//! **No route here asks a yes** (§5): every yes is asked by the command,
//! at a terminal. A program that runs as the user can make these
//! calls itself. What it cannot do is have a phrase sign what a person
//! was not shown.
//!
//! **Every route here is refused once the device was given a new key**
//! (`cordelia init --new-key`) and the node has not been started again:
//! the node still runs under the key it started with, and what it wrote
//! down under that key would be another device's.

use std::time::{Duration, Instant};

use actix_web::{HttpRequest, HttpResponse, web};
use serde::Deserialize;
use serde_json::json;

use cordelia_core::protocol::{
    CHANGE_FETCH_MAX_SECS, CHANGE_FETCH_PASSES, MAX_STATEMENT_REMOVED, PAIR_KEY_TYPED_SECS,
    RECEIVED_LAST_DAY_SECS, RECEIVED_LAST_WEEK_SECS, SECRETS_MAX,
};
use cordelia_crypto::bech32::{decode_public_key, encode_public_key};
use cordelia_crypto::entry::{CheckedEntry, Entry};
use cordelia_crypto::fingerprint;
use cordelia_crypto::statement::Statement;
use cordelia_storage::db::one_read;
use cordelia_storage::meta;
use cordelia_storage::person::{self as held_rows, KeptAddition, State};

use crate::adding::{self, Row, WouldAdd};
use crate::at_relays;
use crate::error::ApiError;
use crate::held;
use crate::kept_answer::Worked;
use crate::leaving::{self, Among};
use crate::look;
use crate::names;
use crate::native_lock::{Takes, Then, values};
use crate::person::{self, PersonError};
use crate::state::AppState;

/// This node's clock, in seconds.
fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

fn db(state: &AppState) -> cordelia_core::lock::TimedGuard<'_, rusqlite::Connection> {
    state.db.lock().unwrap_or_else(|e| e.into_inner())
}

/// The file that holds a device's key, in the node's data directory.
pub const KEY_FILE: &str = "identity.key";

/// A request of a command to a node that still runs under the device's
/// key.
///
/// The key that the node started with is the one it signs with, and the
/// one its connections are made under. Where the file holds another, the
/// device was given a new key since (`cordelia init --new-key`), and the
/// node is to be started again: until then it makes nothing for a
/// command, under a key that is the device's no longer. A node whose
/// directory holds no key file has the key it was given, and is asked.
pub(crate) fn asked(req: &HttpRequest, state: &AppState) -> Result<(), ApiError> {
    held::refuse_while_held(req, state)?;
    let on_disk = std::fs::read(state.home_dir.join(KEY_FILE))
        // Overwritten when it is dropped, as the key pair is (§16).
        .map(zeroize::Zeroizing::new)
        .ok()
        .filter(|seed| seed.len() == state.identity.seed().len());
    match on_disk {
        Some(seed) if seed[..] != state.identity.seed()[..] => Err(ApiError::Conflict(
            under_the_old_key_says(std::env::consts::OS),
        )),
        _ => Ok(()),
    }
}

/// The command that restarts a node which runs as the service that the
/// install script sets up, on the system named (`std::env::consts::OS`).
/// The script prints the same one.
///
/// On macOS it is two commands on one line: the agent is booted out and
/// bootstrapped again from its plist, and not kickstarted. A kickstart
/// starts the job as it was loaded, with the launch constraint macOS
/// attached to it then, and launchd may refuse to start a new binary that
/// is signed ad hoc under it; the node then stays down. The bootstrap runs
/// whether or not the bootout found the job, and where it fails it is
/// tried once more 30 seconds later: a bootout can return before the job
/// has gone, and 30 seconds is as long as the install script waits for it
/// (its `BOOTSTRAP_WAIT_SECS`): the node stops within 30 seconds of being
/// told to, and launchd kills a job 20 seconds after it was told to stop.
/// One try more, and no loop: a line a person pastes ends.
pub fn restart_command(os: &str) -> &'static str {
    match os {
        "macos" => {
            "launchctl bootout gui/$(id -u)/ai.seeddrill.cordelia; launchctl bootstrap \
             gui/$(id -u) ~/Library/LaunchAgents/ai.seeddrill.cordelia.plist || (sleep 30; \
             launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/ai.seeddrill.cordelia.plist)"
        }
        _ => "systemctl --user daemon-reload && systemctl --user restart cordelia",
    }
}

/// The command that starts a node which runs as the service that the
/// install script sets up, and is stopped, on the system named
/// (`std::env::consts::OS`).
pub fn start_command(os: &str) -> &'static str {
    match os {
        "macos" => "launchctl load ~/Library/LaunchAgents/ai.seeddrill.cordelia.plist",
        _ => "systemctl --user start cordelia",
    }
}

/// The command that stops a node which runs as the service that the
/// install script sets up, on the system named.
pub fn stop_command(os: &str) -> &'static str {
    match os {
        "macos" => "launchctl unload ~/Library/LaunchAgents/ai.seeddrill.cordelia.plist",
        _ => "systemctl --user stop cordelia",
    }
}

/// The one sentence that says how a node that cannot be reached is
/// started, on the system named: the command that starts the service
/// there ([`start_command`]), and `cordelia start` for a node that does
/// not run as that service. A node that does not stay up says why in its
/// log, and nowhere else. Every command that names a way to start the node
/// says this.
///
/// **On Linux the service needs the user's own service manager,** and a
/// machine can start without one, as WSL2 does where it is slow to start
/// (issue #458). Then `systemctl --user` cannot connect, and a user who
/// lingers has the manager from the start of the machine.
pub fn start_says(os: &str) -> String {
    let no_manager = match os {
        "macos" => "",
        _ => {
            " If systemctl cannot connect to the bus, run sudo loginctl enable-linger $USER, \
             then restart the machine."
        }
    };
    format!(
        "Start it with {}. Where it does not run as the service that the install script set \
         up, run cordelia start. If it stops again, its log says why.{no_manager}",
        start_command(os)
    )
}

/// How a node is restarted on the system named, in the lines that follow
/// "restart the node:" (decision 2026-10-04 §5.2): the command that
/// restarts the service, on a line of its own; `cordelia status` after
/// it; and that a node which does not run as the service is stopped and
/// started by whatever started it.
pub fn restart_says(os: &str) -> String {
    format!(
        "  {}\nThen run cordelia status.\nWhere the node does not run as the service that the \
         install script set up, stop it. Then start it again in the same way as before.",
        restart_command(os)
    )
}

/// What a command is told by a node that still runs under the key which
/// the device had before it was given a new one ([`asked`]), on the
/// system named: why nothing is made, and how the node is restarted
/// ([`restart_says`]).
fn under_the_old_key_says(os: &str) -> String {
    format!(
        "this device has a new device ID, but the node still runs under the old one. Restart \
         the node:\n{}",
        restart_says(os)
    )
}

/// A refusal, as the API answers it: what a person did that is refused is
/// a bad request, what changed under a prompt is a conflict, and what the
/// device could not read or write is the node's own failure.
pub(crate) fn refused(e: PersonError) -> ApiError {
    match &e {
        PersonError::ChangedSincePrompt => ApiError::Conflict(says(&e)),
        PersonError::Storage(_) | PersonError::Held(_) | PersonError::Crypto(_) => {
            ApiError::Internal(e.to_string())
        }
        _ => ApiError::BadRequest(says(&e)),
    }
}

/// A refusal in words that say the way on.
fn says(e: &PersonError) -> String {
    match e {
        // The three ways on, each on a line of its own: a person who
        // has lost every device is pointed to `cordelia recover`, and
        // not to a new phrase.
        PersonError::FollowsNoPhrase => format!(
            "this device is not under a recovery phrase yet.\n{}",
            crate::look::WAYS_ON
        ),
        // A head set aside, or a closed device (decision 2026-10-24
        // (removal), rules 10 and 11).
        PersonError::Stopped(State::Fork) => "two changes were made separately, neither \
                                              knowing of the other, and this device has seen \
                                              both. Or a removed device has the secret of the \
                                              change that this device is on. Run cordelia \
                                              devices to see the way on. A change with the \
                                              recovery phrase (cordelia renew) joins two \
                                              separate changes."
            .into(),
        PersonError::Stopped(State::Removed) => "this device was removed. Run cordelia init \
                                                 --new-key to make it a new device. Then add \
                                                 it as a new device."
            .into(),
        PersonError::Stopped(State::NotListed) => "this device is not in the last change. Add \
                                                   it again from a device that is."
            .into(),
        PersonError::Stopped(State::NotOpened) => "this device could not open a change. Add it \
                                                   again from a device that has the change."
            .into(),
        PersonError::KeyRemoved => "that device was removed, and you cannot add a removed \
                                    device again. Run cordelia init --new-key on that device to \
                                    make it a new device."
            .into(),
        PersonError::TwinOfADevice => "that device ID is a twin of one of your devices. The two \
                                       are one device, so it is not added."
            .into(),
        PersonError::MayNotAdd => "this device cannot add another yet. A device added since the \
                                   last change added it. Add from another device, or run \
                                   cordelia renew first."
            .into(),
        PersonError::NoRoom => "32 devices count already. Run cordelia renew to make room.".into(),
        PersonError::Derive(_) => "that is the ID of this device, or of no device.".into(),
        PersonError::ChangedSincePrompt => "something on this device changed while you \
                                            answered. Nothing was made."
            .into(),
        other => other.to_string(),
    }
}

fn key_of(field: &str, value: &str) -> Result<[u8; 32], ApiError> {
    decode_public_key(value).map_err(|e| ApiError::BadRequest(format!("invalid {field}: {e}")))
}

fn written(key: &[u8; 32]) -> Result<String, ApiError> {
    encode_public_key(key).map_err(|e| ApiError::Internal(e.to_string()))
}

/// An entry that a command made, read from the hex of its bytes and
/// checked as whatever a device is given is checked.
fn entry_of(field: &str, hex_bytes: &str) -> Result<CheckedEntry, ApiError> {
    let not = |why: String| ApiError::BadRequest(format!("{field} is no entry: {why}"));
    let bytes = hex::decode(hex_bytes).map_err(|e| not(e.to_string()))?;
    Entry::from_wire(&bytes)
        .map_err(|e| not(e.to_string()))?
        .check()
        .map_err(|e| not(e.to_string()))
}

/// What an entry is named by, read from hex.
fn id_of(field: &str, hex_bytes: &str) -> Result<[u8; 32], ApiError> {
    hex::decode(hex_bytes)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| ApiError::BadRequest(format!("{field} is not 32 bytes in hex")))
}

/// Whether sync is on here: what `cordelia sync off` turns off.
pub fn sync_is_on(conn: &rusqlite::Connection) -> Result<bool, ApiError> {
    Ok(meta::get(conn, meta::SYNC_CLAUDE_DIR)?.is_some())
}

/// How many folders this device maps.
fn folders_mapped(conn: &rusqlite::Connection) -> Result<usize, ApiError> {
    Ok(meta::get(conn, meta::SYNC_CLAUDE_MAPPINGS)?
        .and_then(|list| serde_json::from_str::<Vec<serde_json::Value>>(&list).ok())
        .map_or(0, |list| list.len()))
}

/// The relays that this node is connected to now, each by the address it
/// is reached at and its node key.
pub(crate) fn relays_reached(state: &AppState) -> Vec<(String, [u8; 32])> {
    let peers = state.peers.read().unwrap_or_else(|e| e.into_inner());
    peers
        .iter()
        .filter(|peer| peer.role == "relay")
        .filter_map(|peer| Some((peer.address.clone(), decode_public_key(&peer.key).ok()?)))
        .collect()
}

/// The relays that the device is set up with, each by the name that the
/// configuration dials it at, and by the key that its configuration gives
/// for it; or, for one given none, by the key that answers on the
/// connection that the dial loop made to it and that is its own, while
/// one is (decision 2026-10-24, rule 2). Each says whether it was given
/// its key.
fn relays_named(state: &AppState) -> Vec<([u8; 32], bool, String)> {
    let known = state.relays.read().unwrap_or_else(|e| e.into_inner());
    known
        .iter()
        .filter_map(|relay| {
            let (key, keyed) = match relay.key.as_deref() {
                Some(key) => (decode_public_key(key).ok()?, true),
                None => (relay.connection?, false),
            };
            Some((key, keyed, relay.host.clone()))
        })
        .collect()
}

/// The relays of the configuration whose own connection is the one that
/// `key` answers on ([`relays_named`]): the first given that key, since
/// one key is one relay; or, where none was given it, each relay given no
/// key whose connection it is. Two names given no key at one address are
/// two relays on the one connection (decision 2026-10-17 §1).
fn names_of<'a>(named: &'a [([u8; 32], bool, String)], key: &[u8; 32]) -> Vec<&'a str> {
    let given = |keyed: bool| {
        named
            .iter()
            .filter(move |(of, k, _)| of == key && *k == keyed)
    };
    match given(true).next() {
        Some((_, _, name)) => vec![name.as_str()],
        None => given(false).map(|(_, _, name)| name.as_str()).collect(),
    }
}

/// For each relay that the node is connected to, how many of this
/// device's channels have something that waits to be sent there.
///
/// `relay` is the address that it is reached at. **`name` is the name
/// that the device's configuration gives it,** where the connection is
/// that of one relay that the device is set up with ([`names_of`]), a
/// relay given no key among them, and null where it is not: where a device
/// stands at its relays is said by that name, and a command lists a relay
/// once (decision 2026-10-04 §8). `names` is every relay whose own
/// connection it is: two given no key at one address share one, and the
/// row then has no `name`, so that `cordelia devices` finds it for each by
/// the address. No line that a person reads says `relay` (decision
/// 2026-10-24, rule 2).
fn waiting(state: &AppState) -> Result<Vec<serde_json::Value>, ApiError> {
    let relays = relays_reached(state);
    let named = relays_named(state);
    let conn = db(state);
    let _one = one_read(&conn);
    let own = match relays.is_empty() {
        true => Vec::new(),
        false => crate::at_relays::channels(&conn, &state.identity).map_err(refused)?,
    };
    relays
        .iter()
        .map(|(address, key)| {
            let waits = leaving::waits_of(&conn, &state.identity, key, &own).map_err(refused)?;
            let names = names_of(&named, key);
            let name = match names[..] {
                [one] => Some(one),
                _ => None,
            };
            Ok(json!({ "relay": address, "name": name, "names": names, "waits": waits }))
        })
        .collect()
}

/// The relays that the device is set up with, by the names of its
/// configuration, to which the node is not connected now. What waits to
/// be sent to one of them is in no row of [`waiting`]: a command that
/// waits until everything is sent counts each as missing (decision
/// 2026-10-04 §7.1, step 4).
///
/// `at` is where the device stands at its relays, which names every
/// relay it is set up with. A relay is connected where the node's list
/// of its relays says so, by that name.
fn not_reached(state: &AppState, at: &crate::state::AtRelays) -> Vec<String> {
    let known = state.relays.read().unwrap_or_else(|e| e.into_inner());
    let connected = |name: &str| {
        known
            .iter()
            .any(|relay| relay.host == name && relay.state == "connected")
    };
    at.relays
        .iter()
        .map(|relay| relay.relay.clone())
        .filter(|name| !connected(name))
        .collect()
}

/// How the node tries each relay that the device is set up with, in the
/// order of `at`, by the names of its configuration (decision 2026-10-19
/// §5, S9): `connected`; `dialled`, while it is not; `looked_up`, while
/// its name does not resolve; or `not_dialled`, where another relay
/// answers at its address. A relay is found in the node's list by its name
/// and the key that its configuration gives it, together (decision
/// 2026-10-17 §1). A relay that the node has not listed yet is dialled.
fn dial_of(state: &AppState, at: &crate::state::AtRelays) -> Vec<&'static str> {
    use crate::state::Tried;
    let known = state.relays.read().unwrap_or_else(|e| e.into_inner());
    at.relays
        .iter()
        .map(|relay| {
            let listed = known.iter().find(|known| {
                let key = known
                    .key
                    .as_deref()
                    .and_then(|key| decode_public_key(key).ok());
                known.host == relay.relay && key == relay.reach.key
            });
            match listed {
                Some(listed) if listed.state == "connected" => "connected",
                Some(listed) if listed.tried == Tried::LookedUp => "looked_up",
                Some(listed) if listed.tried == Tried::NotDialled => "not_dialled",
                Some(listed) if listed.tried == Tried::NoKey => "no_key",
                _ => "dialled",
            }
        })
        .collect()
}

/// The relays that this node is connected to now, each by its node key
/// and by when it was last connected, in seconds, at `now`: the node
/// counts for how long each has been connected by its own clock, which
/// does not run while the machine sleeps.
fn relays_reached_since(state: &AppState, now: i64) -> Vec<([u8; 32], i64)> {
    let peers = state.peers.read().unwrap_or_else(|e| e.into_inner());
    peers
        .iter()
        .filter(|peer| peer.role == "relay")
        .filter_map(|peer| {
            let connected_for = i64::try_from(peer.connected_secs).unwrap_or(i64::MAX);
            Some((
                decode_public_key(&peer.key).ok()?,
                now.saturating_sub(connected_for),
            ))
        })
        .collect()
}

/// How many of this device's own channels have something that waits to
/// be sent to a relay the node is connected to: the most that wait at
/// any one of them. None on a node that follows no phrase, and none
/// where no relay is connected: what waits then is not known by relay.
///
/// Says too whether all of it could be read: what could not be is not
/// counted.
pub fn channels_waiting(state: &AppState) -> (u64, bool) {
    let relays = relays_reached(state);
    channels_waiting_at(&db(state), &state.identity, &relays)
}

/// [`channels_waiting`], at `relays`, those reached.
pub(crate) fn channels_waiting_at(
    conn: &rusqlite::Connection,
    identity: &cordelia_crypto::identity::NodeIdentity,
    relays: &[(String, [u8; 32])],
) -> (u64, bool) {
    let _one = one_read(conn);
    let Ok(own) = crate::at_relays::channels(conn, identity) else {
        return (0, false);
    };
    let (mut most, mut whole) = (0, true);
    for (_, key) in relays {
        match leaving::waits_of(conn, identity, key, &own) {
            Ok(waits) => most = most.max(waits),
            Err(_) => whole = false,
        }
    }
    (most as u64, whole)
}

/// What this device has still to send, by name (decision 2026-10-04
/// §7.1, §8): the names it holds whose channel has nothing waiting at any
/// relay the node is connected to, and those of which something waits at
/// one of them. A relay that is not connected is not asked here: whether
/// it holds the change is said of it apart.
///
/// **Of what is still to go, the names that the device holds by a carry
/// or a recovery, with no folder mapped to them, are said apart**
/// ([`crate::names::carried`], decision 2026-10-04 §10.1), with since
/// when the first of those has waited: they wait whatever sync says, and
/// on a machine that maps nothing, and a status says so of them.
fn names_sent(state: &AppState) -> Result<serde_json::Value, ApiError> {
    let relays: Vec<[u8; 32]> = relays_reached(state)
        .into_iter()
        .map(|(_, key)| key)
        .collect();
    let reached_since = relays_reached_since(state, now());
    let conn = db(state);
    let _one = one_read(&conn);
    let names = leaving::names_to_go(&conn, &state.identity, &relays).map_err(refused)?;
    // Since when the first of what is still to go has waited: at each
    // relay, from the later of when it was stored and when that relay
    // was last connected.
    let waiting_since = |of: &dyn Fn(&str) -> bool| {
        leaving::names_waiting_since(&conn, &state.identity, &reached_since, of).map_err(refused)
    };
    let since = waiting_since(&|_| true)?;
    let (to_go, sent): (Vec<_>, Vec<_>) = names.into_iter().partition(|(_, to_go)| *to_go);
    let named = |names: Vec<(String, bool)>| -> Vec<String> {
        names.into_iter().map(|(name, _)| name).collect()
    };
    let to_go = named(to_go);
    // Those of them that a carry holds, with no folder.
    let by_a_carry = crate::names::carried(&conn).map_err(refused)?;
    let carried: Vec<&String> = to_go
        .iter()
        .filter(|name| by_a_carry.contains(*name))
        .collect();
    let carried_since = match carried.is_empty() {
        true => None,
        false => waiting_since(&|name| by_a_carry.contains(name))?,
    };
    Ok(json!({
        "sent": named(sent),
        "to_go": to_go,
        "to_go_since": since,
        "carried_to_go": carried,
        "carried_to_go_since": carried_since,
    }))
}

/// The files whose record a change could not carry, as an answer lists
/// them: each as the name it syncs under and the file.
fn not_carried(applied: &person::Applied) -> Vec<serde_json::Value> {
    applied
        .not_carried
        .iter()
        .map(|(name, file)| json!({ "name": name, "file": file }))
        .collect()
}

// ── POST /api/v1/devices/list ───────────────────────────────────────

/// What a look is asked for beside what every look says. A request
/// with no body, or with one that is not read as this, asks for nothing
/// more.
#[derive(Deserialize)]
pub struct ListRequest {
    /// Whether the answer says how many versions the device holds that
    /// it has sent to no relay, and of how many names.
    #[serde(default)]
    pub sent_to_no_relay: bool,
}

/// Everything `cordelia devices` and `cordelia status` say of this device
/// and its person ([`look::Look`]), with whether sync is on, how many
/// folders the device maps, and what waits to be sent to each relay.
///
/// **Where the request asks for it, with how many versions the device
/// holds that it has sent to no relay, and of how many names**
/// ([`crate::names::waits_in_every_name`], decision 2026-10-04 §16): a
/// command that has the device begin again asks here before its yes,
/// and says what would be let go. **It is worked out only where it is
/// asked for** ([`ListRequest::sent_to_no_relay`]): it is a count for
/// each name held, over every entry of the name's channel, under the
/// store's lock, and a status asks this route each time it is run. The
/// answer has no such field otherwise. Beside it goes what the device
/// shares and follows ([`shared_goes`]). And where Cordelia keeps values itself,
/// `secrets_go`: the names of the first 128, and how many more there are. The same
/// commands say them.
pub async fn list(
    req: HttpRequest,
    state: web::Data<AppState>,
    body: Option<web::Json<ListRequest>>,
) -> Result<HttpResponse, ApiError> {
    asked(&req, &state)?;
    // What a command asks before its yes is not kept.
    if body.is_some_and(|request| request.sent_to_no_relay) {
        return Ok(HttpResponse::Ok().json(list_said(&state, true)?));
    }
    let kept = &state.own_channels.kept_answers().devices;
    let says = || {
        Ok(Worked {
            says: list_said(&state, false)?,
            whole: true,
        })
    };
    Ok(kept.answer(&state, says)?.0)
}

/// What [`list`] answers, worked out now.
fn list_said(
    state: &web::Data<AppState>,
    sent_to_no_relay: bool,
) -> Result<serde_json::Value, ApiError> {
    let at = state.own_channels.read();
    let not_read = crate::shared_anew::resets_not_read_now(state).map_err(refused)?;
    let connected = crate::sharing::connected_relays(state);
    let (seen, sync_on, folders, filled) = {
        let conn = db(state);
        let mut seen = look::look(&conn, &state.identity, &at, now()).map_err(refused)?;
        let _one = one_read(&conn);
        // What the last removal reset, and whether a relay may still answer
        // for it (decision 2026-10-24 (removal), rule 23).
        seen.shared_made_anew = crate::shared_anew::made_at_the_last_removal(
            &conn,
            &state.identity.public_key(),
            seen.applied_at,
            &not_read,
        )
        .map_err(refused)?;
        seen.shared_offers_wait = not_read.iter().any(|one| one.waits_for(&connected));
        (
            seen,
            sync_is_on(&conn)?,
            folders_mapped(&conn)?,
            personal_channel(state, &conn)?,
        )
    };
    let mut answer = serde_json::to_value(&seen).map_err(|e| ApiError::Internal(e.to_string()))?;
    // For how long each relay has been connected, by the node's own
    // clock: a status counts a relay that does not hold the latest
    // change only once it has been connected for some minutes (decision
    // 2026-10-04 §10.1).
    let at_now = std::time::Instant::now();
    let dial = dial_of(state, &at);
    for (at, relay) in answer["relays"]
        .as_array_mut()
        .into_iter()
        .flatten()
        .enumerate()
    {
        let connected = relay["relay"]
            .as_str()
            .and_then(|name| state.own_channels.connected_for(name, at_now));
        relay["connected_secs"] = connected.map(|connected| connected.as_secs()).into();
        // How the node tries it: what the wait after a change says of a
        // relay that lacks the change (decision 2026-10-19 §5, S9).
        relay["dial"] = dial.get(at).copied().unwrap_or("dialled").into();
    }
    answer["sync_on"] = sync_on.into();
    answer["folders"] = folders.into();
    // What the personal channel holds, as the last cycle that read it
    // found (decision 2026-10-19 §2, rule 5): nothing is summed here.
    answer["personal_channel"] = filled;
    if sent_to_no_relay {
        let (versions, of_names) =
            crate::names::waits_in_every_name(&db(state), &state.identity).map_err(refused)?;
        answer["sent_to_no_relay"] = json!({ "versions": versions, "names": of_names });
        answer["shared_goes"] = shared_goes(&db(state)).map_err(refused)?;
        // The values that Cordelia keeps itself go with the phrase, and stand nowhere else
        // (decision 2026-12-22 (native lock), rule 6).
        let kept = crate::native_lock::values::names(&db(state), &state.identity.public_key());
        let mut kept = kept.map_err(refused)?;
        if !kept.is_empty() {
            let more = kept.len().saturating_sub(SECRETS_MAX);
            kept.truncate(SECRETS_MAX);
            let names: Vec<&str> = kept.iter().map(|name| name.as_str()).collect();
            answer["secrets_go"] = json!({ "names": names, "more": more });
        }
    }
    answer["waiting"] = waiting(state)?.into();
    answer["not_reached"] = not_reached(state, &at).into();
    // What it has still to send, by name: a status says it in a line.
    let names = names_sent(state)?;
    let to_go: Vec<&str> = names["to_go"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|name| name.as_str())
        .collect();
    if !to_go.is_empty() {
        let says = format!(
            "this device has still to send {} name{}: {}",
            to_go.len(),
            if to_go.len() == 1 { "" } else { "s" },
            to_go.join(", ")
        );
        if let Some(lines) = answer["says"].as_array_mut() {
            lines.push(says.into());
        }
    }
    // The one thing that a status says of the names of secrets, on a device
    // where a change failed to bring them (decision 2026-12-22 (secrets), rule
    // 8): a person can do something about it.
    let left_behind = person::secrets_left_behind(&db(state)).map_err(refused)?;
    if !left_behind.is_empty()
        && let Some(lines) = answer["says"].as_array_mut()
    {
        lines.push(crate::secrets::LEFT_BEHIND.into());
    }
    // Each device that the person removed here, and that may have used a vault, until
    // they say that all is done (the same, rule 9): the status holds it, and a
    // change of devices ends with it.
    // A fault in reading it keeps nothing else from being said.
    let used = crate::secrets::used_by_the_removed(&db(state)).unwrap_or_else(|e| {
        tracing::warn!(error = %e, "secrets: could not read of which removed devices to remind");
        Vec::new()
    });
    if !used.is_empty() {
        answer["secrets_to_do"] = used.into();
    }
    // And each that could open the secrets that Cordelia keeps itself (decision 2026-12-22
    // (native lock), rule 6).
    let could_open = crate::secrets::could_be_opened_by(&db(state)).unwrap_or_else(|e| {
        tracing::warn!(error = %e, "secrets: could not read whether any are to be changed");
        Vec::new()
    });
    if !could_open.is_empty() {
        answer["secrets_to_change"] = could_open.into();
    }
    answer["names"] = names;
    Ok(answer)
}

/// What the device shares and follows, that goes where it begins again
/// (decision 2026-12-23 (forgetting), rule 4): each shared channel this
/// person files, by its name, and each repository the device follows, as
/// `owner/name`, each in the order of their names.
fn shared_goes(conn: &rusqlite::Connection) -> Result<serde_json::Value, PersonError> {
    let mut channels: Vec<String> = crate::sharing::filed(conn)?
        .iter()
        .map(|filing| crate::messages::cleaned(&filing.name))
        .collect();
    let mut repositories: Vec<String> = cordelia_storage::follows::follows(conn)?
        .into_iter()
        .map(
            |follow| match crate::git_list::Identity::from_text(&follow.identity) {
                Some(of) => crate::following::name_of(&of),
                None => crate::messages::cleaned(&follow.identity),
            },
        )
        .collect();
    channels.sort();
    repositories.sort();
    Ok(json!({ "channels": channels, "repositories": repositories }))
}

/// What the personal channel holds, from the report of the last sync
/// cycle that the node stored (decision 2026-10-19 §2, rules 2 and 5):
/// null where there is none.
fn personal_channel(
    state: &AppState,
    conn: &rusqlite::Connection,
) -> Result<serde_json::Value, ApiError> {
    Ok(crate::sync::last_report(state, conn)?
        .and_then(|report| report.get("personal_channel").cloned())
        .unwrap_or(serde_json::Value::Null))
}

// ── POST /api/v1/devices/clear ──────────────────────────────────────

#[derive(Deserialize)]
pub struct ClearRequest {
    /// What the notice is named by, as a look gives it.
    pub notice: String,
}

/// A person clears a notice on this device ([`look::clear`]).
pub async fn clear(
    req: HttpRequest,
    state: web::Data<AppState>,
    body: web::Json<ClearRequest>,
) -> Result<HttpResponse, ApiError> {
    asked(&req, &state)?;
    let id = id_of("notice", &body.notice)?;
    let cleared = look::clear(&db(&state), &state.identity, &id, now()).map_err(refused)?;
    match cleared {
        Some(notice) => Ok(HttpResponse::Ok().json(json!({ "cleared": notice }))),
        None => Err(ApiError::NotFound(
            "this device shows no such notice".into(),
        )),
    }
}

// ── POST /api/v1/devices/add/look and /add ──────────────────────────

#[derive(Deserialize)]
pub struct AddRequest {
    /// The key of the device to add, as `cordelia id` prints it there.
    pub device: String,
    /// What the person calls it. A key that the statement already lists
    /// keeps the statement's label.
    #[serde(default)]
    pub label: Option<String>,
    /// What the yes was for, where the device is to be added: `add`, or
    /// `hand_again` for a key that the statement lists already, which is
    /// handed the last change again with no record. It is what the look
    /// said adding would do, when the command asked its yes (§16).
    #[serde(default)]
    pub would: Option<String>,
}

/// The label a device is added under where a person gave none.
const NO_LABEL: &str = "device";

/// What adding the key would do, with nothing written
/// ([`adding::would_add`]): for the command to show before its yes.
///
/// **The hand-over is sealed to the new device's ML-KEM key** (decision
/// 2026-12-16 (post-quantum seals), rule 9): where this device holds none,
/// it reads the key's key channel at its relays and waits for it, a minute
/// at most ([`crate::kem::waited_for`]), and then refuses, with nothing
/// done.
pub async fn add_look(
    req: HttpRequest,
    state: web::Data<AppState>,
    body: web::Json<AddRequest>,
) -> Result<HttpResponse, ApiError> {
    asked(&req, &state)?;
    let device = key_of("device", &body.device)?;
    let label = body.label.as_deref().unwrap_or(NO_LABEL);
    adding::would_add(&db(&state), &state.identity, &device, label).map_err(refused)?;
    if !crate::kem::waited_for(&state, &device, crate::kem::AskAt::EachRelay)
        .await
        .map_err(refused)?
    {
        return Err(ApiError::BadRequest(crate::kem::no_new_key(&format!(
            "The device {}",
            fingerprint::shown(&device)
        ))));
    }
    let (would, shared) = {
        let conn = db(&state);
        let would = adding::would_add(&conn, &state.identity, &device, label).map_err(refused)?;
        // The shared channels the new device is handed, each with its
        // keys (decision 2026-10-10 §5.2): adding a device trusts it with
        // everything of the person's, and its yes says how many.
        let shared =
            crate::sharing::held_with_keys(&conn, &state.identity.public_key()).map_err(refused)?;
        (would, shared)
    };
    let shared: Vec<serde_json::Value> = shared
        .into_iter()
        .map(|(name, keys)| json!({ "name": name, "keys": keys }))
        .collect();
    let words = fingerprint::shown(&device);
    // The key that the node runs under: the command refuses where it is
    // another than the one in the device's key file (§16).
    let this_device = written(&state.identity.public_key())?;
    Ok(HttpResponse::Ok().json(match would {
        WouldAdd::HandsAgain { label } => json!({
            "would": "hand_again", "label": label, "words": words,
            "this_device": this_device, "shared": shared,
        }),
        WouldAdd::Adds {
            counts_already,
            left_out_as,
        } => json!({
            "would": "add", "label": label, "words": words,
            "counts_already": counts_already, "left_out_as": left_out_as,
            "this_device": this_device, "shared": shared,
        }),
    }))
}

/// Add the device ([`adding::add_device`]). Where a record was made,
/// every channel of the device's own is read again from the start
/// ([`at_relays::read_again`]): what the new device wrote was refused
/// where it arrived before the record. And the node is woken, to send the
/// hand-over and the record.
///
/// **The request says what the yes was for** (§16): to add the device,
/// or to hand a device that is listed already the last change again.
/// Where adding the key would now do the other, nothing is done, and the
/// answer is a conflict: the command asks again.
pub async fn add(
    req: HttpRequest,
    state: web::Data<AppState>,
    body: web::Json<AddRequest>,
) -> Result<HttpResponse, ApiError> {
    asked(&req, &state)?;
    let device = key_of("device", &body.device)?;
    let label = body.label.as_deref().unwrap_or(NO_LABEL);
    let record = {
        let conn = db(&state);
        // What adding would do now, against what the yes was for.
        let would = adding::would_add(&conn, &state.identity, &device, label).map_err(refused)?;
        let would = match would {
            WouldAdd::HandsAgain { .. } => "hand_again",
            WouldAdd::Adds { .. } => "add",
        };
        match body.would.as_deref() {
            Some(yes_was_for) if yes_was_for == would => {}
            Some("add" | "hand_again") => {
                return Err(ApiError::Conflict(
                    "what happens when you add that device changed while you answered. Nothing \
                     was done."
                        .into(),
                ));
            }
            _ => {
                return Err(ApiError::BadRequest(
                    "would says what the yes was for, and is one of add and hand_again".into(),
                ));
            }
        }
        let added =
            adding::add_device(&conn, &state.identity, &device, label, now()).map_err(refused)?;
        if added.record.is_some() {
            at_relays::read_again(&conn).map_err(refused)?;
        }
        added.record.is_some()
    };
    state.own_channels.written();
    Ok(HttpResponse::Ok().json(json!({
        "device": body.device,
        "this_device": written(&state.identity.public_key())?,
        "record": record,
    })))
}

// ── POST /api/v1/devices/accept ─────────────────────────────────────

#[derive(Deserialize)]
pub struct AcceptRequest {
    /// The key of the device that adds this one, as a person typed it.
    pub key: String,
    /// The row of §5.1 that the yes named: `no_phrase`, `alone`,
    /// `several` or `not_listed`.
    #[serde(default)]
    pub row: Option<String>,
}

/// A person typed a key at `cordelia accept`: it is kept with its time
/// and the row that its yes named, and the node asks its relays for what
/// that device hands over until it is taken or the hour is gone (decision
/// 2026-10-04 §5.1, §6, §16). What became of it is in the look.
///
/// Refused, with nothing kept, where no hand-over could be taken as the
/// device stands: it was removed, it is in a fork, or it is alone under a
/// phrase with sync on. Refused too where the device stands in another
/// row than the yes named, as a conflict ([`adding::type_key`]).
pub async fn accept(
    req: HttpRequest,
    state: web::Data<AppState>,
    body: web::Json<AcceptRequest>,
) -> Result<HttpResponse, ApiError> {
    asked(&req, &state)?;
    let key = key_of("key", &body.key)?;
    let row = body.row.as_deref().and_then(Row::named).ok_or_else(|| {
        ApiError::BadRequest(
            "row says what the yes was for, and is one of no_phrase, alone, several and \
             not_listed"
                .into(),
        )
    })?;
    let typed_at = now();
    {
        let conn = db(&state);
        let sync_on = sync_is_on(&conn)?;
        adding::type_key(&conn, &state.identity, &key, row, sync_on, typed_at).map_err(refused)?;
    }
    // The node asks its relays for the hand-over in its whole pass: now,
    // and then at each one until it is taken or the hour is gone.
    state.own_channels.ask_whole();
    Ok(HttpResponse::Ok().json(json!({
        "key": body.key,
        "words": fingerprint::shown(&key),
        "typed_at": typed_at,
        "until": typed_at + PAIR_KEY_TYPED_SECS,
    })))
}

// ── POST /api/v1/phrase/make ────────────────────────────────────────

#[derive(Deserialize)]
pub struct PhraseRequest {
    /// The change entry of the new phrase's first statement, which the
    /// command made: hex of its bytes.
    pub entry: String,
    /// The new phrase's statement key, in hex.
    pub statement_key: String,
    /// Where the device stood when the command asked its yes:
    /// `no_phrase`, `alone` or `several`.
    pub from: String,
}

/// The device starts again alone under a new phrase
/// ([`leaving::start_again`]): it is handed the first statement's change
/// entry and the statement key, and never the words.
pub async fn phrase_make(
    req: HttpRequest,
    state: web::Data<AppState>,
    body: web::Json<PhraseRequest>,
) -> Result<HttpResponse, ApiError> {
    asked(&req, &state)?;
    let entry = entry_of("entry", &body.entry)?;
    let statement_key = id_of("statement_key", &body.statement_key)?;
    let shown = match body.from.as_str() {
        "no_phrase" => Among::NoPhrase,
        "alone" => Among::Alone,
        "several" => Among::Several(0),
        other => {
            return Err(ApiError::BadRequest(format!(
                "from is '{other}', and is one of no_phrase, alone and several"
            )));
        }
    };
    // It counts as a change of settings, and waits for a sync cycle that
    // is running to stop: the device's folders forget what they had
    // agreed where a phrase is replaced, and nothing of a cycle that
    // began before is published or recorded after (§4.2, §5.2). Where a
    // phrase was replaced the device has left one: the node keeps no
    // note of which relays had handed its channels.
    let set_up = state.own_channels.relays_set_up_as();
    let applied = state
        .as_a_leaving(
            |conn| {
                let key = &statement_key;
                leaving::start_again(conn, &state.identity, shown, &entry, key, &set_up, now())
            },
            |applied| applied.is_ok(),
        )
        .map_err(refused)?;
    state.own_channels.written();
    state.own_channels.ask_whole();
    // The device's folders are published by the next cycle: now.
    state.sync_control.ask_cycle();
    Ok(HttpResponse::Ok().json(json!({ "change": applied.number })))
}

// ── POST /api/v1/devices/leave, /leave/sent and /forget ─────────────

/// What a device owes the devices it leaves, before it is given a new
/// key ([`leaving::begin`]): its word that it has left, and a delete over
/// each hand-over that a relay was sent. They wait in its store, and the
/// node is woken to send them.
pub async fn leave(req: HttpRequest, state: web::Data<AppState>) -> Result<HttpResponse, ApiError> {
    asked(&req, &state)?;
    let (stands, begun) = {
        let conn = db(&state);
        let stands = leaving::among(&conn, &state.identity).map_err(refused)?;
        let begun = leaving::begin(&conn, &state.identity, now()).map_err(refused)?;
        (stands, begun)
    };
    state.own_channels.written();
    let (among, others) = match stands {
        Among::NoPhrase => ("no_phrase", 0),
        Among::Alone => ("alone", 0),
        Among::Several(others) => ("several", others),
        Among::Stopped(_) => ("stopped", 0),
    };
    Ok(HttpResponse::Ok().json(json!({
        "among": among,
        "others": others,
        "said": begun.word.is_some(),
        "written_over": begun.written_over,
        "relays": relays_reached(&state).len(),
    })))
}

/// For each relay the node is connected to, how many of the device's
/// channels still have something that waits to be sent there.
pub async fn leave_sent(
    req: HttpRequest,
    state: web::Data<AppState>,
) -> Result<HttpResponse, ApiError> {
    asked(&req, &state)?;
    Ok(HttpResponse::Ok().json(json!({ "waiting": waiting(&state)? })))
}

/// The device takes back its word that it has left
/// ([`leaving::take_back`]): for `cordelia init --new-key` that a person
/// stops at its second yes, on a device that then keeps its key and
/// leaves nobody (decision 2026-10-04 §16). The node is woken, to send
/// the delete wherever the word went.
pub async fn leave_back(
    req: HttpRequest,
    state: web::Data<AppState>,
) -> Result<HttpResponse, ApiError> {
    asked(&req, &state)?;
    let back = leaving::take_back(&db(&state), &state.identity, now()).map_err(refused)?;
    state.own_channels.written();
    Ok(HttpResponse::Ok().json(json!({ "taken_back": back.is_some() })))
}

/// The device forgets what it holds of its person, and keeps no word of
/// its own to send ([`leaving::forget`]): for a device that is given a new
/// key. It then follows no phrase.
pub async fn forget(
    req: HttpRequest,
    state: web::Data<AppState>,
) -> Result<HttpResponse, ApiError> {
    asked(&req, &state)?;
    // As a change of settings: its folders forget what they had agreed,
    // and no cycle that began before records anything after. The node
    // keeps no note of which relays had handed the channels it held.
    let forgot = state
        .as_a_leaving(
            |conn| leaving::forget(conn, &state.identity, false, now()),
            |forgot| matches!(forgot, Ok(true)),
        )
        .map_err(refused)?;
    Ok(HttpResponse::Ok().json(json!({ "forgot": forgot })))
}

// ── POST /api/v1/change/prepare and /make ───────────────────────────

#[derive(Deserialize)]
pub struct PrepareRequest {
    /// Whether the command is `cordelia settle`: refused where the device
    /// keeps no head set aside. (Any change made where one is kept joins
    /// it, decision 2026-10-24 (removal), rule 21.)
    #[serde(default)]
    pub settle: bool,
}

/// What became of something that a command had the node do, and waited
/// for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Waited {
    /// One that began after the asking ended, and went to its end.
    Done,
    /// One that began after the asking ended early: it did not do all
    /// that it is asked for.
    EndedEarly,
    /// None ended in the time.
    NotEnded,
}

/// Have the device show its change entry to each relay and fetch its
/// channels, in a whole pass that began after this was asked: two
/// minutes at most (decision 2026-10-04 §7.1, step 1). Says whether a
/// pass ended in that time, and whether it had read every channel to its
/// end at every relay it reached: a pass that a relay gave no leave for,
/// or that left a channel longer than one pass takes part read, has not
/// fetched what the relays hold.
///
/// The node keeps one asking until it takes it up, and a pass that began
/// after the asking has a number above the count at that moment. **A
/// pass that ended early is asked for again,** up to
/// CHANGE_FETCH_PASSES passes in all, where `again` says so: the next
/// reads on. (A device in a fork has no leave anywhere, and is not asked
/// again.) A node with no network has nobody to ask, and nothing is
/// waited for.
pub(crate) async fn fetch(state: &AppState, again: bool, deadline: Instant) -> Waited {
    if !state.networked {
        return Waited::Done;
    }
    let (mut begun, _) = state.own_channels.whole_passes();
    let mut ended_early = 0;
    let _wants = state.own_channels.wants_everything();
    state.own_channels.ask_whole();
    loop {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if state.own_channels.whole_passes().1 > begun {
            if state.own_channels.last_short_pass() <= begun {
                return Waited::Done;
            }
            ended_early += 1;
            if !again || ended_early >= CHANGE_FETCH_PASSES {
                return Waited::EndedEarly;
            }
            begun = state.own_channels.whole_passes().0;
            state.own_channels.ask_whole();
        }
        if Instant::now() >= deadline {
            return match ended_early {
                0 => Waited::NotEnded,
                _ => Waited::EndedEarly,
            };
        }
    }
}

/// Have the node run a sync cycle that began after this was asked, and
/// wait for it until `deadline`: the folders here are then as current as
/// they can be made (decision 2026-10-04 §7.1, step 1). Says whether one
/// ended in that time, and whether it went to its end: a cycle that
/// stopped part-way has not brought the folders up to what was fetched.
///
/// A node with no network runs no cycle of its own, and nothing is
/// waited for; nor where sync is off, since no folder syncs.
async fn cycle(state: &AppState, deadline: Instant) -> Waited {
    let off = !sync_is_on(&db(state)).unwrap_or(false);
    if !state.networked || off {
        return Waited::Done;
    }
    let (begun, _) = state.sync_control.cycles();
    state.sync_control.ask_cycle();
    loop {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if state.sync_control.cycles().1 > begun {
            return match state.sync_control.last_cycle_cut_short() > begun {
                true => Waited::EndedEarly,
                false => Waited::Done,
            };
        }
        if Instant::now() >= deadline {
            return Waited::NotEnded;
        }
    }
}

/// What a command is told of a fetch, and of the cycle after it, that
/// did not do all that was asked (decision 2026-10-04 §7.1, step 1): one
/// line for each, or none where both went to their end. `fork` is
/// whether the device is in a fork: it then has no leave anywhere, and
/// fetches nothing, which is no failure of the fetch.
fn not_fetched(fetched: Waited, cycled: Waited, fork: bool) -> Vec<String> {
    let mut lines = Vec::new();
    match fetched {
        Waited::Done => {}
        Waited::EndedEarly if fork => {}
        Waited::EndedEarly => lines.push(
            "the fetch ended before it read every channel to its end at every relay. A relay \
             refused, did not answer to the end, or has more of a channel than one pass reads"
                .to_string(),
        ),
        Waited::NotEnded => lines.push(format!(
            "the fetch did not end within {CHANGE_FETCH_MAX_SECS} seconds"
        )),
    }
    match cycled {
        Waited::Done => {}
        Waited::EndedEarly => lines.push(
            "the sync cycle stopped before its end. The folders here may not have what was \
             fetched"
                .to_string(),
        ),
        Waited::NotEnded => lines.push(format!(
            "no sync cycle ended within {CHANGE_FETCH_MAX_SECS} seconds. The folders here may \
             not have what was fetched"
        )),
    }
    lines
}

/// How much each device has written that this device received in the
/// last day and in the last week (decision 2026-10-04 §7.1, step 2), from
/// local history: for each device's key, as a key is written, how many
/// versions of a file arrived here that it had signed. `None` with
/// history off: nothing was kept to count.
///
/// A version that a device carried is counted for the key that signed
/// the entry it was carried from: that is the key a record names.
///
/// So are the values that Cordelia keeps itself and that one of `keys` set
/// ([`values::arrivals_of`]): a removal can take those back. **A fault in them
/// holds up no change,** which can be a removal: then they are not counted.
fn received(
    state: &AppState,
    conn: &rusqlite::Connection,
    keys: &[[u8; 32]],
    now: i64,
) -> Result<Option<serde_json::Value>, ApiError> {
    let Some(store) = state.history.store() else {
        return Ok(None);
    };
    let Ok(listing) = store.list() else {
        return Ok(None);
    };
    use cordelia_storage::history::{Change, Replacement};
    let mut by_device: std::collections::BTreeMap<String, (u64, u64)> = Default::default();
    let mut counts = |device: String, at: i64| {
        let ago = now.saturating_sub(at);
        if ago >= RECEIVED_LAST_WEEK_SECS {
            return;
        }
        let of = by_device.entry(device).or_default();
        of.1 += 1;
        if ago < RECEIVED_LAST_DAY_SECS {
            of.0 += 1;
        }
    };
    for record in listing.records {
        let arrived = matches!(
            record.about.change,
            Change::Pulled | Change::Removed | Change::Arrived
        );
        let Replacement::Entry(entry) = record.about.replaced_by else {
            continue;
        };
        let Ok(at) = chrono::DateTime::parse_from_rfc3339(&record.about.at) else {
            continue;
        };
        if arrived {
            counts(entry.device, at.timestamp());
        }
    }
    let of_secrets = values::arrivals_of(conn, keys).unwrap_or_else(|e| {
        tracing::warn!(error = %e, "secrets: could not read what arrived of each device");
        Vec::new()
    });
    for (key, at) in of_secrets {
        counts(written(&key)?, at);
    }
    Ok(Some(
        by_device
            .into_iter()
            .map(|(device, (day, week))| (device, json!({ "day": day, "week": week })))
            .collect::<serde_json::Map<_, _>>()
            .into(),
    ))
}

/// What a command that makes a statement is handed before it asks
/// anything (decision 2026-10-04 §5, §7.1): the statement that the device
/// has applied, as its signed bytes; the change entry it keeps; the
/// record of each device added since that counts, as its signed bytes
/// ([`asked_about`]); each head set aside, its statement and its entry
/// ([`heads_to_join`]); and every key that the device knows to be removed
/// (decision 2026-10-24 (removal), rule 20), which the change lists as
/// removed and none of which it lists as a device. The command reads what
/// it shows from those bytes.
///
/// Before that the device shows its change entry to each relay and
/// fetches, for two minutes at most, and then runs a sync cycle, within
/// the same two minutes: what it could not fetch is said ([`fetch`],
/// [`cycle`]).
///
/// It is handed the key of each device that has said that it left, of
/// which a person is asked whether it stays ([`look::Look::said_left`]).
///
/// With those it is handed what the command shows of names: each name
/// that the personal channel lists, with the keys that list it, so that
/// the names which only a device being removed syncs can be shown; and
/// how much each device wrote that this one received in the last day and
/// the last week ([`received`]).
///
/// Refused on a device that makes no statement (§4.3): one that follows
/// no phrase, was removed, is in no list or could not open a change, and
/// one whose own key it knows to be removed (decision 2026-10-24
/// (removal), rule 20: no change that lists it is clear). **A change made
/// on a device that keeps a head set aside joins every head** (rule 21),
/// closed or not, whichever of `cordelia remove-device`, `cordelia renew`
/// and `cordelia settle` makes it: the command makes a settlement there.
/// `cordelia settle` on a device that keeps none has nothing to settle,
/// and is refused.
pub async fn change_prepare(
    req: HttpRequest,
    state: web::Data<AppState>,
    body: web::Json<PrepareRequest>,
) -> Result<HttpResponse, ApiError> {
    asked(&req, &state)?;
    let stands = |conn: &rusqlite::Connection| -> Result<State, ApiError> {
        let held = person::held(conn)
            .map_err(refused)?
            .ok_or_else(|| refused(PersonError::FollowsNoPhrase))?;
        let keeps_a_head = !held_rows::set_aside_entries(conn)?.is_empty();
        let own = state.identity.public_key();
        let removed = held_rows::removed_keys(conn)?;
        // A change lists every key known to be removed (rule 20), and a
        // statement lists at most 256: past that no change can be made
        // here, and the device says so before anything is asked.
        let too_many =
            removed.len() > MAX_STATEMENT_REMOVED || held_rows::removed_past_bound(conn)?;
        match (held.state, keeps_a_head, body.settle) {
            (State::Applied | State::Fork, _, _) if removed.contains(&own) => {
                Err(refused(PersonError::RemovedAsKnown))
            }
            (State::Applied | State::Fork, _, _) if too_many => Err(ApiError::BadRequest(format!(
                "this device knows of {} removed devices, and a change lists all of them. A \
                 change lists at most {MAX_STATEMENT_REMOVED}. No change can be made on this \
                 device. Nothing was done. To go on, give one of your devices a new device ID. \
                 Run `cordelia init --new-key` on it. Then add it again from another device, and \
                 make the change on it.",
                removed.len()
            ))),
            (State::Applied | State::Fork, false, true) => Err(ApiError::BadRequest(
                "this device has seen no two changes made separately. There is nothing to settle."
                    .into(),
            )),
            (State::Applied | State::Fork, _, _) => Ok(held.state),
            (state, _, _) => Err(refused(PersonError::Stopped(state))),
        }
    };
    let fork = stands(&db(&state))? == State::Fork;

    // A device in a fork has no leave anywhere: it goes on showing each
    // relay the entry it had applied, and fetches nothing.
    let deadline = Instant::now() + Duration::from_secs(CHANGE_FETCH_MAX_SECS);
    let fetched = fetch(&state, !fork, deadline).await;
    // Then a sync cycle, so that what was fetched is in the folders.
    let cycled = cycle(&state, deadline).await;
    let at = state.own_channels.read();
    let mut could_not_fetch: Vec<String> = not_fetched(fetched, cycled, fork);
    for relay in &at.relays {
        if !relay.heard_since_woke {
            could_not_fetch.push(format!("{} did not answer", relay.relay));
        }
    }
    if at.relays.is_empty() && state.networked {
        could_not_fetch.push("no relay was reached".into());
    }

    let conn = db(&state);
    stands(&conn)?;
    let hex_of = |entry: CheckedEntry| hex::encode(entry.to_wire());
    let held = person::held(&conn)
        .map_err(refused)?
        .ok_or_else(|| refused(PersonError::FollowsNoPhrase))?;
    let statement = held.statement.to_bytes().map_err(|e| refused(e.into()))?;
    let latest = person::kept_followed(&conn)
        .map_err(refused)?
        .ok_or_else(|| ApiError::Internal("no change entry is kept".into()))?;
    let mut heads: Vec<serde_json::Value> = Vec::new();
    for head in heads_to_join(&conn, &state.identity, &held)? {
        heads.push(json!({
            "id": hex::encode(head.entry.id()),
            "entry": hex_of(head.entry),
            "statement": hex::encode(head.statement.to_bytes().map_err(|e| refused(e.into()))?),
        }));
    }
    let removed: Vec<String> = held_rows::removed_keys(&conn)?
        .iter()
        .map(written)
        .collect::<Result<_, _>>()?;
    let mut anothers: Vec<serde_json::Value> = Vec::new();
    for one in crate::lists::anothers(&conn).map_err(refused)? {
        anothers.push(json!({
            "key": written(&one.key)?,
            "label": one.label,
            "by": written(&one.by)?,
        }));
    }
    let kept = held_rows::additions(&conn)?;
    let mut in_lists: Vec<serde_json::Value> = Vec::new();
    for record in asked_about(&kept) {
        let lists = crate::following::lists_that_name(&conn, &record.key).map_err(refused)?;
        for (repository, label) in lists {
            in_lists.push(json!({
                "key": written(&record.key)?,
                "label": label,
                "repository": repository,
            }));
        }
    }
    let additions: Vec<String> = asked_about(&kept)
        .into_iter()
        .map(|kept| hex::encode(&kept.record))
        .collect();
    // When this device first saw each: the time in a record is the word of
    // the device that made it (decision 2026-10-04 §6).
    let first_seen = asked_about(&kept)
        .into_iter()
        .map(|kept| Ok((written(&kept.key)?, json!(kept.seen_at))))
        .collect::<Result<serde_json::Map<_, _>, ApiError>>()?;
    let standing: Vec<String> = standing(&held.statement.statement, &kept)
        .into_iter()
        .map(|kept| hex::encode(&kept.record))
        .collect();
    let seen = look::look(&conn, &state.identity, &at, now()).map_err(refused)?;
    let (names, names_not_shown) = names_handed(&conn)?;
    // What a removal names of the shared channels (decision 2026-10-10
    // §3.5): each the person holds, and each act in force of each device
    // that counts, with what undoes it; the command names those of the
    // devices it removes.
    let own_relays = crate::sharing::own_relays(&state);
    let (shared_names, shared_unreached, shared_past_bound, shared_acts, kept_in) =
        crate::shared_anew::at_a_removal(&conn, &state.identity.public_key(), &own_relays)
            .map_err(refused)?;
    let shown = |stay: &[crate::shared_anew::StaysThere]| {
        stay.iter()
            .map(|one| {
                let by = one.by.as_ref().map(written).transpose()?;
                Ok(json!({
                    "key": written(&one.key)?,
                    "shown": one.shown,
                    "by": by,
                    "unnamed": one.unnamed,
                }))
            })
            .collect::<Result<Vec<serde_json::Value>, ApiError>>()
    };
    let mut shared_kept: Vec<serde_json::Value> = Vec::new();
    for kept in &kept_in {
        let movers = kept.movers.iter().map(written);
        shared_kept.push(json!({
            "name": kept.name,
            "movers": movers.collect::<Result<Vec<_>, _>>()?,
            "by_the_list": kept.by_the_list.as_deref().map(shown).transpose()?,
            "by_labels": shown(&kept.by_labels)?,
        }));
    }
    // Each repository this device follows: a removal says to take the
    // removed device's access away there (decision 2026-10-24, rule 24).
    // A device that can still push there can change the list.
    let repositories: Vec<String> = cordelia_storage::follows::follows(&conn)
        .map_err(|e| refused(PersonError::Storage(e)))?
        .into_iter()
        .map(|follow| follow.identity)
        .collect();
    let mut acts_handed = Vec::new();
    for named in shared_acts {
        acts_handed.push(json!({
            "maker": written(&named.maker)?,
            "act": named.act,
        }));
    }
    // And each device whose move a list's yes went on with: its removal
    // ends that (decision 2026-11-06 (joining), rule 2.8).
    let mut ties_handed = Vec::new();
    for (maker, line) in crate::following::ties_a_removal_ends(&conn).map_err(refused)? {
        ties_handed.push(json!({ "maker": written(&maker)?, "line": line }));
    }
    // The ML-KEM key of each device a change may list, signed by it, as
    // this device holds them (decision 2026-12-16 (post-quantum seals),
    // rules 1 and 9): the secret is sealed to each that stays, and the
    // command checks each again. One it does not hold is not handed: the
    // command names it, and makes no change.
    let mut may_list: Vec<[u8; 32]> = held
        .statement
        .statement
        .devices
        .iter()
        .map(|device| device.key)
        .chain(kept.iter().map(|record| record.key))
        .collect();
    for head in heads_to_join(&conn, &state.identity, &held)? {
        may_list.extend(
            head.statement
                .statement
                .devices
                .iter()
                .map(|device| device.key),
        );
    }
    may_list.sort_unstable();
    may_list.dedup();
    let mut kem_keys: Vec<serde_json::Value> = Vec::new();
    for key in &may_list {
        if let Some(signed) = crate::kem::signed_of(&conn, &state.identity, key).map_err(refused)? {
            kem_keys.push(json!({
                "key": written(key)?,
                "signed": hex::encode(signed.to_bytes()),
            }));
        }
    }
    Ok(HttpResponse::Ok().json(json!({
        "this_device": written(&state.identity.public_key())?,
        "kem_keys": kem_keys,
        "statement": hex::encode(statement),
        "over": hex::encode(latest.id()),
        "entry": hex_of(latest),
        // Each head set aside, which the change joins (rule 21), and every
        // key known to be removed, which it lists (rule 20).
        "heads": heads,
        "removed": removed,
        // Each key the person named as another person's, with the device
        // that did: a removal passes over one (rule 6).
        "anothers": anothers,
        // Each device added since that a repository's list names, with the
        // name it gives: a removal shows whose it is.
        "in_lists": in_lists,
        "additions": additions,
        "first_seen": first_seen,
        "standing": standing,
        // Each device that has said that it left: a person is asked
        // about each (§7.1).
        "left": seen.said_left(),
        "could_not_fetch": could_not_fetch,
        "names": names,
        "names_not_shown": names_not_shown,
        "received": received(&state, &conn, &may_list, now())?,
        "shared_channels": shared_names,
        "shared_unreached": shared_unreached,
        "shared_past_bound": shared_past_bound,
        // Who stays in each that the removal resets, beside the person's
        // own devices: by a repository's list, and by the labels, with the
        // device whose label keeps each. The command shows the one that
        // will hold, by who the change lists.
        "shared_kept": shared_kept,
        "shared_acts": acts_handed,
        "shared_ties": ties_handed,
        "repositories": repositories,
        "look": seen,
    })))
}

#[derive(Deserialize)]
pub struct SecretsRequest {
    /// The statement that the command prepared and nobody has signed: hex of
    /// its bytes.
    pub statement: String,
}

/// `POST /api/v1/change/secrets`: what the change of a statement would take of
/// the secrets that Cordelia keeps itself, were it made now
/// ([`person::would_take`]; decision 2026-12-22 (native lock), rule 4). The
/// command says it before the yes: no other copy of such a value is anywhere.
/// It is worked out once a person has said who stays. Nothing is written.
pub async fn change_secrets(
    req: HttpRequest,
    state: web::Data<AppState>,
    body: web::Json<SecretsRequest>,
) -> Result<HttpResponse, ApiError> {
    asked(&req, &state)?;
    let bytes = hex::decode(&body.statement).ok();
    let statement = bytes.and_then(|bytes| Statement::from_bytes(&bytes).ok());
    let statement =
        statement.ok_or_else(|| ApiError::BadRequest("that is no list of devices".into()))?;
    let takes = person::would_take(&db(&state), &state.identity, &statement, now());
    Ok(HttpResponse::Ok().json(taken_said(&takes.map_err(refused)?)?))
}

/// What a change takes of the secrets that Cordelia keeps itself, as a command is told of it.
/// `back` is what the cut of a removal takes back, each with the device that set it, and with
/// what is there `then`. `past` is the values that find no place among those that go along.
fn taken_said(takes: &Takes) -> Result<serde_json::Value, ApiError> {
    let mut back = Vec::new();
    for one in &takes.back {
        let then = match one.then {
            Then::Nothing => "nothing",
            Then::AnOlderValue => "older",
            Then::ThatItWasRemoved => "removed",
            Then::TheValueAgain => "again",
        };
        back.push(json!({
            "name": one.name.as_str(), "by": written(&one.by)?, "then": then,
            "stays_later": one.stays_later,
        }));
    }
    let mut past = Vec::new();
    for (name, by) in &takes.past {
        past.push(json!({ "name": name.as_str(), "by": written(by)? }));
    }
    Ok(json!({ "back": back, "past": past }))
}

/// What a command that makes a change is handed of the names that the
/// personal channel lists, as this device holds that channel now: each
/// name with the keys that list it; and, of what a device lists there
/// that is no name as this version would map one, for each such device
/// how many, and nothing of what they hold (decision 2026-10-04 §16).
fn names_handed(
    conn: &rusqlite::Connection,
) -> Result<(Vec<serde_json::Value>, Vec<serde_json::Value>), ApiError> {
    let mut names: Vec<serde_json::Value> = Vec::new();
    for listed in names::listed(conn).map_err(refused)? {
        let by: Vec<String> = listed.by.iter().map(written).collect::<Result<_, _>>()?;
        names.push(json!({ "name": listed.name, "by": by }));
    }
    let mut not_shown: Vec<serde_json::Value> = Vec::new();
    for (key, words) in names::not_names(conn).map_err(refused)? {
        not_shown.push(json!({ "by": written(&key)?, "words": words }));
    }
    Ok((names, not_shown))
}

/// The records of additions that a command asks a person about at a
/// change (decision 2026-10-04 §6): for each device added since the
/// statement that counts, the record it counts by, in the order the
/// device saw them. A key counts by one record. A record that does not
/// count adds no device: its key is in no list, and nothing is asked of
/// it.
fn asked_about(kept: &[KeptAddition]) -> Vec<&KeptAddition> {
    kept.iter().filter(|record| record.counted).collect()
}

/// The records that give a device added since its standing to add, where
/// the record it counts by does not (decision 2026-10-04 §6, §16): a key
/// that counts may add where any record kept for it was signed by a
/// device of the statement. The command checks, of each record it asks
/// about, that its adder is a device of the statement or was added by
/// one, and reads that from these and from the records it asks about. It
/// asks about none of these: each is of a key that counts by another
/// record.
fn standing<'a>(statement: &Statement, kept: &'a [KeptAddition]) -> Vec<&'a KeptAddition> {
    let adds = |key: &[u8; 32]| asked_about(kept).iter().any(|record| record.adder == *key);
    kept.iter()
        .filter(|record| !record.counted && statement.lists(&record.adder) && adds(&record.key))
        .collect()
}

/// The heads set aside that a change made on this device joins with the
/// change followed (decision 2026-10-24 (removal), rule 21): every one, the
/// highest number first, and of two at one number the lower hash first
/// (as rule 8, step 7, ranks them). None where the device keeps none.
fn heads_to_join(
    conn: &rusqlite::Connection,
    identity: &cordelia_crypto::identity::NodeIdentity,
    held: &person::Held,
) -> Result<Vec<person::Head>, ApiError> {
    let mut heads = person::set_aside_heads(conn, identity, &held.following).map_err(refused)?;
    let mut ranked = Vec::with_capacity(heads.len());
    for head in heads.drain(..) {
        let hash = head
            .statement
            .statement
            .hash()
            .map_err(|e| refused(e.into()))?;
        ranked.push((
            std::cmp::Reverse(head.statement.statement.number),
            hash,
            head,
        ));
    }
    ranked.sort_by_key(|(number, hash, _)| (*number, *hash));
    Ok(ranked.into_iter().map(|(_, _, head)| head).collect())
}

#[derive(Deserialize)]
pub struct MakeRequest {
    /// The change entry that the command signed and sealed: hex of its
    /// bytes.
    pub entry: String,
    /// What the change entry was named by that the device kept as the
    /// latest when the command was handed what it showed.
    pub over: String,
    /// What each head set aside was named by when the command was handed
    /// what it showed: the change joins them all (decision 2026-10-24
    /// (removal), rule 21). None where the device kept none.
    #[serde(default)]
    pub heads: Vec<String>,
}

/// The node's half of a change that a command made with the phrase
/// ([`person::apply_made`]): one transaction, in which what the prompt
/// showed is checked again. A statement that arrived meanwhile is
/// answered with a conflict: nothing was made, and the command asks
/// again. The node is then woken, to show the change to every relay at
/// once and to send what it carried.
pub async fn change_make(
    req: HttpRequest,
    state: web::Data<AppState>,
    body: web::Json<MakeRequest>,
) -> Result<HttpResponse, ApiError> {
    asked(&req, &state)?;
    let entry = entry_of("entry", &body.entry)?;
    let over = id_of("over", &body.over)?;
    let heads = body
        .heads
        .iter()
        .map(|head| id_of("heads", head))
        .collect::<Result<Vec<_>, _>>()?;
    // The node stops its sync cycle, and makes the change in one
    // transaction (§7.2): it counts as a change of settings, and waits
    // for a cycle that is running to stop.
    let applied = state
        .as_a_change(|conn| person::apply_made(conn, &state.identity, &entry, &over, &heads, now()))
        .map_err(refused)?;
    for (name, file) in &applied.not_carried {
        tracing::warn!(
            name,
            file,
            "what this device held of a file could not be read, and was not carried: it meets its channel as a new file does"
        );
    }
    // A removal makes each shared channel anew in the same act, after the
    // transaction that applies it (decision 2026-10-24, rule 24; decision
    // 2026-10-10 §3.5): the person's own devices stay, and the keys a list
    // or a label of the person's keeps, never a removed one. A renewal or a
    // settlement that removes nobody changes none.
    //
    // The change is made, whatever becomes of these: an error here is no
    // answer that says it was not. Each channel that was not reset stays not
    // clean, and the end of the command names it, with what resets it.
    let made_anew = {
        let conn = db(&state);
        let reset = || {
            let removed =
                cordelia_storage::meta::get(&conn, cordelia_storage::meta::PERSON_REMOVED_A_KEY)?;
            if removed.is_none() {
                return Ok(Vec::new());
            }
            let own = crate::sharing::own_relays(&state);
            crate::shared_anew::anew_at_removal(&conn, &state.identity, &own, now())
        };
        reset().unwrap_or_else(|e: PersonError| {
            tracing::error!(error = %e, "a removal was made, and not every shared channel was reset");
            Vec::new()
        })
    };
    state.own_channels.written();
    state.own_channels.ask_whole();
    Ok(HttpResponse::Ok().json(json!({
        "made_anew": made_anew,
        "change": applied.number,
        "carried": applied.carried,
        "no_version": applied.no_version,
        "not_carried": not_carried(&applied),
        // `null` where none came along.
        "secrets": applied.secrets.as_ref().map(taken_said).transpose()?,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    use cordelia_crypto::addition::Addition;
    use cordelia_crypto::phrase::Phrase;
    use cordelia_crypto::statement::Device;

    use crate::adding::add_device;
    use crate::several::{Machine, Several};
    use crate::take::take;

    /// A command asks about each device added since the statement that
    /// counts, once, and about no key whose record does not count: that
    /// key is in no list of the change, whatever a person would say.
    #[test]
    fn test_a_change_asks_about_each_device_added_since_that_counts_and_no_other() {
        let mut s = Several::of_one_person(3);
        // Device 1 was added by device 0, which made the phrase, and adds
        // device 9: device 9 counts, and may add nothing. It writes a
        // record all the same, of device 10, which does not count.
        let now = s.tick();
        let nine = Machine::new(9);
        let by_one = add_device(&s[1].conn, &s[1].identity, &nine.key(), "device 9", now).unwrap();
        let record = by_one.record.clone().unwrap();
        take(&s[0].conn, &s[0].identity, &record, now).unwrap();
        let ten = Machine::new(10);
        let statement = s[0].held().statement.statement;
        let record = Addition::under(
            &statement,
            Device::new(ten.key(), "device 10").unwrap(),
            nine.key(),
            now as u64,
        )
        .unwrap()
        .sign(&nine.identity)
        .unwrap();
        crate::person::see_addition(&s[0].conn, &record, now).unwrap();
        let kept = held_rows::additions(&s[0].conn).unwrap();
        let not_counted: Vec<[u8; 32]> = kept
            .iter()
            .filter(|record| !record.counted)
            .map(|record| record.key)
            .collect();
        assert_eq!(not_counted, [ten.key()]);

        let asked: Vec<[u8; 32]> = asked_about(&kept).iter().map(|record| record.key).collect();
        assert_eq!(asked.len(), kept.len() - 1);
        for counts in [s.key(1), s.key(2), nine.key()] {
            assert!(asked.contains(&counts));
        }
        assert!(!asked.contains(&ten.key()));
        // Each key once: a key counts by one record.
        let mut once = asked.clone();
        once.sort();
        once.dedup();
        assert_eq!(once.len(), asked.len());
        assert!(asked_about(&[]).is_empty());
    }

    /// A command is handed, beside the records it asks about, each record
    /// that gives the adder of one of them its standing to add where the
    /// record that adder counts by does not (decision 2026-10-04 §6, §16):
    /// a key that counts may add where any record kept for it was signed
    /// by a device of the statement.
    #[test]
    fn test_a_change_hands_the_record_that_gives_an_adder_its_standing() {
        let mut s = Several::of_one_person(3);
        let statement = s[0].held().statement.statement;
        // With every device added by the one that the statement lists,
        // every adder has its standing by the record it counts by.
        let kept = held_rows::additions(&s[0].conn).unwrap();
        assert_eq!(asked_about(&kept).len(), 2);
        assert!(standing(&statement, &kept).is_empty());

        // Device 1, which device 0 added, adds device 9: it counts, and
        // may not add. Then device 0 adds it too: it counts already, by
        // the first record, and by this one it may add. It adds device 10.
        let now = s.tick();
        let (nine, ten) = (Machine::new(9), Machine::new(10));
        let by_one = add_device(&s[1].conn, &s[1].identity, &nine.key(), "device 9", now).unwrap();
        take(&s[0].conn, &s[0].identity, &by_one.record.unwrap(), now).unwrap();
        add_device(&s[0].conn, &s[0].identity, &nine.key(), "device 9", now).unwrap();
        // Device 2, which the statement does not list, adds it as well:
        // that record gives nobody a standing.
        let by_two = add_device(&s[2].conn, &s[2].identity, &nine.key(), "device 9", now).unwrap();
        take(&s[0].conn, &s[0].identity, &by_two.record.unwrap(), now).unwrap();
        let record = Addition::under(
            &statement,
            Device::new(ten.key(), "device 10").unwrap(),
            nine.key(),
            now as u64,
        )
        .unwrap()
        .sign(&nine.identity)
        .unwrap();
        crate::person::see_addition(&s[0].conn, &record, now).unwrap();

        let kept = held_rows::additions(&s[0].conn).unwrap();
        let asked: Vec<([u8; 32], [u8; 32])> = asked_about(&kept)
            .iter()
            .map(|record| (record.key, record.adder))
            .collect();
        assert!(asked.contains(&(nine.key(), s.key(1))), "{asked:?}");
        assert!(asked.contains(&(ten.key(), nine.key())), "{asked:?}");
        let gives: Vec<([u8; 32], [u8; 32])> = standing(&statement, &kept)
            .iter()
            .map(|record| (record.key, record.adder))
            .collect();
        assert_eq!(gives, [(nine.key(), s.key(0))]);
        let kept_of_nine = kept.iter().filter(|record| record.key == nine.key());
        assert_eq!(kept_of_nine.count(), 3);
    }

    use cordelia_storage::at_relays as kept_rows;
    use cordelia_storage::history::{About, Change, Entry as Named, Replacement, Store};

    use crate::several::state_of;
    use crate::state::PeerSnapshot;

    /// A relay that the node is connected to, as the node says it.
    fn connected(state: &AppState, relay: &[u8; 32], address: &str) {
        let mut peers = state.peers.write().unwrap();
        peers.push(PeerSnapshot {
            key: encode_public_key(relay).unwrap(),
            role: "relay".into(),
            state: "hot".into(),
            address: address.into(),
            connected_secs: 1,
            idle_secs: 0,
        });
    }

    /// What a device has still to send is said by name, of the relays it
    /// is connected to (decision 2026-10-04 §7.1, §8); and a status counts
    /// how many of its own channels wait at one of them.
    #[test]
    fn test_what_a_device_has_still_to_send_is_said_by_name_of_the_relays_it_reaches() {
        let mut s = Several::of_one_person(1);
        s.hold(&[0], "lab");
        // One name is held by a carry, with no folder mapped to it.
        let held_at = s.tick();
        crate::names::hold_for_a_carry(&s[0].conn, &s[0].identity, "team", held_at).unwrap();
        s.write(0, "lab", "notes.md", "one");
        s.write(0, "team", "notes.md", "one");
        let state = state_of(s.machines.remove(0));
        // The names, and since when the first of what is still to go has
        // waited: a time where something waits, and none where nothing
        // does. So too of the names that a carry holds.
        let names_sent = |state: &AppState| -> Result<serde_json::Value, ApiError> {
            let mut names = super::names_sent(state)?;
            for (since, of) in [
                ("to_go_since", "to_go"),
                ("carried_to_go_since", "carried_to_go"),
            ] {
                let since = names.as_object_mut().unwrap().remove(since).unwrap();
                let waits = !names[of].as_array().unwrap().is_empty();
                assert_eq!(since.as_i64().is_some(), waits, "{names}: {since}");
            }
            Ok(names)
        };
        // No relay is connected: nothing is known to wait anywhere.
        assert_eq!(channels_waiting(&state), (0, true));
        assert_eq!(
            names_sent(&state).unwrap(),
            json!({ "sent": ["lab", "team"], "to_go": [], "carried_to_go": [] })
        );

        let relay = [7u8; 32];
        connected(&state, &relay, "relay.example:9474");
        // The personal channel and both names wait there. Of the names,
        // the one that a carry holds is said apart too.
        assert_eq!(channels_waiting(&state), (3, true));
        assert_eq!(
            names_sent(&state).unwrap(),
            json!({ "sent": [], "to_go": ["lab", "team"], "carried_to_go": ["team"] })
        );
        {
            let conn = db(&state);
            let lab = held_rows::channel_of_name(&conn, "lab").unwrap().unwrap();
            kept_rows::sent(&conn, &relay, &lab, i64::MAX / 2).unwrap();
        }
        assert_eq!(channels_waiting(&state), (2, true));
        assert_eq!(
            names_sent(&state).unwrap(),
            json!({ "sent": ["lab"], "to_go": ["team"], "carried_to_go": ["team"] })
        );
        // With a second relay, at which more waits: what is counted is
        // the most that wait at any one of them.
        connected(&state, &[8u8; 32], "other.example:9474");
        assert_eq!(channels_waiting(&state), (3, true));
        assert_eq!(
            names_sent(&state).unwrap(),
            json!({ "sent": [], "to_go": ["lab", "team"], "carried_to_go": ["team"] })
        );
        // Since when the names that a carry holds have waited is of
        // those names alone: an entry of the other name that was stored
        // long before does not count for them.
        {
            let conn = db(&state);
            let lab = held_rows::channel_of_name(&conn, "lab").unwrap().unwrap();
            conn.execute(
                "UPDATE entries SET stored_at = 700 WHERE channel_id = ?1",
                [lab.as_slice()],
            )
            .unwrap();
            let team = held_rows::channel_of_name(&conn, "team").unwrap().unwrap();
            conn.execute(
                "UPDATE entries SET stored_at = 900 WHERE channel_id = ?1",
                [team.as_slice()],
            )
            .unwrap();
            let asked = [(relay, 0), ([8u8; 32], 0)];
            let since = |of: &dyn Fn(&str) -> bool| {
                leaving::names_waiting_since(&conn, &state.identity, &asked, of).unwrap()
            };
            assert_eq!(since(&|_| true), Some(700));
            assert_eq!(since(&|name| name == "team"), Some(900));
            assert_eq!(since(&|_| false), None);
        }
        // So the node says it, of a relay that has been connected since
        // before either was stored.
        state.peers.write().unwrap()[1].connected_secs = (now() - 100) as u64;
        let said = super::names_sent(&state).unwrap();
        assert_eq!(
            (&said["to_go_since"], &said["carried_to_go_since"]),
            (&json!(700), &json!(900)),
            "{said}"
        );
        state.peers.write().unwrap()[1].connected_secs = 1;
        // With the name sent everywhere, nothing that a carry holds
        // waits.
        {
            let conn = db(&state);
            let team = held_rows::channel_of_name(&conn, "team").unwrap().unwrap();
            for relay in [relay, [8u8; 32]] {
                kept_rows::sent(&conn, &relay, &team, i64::MAX / 2).unwrap();
            }
        }
        assert_eq!(
            names_sent(&state).unwrap(),
            json!({ "sent": ["team"], "to_go": ["lab"], "carried_to_go": [] })
        );
        // Since when: at a relay, from the later of when the entry was
        // stored and when that relay was last connected (decision
        // 2026-10-04 §10.1). These relays connected a second ago, long
        // after the entries were stored: they have waited a second.
        let since = |state: &AppState| super::names_sent(state).unwrap()["to_go_since"].clone();
        let stored_at = 1_000;
        db(&state)
            .execute("UPDATE entries SET stored_at = ?1", [stored_at])
            .unwrap();
        let a_moment_ago = since(&state).as_i64().unwrap();
        assert!(
            (now() - 5..=now()).contains(&a_moment_ago),
            "{a_moment_ago}"
        );
        // One of them has been connected since before they were stored:
        // there they have waited since then.
        state.peers.write().unwrap()[1].connected_secs = (now() - stored_at + 60) as u64;
        assert_eq!(since(&state), json!(stored_at));
        // A peer that is no relay is not asked about.
        let mut peers = state.peers.write().unwrap();
        peers[0].role = "node".into();
        peers[1].role = "node".into();
        drop(peers);
        assert_eq!(channels_waiting(&state), (0, true));
        assert!(since(&state).is_null());
        // What could not be read is not counted, and that is said.
        for peer in state.peers.write().unwrap().iter_mut() {
            peer.role = "relay".into();
        }
        let waits = channels_waiting(&state);
        assert_eq!(waits, (2, true));
        let rename = |from: &str, to: &str| {
            let rename = format!("ALTER TABLE {from} RENAME TO {to}");
            state.db.lock().unwrap().execute_batch(&rename).unwrap();
        };
        for table in ["person_names", "at_relays_refused"] {
            rename(table, "elsewhere");
            assert_eq!(channels_waiting(&state), (0, false), "{table}");
            rename("elsewhere", table);
            assert_eq!(channels_waiting(&state), waits, "{table}");
        }
    }

    /// A command that makes a change is handed the names that the
    /// personal channel lists, and, of what a device lists there that is
    /// no name, only how many and by which device (decision 2026-10-04
    /// §16): nothing of what it holds reaches the prompt of a removal.
    #[test]
    fn test_a_change_is_handed_no_word_that_is_no_name() {
        use crate::several::writes_words_that_are_no_names;
        let mut s = Several::of_one_person(2);
        let now = s.tick();
        s.hold(&[1], "lab");
        names::say(&s[1].conn, &s[1].identity, "lab", now).unwrap();
        let no_names = writes_words_that_are_no_names(&mut s, 1, 0);

        let (names, not_shown) = names_handed(&s[0].conn).unwrap();
        let listing = encode_public_key(&s.key(1)).unwrap();
        assert_eq!(names, [json!({ "name": "lab", "by": [listing] })]);
        assert_eq!(not_shown, [json!({ "by": listing, "words": no_names })]);
        let handed = json!([names, not_shown]).to_string();
        assert!(!handed.to_uppercase().contains("NOT-A-NAME"), "{handed}");
    }

    /// A node that still runs under the key which the device had before
    /// it was given a new one says how it is restarted, on each system
    /// (decision 2026-10-04 §5.2): the command that restarts the service,
    /// on a line of its own, then `cordelia status`, and what is done
    /// where the node does not run as the service. It names no command
    /// that does not restart a service.
    #[test]
    fn test_a_node_under_the_old_key_names_the_command_that_restarts_it() {
        let systems = [
            (
                "linux",
                "systemctl --user daemon-reload && systemctl --user restart cordelia",
            ),
            (
                "macos",
                "launchctl bootout gui/$(id -u)/ai.seeddrill.cordelia; launchctl bootstrap \
                 gui/$(id -u) ~/Library/LaunchAgents/ai.seeddrill.cordelia.plist || (sleep 30; \
                 launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/ai.seeddrill.cordelia.plist)",
            ),
        ];
        for (os, restart) in systems {
            assert_eq!(restart_command(os), restart);
            let says = under_the_old_key_says(os);
            assert_eq!(
                says,
                format!(
                    "this device has a new device ID, but the node still runs under the old one. \
                     Restart the node:\n  {restart}\nThen run cordelia status.\nWhere the node \
                     does not run as the service that the install script set up, stop it. Then \
                     start it again in the same way as before."
                )
            );
            assert!(!says.contains("cordelia start"), "{says}");
        }
    }

    /// The command that restarts the node on each system is the one the
    /// install script prints, with the script's names for the user's ID
    /// and the plist: on macOS the agent is booted out, then bootstrapped
    /// from its plist, and bootstrapped once more 30 seconds later where
    /// that fails, on one line; never kickstarted. The script quotes the
    /// plist's absolute path; the node's `~` is the same path, unquoted so
    /// that the shell expands it.
    #[test]
    fn test_the_restart_command_is_the_one_the_install_script_prints() {
        let script = include_str!("../../../scripts/install.sh");
        let restart = r#"    RESTART_CMD="launchctl bootout ${AGENT_TARGET}; launchctl bootstrap ${AGENT_DOMAIN} \"${PLIST_FILE}\" || (sleep 30; launchctl bootstrap ${AGENT_DOMAIN} \"${PLIST_FILE}\")""#;
        for line in [
            "    PLIST_FILE=\"${PLIST_DIR}/ai.seeddrill.cordelia.plist\"",
            "    AGENT_DOMAIN=\"gui/$(id -u)\"",
            "    AGENT_TARGET=\"${AGENT_DOMAIN}/ai.seeddrill.cordelia\"",
            restart,
            "    PLIST_DIR=\"$HOME/Library/LaunchAgents\"",
        ] {
            assert_eq!(script.lines().filter(|l| *l == line).count(), 1, "{line}");
        }
        let printed = restart
            .trim_start()
            .trim_start_matches("RESTART_CMD=\"")
            .trim_end_matches('"')
            .replace("${AGENT_TARGET}", "${AGENT_DOMAIN}/ai.seeddrill.cordelia")
            .replace("${AGENT_DOMAIN}", "gui/$(id -u)")
            .replace(
                r#"\"${PLIST_FILE}\""#,
                "~/Library/LaunchAgents/ai.seeddrill.cordelia.plist",
            );
        assert_eq!(restart_command("macos"), printed);
        assert!(!restart_command("macos").contains('\n'));
        assert!(!script.contains("launchctl kickstart"));
        assert!(script.contains(&format!("    RESTART_CMD=\"{}\"", restart_command("linux"))));
    }

    /// The node's restart on macOS, pasted into a shell, does what it says
    /// and ends: with a stand-in launchctl that records each call, and a
    /// stand-in sleep. A bootstrap that works at once is not tried again;
    /// one that fails once is tried again after 30 seconds, and works; one
    /// that fails for good is tried twice, and the line ends, failed; a
    /// bootout that finds no job is followed by the bootstrap all the same.
    #[cfg(unix)]
    #[test]
    fn test_the_restart_on_macos_ends_and_tries_the_bootstrap_once_more() {
        use std::os::unix::fs::PermissionsExt;
        let uid = String::from_utf8(
            std::process::Command::new("id")
                .arg("-u")
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap()
        .trim()
        .to_string();
        // (bootstraps that fail first, whether the bootout fails, the calls,
        // whether the line ends well)
        let bootout = format!("bootout gui/{uid}/ai.seeddrill.cordelia");
        let cases = [
            (0, false, 0, true),
            (1, false, 1, true),
            (9, false, 1, false),
            (0, true, 0, true),
        ];
        for (fails, bootout_fails, sleeps, ends_well) in cases {
            let home = tempfile::tempdir().unwrap();
            let stubs = home.path().join("stubs");
            std::fs::create_dir(&stubs).unwrap();
            let calls = home.path().join("calls");
            let stub = |name: &str, body: &str| {
                let path = stubs.join(name);
                std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            };
            stub(
                "launchctl",
                r#"echo "$*" >> "$HOME/calls"
case "$1" in
    bootout) [ -f "$HOME/bootout_fails" ] && exit 3 ;;
    bootstrap)
        left=$(cat "$HOME/fails")
        if [ "$left" -gt 0 ]; then echo $((left - 1)) > "$HOME/fails"; exit 5; fi ;;
esac
exit 0"#,
            );
            stub("sleep", r#"echo "sleep $*" >> "$HOME/calls""#);
            std::fs::write(home.path().join("fails"), fails.to_string()).unwrap();
            if bootout_fails {
                std::fs::write(home.path().join("bootout_fails"), "").unwrap();
            }
            let status = std::process::Command::new("sh")
                .arg("-c")
                .arg(restart_command("macos"))
                .env("HOME", home.path())
                .env(
                    "PATH",
                    format!("{}:{}", stubs.display(), std::env::var("PATH").unwrap()),
                )
                .status()
                .unwrap();
            let bootstrap = format!(
                "bootstrap gui/{uid} {}/Library/LaunchAgents/ai.seeddrill.cordelia.plist",
                home.path().display()
            );
            let mut want = vec![bootout.clone(), bootstrap.clone()];
            if sleeps == 1 {
                want.extend(["sleep 30".to_string(), bootstrap.clone()]);
            }
            let got = std::fs::read_to_string(&calls).unwrap();
            assert_eq!(
                got.lines().collect::<Vec<_>>(),
                want,
                "{fails} {bootout_fails}"
            );
            assert_eq!(status.success(), ends_well, "{fails} {bootout_fails}");
        }
    }

    /// The one sentence that says how a node that cannot be reached is
    /// started names, on each system, the command that starts the service
    /// that the install script sets up, and `cordelia start` only for a
    /// node that does not run as that service.
    #[test]
    fn test_the_sentence_that_starts_a_node_names_the_service_of_each_system() {
        let systems = [
            (
                "linux",
                "systemctl --user start cordelia",
                " If systemctl cannot connect to the bus, run sudo loginctl enable-linger $USER, \
                 then restart the machine.",
            ),
            (
                "macos",
                "launchctl load ~/Library/LaunchAgents/ai.seeddrill.cordelia.plist",
                "",
            ),
        ];
        for (os, start, no_manager) in systems {
            assert_eq!(start_command(os), start);
            assert_eq!(
                start_says(os),
                format!(
                    "Start it with {start}. Where it does not run as the service that the install \
                     script set up, run cordelia start. If it stops again, its log says \
                     why.{no_manager}"
                )
            );
            assert!(!start_says(os).starts_with("Start it with cordelia start"));
        }
    }

    /// What waits to be sent to a relay is said with the name that the
    /// device's configuration gives that relay, where it answers with the
    /// key that the configuration gives for it (decision 2026-10-04 §8):
    /// a command then lists the relay once, by its name. A relay that
    /// answers with another key has its address and no name; so has one
    /// set up with none whose connection the dial loop has not said is its
    /// own ([`a_relay_given_no_key_is_named_in_its_row_as_configured`]).
    #[test]
    fn test_what_waits_at_a_relay_is_said_with_the_relays_name() {
        use crate::state::RelaySnapshot;
        let s = Several::of_one_person(1);
        let state = state_of(s.machines.into_iter().next().unwrap());
        let (one, two, three) = ([7u8; 32], [8u8; 32], [9u8; 32]);
        connected(&state, &one, "192.0.2.1:9474");
        connected(&state, &two, "192.0.2.2:9474");
        connected(&state, &three, "192.0.2.3:9474");
        let set_up = |name: &str, key: Option<&[u8; 32]>| RelaySnapshot {
            host: name.into(),
            key: key.map(|key| encode_public_key(key).unwrap()),
            state: "connected".into(),
            unreachable_secs: None,
            last_tried_secs: None,
            error: None,
            another_version: false,
            tried: Default::default(),
            connection: None,
        };
        // Before the node has listed its relays, none has a name.
        let rows = waiting(&state).unwrap();
        assert_eq!(rows.len(), 3);
        assert!(rows.iter().all(|row| row["name"].is_null()), "{rows:?}");

        *state.relays.write().unwrap() = vec![
            set_up("one.example:9474", Some(&one)),
            set_up("two.example:9474", None),
            set_up("other.example:9474", Some(&[6u8; 32])),
        ];
        let rows = waiting(&state).unwrap();
        let said: Vec<(&str, Option<&str>)> = rows
            .iter()
            .map(|row| (row["relay"].as_str().unwrap(), row["name"].as_str()))
            .collect();
        assert_eq!(
            said,
            [
                ("192.0.2.1:9474", Some("one.example:9474")),
                ("192.0.2.2:9474", None),
                ("192.0.2.3:9474", None),
            ]
        );
        // What waits there is said as before.
        assert!(rows.iter().all(|row| row["waits"].is_u64()), "{rows:?}");
    }

    /// **A relay given no key is named in its row as configured**
    /// (decision 2026-10-24, rule 2): the dial loop says which connection
    /// is its own, and the row of what waits there names it by the name of
    /// the configuration, never by the address it was reached at. A
    /// connection that no relay of the configuration says is its own has
    /// no name.
    #[test]
    fn a_relay_given_no_key_is_named_in_its_row_as_configured() {
        use crate::state::RelaySnapshot;
        let s = Several::of_one_person(1);
        let state = state_of(s.machines.into_iter().next().unwrap());
        let (keyless, other) = ([8u8; 32], [9u8; 32]);
        connected(&state, &keyless, "127.0.0.1:9474");
        connected(&state, &other, "192.0.2.3:9474");
        let set_up = |name: &str, connection: Option<[u8; 32]>| RelaySnapshot {
            host: name.into(),
            key: None,
            state: "connected".into(),
            unreachable_secs: None,
            last_tried_secs: None,
            error: None,
            another_version: false,
            tried: Default::default(),
            connection,
        };
        *state.relays.write().unwrap() = vec![
            set_up("localhost:9474", Some(keyless)),
            set_up("down.example:9474", None),
        ];
        let rows = waiting(&state).unwrap();
        let said: Vec<(&str, Option<&str>)> = rows
            .iter()
            .map(|row| (row["relay"].as_str().unwrap(), row["name"].as_str()))
            .collect();
        assert_eq!(
            said,
            [
                ("127.0.0.1:9474", Some("localhost:9474")),
                ("192.0.2.3:9474", None),
            ]
        );
        assert_eq!(rows[0]["names"], json!(["localhost:9474"]));
        assert_eq!(rows[1]["names"], json!([]));
    }

    /// **Two relays given no key whose names resolve to one address share
    /// one connection** (decision 2026-10-24, rule 2; decision 2026-10-17
    /// §1): its row names both, and has no `name`, so that `cordelia
    /// devices` says what waits there on the line of each, by the address.
    /// A relay given a key is one relay, whatever other name is given the
    /// same key: the first is named.
    #[test]
    fn a_connection_that_two_relays_given_no_key_share_names_both() {
        use crate::state::RelaySnapshot;
        let s = Several::of_one_person(1);
        let state = state_of(s.machines.into_iter().next().unwrap());
        let (shared, keyed) = ([8u8; 32], [9u8; 32]);
        connected(&state, &shared, "127.0.0.1:9474");
        connected(&state, &keyed, "192.0.2.3:9474");
        let set_up =
            |name: &str, key: Option<&[u8; 32]>, connection: Option<[u8; 32]>| RelaySnapshot {
                host: name.into(),
                key: key.map(|key| encode_public_key(key).unwrap()),
                state: "connected".into(),
                unreachable_secs: None,
                last_tried_secs: None,
                error: None,
                another_version: false,
                tried: Default::default(),
                connection,
            };
        *state.relays.write().unwrap() = vec![
            set_up("localhost:9474", None, Some(shared)),
            set_up("loopback.example:9474", None, Some(shared)),
            set_up("one.example:9474", Some(&keyed), Some(keyed)),
            set_up("again.example:9474", Some(&keyed), None),
        ];
        let rows = waiting(&state).unwrap();
        assert!(rows[0]["name"].is_null(), "{rows:?}");
        assert_eq!(
            rows[0]["names"],
            json!(["localhost:9474", "loopback.example:9474"])
        );
        assert_eq!(rows[1]["name"], "one.example:9474");
        assert_eq!(rows[1]["names"], json!(["one.example:9474"]));
    }

    /// A relay that the device is set up with and that the node is not
    /// connected to is named as not reached (decision 2026-10-04 §7.1,
    /// step 4): no row says what waits to be sent there. It is known by
    /// the name of the configuration, in the node's list of its relays.
    #[test]
    fn test_a_relay_that_is_set_up_and_not_connected_is_named_as_not_reached() {
        use crate::state::{AtRelay, AtRelays, RelaySnapshot};
        let s = Several::of_one_person(1);
        let state = state_of(s.machines.into_iter().next().unwrap());
        let at = |name: &str| AtRelay {
            relay: name.into(),
            holds_latest: Some(true),
            heard_since_woke: true,
            no_room: None,
            another_form: 0,
            refuses: None,
            read_short_since: None,
            reach: Default::default(),
            key: None,
        };
        let set_up = AtRelays {
            relays: vec![at("one.example:9474"), at("two.example:9474")],
            cannot_go_on: None,
            word_to_come: false,
            woke_at: None,
        };
        let known = |name: &str, stands: &str| RelaySnapshot {
            host: name.into(),
            key: None,
            state: stands.into(),
            unreachable_secs: None,
            last_tried_secs: None,
            error: None,
            another_version: false,
            tried: Default::default(),
            connection: None,
        };
        // Before the node has listed its relays, none is known to be
        // connected.
        assert_eq!(
            not_reached(&state, &set_up),
            ["one.example:9474", "two.example:9474"]
        );
        *state.relays.write().unwrap() = vec![
            known("one.example:9474", "connected"),
            known("two.example:9474", "unreachable"),
        ];
        assert_eq!(not_reached(&state, &set_up), ["two.example:9474"]);
        state.relays.write().unwrap()[1].state = "connecting".into();
        assert_eq!(not_reached(&state, &set_up), ["two.example:9474"]);
        state.relays.write().unwrap()[1].state = "connected".into();
        assert!(not_reached(&state, &set_up).is_empty());
        // A device that is set up with no relay has none to reach.
        assert!(not_reached(&state, &AtRelays::default()).is_empty());
    }

    /// The look says how the node tries each relay that the device is set
    /// up with, by the name of its configuration (decision 2026-10-19 §5,
    /// S9): connected; dialled while it is not; looked up while its name
    /// does not resolve; and not dialled where another relay answers at
    /// its address. A relay that the node has not listed yet is dialled.
    #[test]
    fn test_the_look_says_how_the_node_tries_each_relay() {
        use crate::state::{AtRelay, AtRelays, RelaySnapshot, Tried};
        let s = Several::of_one_person(1);
        let state = state_of(s.machines.into_iter().next().unwrap());
        let at = |name: &str| AtRelay {
            relay: name.into(),
            holds_latest: None,
            heard_since_woke: true,
            no_room: None,
            another_form: 0,
            refuses: None,
            read_short_since: None,
            reach: Default::default(),
            key: None,
        };
        let names = [
            "one.example:9474",
            "two.example:9474",
            "three.example:9474",
            "four.example:9474",
        ];
        let set_up = AtRelays {
            relays: names.iter().map(|name| at(name)).collect(),
            cannot_go_on: None,
            word_to_come: false,
            woke_at: None,
        };
        assert_eq!(dial_of(&state, &set_up), ["dialled"; 4]);
        let known = |name: &str, stands: &str, tried: Tried| RelaySnapshot {
            host: name.into(),
            key: None,
            state: stands.into(),
            unreachable_secs: None,
            last_tried_secs: None,
            error: None,
            another_version: false,
            tried,
            connection: None,
        };
        *state.relays.write().unwrap() = vec![
            known(names[0], "connected", Tried::Dialled),
            known(names[1], "unreachable", Tried::Dialled),
            known(names[2], "unreachable", Tried::LookedUp),
            known(names[3], "wrong key", Tried::NotDialled),
        ];
        assert_eq!(
            dial_of(&state, &set_up),
            ["connected", "dialled", "looked_up", "not_dialled"]
        );
        // A relay given no key at a keyed relay's place (decision
        // 2026-10-17 §1).
        state.relays.write().unwrap()[3] = known(names[3], "unreachable", Tried::NoKey);
        assert_eq!(dial_of(&state, &set_up)[3], "no_key");
        // One name given twice, with two keys: each by its own key.
        let with_key = |name: &str, key: [u8; 32]| AtRelay {
            reach: crate::state::Reach {
                key: Some(key),
                ..Default::default()
            },
            ..at(name)
        };
        let twice = AtRelays {
            relays: vec![
                with_key("h.example:9474", [7; 32]),
                with_key("h.example:9474", [8; 32]),
            ],
            cannot_go_on: None,
            word_to_come: false,
            woke_at: None,
        };
        let keyed = |key: [u8; 32], stands: &str, tried: Tried| RelaySnapshot {
            key: Some(encode_public_key(&key).unwrap()),
            ..known("h.example:9474", stands, tried)
        };
        *state.relays.write().unwrap() = vec![
            keyed([7; 32], "connected", Tried::Dialled),
            keyed([8; 32], "wrong key", Tried::NotDialled),
        ];
        assert_eq!(dial_of(&state, &twice), ["connected", "not_dialled"]);
    }

    /// How much each device wrote that this device received in the last
    /// day and in the last week is counted from local history (decision
    /// 2026-10-04 §7.1, step 2): each version that arrived here, a text
    /// or a delete, by the key that its record names. With history off
    /// nothing was kept to count.
    #[test]
    fn test_what_a_device_wrote_that_arrived_here_is_counted_for_a_day_and_a_week() {
        let s = Several::of_one_person(1);
        let state = state_of(s.machines.into_iter().next().unwrap());
        let at = chrono::DateTime::parse_from_rfc3339("2026-10-05T12:00:00Z").unwrap();
        let now = at.with_timezone(&chrono::Utc);
        let received = || received(&state, &db(&state), &[], now.timestamp()).unwrap();
        assert_eq!(received(), None);

        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path(), 30, 1 << 20).unwrap();
        store.prepare().unwrap();
        let keep = |change: Change, by: Option<&str>, ago: chrono::Duration| {
            let about = About {
                at: String::new(),
                agent: "lab".into(),
                folder: "/home/sam/memory".into(),
                file: "notes.md".into(),
                change,
                kept: None,
                replaced_by: match by {
                    Some(device) => Replacement::Entry(Named {
                        device: device.into(),
                        rev: 2,
                    }),
                    None => Replacement::Nothing,
                },
                behind: false,
            };
            let pending = store.keep(about, None, now - ago).unwrap();
            store.settle(pending).unwrap();
        };
        let (hours, days) = (chrono::Duration::hours, chrono::Duration::days);
        keep(Change::Pulled, Some("laptop"), hours(1));
        keep(Change::Removed, Some("laptop"), hours(23));
        keep(Change::Arrived, Some("laptop"), days(2));
        keep(Change::Pulled, Some("tablet"), days(6));
        // Out of the week.
        keep(Change::Pulled, Some("laptop"), days(8));
        // No arrival: this device's own edit, and its own merge.
        keep(Change::EditedHere, Some("laptop"), hours(1));
        keep(Change::Merged, Some("laptop"), hours(1));
        // An arrival that names no entry.
        keep(Change::Pulled, None, hours(1));
        state.history.open(Some(store));

        assert_eq!(
            received(),
            Some(json!({
                "laptop": { "day": 2, "week": 3 },
                "tablet": { "day": 0, "week": 1 },
            }))
        );
    }

    /// A command that prepares a change has the node run a sync cycle
    /// that began after it asked, and waits for it only so long (decision
    /// 2026-10-04 §7.1, step 1). A node with no network runs none, and
    /// with sync off no folder syncs: nothing is waited for.
    #[actix_web::test]
    async fn test_a_command_waits_for_a_cycle_that_began_after_it_asked() {
        let soon = || Instant::now() + Duration::from_millis(400);
        let with_network = |sync_on: bool| {
            let mut state = state_of(Machine::new(1));
            state.networked = true;
            if sync_on {
                meta::set(&db(&state), meta::SYNC_CLAUDE_DIR, "/home/sam/.claude").unwrap();
            }
            std::sync::Arc::new(state)
        };
        // No network, and sync off: nothing is waited for.
        let mut no_network = state_of(Machine::new(1));
        meta::set(&db(&no_network), meta::SYNC_CLAUDE_DIR, "/home/sam/.claude").unwrap();
        no_network.networked = false;
        assert_eq!(cycle(&no_network, soon()).await, Waited::Done);
        assert_eq!(cycle(&with_network(false), soon()).await, Waited::Done);

        // Sync on, and no cycle runs: it waits until the time is up.
        let state = with_network(true);
        let began = Instant::now();
        assert_eq!(cycle(&state, soon()).await, Waited::NotEnded);
        assert!(began.elapsed() >= Duration::from_millis(400));
        assert!(
            began.elapsed() < Duration::from_secs(2),
            "it waited past its time"
        );

        // A cycle that was running when it asked does not count: one
        // that began after does.
        let state = with_network(true);
        let running = state.sync_control.cycle_begins();
        let node = std::sync::Arc::clone(&state);
        let ran = tokio::spawn(async move {
            node.sync_control.woken().await;
            node.sync_control.cycle_ended(running);
            tokio::time::sleep(Duration::from_millis(150)).await;
            let next = node.sync_control.cycle_begins();
            node.sync_control.cycle_ended(next);
        });
        let began = Instant::now();
        let waited = cycle(&state, Instant::now() + Duration::from_secs(20)).await;
        assert_eq!(waited, Waited::Done);
        assert!(began.elapsed() >= Duration::from_millis(150));
        ran.await.unwrap();

        // A cycle that stopped before its end has ended, and early.
        let state = with_network(true);
        let node = std::sync::Arc::clone(&state);
        let ran = tokio::spawn(async move {
            node.sync_control.woken().await;
            let stopped = node.sync_control.cycle_begins();
            node.sync_control.cycle_was_cut_short(stopped);
            node.sync_control.cycle_ended(stopped);
        });
        let waited = cycle(&state, Instant::now() + Duration::from_secs(20)).await;
        assert_eq!(waited, Waited::EndedEarly);
        ran.await.unwrap();
    }

    /// A command that prepares a change has the device make a whole pass
    /// that began after it asked (decision 2026-10-04 §7.1, step 1). A
    /// pass that ended before it had read every channel to its end has
    /// not fetched what the relays hold: it is asked for again, so many
    /// times, and then the command is told so. A device in a fork is not
    /// asked again.
    #[actix_web::test]
    async fn test_a_pass_that_ended_early_is_asked_for_again_and_then_said() {
        let with_network = || {
            let mut state = state_of(Machine::new(1));
            state.networked = true;
            std::sync::Arc::new(state)
        };
        // The node, as its loop does it: at each asking it makes a whole
        // pass, of which the first `short` end early.
        let node_makes = |state: &std::sync::Arc<AppState>, short: usize| {
            let node = std::sync::Arc::clone(state);
            tokio::spawn(async move {
                let mut made = 0;
                loop {
                    node.own_channels.wait_asked().await;
                    let pass = node.own_channels.whole_pass_begins();
                    if made < short {
                        node.own_channels.whole_pass_was_short(pass);
                    }
                    node.own_channels.whole_pass_ended(pass);
                    made += 1;
                }
            })
        };
        let soon = || Instant::now() + Duration::from_secs(20);

        // A node with no network has nobody to ask.
        let mut no_network = state_of(Machine::new(1));
        no_network.networked = false;
        assert_eq!(fetch(&no_network, true, soon()).await, Waited::Done);
        // No pass ends: the time is up.
        let state = with_network();
        let briefly = Instant::now() + Duration::from_millis(300);
        assert_eq!(fetch(&state, true, briefly).await, Waited::NotEnded);

        // A pass that read everything is asked for once.
        let state = with_network();
        let node = node_makes(&state, 0);
        assert_eq!(fetch(&state, true, soon()).await, Waited::Done);
        assert_eq!(state.own_channels.whole_passes(), (1, 1));
        node.abort();
        // One that ended early is asked for again, and the next read on.
        let state = with_network();
        let node = node_makes(&state, CHANGE_FETCH_PASSES - 1);
        assert_eq!(fetch(&state, true, soon()).await, Waited::Done);
        assert_eq!(
            state.own_channels.whole_passes().1,
            CHANGE_FETCH_PASSES as u64
        );
        node.abort();
        // So many times, and no more.
        let state = with_network();
        let node = node_makes(&state, usize::MAX);
        assert_eq!(fetch(&state, true, soon()).await, Waited::EndedEarly);
        assert_eq!(
            state.own_channels.whole_passes().1,
            CHANGE_FETCH_PASSES as u64
        );
        node.abort();
        // A device in a fork is asked once.
        let state = with_network();
        let node = node_makes(&state, usize::MAX);
        assert_eq!(fetch(&state, false, soon()).await, Waited::EndedEarly);
        assert_eq!(state.own_channels.whole_passes().1, 1);
        node.abort();

        // What the command is told: a line for each that did not do all
        // that was asked.
        assert!(not_fetched(Waited::Done, Waited::Done, false).is_empty());
        let early = not_fetched(Waited::EndedEarly, Waited::EndedEarly, false);
        assert_eq!(early.len(), 2, "{early:?}");
        assert!(
            early[0].starts_with(
                "the fetch ended before it read every channel to its end at every relay"
            ),
            "{early:?}"
        );
        assert!(
            early[1].starts_with("the sync cycle stopped before its end"),
            "{early:?}"
        );
        let not_ended = not_fetched(Waited::NotEnded, Waited::NotEnded, false);
        assert!(not_ended[0].starts_with("the fetch did not end within 120 seconds"));
        assert!(not_ended[1].starts_with("no sync cycle ended within 120 seconds"));
        // A device in a fork fetches nothing, and that is no failure of
        // the fetch.
        assert!(not_fetched(Waited::EndedEarly, Waited::Done, true).is_empty());
        assert_eq!(not_fetched(Waited::NotEnded, Waited::Done, true).len(), 1);
    }

    /// What the prepare route answers, as a command reads it.
    async fn prepared(
        state: &web::Data<AppState>,
        settle: bool,
    ) -> Result<serde_json::Value, ApiError> {
        let req = actix_web::test::TestRequest::post().to_http_request();
        let answered =
            change_prepare(req, state.clone(), web::Json(PrepareRequest { settle })).await?;
        let body = actix_web::body::to_bytes(answered.into_body())
            .await
            .unwrap();
        Ok(serde_json::from_slice(&body).unwrap())
    }

    /// A command that makes a change is handed each device of the person's
    /// whose move the follow of a repository went on with, with what a
    /// removal of it ends (decision 2026-11-06 (joining), rule 2.8): the
    /// list then decides no longer who stays.
    #[actix_web::test]
    async fn test_a_change_is_handed_each_device_whose_move_a_follow_went_on_with() {
        use cordelia_storage::follows;
        let mut s = Several::of_one_person(2);
        s.change(0, &[0, 1], &[]);
        let desktop = s.key(1);
        let (conn, repository) = (&s[0].conn, "example.org/team/project");
        follows::follow(conn, repository, "origin", "/work/project", s.now).unwrap();
        follows::set_channel(conn, repository, &[7; 32]).unwrap();
        follows::moved(conn, Some(&[7; 32]), &[8; 32], &[desktop]).unwrap();
        let state = web::Data::new(state_of(s.machines.remove(0)));
        let handed = prepared(&state, false).await.unwrap();
        let ties = handed["shared_ties"].as_array().unwrap();
        assert_eq!(ties.len(), 1, "{ties:?}");
        assert_eq!(ties[0]["maker"], json!(written(&desktop).unwrap()));
        let line = ties[0]["line"].as_str().unwrap();
        assert!(line.contains(repository), "{line}");
    }

    /// A command that makes a change is handed every key that the device
    /// knows to be removed, and every head it sets aside, the highest
    /// number first (decision 2026-10-24 (removal), rules 20 and 21): a
    /// change made there lists the one and joins the other, whichever
    /// command makes it. `cordelia settle` with no head kept has nothing
    /// to settle, and a device that knows its own key to be removed is
    /// told so before anything is asked.
    #[actix_web::test]
    async fn test_a_change_is_handed_every_removed_key_and_every_head_set_aside() {
        let mut s = Several::of_one_person(3);
        s.change(0, &[0, 1, 2], &[]);
        s.meet(&[0, 1, 2]);
        s.change(0, &[0, 1, 2], &[]);
        // Device 1 makes two changes: its second, numbered 4, is the head,
        // and its first is behind it.
        s.change(1, &[0, 1, 2], &[]);
        let by_1 = s.change(1, &[0, 1, 2], &[]);
        let by_2 = s.change(2, &[0, 1, 2], &[]);
        let now = s.tick();
        let stranger = Machine::new(9).key();
        {
            let on = &s[0];
            for apart in [&by_2, &by_1] {
                let seen = person::shown(&on.conn, &on.identity, apart, now).unwrap();
                assert_eq!(seen, person::Shown::SetAside);
            }
            held_rows::keep_removed(&on.conn, &[stranger], now).unwrap();
        }
        let state = web::Data::new(state_of(s.machines.remove(0)));
        for settle in [false, true] {
            let handed = prepared(&state, settle).await.unwrap();
            let ids: Vec<&str> = handed["heads"]
                .as_array()
                .unwrap()
                .iter()
                .map(|head| head["id"].as_str().unwrap())
                .collect();
            // The highest number first.
            assert_eq!(
                ids,
                [hex::encode(by_1.id()), hex::encode(by_2.id())],
                "{settle}"
            );
            for head in handed["heads"].as_array().unwrap() {
                let statement = cordelia_crypto::statement::SignedStatement::from_bytes(
                    &hex::decode(head["statement"].as_str().unwrap()).unwrap(),
                )
                .unwrap();
                let entry =
                    Entry::from_wire(&hex::decode(head["entry"].as_str().unwrap()).unwrap())
                        .unwrap()
                        .check()
                        .unwrap();
                assert_eq!(hex::encode(entry.id()), head["id"].as_str().unwrap());
                assert_eq!(statement.statement.number, entry.rev);
            }
            assert_eq!(handed["removed"], json!([written(&stranger).unwrap()]));
        }

        // A device that keeps no head has nothing to settle; it is handed
        // the removed keys all the same.
        let mut s = Several::of_one_person(2);
        s.change(0, &[0, 1], &[]);
        let now = s.tick();
        held_rows::keep_removed(&s[0].conn, &[stranger], now).unwrap();
        let state = web::Data::new(state_of(s.machines.remove(0)));
        let handed = prepared(&state, false).await.unwrap();
        assert_eq!(handed["heads"], json!([]));
        assert_eq!(handed["removed"], json!([written(&stranger).unwrap()]));
        match prepared(&state, true).await {
            Err(ApiError::BadRequest(said)) => {
                assert!(said.contains("nothing to settle"), "{said}")
            }
            other => panic!("{other:?}"),
        }
        // 257 keys known to be removed: a change would list each, and a
        // statement lists at most 256. It is refused, and says why.
        let many: Vec<[u8; 32]> = (0..=MAX_STATEMENT_REMOVED)
            .map(|n| {
                let mut key = [0xa5; 32];
                key[..8].copy_from_slice(&(n as u64).to_be_bytes());
                key
            })
            .collect();
        held_rows::keep_removed(&db(&state), &many[1..MAX_STATEMENT_REMOVED], now).unwrap();
        assert_eq!(held_rows::removed_keys(&db(&state)).unwrap().len(), 256);
        assert!(prepared(&state, false).await.is_ok(), "256 fit");
        held_rows::keep_removed(&db(&state), &many[..1], now).unwrap();
        for settle in [false, true] {
            match prepared(&state, settle).await {
                Err(ApiError::BadRequest(said)) => {
                    assert!(said.contains("knows of 257 removed devices"), "{said}");
                    // The way on, in the refusal's own words.
                    assert!(said.contains("cordelia init --new-key"), "{said}");
                }
                other => panic!("{other:?}"),
            }
        }
        // Its own key known to be removed: no change is prepared.
        held_rows::keep_removed(&db(&state), &[state.identity.public_key()], now).unwrap();
        for settle in [false, true] {
            match prepared(&state, settle).await {
                Err(ApiError::BadRequest(said)) => {
                    assert!(said.contains("this device was removed"), "{said}")
                }
                other => panic!("{other:?}"),
            }
        }
    }

    /// A change is made on the node of `state`, as a command makes one: with
    /// what the node hands it, `goes` removed with each key it added, at any
    /// depth, that counts, and each other device of the change followed
    /// kept. The keys the change lists as removed.
    async fn removes(
        state: &web::Data<AppState>,
        phrase: &Phrase,
        goes: &[[u8; 32]],
    ) -> Vec<[u8; 32]> {
        use cordelia_crypto::statement::SignedStatement;
        let handed = prepared(state, false).await.unwrap();
        assert_eq!(handed["heads"], json!([]));
        let bytes = |what: &serde_json::Value| hex::decode(what.as_str().unwrap()).unwrap();
        let applied = SignedStatement::from_bytes(&bytes(&handed["statement"])).unwrap();
        let mut removed: Vec<[u8; 32]> = goes.to_vec();
        for key in handed["removed"].as_array().unwrap() {
            removed.push(decode_public_key(key.as_str().unwrap()).unwrap());
        }
        let stay: Vec<Device> = applied
            .statement
            .devices
            .iter()
            .filter(|device| !removed.contains(&device.key))
            .cloned()
            .collect();
        let kem = crate::several::kem_keys_of(stay.iter().map(|device| device.key));
        let held = Entry::from_wire(&bytes(&handed["entry"]))
            .unwrap()
            .check()
            .unwrap();
        let own = state.identity.public_key();
        let entry = crate::change::prepare_change(&applied, &own, stay, &removed, &kem)
            .unwrap()
            .sign(phrase, &held, &[])
            .unwrap();
        let req = actix_web::test::TestRequest::post().to_http_request();
        let body = MakeRequest {
            entry: hex::encode(entry.to_wire()),
            over: handed["over"].as_str().unwrap().to_string(),
            heads: Vec::new(),
        };
        change_make(req, state.clone(), web::Json(body))
            .await
            .unwrap();
        let conn = db(state);
        assert!(person::follows_a_clear_change(&conn).unwrap());
        let held = person::held(&conn).unwrap().unwrap();
        assert_eq!(held.state, State::Applied);
        assert_eq!(
            held.statement.statement.number,
            applied.statement.number + 1
        );
        held.statement.statement.removed
    }

    /// A removal is made, and the route says so, also where a reset after it
    /// fails (decision 2026-10-24 (removal), rule 24): an error there would
    /// be read as that nothing was made. The channel stays not clean, and the
    /// device names it with what resets it.
    #[actix_web::test]
    async fn a_removal_is_made_whatever_becomes_of_its_resets() {
        let mut s = crate::shared::tests::bob(2);
        let channel = crate::shared::tests::holds(&s, 0, 7, "review", s.now + 1);
        let fails = "CREATE TRIGGER fails BEFORE UPDATE OF unreached ON shared_anew_not_clean
                     BEGIN SELECT RAISE(ABORT, 'no room on the disk'); END";
        s[0].conn.execute_batch(fails).unwrap();
        let desktop = s.key(1);
        let phrase = Phrase::parse(crate::several::WORDS).unwrap();
        let laptop = web::Data::new(state_of(s.machines.remove(0)));
        assert_eq!(removes(&laptop, &phrase, &[desktop]).await, [desktop]);
        let conn = db(&laptop);
        assert!(crate::shared_anew::is_not_clean(&conn, &channel.id).unwrap());
        let told = crate::shared_anew::notices(&conn).unwrap();
        let resets = "cordelia shared reset review";
        assert!(
            told.iter()
                .any(|(_, kind, says)| *kind == "not_clean" && says.contains(resets))
        );
    }

    /// A removal is made after one of a device that had signed hundreds of
    /// records, on the device that made the first and on one that applied
    /// it (decision 2026-10-24 (removal), rules 6 and 20): a removal
    /// removes devices, and a key whose record never counted was none.
    /// So is a renewal. The tablet is removed first, and then the phone,
    /// which had signed as many under the change that removed the tablet.
    #[actix_web::test]
    async fn a_removal_is_made_after_one_of_a_device_that_signed_hundreds_of_records() {
        let (laptop, desktop, tablet, phone) = (0, 1, 2, 3);
        let mut s = Several::of_one_person(4);
        s.change(laptop, &[laptop, desktop, tablet, phone], &[]);
        s.meet(&[laptop, desktop, tablet, phone]);
        let on = [&s[laptop].conn, &s[desktop].conn];
        let (tablets, never) =
            crate::several::signs_many(&s[tablet].identity, 1_000, 256, &on, s.now);
        let (tablet_key, phone_key) = (s.key(tablet), s.key(phone));
        let phone = crate::several::identity_of(phone as u16);
        let phrase = Phrase::parse(crate::several::WORDS).unwrap();
        let mut listed = vec![tablet_key, tablets[0], tablets[1]];
        listed.sort_unstable();

        let mut machines = std::mem::take(&mut s.machines).into_iter();
        let laptop = web::Data::new(state_of(machines.next().unwrap()));
        let desktop = web::Data::new(state_of(machines.next().unwrap()));
        assert_eq!(removes(&laptop, &phrase, &listed).await, listed);
        // The desktop applies it.
        let shown = |on: &web::Data<AppState>, by: &web::Data<AppState>| {
            let entry = person::kept_followed(&db(by)).unwrap().unwrap();
            let conn = db(on);
            let was = person::shown(&conn, &on.identity, &entry, now()).unwrap();
            assert!(matches!(was, person::Shown::Applied(_)), "{was:?}");
        };
        shown(&desktop, &laptop);
        for on in [&laptop, &desktop] {
            let conn = db(on);
            assert!(person::follows_a_clear_change(&conn).unwrap());
            assert_eq!(held_rows::removed_keys(&conn).unwrap(), listed);
            assert!(!person::who_counts(&conn).unwrap().counts(&never[0]));
        }

        // The phone does the same, on the change that removed the tablet,
        // and is removed on the desktop.
        let (phones, _) = {
            let (on, other) = (db(&laptop), db(&desktop));
            crate::several::signs_many(&phone, 2_000, 256, &[&on, &other], now())
        };
        let goes = [phone_key, phones[0], phones[1]];
        listed.extend(goes);
        listed.sort_unstable();
        assert_eq!(removes(&desktop, &phrase, &goes).await, listed);
        shown(&laptop, &desktop);
        // And each device renews: nobody goes, and the list stays.
        for (on, other) in [(&laptop, &desktop), (&desktop, &laptop)] {
            assert_eq!(removes(on, &phrase, &[]).await, listed);
            shown(other, on);
        }
    }
}
