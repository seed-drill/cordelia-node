//! The node's half of `cordelia secret setup` (decision 2026-12-22 (native lock),
//! rule 3): what a device holds under the lock's names, read at its relays first, and
//! what the command makes of it, kept all at once.
//!
//! The phrase and the new opener's seed are in the command, and never here
//! (`cordelia_crypto::native_lock::setup` is what it does with them). Three routes:
//!
//! - **[`read`]:** the node reads its channels at each relay to their end. Of a relay that was
//!   not read nobody knows which openers it has, and a value that is sealed again has no
//!   copy for one that is not known.
//! - **[`held`]:** the openers that count, the values, and the one date for the phrase's
//!   words ([`holds`]).
//! - **[`keep_all`]:** the records, and the block that this device's chip gave ([`keep`]).

use actix_web::{HttpRequest, HttpResponse, web};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use rusqlite::Connection;
use serde::Deserialize;
use serde_json::{Value as Json, json};
use std::time::{Duration, Instant};

use cordelia_core::protocol::{
    CARRY_READ_MAX_SECS, SECRET_ASKS_NOTHING, SECRET_CHIP_BLOCK_MAX_BYTES,
    SECRET_PHRASE_OPENER_NAME, SECRET_VALUE_PREFIX, SECRETS_CHANNEL_NAME, SECRETS_MAX,
};
use cordelia_crypto::identity::NodeIdentity;
use cordelia_crypto::native_lock::setup::{Named, Values};
use cordelia_crypto::native_lock::{Judged, Opener, What};
use cordelia_storage::meta;

use super::{Held, Keeping, Kept, Lock, When, is_judged};
use crate::carrying;
use crate::commands::refused;
use crate::error::ApiError;
use crate::held::refuse_while_held;
use crate::history::blocking;
use crate::look;
use crate::person::{PersonError, in_one};
use crate::publish::Standing;
use crate::secret_names;
use crate::secrets::{Nothing, is_on};
use crate::state::AppState;

// ── What is held ─────────────────────────────────────────────────────

/// What a device holds under the lock's names, as a `setup` takes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Holds {
    /// The public key of the phrase that the device follows.
    pub follows: [u8; 32],
    /// The record of each opener that counts, whatever it asks, and whose it is: the
    /// phrase's, the person's own, and those of the devices that count.
    pub openers: Vec<(Named, [u8; 32])>,
    pub values: Values,
    /// The one date for the phrase's two words: the time that another node agreed to, or a
    /// second after the latest word that is held, whichever is later. Two devices' clocks can
    /// be fifteen minutes apart, and what is sealed under an earlier word does not count.
    /// `None` where no node agreed to a time yet.
    pub date: Option<u64>,
}

/// What the device whose key is `own` holds, by one read of it. The values are in the one order
/// ([`super::is_behind`]): of more than `SECRETS_MAX` the first are sealed again.
pub fn holds(conn: &Connection, own: &[u8; 32], when: When) -> Result<Holds, PersonError> {
    let standing = Standing::to_write(conn)?;
    let secret = standing.name_secret(conn, SECRETS_CHANNEL_NAME)?;
    let lock = Lock::of(&standing, &secret);
    let all = lock.in_order(conn, own)?;
    let latest = all.iter().map(|one| one.stands.place.2).max();
    let agreed = when.agreed.and_then(|at| u64::try_from(at).ok());
    let date = agreed.map(|at| at.max(latest.map_or(0, |word| word.saturating_add(1))));
    let named = |one: &Held| -> Named {
        let bytes = one.version.value.bytes();
        (one.version.name.clone(), bytes.to_vec())
    };
    let counts = |one: &&Held| {
        let stands = &one.stands;
        stands.what == What::Opener && (stands.is_the_persons || lock.counting.counts(&stands.by))
    };
    let openers = all.iter().filter(counts);
    let openers = openers.map(|one| (named(one), one.stands.by)).collect();
    let values = all
        .iter()
        .filter(|one| matches!(one.stands.what, What::Value | What::Removed));
    Ok(Holds {
        follows: lock.phrase_key,
        openers,
        values: Values::of(&lock.phrase_key, values.map(named))?,
        date,
    })
}

// ── All of it, or nothing ────────────────────────────────────────────

/// What became of what a `setup` made ([`keep`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AllKept {
    /// The device is an opener. Each value has its new seal but for these, which stay as they
    /// are: something later came meanwhile, no revision is left under the name, or it is dated
    /// more than a day after this machine's clock.
    Yes { left: Vec<(String, Kept)> },
    /// Nothing was kept, since this record was not.
    Not { name: String, why: Kept },
    /// It is not what a `setup` makes on this device. Nothing was kept.
    NotOne,
}

/// Keep what a `setup` made (`cordelia_crypto::native_lock::setup::set_up`), in its order,
/// and `block`, which this device's chip opens to the seed of the new opener.
///
/// **The two openers and the block are kept, or nothing is.** So no refusal takes away an
/// opener that worked, and there is no state between.
///
/// A value for which something later came since the command read them stays as it is, and is
/// named: else a thief who sets one name again and again would stop each `setup`. So does one
/// that is dated too far ahead: he can date one to the very day that is allowed, and then this
/// machine's clock is set back by a second. (Where that is a day behind in truth, the phrase's
/// own record comes first, and is refused.) But where a
/// device was removed meanwhile ([`Kept::ForAnother`]), each value has a copy for it: then
/// nothing is kept.
///
/// What is held is read once. Each record is judged as [`super::keep`] judges it.
pub fn keep(
    conn: &Connection,
    identity: &NodeIdentity,
    records: Vec<Named>,
    block: &[u8],
    when: When,
) -> Result<AllKept, PersonError> {
    // What ends the work early is undone as a failure is.
    let mut ended = None;
    let done = in_one(conn, || {
        let standing = Standing::to_write(conn)?;
        let secret = standing.name_secret(conn, SECRETS_CHANNEL_NAME)?;
        let lock = Lock::of(&standing, &secret);
        let Some(opener) = its_opener(&lock.phrase_key, &identity.public_key(), &records) else {
            ended = Some(AllKept::NotOne);
            return Err(PersonError::ChangedSincePrompt);
        };
        if block.is_empty() || block.len() > SECRET_CHIP_BLOCK_MAX_BYTES {
            ended = Some(AllKept::NotOne);
            return Err(PersonError::ChangedSincePrompt);
        }
        let mut keeping = Keeping::over(&lock, conn)?;
        let mut left = Vec::new();
        for (name, record) in records {
            let why = keeping.keeps(conn, identity, &name, record, when)?;
            let is_a_value = name.starts_with(SECRET_VALUE_PREFIX);
            match why {
                Kept::Yes => {}
                Kept::Not(Judged::NotLater | Judged::NotYet { .. })
                | Kept::OfALaterVersion
                | Kept::OutOfReach
                    if is_a_value =>
                {
                    left.push((name, why));
                }
                _ => {
                    ended = Some(AllKept::Not { name, why });
                    return Err(PersonError::ChangedSincePrompt);
                }
            }
        }
        let kept = format!("{} {}", hex::encode(opener), BASE64.encode(block));
        meta::set(conn, meta::SECRET_OPENER, &kept)?;
        Ok(AllKept::Yes { left })
    });
    match ended {
        Some(ended) => Ok(ended),
        None => done,
    }
}

/// The key of the opener that `records` make of the device whose key is `own`: `None` where
/// they are not what a `setup` makes there, the phrase's opener first, then that of the
/// device, which opens unasked, and then nothing but values.
fn its_opener(phrase_key: &[u8; 32], own: &[u8; 32], records: &[Named]) -> Option<[u8; 32]> {
    let ((of_the_phrase, _), rest) = records.split_first()?;
    let ((name, record), values) = rest.split_first()?;
    let opener = Opener::read(phrase_key, name, record)?;
    let word = opener.word();
    (of_the_phrase == SECRET_PHRASE_OPENER_NAME
        && word.device() == Some(own)
        && word.asks() == SECRET_ASKS_NOTHING
        && values.len() <= SECRETS_MAX
        && values
            .iter()
            .all(|(name, _)| name.starts_with(SECRET_VALUE_PREFIX)))
    .then(|| *word.opener())
}

/// This device's opener, as the last `setup` here left it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItsBlock {
    /// The opener's key.
    pub key: [u8; 32],
    /// What this device's chip opens to the opener's seed.
    pub block: Vec<u8>,
}

/// The block that this device keeps, and whose it is. The record that counts may be of
/// another key: another machine with this device's key was set up since, or the database is an
/// older one. Then this block opens nothing that is sealed now.
pub fn its_block(conn: &Connection) -> Result<Option<ItsBlock>, PersonError> {
    let Some(kept) = meta::get(conn, meta::SECRET_OPENER)? else {
        return Ok(None);
    };
    let read = || {
        let (key, block) = kept.split_once(' ')?;
        Some(ItsBlock {
            key: hex::decode(key).ok()?.try_into().ok()?,
            block: BASE64.decode(block).ok()?,
        })
    };
    Ok(read())
}

// ── The routes ───────────────────────────────────────────────────────

/// `POST /api/v1/secrets/setup/read`: bring the store up to what each relay holds, by a whole
/// pass that begins now, as a change of the person's devices does first
/// ([`carrying::fetched_at`]). It says of each relay whether it is connected, and whether the
/// pass read all of it, the channel of the secrets among it. **A relay that holds none of that
/// counts as read:** else no first `setup` would ever work.
///
/// A relay hands PUSH_BYTES_PER_PEER_PER_MINUTE, and the secrets come last. So one that is
/// connected and not read can be one whose memory is still on its way here.
///
/// A person turns secrets on, starts the node again, and runs this at once. So a relay that
/// is about to be connected is waited for, as a recovery waits for one. In all this takes
/// CARRY_READ_MAX_SECS at most.
pub async fn read(
    req: HttpRequest,
    state: web::Data<AppState>,
    _: web::Json<Nothing>,
) -> Result<HttpResponse, ApiError> {
    refuse_while_held(&req, &state)?;
    is_on(&state)?;
    let until = Instant::now() + Duration::from_secs(CARRY_READ_MAX_SECS);
    carrying::none_connected_until(&state, until).await;
    let fetched = carrying::fetched_at(&state, until).await;
    let relays = carrying::sessions(&state).await;
    let relays = relays.into_iter().map(|(relay, _)| relay);
    Ok(HttpResponse::Ok().json(json!({ "relays": said_of(relays, &fetched) })))
}

/// Each of `relays`, which the device is set up with, by what the pass gave, `fetched`: of
/// one that is not in that, it was not connected.
pub(super) fn said_of(
    relays: impl Iterator<Item = String>,
    fetched: &[(String, bool)],
) -> Vec<Json> {
    let one = |relay: String| {
        let at = fetched.iter().find(|(at, _)| *at == relay);
        let (connected, read) = (at.is_some(), at.is_some_and(|(_, read)| *read));
        json!({ "relay": relay, "connected": connected, "read": read })
    };
    relays.map(one).collect()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Asks {
    /// Whether the records of the values are asked for, and the date with them.
    pub values: bool,
}

/// `POST /api/v1/secrets/setup/held`: this device, the phrase that it follows, and the record of
/// each opener that counts, with the name of its device. And how many values there are, and
/// how many records of this device's no relay was sent.
///
/// With `values`, the records of the first of them, the names of the others, and the date
/// for the phrase's words. Then it refuses where no other node agreed to this machine's clock.
pub async fn held(
    req: HttpRequest,
    state: web::Data<AppState>,
    asked: web::Json<Asks>,
) -> Result<HttpResponse, ApiError> {
    refuse_while_held(&req, &state)?;
    is_on(&state)?;
    blocking(state, move |state| {
        let own = state.identity.public_key();
        let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
        let holds = holds(&db, &own, When::of(state)).map_err(refused)?;
        let mut openers = Vec::new();
        for (named, whose) in &holds.openers {
            let is_another = *whose != own && *whose != holds.follows;
            let device = match is_another {
                true => Some(look::device_shown(&db, whose).map_err(refused)?.named()),
                false => None,
            };
            let mut opener = as_json(named);
            opener["device"] = json!(device);
            openers.push(opener);
        }
        let of_the_lock = secret_names::sent_nowhere_of(&db, &state.identity, is_judged);
        let values = &holds.values;
        // Of the others how many each device set, for a person: a thief can plant hundreds.
        let mut more = Vec::new();
        if !values.others.is_empty() {
            let seen = super::values::seen(&db, &own).map_err(refused)?;
            for (setter, count) in seen.iter().flat_map(|seen| seen.list().1) {
                let set_by = super::values::who(&db, setter)?;
                more.push(json!({ "set_by": set_by, "count": count }));
            }
        }
        let mut answer = json!({
            "device": hex::encode(own), "phrase": hex::encode(holds.follows),
            "openers": openers, "count": values.first.len() + values.others.len(), "more": more,
            "sent_nowhere": of_the_lock.map_err(refused)?,
        });
        if asked.values {
            let no_time = || ApiError::Conflict(NO_AGREED_TIME.into());
            answer["date"] = holds.date.ok_or_else(no_time)?.into();
            answer["values"] = values.first.iter().map(as_json).collect();
            answer["others"] = json!(values.others);
        }
        Ok(answer)
    })
    .await
}

pub(super) fn as_json((name, record): &Named) -> Json {
    json!({ "name": name, "record": BASE64.encode(record) })
}

/// What is said where no other node agreed to this machine's clock (rule 4).
pub(super) const NO_AGREED_TIME: &str = "No relay has checked the clock of this machine yet, so nothing was \
                              changed. Run cordelia status. Then run cordelia secret setup again.";

/// A record, as a command hands it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub name: String,
    /// In base64.
    pub record: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Keeps {
    pub records: Vec<Record>,
    /// What the chip gave back for the seed, in base64.
    pub block: String,
}

/// `POST /api/v1/secrets/setup/keep`: keep what the command made, all of it at once ([`keep`]).
/// It names each value that was left, and why. Its body may be longer than another's
/// (`SECRET_SETUP_BODY_MAX_BYTES`).
pub async fn keep_all(
    req: HttpRequest,
    state: web::Data<AppState>,
    asked: web::Json<Keeps>,
) -> Result<HttpResponse, ApiError> {
    refuse_while_held(&req, &state)?;
    is_on(&state)?;
    blocking(state, move |state| {
        let not_one = || ApiError::BadRequest(NOT_ONE.into());
        let bytes = |text: &str| BASE64.decode(text).map_err(|_| not_one());
        let asked = asked.into_inner();
        let mut records = Vec::with_capacity(asked.records.len());
        for one in asked.records {
            records.push((one.name, bytes(&one.record)?));
        }
        let block = bytes(&asked.block)?;
        let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
        let when = When::of(state);
        let kept = keep(&db, &state.identity, records, &block, when);
        drop(db);
        match kept.map_err(refused)? {
            AllKept::Yes { left } => {
                state.own_channels.written();
                let left = left.iter().map(|(name, why)| {
                    let why = match why {
                        Kept::OfALaterVersion => "newer",
                        Kept::OutOfReach => "out_of_reach",
                        Kept::Not(Judged::NotYet { .. }) => "ahead",
                        _ => "later",
                    };
                    json!({ "name": name, "why": why })
                });
                Ok(json!({ "left": left.collect::<Vec<Json>>() }))
            }
            AllKept::Not { why, .. } => {
                let says = not_kept_says(why, when.agreed.is_some());
                Err(ApiError::Conflict(says.into()))
            }
            AllKept::NotOne => Err(not_one()),
        }
    })
    .await
}

const NOT_ONE: &str = "That is not what cordelia secret setup makes on this device.";

/// Why nothing was kept, and the next step. `has_time` is whether another node agreed to this
/// machine's clock: a node that was started again since it gave what it holds has none yet.
pub(super) fn not_kept_says(why: Kept, has_time: bool) -> &'static str {
    match why {
        Kept::Not(Judged::NotYet { .. }) if !has_time => NO_AGREED_TIME,
        Kept::ForAnother => {
            "One of your devices was removed while this command ran, so nothing was changed. Run \
             cordelia secret setup again."
        }
        Kept::Not(Judged::NotLater) => {
            "Another cordelia secret setup ran at the same time, so nothing was changed. Run \
             cordelia secret setup again."
        }
        Kept::Not(Judged::NotYet { .. }) => {
            "The clock of this machine is more than a day behind, so nothing was changed. Set the \
             clock. Then run cordelia secret setup again."
        }
        Kept::NoRoom => {
            "Seven other devices open your secrets, and there is no place for one more. Nothing \
             was changed. Run cordelia devices, and remove one that you no longer use."
        }
        Kept::OutOfReach => {
            "No relay takes this device as one that opens your secrets, so nothing was changed. \
             Somebody can have a copy of its files. Remove this device, and add it again."
        }
        Kept::Yes | Kept::Not(_) | Kept::OfALaterVersion => {
            "The node did not take what this command made, so nothing was changed. Update \
             Cordelia on this device. Then run cordelia secret setup again."
        }
    }
}
