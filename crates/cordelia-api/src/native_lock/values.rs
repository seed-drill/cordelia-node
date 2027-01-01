//! The node's half of `cordelia secret set`, and of `rm` of a value that Cordelia keeps itself
//! (decision 2026-12-22 (native lock), rules 3 and 5).
//!
//! **Such a value stands nowhere else.** So nothing here takes the place of one, or takes one
//! away, but what a person was shown: the one call that changes it says what that was, by the
//! hash of its record, and the node compares it in the transaction that writes ([`changes`]).
//!
//! No route here takes a value, and none has one to give. The command seals it, in the short
//! process that has this device's seed.

use actix_web::{HttpRequest, HttpResponse, web};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use rusqlite::Connection;
use serde::Deserialize;
use serde_json::{Value as Json, json};

use cordelia_core::protocol::{
    SECRET_ASKS_NOTHING, SECRET_VALUE_PREFIX, SECRETS_CHANNEL_NAME, SECRETS_MAX,
};
use cordelia_core::secrets::SecretName;
use cordelia_crypto::identity::NodeIdentity;
use cordelia_crypto::native_lock::setup::Named;
use cordelia_crypto::native_lock::{Judged, Native, Opener, What};

use super::setup::{as_json, its_block};
use super::{Held, Kept, Lock, When, keep};
use crate::commands::refused;
use crate::error::ApiError;
use crate::held::refuse_while_held;
use crate::leaks::Whose;
use crate::look;
use crate::person::{PersonError, in_one};
use crate::publish::Standing;
use crate::secret_names;
use crate::secrets::{OneName, Rows, has_a_row, is_on, known, not_of_its_set, shown};
use crate::state::AppState;

/// The whole name of the entry that holds the value of `name`.
pub fn entry_of(name: &SecretName) -> String {
    format!("{SECRET_VALUE_PREFIX}{name}")
}

// ── How this device stands ───────────────────────────────────────────

/// Whether this device opens the secrets that Cordelia keeps itself: **the one answer** for
/// `set`, `rm`, a run and `list`. The chip is not asked, so that it still opens what it kept is
/// not said.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Here {
    Opens(AsOpener),
    /// Only `cordelia secret setup` helps. It has no opener under the phrase that the device
    /// follows, as where that is a new one. Or what its chip keeps is of another opener than
    /// the record has, as in an older database, or where another machine with this device's
    /// key was set up since.
    #[default]
    IsNotSetUp,
    /// It was set up, and seven others were before it: nothing is sealed to it until there is
    /// a place.
    HasNoPlace,
}

/// What a device needs that opens and sets values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsOpener {
    /// What this device's chip opens to its seed.
    pub block: Vec<u8>,
    /// The public key of the phrase that it follows.
    pub follows: [u8; 32],
    /// The record of each opener that a value is sealed to now, this device's own among them,
    /// and whose it is.
    pub openers: Vec<(Named, [u8; 32])>,
}

/// `read` of the lock as this device holds it: for one that follows no phrase, what is so where
/// there is nothing.
fn of_the_lock<T: Default>(
    conn: &Connection,
    read: impl FnOnce(&Lock) -> Result<T, PersonError>,
) -> Result<T, PersonError> {
    let standing = match Standing::of(conn) {
        Ok(standing) => standing,
        Err(PersonError::FollowsNoPhrase) => return Ok(T::default()),
        Err(e) => return Err(e),
    };
    let secret = standing.name_secret(conn, SECRETS_CHANNEL_NAME)?;
    read(&Lock::of(&standing, &secret))
}

/// How the device whose key is `own` stands.
pub fn here(conn: &Connection, own: &[u8; 32]) -> Result<Here, PersonError> {
    let Some(its) = its_block(conn)? else {
        return Ok(Here::IsNotSetUp);
    };
    of_the_lock(conn, |lock| {
        let all = lock.all(conn)?;
        let is_its = |opener: &Opener| {
            let word = opener.word();
            word.device() == Some(own) && *word.opener() == its.key
        };
        let sealed_to = lock.openers(&all, SECRET_ASKS_NOTHING);
        if sealed_to.iter().any(is_its) {
            let mut openers = Vec::new();
            for opener in sealed_to {
                let name = opener.word().entry_name(&lock.phrase_key)?;
                let record = all.iter().find(|one| one.version.name == name);
                let record = record.map(|one| one.version.value.bytes().to_vec());
                openers.extend(record.map(|it| ((name, it), *opener.word().whose())));
            }
            return Ok(Here::Opens(AsOpener {
                block: its.block,
                follows: lock.phrase_key,
                openers,
            }));
        }
        let was_set_up = |one: &Held| {
            let (name, record) = (&one.version.name, one.version.value.bytes());
            Opener::read(&lock.phrase_key, name, record).is_some_and(|it| is_its(&it))
        };
        Ok(
            match lock.counting.counts(own) && all.iter().any(was_set_up) {
                true => Here::HasNoPlace,
                false => Here::IsNotSetUp,
            },
        )
    })
}

// ── What is under a name ─────────────────────────────────────────────

/// What counts under a secret's name among the values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Under {
    /// Of its record: by this a person's command says what it showed.
    pub hash: [u8; 32],
    pub date: u64,
    /// The device that set it, or that removed the name.
    pub set_by: [u8; 32],
    /// Whether the name was removed: there is no value then.
    pub is_removed: bool,
    /// Whether it asks for what this version does not know: then no command here writes over it.
    pub is_of_a_later_version: bool,
}

impl Under {
    fn of(held: &Held) -> Option<Self> {
        let stands = &held.stands;
        Some(Self {
            hash: stands.place.3?,
            date: stands.place.1,
            set_by: stands.by,
            is_removed: stands.what == What::Removed,
            is_of_a_later_version: stands.is_of_a_later_version(),
        })
    }

    /// The hash of a value that a person is shown: none of a name that was removed.
    fn shown(&self) -> Option<[u8; 32]> {
        (!self.is_removed).then_some(self.hash)
    }
}

/// What is under `name`.
pub fn under(conn: &Connection, name: &SecretName) -> Result<Option<Under>, PersonError> {
    of_the_lock(conn, |lock| {
        let held = lock.held(conn, &lock.slot_of(&entry_of(name))?)?;
        Ok(held.as_ref().and_then(Under::of))
    })
}

/// Whether Cordelia keeps a value under `name` itself.
pub fn is_kept(conn: &Connection, name: &SecretName) -> Result<bool, PersonError> {
    Ok(under(conn, name)?.is_some_and(|it| !it.is_removed))
}

/// Whether there are `SECRETS_MAX` values without one of `name`.
pub fn is_full(conn: &Connection, name: &SecretName) -> Result<bool, PersonError> {
    let name = entry_of(name);
    of_the_lock(conn, |lock| {
        let all = lock.all(conn)?;
        let others = all.iter().filter(|one| one.version.name != name);
        let values = others.filter(|one| one.stands.what == What::Value);
        Ok(values.count() >= SECRETS_MAX)
    })
}

// ── A value that is set, or taken away ───────────────────────────────

/// What a person's command changes under a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    Sets,
    Removes,
}

/// What became of it ([`changes`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Changed {
    Yes,
    /// Another value stands under the name than the person was shown, or one where there was
    /// none, or none any more. Nothing was written.
    NotAsShown,
    /// Nothing was written.
    Not(Kept),
}

/// Keep `record` under `name`, where what stands there is still what the person was `shown`, by
/// the hash of its record: `None` for no value.
///
/// **The comparison and the writing are one.** Another device's value can come in while a person
/// types theirs, and [`keep`] goes by the dates alone: it would take the place of one that
/// nobody saw, and that one stands nowhere else.
pub fn changes(
    conn: &Connection,
    identity: &NodeIdentity,
    name: &SecretName,
    shown: Option<[u8; 32]>,
    (change, record): (Change, Vec<u8>),
    when: When,
) -> Result<Changed, PersonError> {
    in_one(conn, || {
        let there = under(conn, name)?;
        if there.as_ref().and_then(Under::shown) != shown {
            return Ok(Changed::NotAsShown);
        }
        let entry = entry_of(name);
        let phrase_key = Standing::to_write(conn)?.held.following.phrase_key;
        let does = Native::read(&phrase_key, &entry, &record).map(|it| match it.is_removed() {
            true => Change::Removes,
            false => Change::Sets,
        });
        if does != Some(change) {
            return Ok(Changed::Not(Kept::Not(Judged::DoesNotStand)));
        }
        Ok(match keep(conn, identity, &entry, record, when)? {
            Kept::Yes => Changed::Yes,
            // Something later came under the name since the command asked for the date.
            Kept::Not(Judged::NotLater) => Changed::NotAsShown,
            not => Changed::Not(not),
        })
    })
}

/// Why nothing was changed, and the next step. `has_time` is whether another node agreed to
/// this machine's clock.
pub(crate) fn not_changed_says(why: Kept, has_time: bool) -> &'static str {
    match why {
        Kept::Not(Judged::NotYet { .. }) if !has_time => NO_CHECKED_CLOCK,
        // What is replaced can be dated a day ahead of this clock, and no more.
        Kept::Not(Judged::NotYet { .. }) => {
            "The value that is there is dated a day ahead of the clock of this machine, so \
             nothing was changed. Run the same command again in a few minutes."
        }
        Kept::ForAnother => {
            "Your devices changed while this command ran, so nothing was changed. Run the same \
             command again."
        }
        Kept::NoRoom => crate::secrets::NO_ROOM,
        Kept::OfALaterVersion => crate::secrets::NEEDS_A_NEWER_VERSION,
        Kept::OutOfReach => crate::secrets::OUT_OF_REACH,
        Kept::Yes | Kept::Not(_) => {
            "The node did not take what this command made, so nothing was changed. Update \
             Cordelia on this device. Then run the same command again."
        }
    }
}

/// What is said where no node checked this machine's clock, or where it does not agree with
/// what one said ([`crate::state::SyncControl::checked_now`]).
pub const NO_CHECKED_CLOCK: &str = "No relay has checked the clock of this machine since it \
                                    started or woke. Run cordelia status. Then run the same \
                                    command again. Nothing was changed.";

// ── The routes ───────────────────────────────────────────────────────

/// `POST /api/v1/secrets/value/held`: what `set` and `rm` go by, of one name. They ask twice:
/// first for what a person is shown, and again once the value is typed or the yes was said, for
/// the `date`.
///
/// - `stands`, and `opener` where this device opens ([`here`]);
/// - `value`, where Cordelia keeps one under the name, or a newer version's removal of one is
///   there, and `reference`, where the name points to a vault;
/// - `is_full`, where there are `SECRETS_MAX` other values;
/// - `looked_for`, whether the leak check knows a value of the name;
/// - `date`, what a new value is dated, or its removal: this machine's clock, or a second after
///   what is there, whichever is later. Nothing where no node checked that clock.
///
/// It is answered with secrets off too, for `rm` (rule 10 of the other record).
pub async fn held(
    req: HttpRequest,
    state: web::Data<AppState>,
    asked: web::Json<OneName>,
) -> Result<HttpResponse, ApiError> {
    refuse_while_held(&req, &state)?;
    let name = SecretName::of(&asked.name).map_err(not_of_its_set)?;
    let own = state.identity.public_key();
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    let device = |whose: &[u8; 32]| -> Result<Json, ApiError> {
        let is_another = *whose != own;
        let named = is_another.then(|| look::device_shown(&db, whose));
        Ok(json!(
            named.transpose().map_err(refused)?.map(|it| it.named())
        ))
    };
    let (stands, opener) = match here(&db, &own).map_err(refused)? {
        Here::IsNotSetUp => ("is_not_set_up", Json::Null),
        Here::HasNoPlace => ("has_no_place", Json::Null),
        Here::Opens(it) => {
            let mut openers = Vec::new();
            for (named, whose) in &it.openers {
                let mut opener = as_json(named);
                // The phrase is no device, and is asked for no name.
                if *whose != it.follows {
                    opener["device"] = json!({ "named": device(whose)? });
                }
                openers.push(opener);
            }
            let opener = json!({
                "block": BASE64.encode(&it.block), "phrase": hex::encode(it.follows),
                "openers": openers,
            });
            ("opens", opener)
        }
    };
    let under = under(&db, &name).map_err(refused)?;
    let value = under.filter(|it| !it.is_removed || it.is_of_a_later_version);
    let value = value.map(|it| -> Result<Json, ApiError> {
        Ok(json!({
            "hash": hex::encode(it.hash), "date": it.date, "set_by": device(&it.set_by)?,
            "newer": it.is_of_a_later_version,
        }))
    });
    let reference = secret_names::of(&db, &name).map_err(refused)?;
    let reference = reference.map(|it| shown(&state, &db, &it)).transpose()?;
    let now = state.sync_control.checked_now();
    let date = now.and_then(|now| u64::try_from(now).ok());
    let after = under.map_or(0, |it| it.date.saturating_add(1));
    Ok(HttpResponse::Ok().json(json!({
        "stands": stands, "opener": opener, "value": value.transpose()?,
        "reference": reference, "is_full": is_full(&db, &name).map_err(refused)?,
        "date": date.map(|now| now.max(after)),
        "looked_for": state.secrets.leaks.looks_for().contains(&Whose::Secret(name)),
        "sync": secret_names::sync(&db).map_err(refused)?,
    })))
}

/// A record of a value, or that a name was removed, in the place of what the person was shown.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InItsPlace {
    /// The hash of the record of the value that they were shown, in hex, as `held` gave it.
    /// `null` where there was none.
    pub shown: Option<String>,
    /// In base64.
    pub record: String,
}

impl InItsPlace {
    /// Change what is under `name` by it ([`changes`]), or say why not.
    pub(crate) fn changes(
        &self,
        state: &AppState,
        conn: &Connection,
        name: &SecretName,
        change: Change,
    ) -> Result<(), ApiError> {
        let not_one = || ApiError::BadRequest(NOT_ONE.into());
        let hash = |text: &String| -> Option<[u8; 32]> { hex::decode(text).ok()?.try_into().ok() };
        let shown = self
            .shown
            .as_ref()
            .map(|text| hash(text).ok_or_else(not_one));
        let record = BASE64.decode(&self.record).map_err(|_| not_one())?;
        let (when, own) = (When::of(state), &state.identity);
        let changed = changes(conn, own, name, shown.transpose()?, (change, record), when);
        let says = match changed.map_err(refused)? {
            Changed::Yes => return Ok(()),
            Changed::NotAsShown => crate::secrets::NOT_AS_SHOWN,
            Changed::Not(why) => not_changed_says(why, when.agreed.is_some()),
        };
        Err(ApiError::Conflict(says.into()))
    }
}

const NOT_ONE: &str = "That is not what cordelia secret set or rm makes on this device.";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sets {
    pub name: String,
    pub value: InItsPlace,
    /// Whether the value is too short to be looked for.
    pub short: bool,
    pub rows: Rows,
}

/// `POST /api/v1/secrets/value/set`: keep a value under a name, in the place of what the person
/// was shown, and have the leak check know it, in memory alone (rule 5). **Both, or nothing.**
///
/// What was there can be the only copy of a value, and the person has said yes to that. Going
/// back to the version from before an upgrade would bring it back, so the copy of the database
/// from then goes.
pub async fn set(
    req: HttpRequest,
    state: web::Data<AppState>,
    asked: web::Json<Sets>,
) -> Result<HttpResponse, ApiError> {
    refuse_while_held(&req, &state)?;
    is_on(&state)?;
    let name = SecretName::of(&asked.name).map_err(not_of_its_set)?;
    has_a_row(&asked.rows, &name, asked.short)?;
    let mut db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    let storage = |e: rusqlite::Error| ApiError::Internal(e.to_string());
    let all = db.transaction().map_err(storage)?;
    if secret_names::of(&all, &name).map_err(refused)?.is_some() {
        return Err(ApiError::Conflict(crate::secrets::NOT_AS_SHOWN.into()));
    }
    asked.value.changes(&state, &all, &name, Change::Sets)?;
    known(&state, &all, &asked.rows)?;
    let whose = Whose::Secret(name);
    state.secrets.leaks.is_kept(&all, &whose)?;
    if asked.value.shown.is_some() {
        cordelia_storage::before_step::taken_away(&all);
    }
    all.commit().map_err(storage)?;
    state.own_channels.written();
    Ok(HttpResponse::Ok().json(json!({})))
}
