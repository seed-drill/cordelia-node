//! The node's half of `cordelia secret set`, and of `rm` of a value that Cordelia keeps itself
//! (decision 2026-12-22 (native lock), rules 3 and 5).
//!
//! **Such a value stands nowhere else.** So nothing here takes the place of one, or takes one
//! away, but what a person was shown: the one call that changes it says what that was, by the
//! hash of its record, and the node compares it in the transaction that writes ([`changes`]).
//!
//! No route here takes a value, and none has one to give. The command seals it, in the short
//! process that has this device's seed.

use std::collections::{BTreeMap, BTreeSet};

use actix_web::{HttpRequest, HttpResponse, web};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use rusqlite::Connection;
use serde::Deserialize;
use serde_json::{Value as Json, json};

use cordelia_core::protocol::{
    SECRET_ASKS_NOTHING, SECRET_VALUE_PREFIX, SECRETS_CHANNEL_NAME, SECRETS_MAX,
};
use cordelia_core::secrets::{Kept as Points, SecretName};
use cordelia_crypto::entry::Link;
use cordelia_crypto::identity::NodeIdentity;
use cordelia_crypto::native_lock::setup::Named;
use cordelia_crypto::native_lock::{Judged, Native, Opener, Stands, What};
use cordelia_storage::secrets as names_kept;

use super::setup::{ItsBlock, as_json, its_block};
use super::{Held, Kept, Lock, When, keep, secret_of};
use crate::commands::refused;
use crate::error::ApiError;
use crate::held::refuse_while_held;
use crate::leaks::Whose;
use crate::look;
use crate::person::{PersonError, in_one};
use crate::publish::Standing;
use crate::secret_names::{self, Done};
use crate::secrets::{OneName, Parts, Rows, has_a_row, is_on, known, not_of_its_set, shown};
use crate::state::AppState;

/// The whole name of the entry that holds the value of `name`.
pub fn entry_of(name: &SecretName) -> String {
    format!("{SECRET_VALUE_PREFIX}{name}")
}

// ── How this device stands ───────────────────────────────────────────

/// Whether this device opens the secrets that Cordelia keeps itself: **the one answer** for
/// `set`, `rm`, a run and `list`. The chip is not asked, so that it still opens what it kept is
/// not said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Here {
    Opens(AsOpener),
    /// Only `cordelia secret setup` helps. It has no opener under the phrase that the device
    /// follows, as where that is a new one. Or what its chip keeps is of another opener than
    /// the record has, as in an older database, or where another machine with this device's
    /// key was set up since.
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

/// What counts under the lock's names on this device, read once for all that is asked of it:
/// a thief can have filled some 1,800 places, and each is opened and its signatures checked.
pub struct Seen {
    /// Of the phrase that the device follows.
    pub(super) phrase_key: [u8; 32],
    own: [u8; 32],
    /// What this device's chip keeps, where it was set up.
    its: Option<ItsBlock>,
    /// In the one order ([`super::is_behind`]): the first values are this device's own.
    all: Vec<Held>,
    /// Whom a value is sealed to now.
    sealed_to: Vec<Opener>,
    /// The keys that count, of all that set something or whose an opener is.
    counting: BTreeSet<[u8; 32]>,
}

/// `read` of the lock as this device holds it: nothing for one that follows no phrase, which has
/// no value and no opener.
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

/// What the device whose key is `own` holds: `None` where it follows no phrase.
pub fn seen(conn: &Connection, own: &[u8; 32]) -> Result<Option<Seen>, PersonError> {
    let its = its_block(conn)?;
    of_the_lock(conn, |lock| {
        let all = lock.in_order(conn, own)?;
        let whose = all.iter().map(|one| one.stands.by);
        Ok(Some(Seen {
            phrase_key: lock.phrase_key,
            own: *own,
            sealed_to: lock.openers(&all, SECRET_ASKS_NOTHING),
            counting: whose.filter(|key| lock.counting.counts(key)).collect(),
            its,
            all,
        }))
    })
}

/// How the device whose key is `own` stands.
pub fn here(conn: &Connection, own: &[u8; 32]) -> Result<Here, PersonError> {
    Ok(seen(conn, own)?.map_or(Here::IsNotSetUp, |seen| seen.here()))
}

impl Seen {
    fn is_its(&self, opener: &Opener) -> bool {
        let word = opener.word();
        let its = self.its.as_ref().map(|its| its.key);
        word.device() == Some(&self.own) && Some(*word.opener()) == its
    }

    fn held(&self, entry: &str) -> Option<&Held> {
        self.all.iter().find(|one| one.version.name == entry)
    }

    /// How this device stands.
    pub fn here(&self) -> Here {
        let Some(its) = &self.its else {
            return Here::IsNotSetUp;
        };
        if self.sealed_to.iter().any(|one| self.is_its(one)) {
            let openers = self.sealed_to.iter().filter_map(|opener| {
                let name = opener.word().entry_name(&self.phrase_key).ok()?;
                let record = self.held(&name)?.version.value.bytes().to_vec();
                Some(((name, record), *opener.word().whose()))
            });
            return Here::Opens(AsOpener {
                block: its.block.clone(),
                follows: self.phrase_key,
                openers: openers.collect(),
            });
        }
        let was_set_up = |one: &Held| {
            let (name, record) = (&one.version.name, one.version.value.bytes());
            Opener::read(&self.phrase_key, name, record).is_some_and(|it| self.is_its(&it))
        };
        match self.counting.contains(&self.own) && self.all.iter().any(was_set_up) {
            true => Here::HasNoPlace,
            false => Here::IsNotSetUp,
        }
    }

    /// What is under `name`.
    pub fn under(&self, name: &SecretName) -> Option<Under> {
        self.held(&entry_of(name)).and_then(Under::of)
    }

    /// The record of the value of `name`.
    pub fn record(&self, name: &SecretName) -> Option<&[u8]> {
        let held = self.held(&entry_of(name))?;
        Some(held.version.value.bytes())
    }

    /// The slots of all that is held, for a reading of the channel's other names beside this.
    pub fn slots(&self) -> BTreeSet<[u8; 32]> {
        self.all.iter().map(|held| held.entry.slot).collect()
    }

    /// Every value, those that this device set first.
    pub(super) fn values(&self) -> impl Iterator<Item = (SecretName, Under, &Held)> {
        self.all.iter().filter_map(|held| {
            let under = Under::of(held).filter(|it| !it.is_removed)?;
            Some((secret_of(&held.version.name)?, under, held))
        })
    }

    /// Every name that was removed, and is not forgotten yet.
    pub(super) fn removed_names(&self) -> impl Iterator<Item = (SecretName, Under)> {
        self.all.iter().filter_map(|held| {
            let under = Under::of(held).filter(|it| it.is_removed)?;
            Some((secret_of(&held.version.name)?, under))
        })
    }

    /// Whether there are `SECRETS_MAX` values without one of `name`.
    pub fn is_full(&self, name: &SecretName) -> bool {
        self.values().filter(|(other, ..)| other != name).count() >= SECRETS_MAX
    }

    /// The first `SECRETS_MAX` values, each with whether it has a copy for this device. **Of the
    /// others only how many each device set,** the one with the most first: a thief can plant
    /// hundreds, and a person cannot read past them to their own.
    pub fn list(&self) -> (Vec<Listed>, Vec<(Setter, usize)>) {
        let own = self.its.as_ref().map(|its| &its.key);
        let (mut first, mut more) = (Vec::new(), BTreeMap::<[u8; 32], usize>::new());
        for (name, under, held) in self.values() {
            if first.len() >= SECRETS_MAX {
                *more.entry(under.set_by).or_default() += 1;
                continue;
            }
            let record = held.version.value.bytes();
            let value = Native::read(&self.phrase_key, &held.version.name, record);
            first.push(Listed {
                name,
                under,
                has_a_copy: value.is_some_and(|it| it.sealed_to().any(|to| Some(to) == own)),
            });
        }
        let more = more
            .into_iter()
            .map(|(by, count)| (self.setter(&by), count));
        let mut more: Vec<_> = more.collect();
        more.sort_by_key(|(_, count)| std::cmp::Reverse(*count));
        (first, more)
    }

    /// Whose `key` is, which set a value.
    pub fn setter(&self, key: &[u8; 32]) -> Setter {
        let is_the_persons =
            |one: &Held| one.stands.what == What::Opener && one.stands.is_the_persons;
        match key {
            key if *key == self.own => Setter::ThisDevice,
            key if *key == self.phrase_key => Setter::ThePhrase,
            key if self.counting.contains(key) => Setter::Another(*key),
            // A key of the person's own, which a later version can have set up, is no device.
            key if self
                .all
                .iter()
                .any(|one| one.stands.by == *key && is_the_persons(one)) =>
            {
                Setter::Another(*key)
            }
            key => Setter::Removed(*key),
        }
    }
}

/// One value, as `list` shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    pub name: SecretName,
    pub under: Under,
    /// Whether it is sealed to this device's opener. That says not that the chip still opens it,
    /// nor that a thief put no rubbish there.
    pub has_a_copy: bool,
}

/// Who set a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Setter {
    ThisDevice,
    ThePhrase,
    Another([u8; 32]),
    /// A device that does not count any more. What it set since is a thief's.
    Removed([u8; 32]),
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

/// What is under `name`: of one name, with no other read.
pub fn under(conn: &Connection, name: &SecretName) -> Result<Option<Under>, PersonError> {
    of_the_lock(conn, |lock| {
        let held = lock.held(conn, &lock.slot_of(&entry_of(name))?)?;
        Ok(held.as_ref().and_then(Under::of))
    })
}

/// What counts under `name`, as the judge reads it.
pub(crate) fn counts(conn: &Connection, name: &SecretName) -> Result<Option<Stands>, PersonError> {
    of_the_lock(conn, |lock| {
        let held = lock.held(conn, &lock.slot_of(&entry_of(name))?)?;
        Ok(held.map(|held| held.stands))
    })
}

/// Whether Cordelia keeps a value under `name` itself.
pub fn is_kept(conn: &Connection, name: &SecretName) -> Result<bool, PersonError> {
    Ok(under(conn, name)?.is_some_and(|it| !it.is_removed))
}

/// The names of all that is kept, those that the device whose key is `own` set first.
pub fn names(conn: &Connection, own: &[u8; 32]) -> Result<Vec<SecretName>, PersonError> {
    let seen = seen(conn, own)?;
    let names = seen.iter().flat_map(Seen::values).map(|(name, ..)| name);
    Ok(names.collect())
}

/// When each value, or the removal of one, came to this device that one of `keys` set, with that
/// key, as far as this device has it noted for the cut of a removal. What a person is told of
/// each device counts it beside the versions in their folders.
pub(crate) fn arrivals_of(
    conn: &Connection,
    keys: &[[u8; 32]],
) -> Result<Vec<([u8; 32], i64)>, PersonError> {
    let whose: BTreeMap<[u8; 16], [u8; 32]> = keys
        .iter()
        .map(|key| (Link::signer_of(key), *key))
        .collect();
    of_the_lock(conn, |lock| {
        let (channel, mut came) = (lock.channel()?, Vec::new());
        for held in lock.all(conn)? {
            if secret_of(&held.version.name).is_none() {
                continue;
            }
            let (events, _) =
                cordelia_storage::arrivals::of_file(conn, &channel, &held.entry.slot)?;
            for event in events {
                let by = event
                    .arrivals
                    .iter()
                    .filter_map(|one| whose.get(&one.signer));
                came.extend(by.map(|key| (*key, event.stored_at)));
            }
        }
        Ok(came)
    })
}

// ── A name that was a vault's here ───────────────────────────────────

/// Whether the value of `name` waits for a person's yes: the name last ran here as a vault's, or
/// was added as one, and has a kept value now (decision 2026-12-22 (secrets), rule 8). Else a
/// thief who has a stolen opener would have each program of the person's get his value, with one
/// line that says so.
pub fn waits(conn: &Connection, name: &SecretName) -> Result<bool, PersonError> {
    let here = names_kept::here(conn, name)?;
    Ok(here.is_some_and(|here| here.entry != names_kept::KEPT_ITSELF))
}

/// A person says yes on this device to the value that Cordelia keeps under `name`, which they
/// were shown by the hash of its record.
pub fn accept(conn: &Connection, name: &SecretName, shown: &[u8; 32]) -> Result<Done, PersonError> {
    let is_shown = under(conn, name)?.and_then(|it| it.shown()) == Some(*shown);
    if !is_shown || !waits(conn, name)? {
        return Ok(Done::NotAsShown);
    }
    is_the_yes(conn, name)?;
    Ok(Done::Yes)
}

/// From here on the name stands for the value that Cordelia keeps, on this device. So it waits
/// for a yes where it comes to point to a vault.
fn is_the_yes(conn: &Connection, name: &SecretName) -> Result<(), PersonError> {
    Ok(names_kept::stands_for(
        conn,
        name,
        names_kept::KEPT_ITSELF,
        false,
    )?)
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
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    let seen = seen(&db, &state.identity.public_key()).map_err(refused)?;
    let under = seen.as_ref().and_then(|seen| seen.under(&name));
    let value = match &seen {
        Some(seen) => value_shown(&db, seen, &name)?,
        None => Json::Null,
    };
    let reference = secret_names::of(&db, &name).map_err(refused)?;
    let reference = reference.map(|it| shown(&state, &db, &it)).transpose()?;
    let now = state.sync_control.checked_now();
    let date = now.and_then(|now| u64::try_from(now).ok());
    let after = under.map_or(0, |it| it.date.saturating_add(1));
    let mut answer = stands(&db, seen.as_ref())?;
    answer["value"] = value;
    answer["reference"] = json!(reference);
    answer["is_full"] = seen.is_some_and(|seen| seen.is_full(&name)).into();
    answer["date"] = json!(date.map(|now| now.max(after)));
    answer["looked_for"] = {
        let whose = Whose::Secret(name);
        state.secrets.leaks.looks_for().contains(&whose).into()
    };
    answer["sync"] = secret_names::sync(&db).map_err(refused)?.into();
    Ok(HttpResponse::Ok().json(answer))
}

/// How this device stands, as a command reads it: `stands`, and `opener` where it opens.
pub(crate) fn stands(conn: &Connection, seen: Option<&Seen>) -> Result<Json, ApiError> {
    let it = match seen.map_or(Here::IsNotSetUp, Seen::here) {
        Here::IsNotSetUp => return Ok(json!({ "stands": "is_not_set_up", "opener": null })),
        Here::HasNoPlace => return Ok(json!({ "stands": "has_no_place", "opener": null })),
        Here::Opens(it) => it,
    };
    let mut openers = Vec::new();
    for (named, whose) in &it.openers {
        let mut opener = as_json(named);
        // The phrase is no device, and is asked for no name.
        if *whose != it.follows {
            let of = seen.map(|seen| seen.setter(whose));
            opener["device"] = of.map(|of| who(conn, of)).transpose()?.into();
        }
        openers.push(opener);
    }
    Ok(json!({ "stands": "opens", "opener": {
        "block": BASE64.encode(&it.block), "phrase": hex::encode(it.follows), "openers": openers,
    } }))
}

/// The value under `name` as a command shows it: `null` where Cordelia keeps none. A newer
/// version's removal of one is shown too, since no command of this version writes over it.
///
/// `waits` is there where the name was a vault's here, and a person has not said yes to the
/// value: with the place that it had.
pub(crate) fn value_shown(
    conn: &Connection,
    seen: &Seen,
    name: &SecretName,
) -> Result<Json, ApiError> {
    let under = seen.under(name);
    let Some(it) = under.filter(|it| !it.is_removed || it.is_of_a_later_version) else {
        return Ok(Json::Null);
    };
    let mut shown = json!({
        "hash": hex::encode(it.hash), "date": it.date, "set_by": who(conn, seen.setter(&it.set_by))?,
        "newer": it.is_of_a_later_version,
    });
    if waits(conn, name).map_err(refused)? {
        let here = names_kept::here(conn, name).map_err(PersonError::from);
        let was = here.map_err(refused)?.map(|here| Points::read(&here.entry));
        shown["waits"] = match was {
            Some(Ok(Points::Vault(at))) => json!({ "at": Parts::of(&at) }),
            _ => json!({}),
        };
    }
    Ok(shown)
}

/// Who set a value, in words: `null` for this device. `named` has the words of the device's key,
/// and `label` the name that the person gave it. `removed` is there for one that counts no more.
pub(crate) fn who(conn: &Connection, setter: Setter) -> Result<Json, ApiError> {
    let (key, is_removed) = match setter {
        Setter::ThisDevice => return Ok(Json::Null),
        Setter::ThePhrase => return Ok(json!({ "named": "your recovery phrase", "label": "" })),
        Setter::Another(key) => (key, false),
        Setter::Removed(key) => (key, true),
    };
    let shown = look::device_shown(conn, &key).map_err(refused)?;
    let mut who = json!({ "named": shown.named(), "label": shown.label });
    if is_removed {
        who["removed"] = true.into();
    }
    Ok(who)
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
    // A `set` here is the person's yes to it, where the name was a vault's.
    is_the_yes(&all, &name).map_err(refused)?;
    let whose = Whose::Secret(name);
    state.secrets.leaks.is_kept(&all, &whose)?;
    if asked.value.shown.is_some() {
        cordelia_storage::before_step::taken_away(&all);
    }
    all.commit().map_err(storage)?;
    state.own_channels.written();
    Ok(HttpResponse::Ok().json(json!({})))
}
