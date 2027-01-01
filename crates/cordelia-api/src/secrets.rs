//! The names of a person's secrets, over the local API (decision 2026-12-22
//! (secrets), rules 1, 4, 6, 8 and 9): what `cordelia secret` asks its node.
//! [`crate::secret_names`] reads and writes them, and [`crate::secret_devices`]
//! what each device used at a vault.
//!
//! **No route takes a value, and none has one to give.** The node keeps a
//! name, where its value lives, and two things about the value: whether it
//! is too short to be looked for in a program's output, and the row that the
//! leak check knows it by ([`crate::leaks`]). The command reads the value
//! itself, through the vault's own program, and makes the row. Of a value that
//! Cordelia keeps itself the node has the sealed record alone
//! ([`crate::native_lock::values`]).
//!
//! With secrets off, the node lists and deletes, lets go of a file that the
//! leak check stops, says what a removal asks and takes that it is done, and
//! refuses the rest (rule 10): so a person who ends the trial can still put away
//! what is left.

use std::collections::BTreeSet;

use actix_web::{HttpRequest, HttpResponse, web};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use cordelia_core::protocol::{SECRET_SESSION_NAMES_MAX, SECRETS_MAX};
use cordelia_core::secrets::{Kept, NotOfItsSet, Reference, SecretName, VaultName, is_an_accessor};
use cordelia_crypto::bech32::decode_public_key;

use crate::commands::refused;
use crate::error::ApiError;
use crate::held;
use crate::leaks::{self, Given, Row, Whose, Why};
use crate::look;
use crate::native_lock::to_change;
use crate::native_lock::values::{self, Change, InItsPlace};
use crate::person::PersonError;
use crate::secret_devices::{self, AtAPlace};
use crate::secret_names::{self as names, Done, Named};
use crate::state::AppState;

/// A reference, as a request and an answer spell it: its four parts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Parts {
    pub vault: String,
    pub mount: String,
    pub path: String,
    pub field: String,
}

impl Parts {
    pub fn of(reference: &Reference) -> Self {
        Self {
            vault: reference.vault().to_string(),
            mount: reference.mount().into(),
            path: reference.path().into(),
            field: reference.field().into(),
        }
    }

    /// The reference, each part of it checked again: whoever asked is a
    /// program of this user's, and need not be the command.
    pub fn reference(&self) -> Result<Reference, NotOfItsSet> {
        Reference::of(&self.vault, &self.mount, &self.path, &self.field)
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Nothing {}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OneName {
    pub name: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Removes {
    pub name: String,
    /// That the value is removed which Cordelia keeps itself under the name, in the
    /// place of the one that the person was shown. `null` where they were shown none.
    #[serde(default)]
    pub value: Option<InItsPlace>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Accepts {
    pub name: String,
    /// What the person was shown that the name stands for now, and said yes to: a place in a
    /// vault.
    #[serde(default)]
    pub to: Option<Parts>,
    /// Or the value that Cordelia keeps itself under it, by the hash of its record, in hex.
    #[serde(default)]
    pub value: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllNamed {
    pub names: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Adds {
    pub name: String,
    pub to: Parts,
    /// What the person was shown under that name, and said yes to writing
    /// over.
    #[serde(default)]
    pub over: Option<Parts>,
    pub short: bool,
    /// The login to the vault that the value was read from.
    #[serde(default)]
    pub logins: Vec<LoginTo>,
    pub rows: Rows,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ran {
    pub names: Vec<RanOne>,
    /// The names whose value Cordelia keeps itself, which this device's chip opened.
    #[serde(default)]
    pub kept: Vec<KeptOne>,
    /// The login to each vault that a value was read from.
    #[serde(default)]
    pub logins: Vec<LoginTo>,
    pub rows: Rows,
}

/// A login that this device has, for its own word of what it used (rule 9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginTo {
    pub vault: String,
    pub accessor: String,
    /// When it ends, in seconds.
    pub ends: i64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Known {
    pub login: LoginTo,
    pub rows: Rows,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum IsDone {
    /// At the vaults, for the device that the person was shown, by its key as `to-do` gave it.
    #[serde(rename = "device")]
    Device(String),
    /// Every value that Cordelia keeps itself, by what `to-do` gave as `since`.
    #[serde(rename = "kept_since")]
    KeptSince(i64),
}

/// What the leak check is to know values by (rule 7): a row of each, and
/// which key they were made with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rows {
    /// [`cordelia_crypto::leak::CheckKey::id`], in hex.
    pub key: String,
    pub rows: Vec<RowOf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RowOf {
    /// [`Whose::kept`].
    pub whose: String,
    pub length: u32,
    pub last: u16,
    /// In hex.
    pub hash: String,
}

impl RowOf {
    pub fn of(whose: &Whose, row: &Row) -> Self {
        Self {
            whose: whose.kept(),
            length: row.length,
            last: row.last,
            hash: hex::encode(row.hash),
        }
    }

    fn read(&self, ran_at: i64) -> Option<leaks::Known> {
        let row = Row {
            length: self.length,
            last: self.last,
            hash: in_hex(&self.hash)?,
        };
        Some(leaks::Known {
            whose: Whose::read(&self.whose)?,
            row,
            ran_at,
            in_memory_alone: false,
        })
    }
}

fn in_hex(text: &str) -> Option<[u8; 32]> {
    hex::decode(text).ok()?.try_into().ok()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeptOne {
    pub name: String,
    pub short: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RanOne {
    pub name: String,
    /// Where the run read the value.
    pub at: Parts,
    pub short: bool,
}

/// What a node says where it started with secrets off (rule 10).
fn off_says(os: &str) -> String {
    format!(
        "The running node started with secrets off. Put enabled = true under [secrets] in its \
         configuration. Then restart the node:\n{}",
        crate::commands::restart_says(os)
    )
}

pub const NO_ROOM: &str = "You have 128 secrets, and Cordelia keeps no more. Remove one with cordelia \
                       secret rm <name>. Then run the same command again.";

pub(crate) const OUT_OF_REACH: &str = "Cordelia can write nothing more under that name until the next change \
                            of your devices. To make one, run cordelia renew.";

/// What is said where a change of the person's devices did not bring the names
/// of their secrets along (rule 8).
pub const LEFT_BEHIND: &str = "The names of your secrets did not come along at a change of your \
                               devices. To copy them from your relays, run cordelia sync carry \
                               :secrets.";

pub(crate) const NOT_AS_SHOWN: &str = "The secret changed while this command ran, so nothing was changed. \
                            Run the same command again, and look at what it shows.";

pub(crate) const NEEDS_A_NEWER_VERSION: &str = "This secret needs a newer version of Cordelia, so nothing \
                                     was changed. Update Cordelia on this device. Then run the \
                                     same command again.";

const NO_SUCH_SECRET: &str = "No secret has that name. To see their names, run cordelia secret \
                              list.";

const NOT_A_ROW: &str = "Cordelia cannot read what the check for secrets is to know a value by.";

/// What a run is told whose rows were made with another key than the node
/// has: they would find nothing.
fn other_key_says(os: &str) -> String {
    format!(
        "This device's check for secrets changed since the node started, so the node cannot look \
         for a value. Restart the node:\n{}\nThen run the same command again.",
        crate::commands::restart_says(os)
    )
}

/// Each value has a row but one that is too short to be looked for.
pub(crate) fn has_a_row(rows: &Rows, name: &SecretName, short: bool) -> Result<(), ApiError> {
    match short || rows.rows.iter().any(|row| row.whose == name.as_str()) {
        true => Ok(()),
        false => Err(ApiError::BadRequest(NOT_A_ROW.into())),
    }
}

/// Have the leak check know these values from now on (rule 7), or refuse: a
/// value that it does not know can reach every device in a memory file.
///
/// **Of a name whose value Cordelia keeps itself, it knows it in memory alone**
/// (decision 2026-12-22 (native lock), rule 5). The node looks for that itself, and
/// goes by no word of whoever gives the row.
pub(crate) fn known(state: &AppState, conn: &Connection, rows: &Rows) -> Result<(), ApiError> {
    let not = || ApiError::BadRequest(NOT_A_ROW.into());
    // A run gives a row of each value, and one of each vault's login.
    if rows.rows.len() > 2 * SECRETS_MAX {
        return Err(ApiError::BadRequest(TOO_MANY.into()));
    }
    let key = in_hex(&rows.key).ok_or_else(not)?;
    let (rows, now) = (rows.rows.iter(), now());
    let each = rows.map(|row| row.read(now));
    let mut each: Vec<leaks::Known> = each.collect::<Option<_>>().ok_or_else(not)?;
    for known in &mut each {
        if let Whose::Secret(name) = &known.whose {
            known.in_memory_alone = values::is_kept(conn, name).map_err(refused)?;
        }
    }
    match state.secrets.leaks.given(conn, &key, &each)? {
        Given::Taken => Ok(()),
        Given::OfAnotherKey => Err(ApiError::Conflict(other_key_says(std::env::consts::OS))),
    }
}

/// This device has these logins, and its word says so from now on, with each
/// name that ran here (rule 9). Returns whether there is a word to send.
///
/// A fault in writing the word stops nothing: it is logged, and the node writes
/// it with the next, or as it starts ([`names::at_start`]).
fn has_logins(state: &AppState, conn: &Connection, logins: &[LoginTo]) -> Result<bool, ApiError> {
    for login in logins {
        let vault = VaultName::of(&login.vault).map_err(not_of_its_set)?;
        if !is_an_accessor(&login.accessor) || login.ends < 0 {
            return Err(ApiError::BadRequest(NOT_A_LOGIN.into()));
        }
        secret_devices::logged_in(conn, &vault, &login.accessor, login.ends, now())
            .map_err(refused)?;
    }
    let said = secret_devices::says_its_word(conn, &state.identity, now());
    Ok(said.unwrap_or_else(|e| {
        tracing::warn!(error = %e, "secrets: could not write what this device used");
        false
    }))
}

const NOT_A_LOGIN: &str = "That is not a login that this node can keep.";

pub(crate) fn is_on(state: &AppState) -> Result<(), ApiError> {
    match state.secrets.on() {
        true => Ok(()),
        false => Err(ApiError::Conflict(off_says(std::env::consts::OS))),
    }
}

pub(crate) fn not_of_its_set(why: NotOfItsSet) -> ApiError {
    ApiError::BadRequest(why.to_string())
}

fn done(done: Done) -> Result<HttpResponse, ApiError> {
    let says = match done {
        Done::Yes => return Ok(HttpResponse::Ok().json(json!({}))),
        Done::NoSuchSecret => return Err(ApiError::NotFound(NO_SUCH_SECRET.into())),
        Done::NoRoom => NO_ROOM,
        Done::NotAsShown => NOT_AS_SHOWN,
        Done::Newer => NEEDS_A_NEWER_VERSION,
        Done::OutOfReach => OUT_OF_REACH,
    };
    Err(ApiError::Conflict(says.into()))
}

/// What an entry holds, as a command shows it or runs it.
fn stands_for(shown: &mut Value, kept: &Result<Kept, NotOfItsSet>) {
    match kept {
        Ok(Kept::Vault(reference)) => shown["at"] = json!(Parts::of(reference)),
        Ok(Kept::Newer(_)) => shown["newer"] = true.into(),
        Err(_) => shown["damaged"] = true.into(),
    }
}

/// The device whose key is `key`, as a command names it: `null` for this one.
fn device(state: &AppState, conn: &Connection, key: &[u8; 32]) -> Result<Value, ApiError> {
    match *key == state.identity.public_key() {
        true => Ok(Value::Null),
        false => {
            let shown = look::device_shown(conn, key).map_err(refused)?;
            Ok(json!(shown.named()))
        }
    }
}

/// One secret, as a command shows it or runs it. **One that waits for a yes
/// says so** (rule 8), with what it stood for when it last ran or was added
/// here, and the device that this one has the new from: that set it, or that
/// `brought` it along ([`Named::from`]).
pub(crate) fn shown(
    state: &AppState,
    conn: &Connection,
    secret: &Named,
) -> Result<Value, ApiError> {
    let here = secret.here.as_ref();
    let mut shown = json!({
        "name": secret.name.as_str(), "set_at": secret.set_at,
        "ran_at": here.and_then(|here| here.ran_at),
        "short": here.is_some_and(|here| here.short),
    });
    stands_for(&mut shown, &secret.kept());
    if let Some(by) = &secret.set_by {
        shown["set_by"] = device(state, conn, by)?;
        shown["brought"] = secret.brought.into();
    }
    if let Some(here) = here.filter(|_| secret.waits()) {
        let mut waits = json!({});
        match here.entry == cordelia_storage::secrets::KEPT_ITSELF {
            // It was a value that Cordelia kept itself, and is a vault's now.
            true => waits["kept"] = true.into(),
            false => stands_for(&mut waits, &Kept::read(&here.entry)),
        }
        if let Some(from) = secret.from() {
            waits["by"] = device(state, conn, &from.device)?;
            waits["since"] = from.at.into();
            waits["brought"] = from.brought.into();
        }
        shown["waits"] = waits;
    }
    Ok(shown)
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

/// `POST /api/v1/secrets/list`: every secret of the person's, how many were
/// passed over, and what a person can do about the names themselves: those that
/// no relay has yet, and those that a change of devices left behind. And the
/// names that are no secret's any more and whose values the leak check still
/// looks for, as where another device deleted one. It is answered with secrets
/// off too.
///
/// `kept` is the values that Cordelia keeps itself (decision 2026-12-22 (native lock),
/// rule 5): the first 128, those that this device set before all others, each with whether it
/// has a copy for this device.
/// `more_kept` says of the others how many each device set, and `stands` how this one stands.
pub async fn list(
    req: HttpRequest,
    state: web::Data<AppState>,
    _: web::Json<Nothing>,
) -> Result<HttpResponse, ApiError> {
    held::refuse_while_held(&req, &state)?;
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    let seen = values::seen(&db, &state.identity.public_key()).map_err(refused)?;
    let listed = names::list(&db, &slots_of(&seen)).map_err(refused)?;
    let mut secrets = Vec::new();
    for secret in &listed.secrets {
        secrets.push(shown(&state, &db, secret)?);
    }
    let mut gone = Vec::new();
    for whose in state.secrets.leaks.looks_for() {
        if let Whose::Secret(name) = whose
            && names::of(&db, &name).map_err(refused)?.is_none()
            && !values::is_kept(&db, &name).map_err(refused)?
        {
            gone.push(name.to_string());
        }
    }
    let (mut kept, mut more) = (Vec::new(), Vec::new());
    if let Some(seen) = &seen {
        let (first, others) = seen.list();
        for one in first {
            let mut value = values::value_shown(&db, seen, &one.name)?;
            value["name"] = one.name.as_str().into();
            value["has_a_copy"] = one.has_a_copy.into();
            kept.push(value);
        }
        for (setter, count) in others {
            more.push(json!({ "set_by": values::who(&db, setter)?, "count": count }));
        }
    }
    Ok(HttpResponse::Ok().json(json!({
        "secrets": secrets, "passed_over": listed.passed_over, "on": state.secrets.on(),
        "kept": kept, "more_kept": more,
        "stands": values::stands(&db, seen.as_ref())?["stands"],
        "sync": names::sync(&db).map_err(refused)?,
        "still_looked_for": gone,
        "sent_nowhere": names::sent_nowhere(&db, &state.identity).map_err(refused)?,
        "left_behind": !crate::person::secrets_left_behind(&db).map_err(refused)?.is_empty(),
    })))
}

/// What was read of the lock is not read again for the names.
fn slots_of(seen: &Option<values::Seen>) -> BTreeSet<[u8; 32]> {
    seen.as_ref().map(values::Seen::slots).unwrap_or_default()
}

/// `POST /api/v1/secrets/references`: what each name stands for, for a run,
/// an `add` or an `accept`. A name that no secret has is answered as none.
///
/// `kept` is the value that Cordelia keeps itself under each, with its record, which is sealed.
/// Where there is any, `stands` and `opener` say what a run opens them with
/// ([`values::stands`]).
pub async fn references(
    req: HttpRequest,
    state: web::Data<AppState>,
    asked: web::Json<AllNamed>,
) -> Result<HttpResponse, ApiError> {
    held::refuse_while_held(&req, &state)?;
    is_on(&state)?;
    let given = some_names(asked.names.iter().map(String::as_str))?;
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    let mut secrets = Vec::new();
    for name in &given {
        let secret = names::of(&db, name).map_err(refused)?;
        let secret = secret.map(|secret| shown(&state, &db, &secret));
        secrets.push(secret.transpose()?);
    }
    // Most runs have none, and then the lock is not read whole.
    let mut any = false;
    for name in &given {
        any |= values::under(&db, name).map_err(refused)?.is_some();
    }
    let seen = match any {
        true => values::seen(&db, &state.identity.public_key()).map_err(refused)?,
        false => None,
    };
    let mut answer = match &seen {
        Some(_) => values::stands(&db, seen.as_ref())?,
        None => json!({}),
    };
    let mut kept = Vec::new();
    for name in &given {
        kept.push(match &seen {
            Some(seen) => {
                let mut value = values::value_shown(&db, seen, name)?;
                if let (true, Some(record)) = (value.is_object(), seen.record(name)) {
                    value["record"] = BASE64.encode(record).into();
                }
                value
            }
            None => Value::Null,
        });
    }
    answer["secrets"] = secrets.into();
    answer["kept"] = kept.into();
    Ok(HttpResponse::Ok().json(answer))
}

/// The names that a request gives, each checked, and no more of them than a
/// device can have.
fn some_names<'a>(names: impl Iterator<Item = &'a str>) -> Result<Vec<SecretName>, ApiError> {
    let names: Vec<SecretName> = names
        .take(SECRETS_MAX + 1)
        .map(SecretName::of)
        .collect::<Result<_, _>>()
        .map_err(not_of_its_set)?;
    match names.len() <= SECRETS_MAX {
        true => Ok(names),
        false => Err(ApiError::BadRequest(TOO_MANY.into())),
    }
}

const TOO_MANY: &str = "That is more names than a device can have.";

/// `POST /api/v1/secrets/add`: set a name, in the place of what the person
/// was shown.
pub async fn add(
    req: HttpRequest,
    state: web::Data<AppState>,
    asked: web::Json<Adds>,
) -> Result<HttpResponse, ApiError> {
    held::refuse_while_held(&req, &state)?;
    is_on(&state)?;
    let name = SecretName::of(&asked.name).map_err(not_of_its_set)?;
    let to = asked.to.reference().map_err(not_of_its_set)?;
    let over = asked.over.as_ref().map(Parts::reference).transpose();
    let over = over.map_err(not_of_its_set)?;
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    has_a_row(&asked.rows, &name, asked.short)?;
    // Also where the name is then not set: the command has read the value.
    known(&state, &db, &asked.rows)?;
    if has_logins(&state, &db, &asked.logins)? {
        state.own_channels.written();
    }
    // A value that Cordelia keeps itself would count over the place.
    if values::is_kept(&db, &name).map_err(refused)? {
        return done(Done::NotAsShown);
    }
    let (own, over) = (&state.identity, over.as_ref());
    let added = names::add(&db, own, &name, &to, over, asked.short, now()).map_err(refused)?;
    written(&state, &db, added)
}

/// What was written goes to the relays at once. The answer says whether the
/// person's other devices get it.
fn written(state: &AppState, conn: &Connection, done: Done) -> Result<HttpResponse, ApiError> {
    if done != Done::Yes {
        return self::done(done);
    }
    let sync = names::sync(conn).map_err(refused)?;
    if sync {
        state.own_channels.written();
    }
    Ok(HttpResponse::Ok().json(json!({ "sync": sync })))
}

/// `POST /api/v1/secrets/accept`: a person says yes to what a name stands for
/// now, that ran or was added here as another thing (rule 8).
pub async fn accept(
    req: HttpRequest,
    state: web::Data<AppState>,
    asked: web::Json<Accepts>,
) -> Result<HttpResponse, ApiError> {
    held::refuse_while_held(&req, &state)?;
    is_on(&state)?;
    let name = SecretName::of(&asked.name).map_err(not_of_its_set)?;
    let not_one = || ApiError::BadRequest(NOT_A_YES.into());
    let mut db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    let storage = |e: rusqlite::Error| ApiError::Internal(e.to_string());
    let all = db.transaction().map_err(storage)?;
    let accepted = match (&asked.to, &asked.value) {
        // Where a name has both, the value counts.
        (Some(_), None) if values::is_kept(&all, &name).map_err(refused)? => Done::NotAsShown,
        (Some(to), None) => {
            let to = to.reference().map_err(not_of_its_set)?;
            names::accept(&all, &name, &to).map_err(refused)?
        }
        (None, Some(hash)) => {
            let shown = in_hex(hash).ok_or_else(not_one)?;
            let accepted = values::accept(&all, &name, &shown).map_err(refused)?;
            if accepted == Done::Yes {
                // The vault's value is often this very one, and its row leaves the disk.
                let whose = Whose::Secret(name);
                state.secrets.leaks.is_kept(&all, &whose)?;
            }
            accepted
        }
        _ => return Err(not_one()),
    };
    all.commit().map_err(storage)?;
    done(accepted)
}

const NOT_A_YES: &str = "That is not what a person was shown of a secret.";

/// `POST /api/v1/secrets/known`: a new login, what the leak check is to know it
/// by (rule 7), and what this device's own word says of it (rule 9).
pub async fn know(
    req: HttpRequest,
    state: web::Data<AppState>,
    asked: web::Json<Known>,
) -> Result<HttpResponse, ApiError> {
    held::refuse_while_held(&req, &state)?;
    is_on(&state)?;
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    known(&state, &db, &asked.rows)?;
    if has_logins(&state, &db, std::slice::from_ref(&asked.login))? {
        state.own_channels.written();
    }
    done(Done::Yes)
}

// ── What a removal asks (rule 9) ─────────────────────────────────────

/// Each device that the person removed here, where this one knows of any secret, until
/// they say that all is done: what a status says, and what a change of devices ends with. **One
/// small look,** and nearly always there is none.
pub fn used_by_the_removed(conn: &Connection) -> Result<Vec<Value>, PersonError> {
    let waits = cordelia_storage::secret_devices::waits(conn)?;
    let shown = waits.iter().map(|device| look::device_shown(conn, device));
    shown.map(|shown| Ok(json!(shown?))).collect()
}

/// Each device that the person removed here and that could open the secrets that Cordelia keeps
/// itself, until they say that each of those is changed (decision 2026-12-22 (native lock), rule
/// 6): what a status says, and what a change of devices ends with.
pub fn could_be_opened_by(conn: &Connection) -> Result<Vec<Value>, PersonError> {
    let devices = to_change::devices(conn)?.into_iter();
    let shown = devices.map(|(device, _)| look::device_shown(conn, &device));
    shown.map(|shown| Ok(json!(shown?))).collect()
}

/// What is to be changed of those, as `to-do` answers it: null where nothing is.
fn kept_to_change(state: &AppState, conn: &Connection) -> Result<Value, PersonError> {
    let Some(all) = to_change::list(conn, &state.identity.public_key())? else {
        return Ok(Value::Null);
    };
    let devices = all.devices.iter().map(|(device, removed_at)| {
        let device = look::device_shown(conn, device)?;
        Ok(json!({ "device": device, "removed_at": removed_at }))
    });
    let names = all.names.iter();
    let names = names.map(|(name, is_here)| json!({ "name": name.as_str(), "is_here": is_here }));
    Ok(json!({
        "since": all.since, "is_reading": all.is_reading,
        "devices": devices.collect::<Result<Vec<_>, PersonError>>()?,
        "names": names.collect::<Vec<_>>(),
        "removed_there": all.removed_there.iter().map(SecretName::as_str).collect::<Vec<_>>(),
    }))
}

/// `POST /api/v1/secrets/to-do`: what this device knows of for each removed device. It
/// is answered with secrets off too (rule 10).
pub async fn to_do(
    req: HttpRequest,
    state: web::Data<AppState>,
    _: web::Json<Nothing>,
) -> Result<HttpResponse, ApiError> {
    held::refuse_while_held(&req, &state)?;
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    let places = |names: &[AtAPlace]| -> Vec<Value> {
        let one = |of: &AtAPlace| {
            let at = of.at.as_ref().map(Parts::of);
            json!({ "name": of.name.as_str(), "at": at, "gone": of.gone })
        };
        names.iter().map(one).collect()
    };
    let names = |names: &[(SecretName, Reference)]| -> Vec<Value> {
        let one = |(name, to): &(SecretName, Reference)| json!({ "name": name.as_str(), "at": Parts::of(to) });
        names.iter().map(one).collect()
    };
    let mut devices = Vec::new();
    for of in secret_devices::to_do(&db, now()).map_err(refused)? {
        let mut vaults = Vec::new();
        for at in &of.vaults {
            let mut logins = Vec::new();
            for login in &at.logins {
                let also = login.also.iter().map(|device| match device {
                    Some(device) => self::device(&state, &db, device),
                    None => Ok(Value::Null),
                });
                let also = also.collect::<Result<Vec<_>, _>>()?;
                logins.push(json!({ "accessor": login.accessor, "also": also }));
            }
            vaults.push(json!({
                "vault": at.vault.as_str(), "logins": logins, "ran": places(&at.ran),
                "others": places(&at.others), "more": at.more,
            }));
        }
        devices.push(json!({
            "device": look::device_shown(&db, &of.device).map_err(refused)?,
            "asks": of.asks, "removed_at": of.removed_at,
            "vaults": vaults, "more_vaults": of.more_vaults,
            "check": names(&of.check), "not_copied": names(&of.not_copied),
        }));
    }
    let lacks = cordelia_storage::secret_devices::is_full(&db).map_err(PersonError::from);
    let lacks = lacks.map_err(refused)?;
    let kept = kept_to_change(&state, &db).map_err(refused)?;
    Ok(HttpResponse::Ok().json(json!({ "devices": devices, "lacks": lacks, "kept": kept })))
}

/// `POST /api/v1/secrets/done`: a person says that all is done for a device that they
/// removed here. This device reminds them of it no more, and tells no other. It is
/// answered with secrets off too (rule 10).
pub async fn is_done(
    req: HttpRequest,
    state: web::Data<AppState>,
    asked: web::Json<IsDone>,
) -> Result<HttpResponse, ApiError> {
    held::refuse_while_held(&req, &state)?;
    let device = match asked.into_inner() {
        IsDone::Device(device) => device,
        IsDone::KeptSince(since) => {
            let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
            return match to_change::done(&db, since).map_err(refused)? {
                true => done(Done::Yes),
                false => Err(ApiError::Conflict(REMOVED_SINCE.into())),
            };
        }
    };
    let device =
        decode_public_key(&device).map_err(|_| ApiError::BadRequest(NOT_A_DEVICE.into()))?;
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    let marked = cordelia_storage::secret_devices::done(&db, &device, now());
    marked.map_err(|e| refused(PersonError::from(e)))?;
    done(Done::Yes)
}

const NOT_A_DEVICE: &str = "That is not a device ID.";

/// Said where the list is another one than the person was shown.
const REMOVED_SINCE: &str =
    "This list changed since you saw it. Run cordelia secret removed again.";

/// `POST /api/v1/secrets/stopped`: each memory file that a secret's value
/// stops, and whose value it is. It is answered with secrets off too.
pub async fn stopped(
    req: HttpRequest,
    state: web::Data<AppState>,
    _: web::Json<Nothing>,
) -> Result<HttpResponse, ApiError> {
    held::refuse_while_held(&req, &state)?;
    let stopped = state.secrets.leaks.stopped().into_iter();
    let files: Vec<Value> = stopped
        .map(|(file, refused)| {
            json!({
                "file": file.path().display().to_string(), "whose": refused.whose.kept(),
                "took_too_long": refused.why == Why::TookTooLong,
                "needs_clear": refused.hash.is_none(),
            })
        })
        .collect();
    Ok(HttpResponse::Ok().json(json!({ "files": files })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Clears {
    /// Its path, as `stopped` gave it.
    pub file: String,
    /// Whose value the person was shown, and said yes to.
    pub whose: String,
}

/// `POST /api/v1/secrets/clear`: a person lets a memory file go, that a
/// secret's value stops (rule 7). It is answered with secrets off too.
pub async fn clear(
    req: HttpRequest,
    state: web::Data<AppState>,
    asked: web::Json<Clears>,
) -> Result<HttpResponse, ApiError> {
    held::refuse_while_held(&req, &state)?;
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    let whose = Whose::read(&asked.whose);
    let cleared = whose.map(|whose| state.secrets.leaks.clear(&db, &asked.file, &whose));
    match cleared.transpose()?.flatten() {
        Some(_) => done(Done::Yes),
        None => done(Done::NotAsShown),
    }
}

/// `POST /api/v1/secrets/remove`: delete a name, and answer with where it
/// pointed. **The leak check forgets its values with it** (rule 7): so a
/// message with a common word in it that was a value goes out again. It is
/// answered with secrets off too.
///
/// **A value that Cordelia keeps itself under the name goes with it,** and is gone
/// for good (decision 2026-12-22 (native lock), rule 5). So that goes only where the
/// person was shown it, as the request says. All of it is done, or nothing.
pub async fn remove(
    req: HttpRequest,
    state: web::Data<AppState>,
    asked: web::Json<Removes>,
) -> Result<HttpResponse, ApiError> {
    held::refuse_while_held(&req, &state)?;
    let name = SecretName::of(&asked.name).map_err(not_of_its_set)?;
    let mut db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    let storage = |e: rusqlite::Error| ApiError::Internal(e.to_string());
    let all = db.transaction().map_err(storage)?;
    match &asked.value {
        Some(value) => value.changes(&state, &all, &name, Change::Removes)?,
        None if values::is_kept(&all, &name).map_err(refused)? => return done(Done::NotAsShown),
        None => {}
    }
    let was = names::of(&all, &name).map_err(refused)?;
    let was = was.map(|was| shown(&state, &all, &was)).transpose()?;
    let removed = names::remove(&all, &state.identity, &name, now()).map_err(refused)?;
    let removed = match removed {
        Done::NoSuchSecret if asked.value.is_some() => Done::Yes,
        removed => removed,
    };
    if !matches!(removed, Done::Yes | Done::NoSuchSecret) {
        return done(removed);
    }
    let sync = removed == Done::Yes && names::sync(&all).map_err(refused)?;
    if removed == Done::Yes {
        // Going back to the version before would bring back the name, and what
        // the check knew of its values (decision 2026-12-24 (a copy before a
        // step), rule 3).
        cordelia_storage::before_step::taken_away(&all);
    }
    all.commit().map_err(storage)?;
    // **Only now that it is done does the leak check forget.** Where the commit fails, as on a
    // full disk, the value is there as before: a check that had forgotten it would let it out
    // in a memory file.
    if sync {
        state.own_channels.written();
    }
    // Also where there is no such name: the check knows the value of an `add`
    // that then set none, and of a name that another device deleted.
    let whose = Whose::Secret(name);
    let knew = state.secrets.leaks.looks_for().contains(&whose);
    if let Err(why) = state.secrets.leaks.forget(&db, &whose) {
        return Err(ApiError::Conflict(format!("{why}. {STILL_LOOKED_FOR}")));
    }
    match removed {
        Done::NoSuchSecret if !knew => done(Done::NoSuchSecret),
        _ => {
            let at = was.and_then(|was| was.get("at").cloned());
            Ok(HttpResponse::Ok().json(json!({ "at": at, "sync": sync })))
        }
    }
}

/// What is said where a name was removed, and the leak check could not forget its values.
const STILL_LOOKED_FOR: &str = "The secret is removed, but this device still looks for its value \
                                in your memory files and messages. Run the same command again.";

/// `POST /api/v1/secrets/ran`: these names run here now, all of them or
/// none, each with where its value was read, whether that is too short to be
/// looked for, and the row of each value that is not. **Where the node does not
/// take the rows, the run starts nothing** (rule 4). Nor does it where a name
/// stands for something else since the run asked, or waits for a yes (rule 8).
/// The first time that a name runs here, this device's own word says so (rule
/// 9), with the login that was used.
pub async fn ran(
    req: HttpRequest,
    state: web::Data<AppState>,
    asked: web::Json<Ran>,
) -> Result<HttpResponse, ApiError> {
    held::refuse_while_held(&req, &state)?;
    is_on(&state)?;
    let given = some_names(asked.names.iter().map(|one| one.name.as_str()))?;
    let mut db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    let storage = |e: rusqlite::Error| ApiError::Internal(e.to_string());
    let all = db.transaction().map_err(storage)?;
    for (name, one) in given.iter().zip(&asked.names) {
        let at = one.at.reference().map_err(not_of_its_set)?;
        let ran = names::ran(&all, name, &at, one.short, now()).map_err(refused)?;
        if ran != Done::Yes {
            return done(ran);
        }
        has_a_row(&asked.rows, name, one.short)?;
    }
    // Of one that Cordelia keeps itself nothing is written but the row: it ran at no vault, so
    // it is not in this device's own word of what it used at one.
    for (name, one) in some_names(asked.kept.iter().map(|one| one.name.as_str()))?
        .iter()
        .zip(&asked.kept)
    {
        let is_there = values::is_kept(&all, name).map_err(refused)?;
        if !is_there || values::waits(&all, name).map_err(refused)? {
            return done(Done::NotAsShown);
        }
        has_a_row(&asked.rows, name, one.short)?;
    }
    known(&state, &all, &asked.rows)?;
    let says = has_logins(&state, &all, &asked.logins)?;
    all.commit().map_err(storage)?;
    if says {
        state.own_channels.written();
    }
    done(Done::Yes)
}

/// `POST /api/v1/secrets/names`: the names that a session starts with, at
/// most `SECRET_SESSION_NAMES_MAX`, and how many more there are (rule 6).
/// Only those that this version runs, and that wait for no yes: a run gets none
/// of the others.
///
/// First those that ran here, the latest first, then those that Cordelia keeps itself and that
/// have a copy for this device, and then the others. **Those kept are in the order of `list`,
/// and never by their dates:** a thief with a stolen device dates twenty a day ahead, and
/// else none of the person's would be left in the line.
pub async fn names(
    req: HttpRequest,
    state: web::Data<AppState>,
    _: web::Json<Nothing>,
) -> Result<HttpResponse, ApiError> {
    held::refuse_while_held(&req, &state)?;
    is_on(&state)?;
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    let seen = values::seen(&db, &state.identity.public_key()).map_err(refused)?;
    let listed = names::list(&db, &slots_of(&seen)).map_err(refused)?;
    let mut kept = Vec::new();
    let mut hidden = BTreeSet::new();
    if let Some(seen) = seen {
        let opens = matches!(seen.here(), values::Here::Opens(_));
        for one in seen.list().0 {
            hidden.insert(one.name.clone());
            if opens
                && one.has_a_copy
                && !one.under.is_of_a_later_version
                && !values::waits(&db, &one.name).map_err(refused)?
            {
                kept.push(one);
            }
        }
    }
    let has_run = |secret: &Named| secret.here.as_ref().is_some_and(|it| it.ran_at.is_some());
    // Where a name has both, the value counts.
    let runs = listed.secrets.iter().filter(|secret| {
        let points = matches!(secret.kept(), Ok(Kept::Vault(_)));
        points && !secret.waits() && !hidden.contains(&secret.name)
    });
    let (ran, others): (Vec<&Named>, Vec<&Named>) = runs.partition(|secret| has_run(secret));
    let ran = ran.iter().map(|secret| secret.name.as_str());
    let others = others.iter().map(|secret| secret.name.as_str());
    let runs: Vec<&str> = ran
        .chain(kept.iter().map(|one| one.name.as_str()))
        .chain(others)
        .collect();
    let first = &runs[..runs.len().min(SECRET_SESSION_NAMES_MAX)];
    Ok(HttpResponse::Ok().json(json!({
        "names": first, "more": runs.len() - first.len(),
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::{App, test};
    use cordelia_crypto::leak::CheckKey;

    /// Ask `path` of a node that is `state`: its status, and its answer.
    async fn asks(state: &web::Data<AppState>, path: &str, body: Value) -> (u16, Value) {
        let app = test::init_service(
            App::new()
                .app_data(state.clone())
                .configure(crate::configure_device_routes),
        )
        .await;
        let asked = test::TestRequest::post()
            .uri(&format!("/api/v1/secrets/{path}"))
            .set_json(body)
            .to_request();
        let answer = test::call_service(&app, asked).await;
        let status = answer.status().as_u16();
        let body = test::read_body(answer).await;
        (status, serde_json::from_slice(&body).unwrap_or_default())
    }

    fn node(on: bool) -> (web::Data<AppState>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let conn = cordelia_storage::db::open(&dir.path().join("cordelia.db")).unwrap();
        let state = AppState {
            load: Default::default(),
            db: cordelia_core::lock::TimedLock::new(conn),
            identity: cordelia_crypto::identity::NodeIdentity::from_seed([7; 32]).unwrap(),
            home_dir: dir.path().into(),
            started_at: std::time::Instant::now(),
            sync_errors: Default::default(),
            peers_hot: Default::default(),
            peers_warm: Default::default(),
            networked: false,
            peers: Default::default(),
            relays: Default::default(),
            sync_control: Default::default(),
            history: Default::default(),
            own_channels: Default::default(),
            secrets: Default::default(),
            held: Default::default(),
        };
        state.secrets.set(on);
        {
            let db = state.db.lock().unwrap();
            state.secrets.leaks.open(&db, Some(key())).unwrap();
        }
        (web::Data::new(state), dir)
    }

    fn at(path: &str) -> Value {
        json!({ "vault": "work", "mount": "secret", "path": path, "field": "token" })
    }

    fn adds(name: &str, path: &str) -> Value {
        json!({ "name": name, "to": at(path), "short": false, "rows": rows(&[name]) })
    }

    fn key() -> CheckKey {
        CheckKey::of([7; 32])
    }

    /// A login to the vault `work` that was made a moment ago.
    fn login(accessor: &str) -> Value {
        json!({ "vault": "work", "accessor": accessor, "ends": now() + 3600 })
    }

    fn known(accessor: &str, whose: &[&str]) -> Value {
        json!({ "login": login(accessor), "rows": rows(whose) })
    }

    /// The rows of an invented value of each.
    fn rows(whose: &[&str]) -> Rows {
        let row = |of: &&str| {
            let value = format!("{of}, an invented value of 24 bytes or more");
            let row = Row::of(&key(), value.as_bytes()).unwrap();
            RowOf {
                whose: of.to_string(),
                ..RowOf::of(&Whose::read("x").unwrap(), &row)
            }
        };
        Rows {
            key: hex::encode(key().id()),
            rows: whose.iter().map(row).collect(),
        }
    }

    /// A name that is removed takes the copy of the database from before an
    /// upgrade with it (decision 2026-12-24 (a copy before a step), rule 3).
    /// Whatever else is asked of secrets leaves it, and so does the removal of
    /// a name that is not there.
    #[actix_web::test]
    async fn a_name_that_is_removed_takes_the_copy_from_before_an_upgrade_with_it() {
        let (node, dir) = node(true);
        let copy = dir.path().join("cordelia.db.before-9.9.9");
        std::fs::write(&copy, "what it had").unwrap();
        assert_eq!(asks(&node, "add", adds("github", "a")).await.0, 200);
        for path in ["list", "stopped"] {
            assert_eq!(asks(&node, path, json!({})).await.0, 200, "{path}");
        }
        asks(&node, "remove", json!({ "name": "none" })).await;
        assert!(copy.exists());
        let removed = asks(&node, "remove", json!({ "name": "github" })).await;
        assert_eq!(removed.0, 200);
        assert!(!copy.exists());
    }

    /// A name is added, listed, said to run, and deleted; and what each
    /// name stands for is answered in the order they were asked, with none
    /// for one that is no secret.
    #[actix_web::test]
    async fn a_name_goes_through_every_route() {
        let (node, _dir) = node(true);
        assert_eq!(asks(&node, "add", adds("github", "a")).await.0, 200);
        assert_eq!(asks(&node, "add", adds("db", "b")).await.0, 200);
        let asked = json!({ "names": ["db", "none", "github"] });
        let (status, answer) = asks(&node, "references", asked).await;
        assert_eq!(status, 200);
        assert_eq!(answer["secrets"][0]["at"], at("b"));
        assert_eq!(answer["secrets"][1], Value::Null);
        assert_eq!(answer["secrets"][2]["at"], at("a"));

        // Over what was shown alone.
        let (status, answer) = asks(&node, "add", adds("github", "c")).await;
        assert_eq!(status, 409, "{answer}");
        let mut over = adds("github", "c");
        over["over"] = at("a");
        assert_eq!(asks(&node, "add", over).await.0, 200);

        // All of the names run, or none.
        let ran = json!({ "names": [
            { "name": "github", "at": at("c"), "short": true },
            { "name": "none", "at": at("c"), "short": false },
        ], "rows": rows(&["github", "none"]) });
        assert_eq!(asks(&node, "ran", ran).await.0, 404);
        let (_, answer) = asks(&node, "list", json!({})).await;
        assert!(
            answer["secrets"]
                .as_array()
                .unwrap()
                .iter()
                .all(|s| s["ran_at"].is_null())
        );
        // From where it points now, and from nowhere else.
        let ran = |path: &str| {
            json!({ "names": [{ "name": "github", "at": at(path), "short": true }],
                    "rows": rows(&[]) })
        };
        assert_eq!(asks(&node, "ran", ran("a")).await.0, 409);
        assert_eq!(asks(&node, "ran", ran("c")).await.0, 200);
        let (_, answer) = asks(&node, "list", json!({})).await;
        assert_eq!(answer["secrets"][0]["name"], "github");
        assert_eq!(answer["secrets"][0]["short"], true);
        assert!(answer["secrets"][0]["ran_at"].is_i64());
        assert_eq!(answer["passed_over"], 0);
        let (_, answer) = asks(&node, "names", json!({})).await;
        assert_eq!(answer, json!({ "names": ["github", "db"], "more": 0 }));

        let removed = asks(&node, "remove", json!({ "name": "db" })).await;
        assert_eq!(removed, (200, json!({ "at": at("b"), "sync": false })));
        assert_eq!(asks(&node, "remove", json!({ "name": "db" })).await.0, 404);
    }

    /// With secrets off, the node lists and deletes, and refuses the rest
    /// with the setting that turns them on (rule 10).
    #[actix_web::test]
    async fn with_secrets_off_the_node_lists_and_deletes_alone() {
        let (node, _dir) = node(true);
        asks(&node, "add", adds("github", "a")).await;
        node.secrets.set(false);
        for (path, body) in [
            ("references", json!({ "names": ["github"] })),
            ("add", adds("db", "b")),
            (
                "ran",
                json!({
                    "names": [{ "name": "github", "at": at("a"), "short": false }],
                    "rows": rows(&["github"]),
                }),
            ),
            ("accept", json!({ "name": "github", "to": at("a") })),
            ("known", known("A1", &["login/work"])),
            ("names", json!({})),
        ] {
            let (status, answer) = asks(&node, path, body).await;
            assert_eq!(status, 409, "{path}: {answer}");
            let says = answer["error"]["message"].as_str().unwrap();
            assert!(
                says.contains("enabled = true under [secrets]"),
                "{path}: {says}"
            );
        }
        let (status, answer) = asks(&node, "list", json!({})).await;
        assert_eq!((status, &answer["on"]), (200, &json!(false)));
        assert_eq!(answer["secrets"][0]["name"], "github");
        assert_eq!(
            asks(&node, "remove", json!({ "name": "github" })).await.0,
            200
        );
    }

    /// Whoever asks, a part outside its set is refused, and so is a field
    /// that no route has: a value sent along is not taken in silence (rules
    /// 1 and 4).
    #[actix_web::test]
    async fn a_request_with_a_part_outside_its_set_or_a_value_is_refused() {
        let (node, _dir) = node(true);
        for (name, path) in [("Github", "a"), ("github", "../a"), ("a/b", "a"), ("", "a")] {
            assert_eq!(
                asks(&node, "add", adds(name, path)).await.0,
                400,
                "{name} {path}"
            );
        }
        for asked in ["references", "remove"] {
            let body = match asked {
                "remove" => json!({ "name": "https://example.org" }),
                _ => json!({ "names": ["https://example.org"] }),
            };
            assert_eq!(asks(&node, asked, body).await.0, 400, "{asked}");
        }
        let mut with_a_value = adds("github", "a");
        with_a_value["value"] = "invented".into();
        assert_eq!(asks(&node, "add", with_a_value).await.0, 400);
        let with_a_value = json!({
            "names": [{ "name": "github", "at": at("a"), "short": false, "value": "invented" }],
            "rows": rows(&["github"]),
        });
        assert_eq!(asks(&node, "ran", with_a_value).await.0, 400);
        let many: Vec<String> = (0..129).map(|n| format!("n{n}")).collect();
        assert_eq!(
            asks(&node, "references", json!({ "names": many })).await.0,
            400
        );
        let (_, answer) = asks(&node, "list", json!({})).await;
        assert_eq!(answer["secrets"], json!([]));
    }

    /// **A run whose rows the node does not take is refused** (rule 4), and
    /// noted nowhere: one that gives no row of a value, one whose rows are of
    /// another key, and one with a row that is none. So is an `add`.
    #[actix_web::test]
    async fn a_run_whose_rows_are_not_taken_is_refused() {
        let (node, _dir) = node(true);
        assert_eq!(asks(&node, "add", adds("github", "a")).await.0, 200);
        let mut other_key = rows(&["github"]);
        other_key.key = hex::encode(CheckKey::of([8; 32]).id());
        let mut no_hash = rows(&["github"]);
        no_hash.rows[0].hash = "ab".into();
        for (given, status) in [
            (rows(&[]), 400),
            (rows(&["login/work"]), 400),
            (rows(&["github", "Not/a-name"]), 400),
            (no_hash, 400),
            (other_key, 409),
        ] {
            let ran = json!({
                "names": [{ "name": "github", "at": at("a"), "short": false }], "rows": given,
            });
            let (is, answer) = asks(&node, "ran", ran).await;
            assert_eq!(is, status, "{given:?}: {answer}");
            let mut add = adds("github", "b");
            add["over"] = at("a");
            add["rows"] = json!(given);
            assert_eq!(asks(&node, "add", add).await.0, status, "{given:?}");
        }
        let without = json!({ "names": [{ "name": "github", "at": at("a"), "short": false }] });
        assert_eq!(asks(&node, "ran", without).await.0, 400);
        let (_, answer) = asks(&node, "list", json!({})).await;
        assert_eq!(answer["secrets"][0]["at"], at("a"), "{answer}");
        assert_eq!(answer["secrets"][0]["ran_at"], Value::Null);
    }

    /// A file that a value stops is listed with whose value it is, and is let
    /// go by a yes to that, also with secrets off (rules 7 and 10). No answer
    /// has a hash.
    #[actix_web::test]
    async fn a_stopped_file_is_listed_and_let_go_with_secrets_off_too() {
        let (node, _dir) = node(true);
        assert_eq!(asks(&node, "add", adds("github", "a")).await.0, 200);
        let known = known("A1", &["login/work"]);
        assert_eq!(asks(&node, "known", known).await.0, 200);
        for (name, whose) in [("a.md", "github"), ("b.md", "login/work")] {
            let file = crate::leaks::File::of("/memory", name);
            let text = format!("{whose}, an invented value of 24 bytes or more");
            let refused = node.secrets.leaks.file(&node.db, &file, &text).unwrap();
            assert_eq!(refused.unwrap().whose.kept(), whose);
        }
        node.secrets.set(false);
        let one = |file: &str, whose: &str| json!({ "file": file, "whose": whose });
        let mut both = [
            one("/memory/a.md", "github"),
            one("/memory/b.md", "login/work"),
        ];
        for file in &mut both {
            file["took_too_long"] = false.into();
            // With secrets off too: it passes once the value is out of it.
            file["needs_clear"] = false.into();
        }
        let (status, answer) = asks(&node, "stopped", json!({})).await;
        assert_eq!((status, &answer["files"]), (200, &json!(both)));
        for not in [
            one("/memory/a.md", "login/work"),
            one("/memory/c.md", "github"),
            one("/memory/a.md", "Not/a-name"),
        ] {
            assert_eq!(asks(&node, "clear", not).await.0, 409);
        }
        let clears = one("/memory/a.md", "github");
        assert_eq!(asks(&node, "clear", clears.clone()).await.0, 200);
        assert_eq!(asks(&node, "clear", clears).await.0, 409);
        let (_, answer) = asks(&node, "stopped", json!({})).await;
        assert_eq!(answer["files"], json!(both[1..]));
    }

    /// **`rm` forgets the values of the name with it** (rule 7), with secrets off
    /// too: a message with a common word in it goes out again. A file that one
    /// of them stopped waits for a person, and the other names are still looked
    /// for.
    #[actix_web::test]
    async fn a_name_that_is_removed_takes_its_values_with_it() {
        let (node, _dir) = node(true);
        let mut add = adds("database", "a");
        let word = Row::of(&key(), b"postgres").unwrap();
        let own = RowOf::of(&Whose::read("database").unwrap(), &word);
        let mut both = rows(&["database"]);
        both.rows.push(own);
        add["rows"] = json!(both);
        assert_eq!(asks(&node, "add", add).await.0, 200);
        assert_eq!(asks(&node, "add", adds("github", "b")).await.0, 200);
        let leaks = &node.secrets.leaks;
        let stops = |text: &str| {
            let found = leaks.texts(&[text.as_bytes()]);
            found.map(|(whose, _)| whose.kept())
        };
        let message = "start postgres first";
        let long = "database, an invented value of 24 bytes or more";
        assert_eq!(stops(message).as_deref(), Some("database"));
        assert_eq!(stops(long).as_deref(), Some("database"));
        let file = crate::leaks::File::of("/memory", "a.md");
        assert!(leaks.file(&node.db, &file, message).unwrap().is_some());

        node.secrets.set(false);
        let name = json!({ "name": "database" });
        assert_eq!(asks(&node, "remove", name).await.0, 200);
        assert_eq!((stops(message), stops(long)), (None, None));
        assert_eq!(
            cordelia_storage::leaks::rows(&node.db.lock().unwrap())
                .unwrap()
                .len(),
            1
        );
        let other = "github, an invented value of 24 bytes or more";
        assert_eq!(stops(other).as_deref(), Some("github"));
        node.secrets.set(true);
        let (_, answer) = asks(&node, "stopped", json!({})).await;
        let waits = json!([{
            "file": "/memory/a.md", "whose": "database", "took_too_long": false,
            "needs_clear": true,
        }]);
        assert_eq!(answer["files"], waits);

        // A name that is not removed keeps its values.
        node.db
            .lock()
            .unwrap()
            .execute("UPDATE secrets SET entry = X'02' WHERE name = 'github'", [])
            .unwrap();
        let name = json!({ "name": "github" });
        assert_eq!(asks(&node, "remove", name).await.0, 409);
        assert_eq!(stops(other).as_deref(), Some("github"));
    }

    /// The names that a session starts with are 20 at most, those that ran
    /// first, and none that this version cannot run (rule 6).
    #[actix_web::test]
    async fn a_session_starts_with_20_names_at_most() {
        let (node, _dir) = node(true);
        assert_eq!(
            asks(&node, "names", json!({})).await.1,
            json!({ "names": [], "more": 0 })
        );
        for n in 0..23 {
            asks(&node, "add", adds(&format!("n{n:02}"), "a")).await;
        }
        node.db
            .lock()
            .unwrap()
            .execute("UPDATE secrets SET entry = X'02' WHERE name = 'n00'", [])
            .unwrap();
        let ran = json!({
            "names": [{ "name": "n22", "at": at("a"), "short": false }], "rows": rows(&["n22"]),
        });
        assert_eq!(asks(&node, "ran", ran).await.0, 200);
        let (_, answer) = asks(&node, "names", json!({})).await;
        let names = answer["names"].as_array().unwrap();
        assert_eq!((names.len(), &answer["more"]), (20, &json!(2)));
        assert_eq!(names[0], "n22");
        assert!(!names.contains(&json!("n00")));
    }

    /// A name that another device repointed is shown with where it led before,
    /// and the device that this one first saw it from. **A run of it is refused,
    /// also by a program that asks here, until a person says yes to what they
    /// were shown** (rule 8). A name that a run read before it was repointed
    /// starts nothing either.
    #[actix_web::test]
    async fn a_repointed_name_is_refused_until_it_is_accepted() {
        use crate::several::Several;
        let mut s = Several::of_one_person(2);
        let github = SecretName::of("github").unwrap();
        let to = |path: &str| Parts::reference(&serde_json::from_value(at(path)).unwrap()).unwrap();
        let set = |s: &mut Several, n: usize, path: &str, over: Option<&str>| {
            let (now, over) = (s.tick(), over.map(to));
            let on = &s[n];
            let done = names::add(
                &on.conn,
                &on.identity,
                &github,
                &to(path),
                over.as_ref(),
                false,
                now,
            );
            assert_eq!(done.unwrap(), Done::Yes);
            s.meet(&[0, 1]);
        };
        set(&mut s, 0, "a", None);
        set(&mut s, 1, "elsewhere", Some("a"));
        let by = look::device_shown(&s[0].conn, &s.key(1)).unwrap().named();
        let state = crate::several::state_of(s.machines.remove(0));
        state.secrets.set(true);
        state
            .secrets
            .leaks
            .open(&state.db.lock().unwrap(), Some(key()))
            .unwrap();
        let node = web::Data::new(state);

        let (_, answer) = asks(&node, "references", json!({ "names": ["github"] })).await;
        let shown = &answer["secrets"][0];
        assert_eq!(
            (&shown["at"], &shown["set_by"]),
            (&at("elsewhere"), &json!(by))
        );
        assert_eq!(
            (&shown["waits"]["at"], &shown["waits"]["by"]),
            (&at("a"), &json!(by))
        );
        let ran = |path: &str| {
            json!({ "names": [{ "name": "github", "at": at(path), "short": false }],
                    "rows": rows(&["github"]) })
        };
        for path in ["a", "elsewhere"] {
            assert_eq!(asks(&node, "ran", ran(path)).await.0, 409, "{path}");
        }
        // No session begins with it: an agent could not use it.
        let session = async || asks(&node, "names", json!({})).await.1;
        assert_eq!(session().await, json!({ "names": [], "more": 0 }));
        let accept = |path: &str| json!({ "name": "github", "to": at(path) });
        assert_eq!(asks(&node, "accept", accept("a")).await.0, 409);
        assert_eq!(asks(&node, "accept", accept("elsewhere")).await.0, 200);
        assert_eq!(asks(&node, "accept", accept("elsewhere")).await.0, 409);
        assert_eq!(asks(&node, "ran", ran("elsewhere")).await.0, 200);
        assert_eq!(session().await["names"], json!(["github"]));
        let (_, answer) = asks(&node, "list", json!({})).await;
        assert_eq!(answer["secrets"][0].get("waits"), None, "{answer}");
        // What it has still to send is said here, and nowhere else.
        assert_eq!(answer["sent_nowhere"], 1, "{answer}");
        let removed = asks(&node, "remove", json!({ "name": "github" })).await;
        assert_eq!(
            removed,
            (200, json!({ "at": at("elsewhere"), "sync": true }))
        );
    }

    /// **A name that another device deleted is gone here, and its values are
    /// looked for all the same** (rule 8), until their 30 days are up: whoever
    /// holds a device of the person's cannot have the check of another one
    /// forget. A person can, here: the list says for which names, and `rm` of
    /// such a one forgets.
    #[actix_web::test]
    async fn a_name_that_another_device_deletes_leaves_its_values_looked_for() {
        use crate::several::{Several, entry_by};
        use cordelia_crypto::entry::Value as Held;
        let mut s = Several::of_one_person(2);
        let secret = s[0].own(cordelia_core::protocol::SECRETS_CHANNEL_NAME);
        let state = crate::several::state_of(s.machines.remove(0));
        state.secrets.set(true);
        state
            .secrets
            .leaks
            .open(&state.db.lock().unwrap(), Some(key()))
            .unwrap();
        let node = web::Data::new(state);
        assert_eq!(asks(&node, "add", adds("github", "a")).await.0, 200);
        let deleted = entry_by(&s[0].identity, &secret, 2, "github", Held::Delete, &[]);
        {
            let db = node.db.lock().unwrap();
            crate::take::take(&db, &node.identity, &deleted, now()).unwrap();
        }
        let text = "github, an invented value of 24 bytes or more";
        let stops = || node.secrets.leaks.texts(&[text.as_bytes()]).is_some();
        let listed = async || asks(&node, "list", json!({})).await.1;
        let answer = listed().await;
        assert_eq!(answer["secrets"], json!([]), "{answer}");
        assert_eq!(answer["still_looked_for"], json!(["github"]));
        assert!(stops());
        let remove = json!({ "name": "github" });
        let forgets = asks(&node, "remove", remove.clone()).await;
        assert_eq!(forgets, (200, json!({ "at": null, "sync": false })));
        assert!(!stops());
        assert_eq!(listed().await["still_looked_for"], json!([]));
        assert_eq!(asks(&node, "remove", remove).await.0, 404);
    }

    /// **The leak check does not read a reference as a value** (rule 7): a name
    /// can point to a path that is spelled as a value that ran here, or as a
    /// common word that is one. What is sealed is where the value lives.
    #[actix_web::test]
    async fn a_reference_that_is_spelled_as_a_value_is_added() {
        let mut s = crate::several::Several::of_one_person(1);
        let state = crate::several::state_of(s.machines.remove(0));
        state.secrets.set(true);
        state
            .secrets
            .leaks
            .open(&state.db.lock().unwrap(), Some(key()))
            .unwrap();
        let node = web::Data::new(state);
        let word = Row::of(&key(), b"postgres").unwrap();
        let mut both = rows(&["database"]);
        both.rows
            .push(RowOf::of(&Whose::read("database").unwrap(), &word));
        let mut add = adds("database", "a");
        add["rows"] = json!(both);
        assert_eq!(asks(&node, "add", add).await.0, 200);
        let stops = node.secrets.leaks.texts(&[b"use postgres".as_slice()]);
        assert!(stops.is_some());
        let (status, answer) = asks(&node, "add", adds("postgres", "postgres")).await;
        assert_eq!((status, &answer["sync"]), (200, &json!(true)), "{answer}");
        let (_, answer) = asks(&node, "references", json!({ "names": ["postgres"] })).await;
        assert_eq!(answer["secrets"][0]["at"], at("postgres"));
    }

    /// **What a removed device used is shown, and marked as done, over the local
    /// API** (rule 9), with secrets off too (rule 10): each part as the list of a
    /// person needs it. The status has the device until then, and nothing after. What a
    /// run and a login say of themselves is checked, and goes into this device's own
    /// word.
    #[actix_web::test]
    async fn what_a_removed_device_used_is_shown_and_marked_with_secrets_off() {
        use crate::several::Several;
        let mut s = Several::of_one_person(3);
        let work = VaultName::of("work").unwrap();
        for (n, accessor) in [(1, "Phone1"), (2, "Laptop1"), (2, "Phone1")] {
            let (now, on) = (s.tick(), &s[n]);
            let ends = i64::MAX;
            secret_devices::logged_in(&on.conn, &work, accessor, ends, now).unwrap();
            secret_devices::says_its_word(&on.conn, &on.identity, now).unwrap();
        }
        s.meet(&[0, 1, 2]);
        s.now += 24 * 60 * 60;
        s.change(0, &[0, 1], &[2]);
        let removed_at = s.now;
        let named = |s: &Several, n: usize| look::device_shown(&s[0].conn, &s.key(n)).unwrap();
        let (phone, laptop) = (named(&s, 1), named(&s, 2));
        let state = crate::several::state_of(s.machines.remove(0));
        state.secrets.set(true);
        state
            .secrets
            .leaks
            .open(&state.db.lock().unwrap(), Some(key()))
            .unwrap();
        let node = web::Data::new(state);
        // A login of its own, a name that is added, and one that ran.
        assert_eq!(
            asks(&node, "known", known("Own1", &["login/work"])).await.0,
            200
        );
        assert_eq!(asks(&node, "add", adds("github", "a")).await.0, 200);
        let ran = |login: Value| {
            json!({ "names": [{ "name": "github", "at": at("a"), "short": false }],
                    "logins": [login], "rows": rows(&["github"]) })
        };
        for bad in [
            json!({ "vault": "Work", "accessor": "A1", "ends": 5 }),
            json!({ "vault": "work", "accessor": "a;id", "ends": 5 }),
            json!({ "vault": "work", "accessor": "A1", "ends": -5 }),
        ] {
            assert_eq!(asks(&node, "ran", ran(bad)).await.0, 400);
        }
        assert_eq!(asks(&node, "ran", ran(login("Laptop1"))).await.0, 200);

        node.secrets.set(false);
        let (status, answer) = asks(&node, "to-do", json!({})).await;
        let one = json!([{ "name": "github", "at": at("a"), "gone": false }]);
        let is = json!({
            "lacks": false, "kept": null,
            "devices": [{
                "device": laptop, "asks": true, "removed_at": removed_at,
                "vaults": [{
                    "vault": "work",
                    "logins": [
                        { "accessor": "Phone1", "also": [phone.named()] },
                        { "accessor": "Laptop1", "also": [null] },
                    ],
                    "ran": [], "others": one, "more": 0,
                }],
                "more_vaults": 0, "check": [], "not_copied": [],
            }],
        });
        assert_eq!((status, answer), (200, is));
        let used = || used_by_the_removed(&node.db.lock().unwrap()).unwrap();
        assert_eq!(used(), [json!(laptop)]);
        let done = |key: &str| json!({ "device": key });
        assert_eq!(asks(&node, "done", done("nobody")).await.0, 400);
        // Of a device that is not removed nothing is marked.
        assert_eq!(asks(&node, "done", done(&phone.key)).await.0, 200);
        assert_eq!(used().len(), 1);
        assert_eq!(
            asks(&node, "done", done(&laptop.key)).await,
            (200, json!({}))
        );
        assert!(used().is_empty());
        let (_, answer) = asks(&node, "to-do", json!({})).await;
        assert_eq!(
            answer,
            json!({ "devices": [], "lacks": false, "kept": null })
        );

        // The same where the laptop could open the secrets that Cordelia keeps: one yes for all of
        // them, to the list that was shown.
        let could_open = || could_be_opened_by(&node.db.lock().unwrap()).unwrap();
        assert!(could_open().is_empty());
        let key = decode_public_key(&laptop.key).unwrap();
        let name = SecretName::of("github-token").unwrap();
        let opener = crate::native_lock::GoneOpener {
            device: key,
            key: None,
        };
        to_change::removed(&node.db.lock().unwrap(), &[opener], 1_000).unwrap();
        to_change::left_out(&node.db.lock().unwrap(), [name], []).unwrap();
        assert_eq!(could_open(), [json!(laptop)]);
        let (_, answer) = asks(&node, "to-do", json!({})).await;
        let is = json!({
            "since": 1_000, "is_reading": false,
            "devices": [{ "device": laptop, "removed_at": 1_000 }],
            "names": [{ "name": "github-token", "is_here": false }], "removed_there": [],
        });
        assert_eq!(answer["kept"], is);
        // Not to another list, and not while a recovery still reads what there is.
        let pending = cordelia_storage::meta::PERSON_LOOK_PENDING;
        cordelia_storage::meta::set(&node.db.lock().unwrap(), pending, "1").unwrap();
        for since in [1_000, 999] {
            let (status, says) = asks(&node, "done", json!({ "kept_since": since })).await;
            assert_eq!((status, could_open().len()), (409, 1), "{says}");
            assert!(says.to_string().contains(REMOVED_SINCE), "{says}");
            cordelia_storage::meta::remove(&node.db.lock().unwrap(), pending).unwrap();
        }
        for not_one in [
            json!({}),
            json!({ "device": laptop.key, "kept_since": 1_000 }),
        ] {
            assert_eq!(asks(&node, "done", not_one).await.0, 400);
        }
        let done = json!({ "kept_since": 1_000 });
        assert_eq!(asks(&node, "done", done).await, (200, json!({})));
        assert!(could_open().is_empty());
    }
}
