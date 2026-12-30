//! The names of this device's secrets, over the local API (decision
//! 2026-12-22 (secrets), rules 1, 4 and 6): what `cordelia secret` asks its
//! node.
//!
//! **No route takes a value, and none has one to give.** The node keeps a
//! name, where its value lives, and one thing about the value: whether it
//! is too short to be looked for in a program's output. The command reads
//! the value itself, through the vault's own program.
//!
//! With secrets off, the node lists and deletes, and refuses the rest (rule
//! 10): so a person who ends the trial can still put away what is left.

use actix_web::{HttpRequest, HttpResponse, web};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use cordelia_core::protocol::{SECRET_SESSION_NAMES_MAX, SECRETS_MAX};
use cordelia_core::secrets::{Kept, NotOfItsSet, Reference, SecretName};
use cordelia_storage::secrets::{self as kept, Done, Secret};

use crate::error::ApiError;
use crate::held;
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
pub struct Named {
    pub name: String,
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
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ran {
    pub names: Vec<RanOne>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RanOne {
    pub name: String,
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

const NO_ROOM: &str = "This device has 128 secrets, and it keeps no more. Remove one with \
                       cordelia secret rm <name>. Then run the same command again.";

const NOT_AS_SHOWN: &str = "The secret changed while this command ran, so nothing was changed. \
                            Run the same command again, and look at what it shows.";

const NEEDS_A_NEWER_VERSION: &str = "This secret needs a newer version of Cordelia, so nothing \
                                     was changed. Update Cordelia on this device. Then run the \
                                     same command again.";

const NO_SUCH_SECRET: &str = "No secret has that name. To see their names, run cordelia secret \
                              list.";

fn is_on(state: &AppState) -> Result<(), ApiError> {
    match state.secrets.on() {
        true => Ok(()),
        false => Err(ApiError::Conflict(off_says(std::env::consts::OS))),
    }
}

fn not_of_its_set(why: NotOfItsSet) -> ApiError {
    ApiError::BadRequest(why.to_string())
}

fn done(done: Done) -> Result<HttpResponse, ApiError> {
    let says = match done {
        Done::Yes => return Ok(HttpResponse::Ok().json(json!({}))),
        Done::NoSuchSecret => return Err(ApiError::NotFound(NO_SUCH_SECRET.into())),
        Done::NoRoom => NO_ROOM,
        Done::NotAsShown => NOT_AS_SHOWN,
        Done::Newer => NEEDS_A_NEWER_VERSION,
    };
    Err(ApiError::Conflict(says.into()))
}

/// One secret, as a command shows it or runs it.
fn shown(secret: &Secret) -> Value {
    let mut shown = json!({
        "name": secret.name.as_str(), "set_at": secret.set_at, "ran_at": secret.ran_at,
        "short": secret.short,
    });
    match &secret.kept {
        Ok(Kept::Vault(reference)) => shown["at"] = json!(Parts::of(reference)),
        Ok(Kept::Newer(_)) => shown["newer"] = true.into(),
        Err(_) => shown["damaged"] = true.into(),
    }
    shown
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

/// `POST /api/v1/secrets/list`: every secret of this device, and how many
/// were passed over. It is answered with secrets off too.
pub async fn list(
    req: HttpRequest,
    state: web::Data<AppState>,
    _: web::Json<Nothing>,
) -> Result<HttpResponse, ApiError> {
    held::refuse_while_held(&req, &state)?;
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    let listed = kept::list(&db)?;
    let secrets: Vec<Value> = listed.secrets.iter().map(shown).collect();
    Ok(HttpResponse::Ok().json(json!({
        "secrets": secrets, "passed_over": listed.passed_over, "on": state.secrets.on(),
    })))
}

/// `POST /api/v1/secrets/references`: what each name stands for, for a run
/// or an `add`. A name that no secret has is answered as none.
pub async fn references(
    req: HttpRequest,
    state: web::Data<AppState>,
    asked: web::Json<AllNamed>,
) -> Result<HttpResponse, ApiError> {
    held::refuse_while_held(&req, &state)?;
    is_on(&state)?;
    let names = some_names(asked.names.iter().map(String::as_str))?;
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    let mut secrets = Vec::new();
    for name in &names {
        secrets.push(kept::of(&db, name)?.as_ref().map(shown));
    }
    Ok(HttpResponse::Ok().json(json!({ "secrets": secrets })))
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
    done(kept::add(
        &db,
        &name,
        &to,
        over.as_ref(),
        asked.short,
        now(),
    )?)
}

/// `POST /api/v1/secrets/remove`: delete a name, and answer with where it
/// pointed. It is answered with secrets off too.
pub async fn remove(
    req: HttpRequest,
    state: web::Data<AppState>,
    asked: web::Json<Named>,
) -> Result<HttpResponse, ApiError> {
    held::refuse_while_held(&req, &state)?;
    let name = SecretName::of(&asked.name).map_err(not_of_its_set)?;
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    let was = kept::of(&db, &name)?.as_ref().map(shown);
    if was.is_some() {
        // Going back to the version before would bring back the name (decision
        // 2026-12-24 (a copy before a step), rule 3).
        cordelia_storage::before_step::taken_away(&db);
    }
    match kept::remove(&db, &name)? {
        Done::Yes => {
            let at = was.and_then(|was| was.get("at").cloned());
            Ok(HttpResponse::Ok().json(json!({ "at": at })))
        }
        not => done(not),
    }
}

/// `POST /api/v1/secrets/ran`: these names run here now, all of them or
/// none, each with whether its value is too short to be looked for.
pub async fn ran(
    req: HttpRequest,
    state: web::Data<AppState>,
    asked: web::Json<Ran>,
) -> Result<HttpResponse, ApiError> {
    held::refuse_while_held(&req, &state)?;
    is_on(&state)?;
    let names = some_names(asked.names.iter().map(|one| one.name.as_str()))?;
    let mut db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    let storage = |e: rusqlite::Error| ApiError::Internal(e.to_string());
    let all = db.transaction().map_err(storage)?;
    for (name, one) in names.iter().zip(&asked.names) {
        if !kept::ran(&all, name, one.short, now())? {
            return done(Done::NoSuchSecret);
        }
    }
    all.commit().map_err(storage)?;
    done(Done::Yes)
}

/// `POST /api/v1/secrets/names`: the names that a session starts with, at
/// most `SECRET_SESSION_NAMES_MAX`, and how many more there are (rule 6).
/// Only those that this version runs.
pub async fn names(
    req: HttpRequest,
    state: web::Data<AppState>,
    _: web::Json<Nothing>,
) -> Result<HttpResponse, ApiError> {
    held::refuse_while_held(&req, &state)?;
    is_on(&state)?;
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    let listed = kept::list(&db)?;
    let runs: Vec<&str> = listed
        .secrets
        .iter()
        .filter(|secret| matches!(secret.kept, Ok(Kept::Vault(_))))
        .map(|secret| secret.name.as_str())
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
        (web::Data::new(state), dir)
    }

    fn at(path: &str) -> Value {
        json!({ "vault": "work", "mount": "secret", "path": path, "field": "token" })
    }

    fn adds(name: &str, path: &str) -> Value {
        json!({ "name": name, "to": at(path), "short": false })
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
        assert_eq!(asks(&node, "list", json!({})).await.0, 200);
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
            { "name": "github", "short": true }, { "name": "none", "short": false },
        ]});
        assert_eq!(asks(&node, "ran", ran).await.0, 404);
        let (_, answer) = asks(&node, "list", json!({})).await;
        assert!(
            answer["secrets"]
                .as_array()
                .unwrap()
                .iter()
                .all(|s| s["ran_at"].is_null())
        );
        let ran = json!({ "names": [{ "name": "github", "short": true }] });
        assert_eq!(asks(&node, "ran", ran).await.0, 200);
        let (_, answer) = asks(&node, "list", json!({})).await;
        assert_eq!(answer["secrets"][0]["name"], "github");
        assert_eq!(answer["secrets"][0]["short"], true);
        assert!(answer["secrets"][0]["ran_at"].is_i64());
        assert_eq!(answer["passed_over"], 0);
        let (_, answer) = asks(&node, "names", json!({})).await;
        assert_eq!(answer, json!({ "names": ["github", "db"], "more": 0 }));

        let removed = asks(&node, "remove", json!({ "name": "db" })).await;
        assert_eq!(removed, (200, json!({ "at": at("b") })));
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
                json!({ "names": [{ "name": "github", "short": false }] }),
            ),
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
        let with_a_value =
            json!({ "names": [{ "name": "github", "short": false, "value": "invented" }] });
        assert_eq!(asks(&node, "ran", with_a_value).await.0, 400);
        let many: Vec<String> = (0..129).map(|n| format!("n{n}")).collect();
        assert_eq!(
            asks(&node, "references", json!({ "names": many })).await.0,
            400
        );
        let (_, answer) = asks(&node, "list", json!({})).await;
        assert_eq!(answer["secrets"], json!([]));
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
        let ran = json!({ "names": [{ "name": "n22", "short": false }] });
        asks(&node, "ran", ran).await;
        let (_, answer) = asks(&node, "names", json!({})).await;
        let names = answer["names"].as_array().unwrap();
        assert_eq!((names.len(), &answer["more"]), (20, &json!(2)));
        assert_eq!(names[0], "n22");
        assert!(!names.contains(&json!("n00")));
    }
}
