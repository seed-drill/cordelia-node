//! Talking to the local node: its API, the version it runs, and the refusals and locks around it.
//! Moved out of `main.rs` whole.

use super::*;

/// GET a local API endpoint of the running node; errors if it isn't running.
pub(crate) fn api_get(config_path: &str, path: &str) -> anyhow::Result<serde_json::Value> {
    let config_file = config::expand_tilde(config_path);
    let mut config = Config::load(&config_file)?;
    config.apply_env_overrides();
    local_api(&config, false, path, std::time::Duration::from_secs(3))
}

/// The host of the node's API as it is written before a port, where
/// `address` is one of the two that the API may have: `127.0.0.1`, or
/// `::1`, which is written in brackets there. `None` for anything else.
/// The node starts with no other, and a command asks no other.
///
/// Only those two, written so. A name is not taken, `localhost` included:
/// what a name stands for is the resolver's answer, and whatever then
/// binds or connects asks for it again. Where that answer was another
/// machine, the node's token would go there.
pub(crate) fn api_host(address: &str) -> Option<&'static str> {
    match address {
        "127.0.0.1" => Some("127.0.0.1"),
        "::1" => Some("[::1]"),
        _ => None,
    }
}

/// What is said of an API address that [`api_host`] does not take: by the
/// node, which does not start, and by a command, which does not ask. It
/// names the address, the two it may be, and where it is set.
pub(crate) fn not_the_nodes_own(address: &str) -> String {
    // The one value that an earlier version took and this one does not.
    let was_taken = match address {
        "localhost" => " (Up to 0.2.0-alpha.6, Cordelia took the name localhost. Write 127.0.0.1.)",
        _ => "",
    };
    format!(
        "the node's API address is set to '{address}'. It must be 127.0.0.1 or ::1, written \
         so.{was_taken} The API of this version listens only at one of those two. A command \
         sends the node's token nowhere else. See bind_address under [api] in the \
         configuration, and CORDELIA_BIND_ADDRESS."
    )
}

/// How a command reaches its own node: the client, which waits for an
/// answer for `limit` or, with none, for as long as it takes, and the
/// address of `path` there. A request carries the node's token, so it goes to the
/// node's own address and nowhere else:
///
/// - **To no other address.** The node's API listens at one of two
///   addresses of this machine ([`api_host`]). An API address that a
///   setting, or `CORDELIA_BIND_ADDRESS`, has made another is refused
///   here, before anything is sent.
/// - **Through no proxy.** The HTTP client's default takes one from the
///   environment (`ALL_PROXY`, `HTTP_PROXY` and the rest). A proxy is for
///   the network, and a request to this machine is not sent to one.
/// - **Following no redirect.** The node's API sends none, so an answer
///   that is one did not come from the node. It is not followed, and
///   [`local_api`] and [`api_post`] do not read it as the node's.
pub(crate) fn to_this_machine(
    config: &Config,
    path: &str,
    limit: Option<std::time::Duration>,
) -> anyhow::Result<(
    ureq::config::ConfigBuilder<ureq::typestate::AgentScope>,
    String,
)> {
    let address = &config.api.bind_address;
    let host = api_host(address).ok_or_else(|| anyhow::anyhow!(not_the_nodes_own(address)))?;
    let client = ureq::Agent::config_builder()
        .proxy(None)
        .max_redirects(0)
        .timeout_global(limit);
    let url = format!("http://{host}:{}{path}", config.node.http_port);
    Ok((client, url))
}

/// What a command says where the node's local API at `url` cannot be
/// reached, on the system named: why, and how the node is started there
/// ([`cordelia_api::commands::start_says`]).
pub(crate) fn cannot_reach_says(url: &str, why: &dyn std::fmt::Display, os: &str) -> String {
    format!(
        "cannot reach the local node at {url} ({why}). {}",
        cordelia_api::commands::start_says(os)
    )
}

/// Call the running node's local API (GET, or POST with an empty body)
/// with the node token, failing after `timeout`.
pub(crate) fn local_api(
    config: &Config,
    post: bool,
    path: &str,
    timeout: std::time::Duration,
) -> anyhow::Result<serde_json::Value> {
    let (client, url) = to_this_machine(config, path, Some(timeout))?;
    let token = std::fs::read_to_string(config.token_path())?;
    let agent: ureq::Agent = client.build().into();
    let auth = format!("Bearer {}", token.trim());
    let resp = if post {
        agent
            .post(&url)
            .header("Authorization", &auth)
            .send_json(serde_json::json!({}))
    } else {
        agent.get(&url).header("Authorization", &auth).call()
    };
    let mut resp =
        resp.map_err(|e| anyhow::anyhow!(cannot_reach_says(&url, &e, std::env::consts::OS)))?;
    // A failure is an error already. What is left that is no success is
    // an answer the node's API never gives (a redirect, say).
    if !resp.status().is_success() {
        anyhow::bail!(
            "what answered at {url} is not the node (HTTP {})",
            resp.status()
        );
    }
    Ok(resp.body_mut().read_json()?)
}

/// POST `body` to the local node's API and return the JSON response.
pub(crate) fn api_post(
    config_path: &str,
    path: &str,
    body: serde_json::Value,
) -> anyhow::Result<serde_json::Value> {
    api_post_within(
        config_path,
        path,
        body,
        Some(std::time::Duration::from_secs(30)),
    )
}

/// How long a command that waits without a limit waits before it says so:
/// a little longer than the node waits for its turn before it answers
/// that it is busy, so that the answer comes first, and this is not said
/// a moment ahead of it. (The command's wait begins before the request is
/// sent, and the node's when it takes the request up.) A wait longer
/// than this is for work the node has begun.
pub(crate) const STILL_WAITING_AFTER: std::time::Duration =
    std::time::Duration::from_secs(cordelia_core::protocol::HISTORY_TURN_WAIT_SECS + 2);

/// When a command that waits for the node says that it is still waiting:
/// only where it waits with no limit of its own, and then once
/// [`STILL_WAITING_AFTER`] is up.
pub(crate) fn said_after(limit: Option<std::time::Duration>) -> Option<std::time::Duration> {
    limit.is_none().then_some(STILL_WAITING_AFTER)
}

/// Run `say` if nothing has come on `done`, and its other end is still
/// held, when `wait` is up. The other end is dropped when the node has
/// answered.
pub(crate) fn say_if_not_done(
    done: std::sync::mpsc::Receiver<()>,
    wait: std::time::Duration,
    say: impl FnOnce(),
) {
    if done.recv_timeout(wait) == Err(std::sync::mpsc::RecvTimeoutError::Timeout) {
        say();
    }
}

/// Do `work`, and run `say` once, from another thread, if it is still
/// going when `wait` is up. With no `wait` nothing is said: `say` is let
/// go of before the work begins.
pub(crate) fn saying_if_long<T>(
    wait: Option<std::time::Duration>,
    say: impl FnOnce() + Send + 'static,
    work: impl FnOnce() -> T,
) -> T {
    let (answered, done) = std::sync::mpsc::channel::<()>();
    match wait {
        Some(wait) => {
            std::thread::spawn(move || say_if_not_done(done, wait, say));
        }
        None => drop(say),
    }
    let out = work();
    drop(answered);
    out
}

/// What a command says while it waits for the node with no limit. A
/// person who sees nothing may interrupt it, and that takes nothing back.
pub(crate) fn still_waiting() {
    eprintln!(
        "Cordelia still waits for the node, which finishes what it started. If you stop this \
         command, the node still does what it asked. Run cordelia history to see what was done."
    );
}

/// [`api_post`], waiting for the answer for `limit`, or for as long as it
/// takes: what the node carries out to the end whether or not anyone
/// waits (a restore) is waited for, so that the command says what it did.
/// With no limit it says, once, that it is still waiting.
pub(crate) fn api_post_within(
    config_path: &str,
    path: &str,
    body: serde_json::Value,
    limit: Option<std::time::Duration>,
) -> anyhow::Result<serde_json::Value> {
    let config_file = config::expand_tilde(config_path);
    let mut config = Config::load(&config_file)?;
    config.apply_env_overrides();

    let (client, url) = to_this_machine(&config, path, limit)?;
    let token_path = config.token_path();
    let token = std::fs::read_to_string(&token_path).map_err(|e| {
        anyhow::anyhow!(
            "Cannot read the node token {}: {e}. Run cordelia init first.",
            token_path.display()
        )
    })?;

    let agent: ureq::Agent = client.http_status_as_error(false).build().into();
    let sent = saying_if_long(said_after(limit), still_waiting, || {
        agent
            .post(&url)
            .header("Authorization", &format!("Bearer {}", token.trim()))
            .send_json(&body)
    });
    let mut resp =
        sent.map_err(|e| anyhow::anyhow!(cannot_reach_says(&url, &e, std::env::consts::OS)))?;

    let status = resp.status();
    // A redirect did not come from the node: nothing of it is read.
    if status.is_redirection() {
        anyhow::bail!("what answered at {url} is not the node (HTTP {status})");
    }
    let json: serde_json::Value = resp
        .body_mut()
        .read_json()
        .unwrap_or(serde_json::Value::Null);
    if !status.is_success() {
        let mut message = json["error"]["message"]
            .as_str()
            .map(|m| m.strip_prefix("bad request: ").unwrap_or(m).to_string())
            .unwrap_or_else(|| format!("HTTP {status}"));
        // A node goes on running the version it was started as until it
        // is restarted. A refusal may then mean only that the node is
        // another version than this command.
        let timeout = std::time::Duration::from_secs(3);
        if !VERSION_NOTED.load(std::sync::atomic::Ordering::Relaxed)
            && let Ok(node) = local_api(&config, false, "/api/v1/status", timeout)
            && let Some(note) = version_note(node["version"].as_str(), env!("CARGO_PKG_VERSION"))
        {
            message.push_str(&format!("\n{note}"));
        }
        anyhow::bail!("{message}");
    }
    Ok(json)
}

/// Overwrite every string that `body` holds, wherever it is in it
/// (decision 2026-10-04 §16): a secret that a command hands the node is
/// in the request as text, and the command's own copy of that text is
/// not left in its memory once the request is sent.
pub(crate) fn wipe_strings(body: &mut serde_json::Value) {
    use zeroize::Zeroize;
    match body {
        serde_json::Value::String(text) => text.zeroize(),
        serde_json::Value::Array(all) => all.iter_mut().for_each(wipe_strings),
        serde_json::Value::Object(all) => all.values_mut().for_each(wipe_strings),
        _ => {}
    }
}

/// What the node answered a command.
pub(crate) enum Told {
    /// It did what was asked, and says this.
    Yes(serde_json::Value),
    /// It refused: the HTTP status, and why, in its words.
    No { status: u16, message: String },
}

/// POST `body` to the local node's API, waiting for `limit`, and give
/// back what it answered, a refusal among it: for a command that does
/// something else where the node refuses for one reason than where it
/// refuses for another. A node that is not reached, or an answer that is
/// not the node's, is an error.
pub(crate) fn api_post_told(
    config_path: &str,
    path: &str,
    body: serde_json::Value,
    limit: Option<std::time::Duration>,
) -> anyhow::Result<Told> {
    api_post_told_of(config_path, path, &body, limit)
}

/// [`api_post_told`], of a body that whoever asks keeps: a command that
/// hands the node what the recovery phrase opened overwrites its own
/// copy of that once it is sent ([`wipe_strings`]).
pub(crate) fn api_post_told_of(
    config_path: &str,
    path: &str,
    body: &serde_json::Value,
    limit: Option<std::time::Duration>,
) -> anyhow::Result<Told> {
    let config_file = config::expand_tilde(config_path);
    let mut config = Config::load(&config_file)?;
    config.apply_env_overrides();
    let (client, url) = to_this_machine(&config, path, limit)?;
    let token_path = config.token_path();
    let token = std::fs::read_to_string(&token_path).map_err(|e| {
        anyhow::anyhow!(
            "Cannot read the node token {}: {e}. Run cordelia init first.",
            token_path.display()
        )
    })?;
    let agent: ureq::Agent = client.http_status_as_error(false).build().into();
    let mut resp = agent
        .post(&url)
        .header("Authorization", &format!("Bearer {}", token.trim()))
        .send_json(body)
        .map_err(|e| anyhow::anyhow!(cannot_reach_says(&url, &e, std::env::consts::OS)))?;
    let status = resp.status();
    if status.is_redirection() {
        anyhow::bail!("what answered at {url} is not the node (HTTP {status})");
    }
    let json: serde_json::Value = resp
        .body_mut()
        .read_json()
        .unwrap_or(serde_json::Value::Null);
    if status.is_success() {
        return Ok(Told::Yes(json));
    }
    let message = json["error"]["message"]
        .as_str()
        .map(|said| {
            let said = said.strip_prefix("bad request: ").unwrap_or(said);
            said.strip_prefix("conflict: ").unwrap_or(said).to_string()
        })
        .unwrap_or_else(|| format!("HTTP {status}"));
    Ok(Told::No {
        status: status.as_u16(),
        message,
    })
}

/// Set once this command has said that the node is another version, so that
/// it is not said again beside a refusal.
pub(crate) static VERSION_NOTED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// The running node's status, as it answers a command that asks within
/// `timeout`, or why it could not be had.
pub(crate) fn node_status(
    config_path: &str,
    timeout: std::time::Duration,
) -> anyhow::Result<serde_json::Value> {
    let mut config = Config::load(&config::expand_tilde(config_path))?;
    config.apply_env_overrides();
    local_api(&config, false, "/api/v1/status", timeout)
}

/// What to say about the running node, if it answers and is not the version
/// this command is.
pub(crate) fn node_version_note(config_path: &str) -> Option<String> {
    let node = node_status(config_path, std::time::Duration::from_secs(3)).ok()?;
    version_note(node["version"].as_str(), env!("CARGO_PKG_VERSION"))
}

/// What a command that changes anything says of a node of another
/// version, after the note that says how to restart it.
pub(crate) const NOT_SENT_TO_ANOTHER_VERSION: &str = "This command changes something, so Cordelia \
                                           does not send it to a node of another version. \
                                           Nothing was done.";

/// What a command that changes anything says where the node did not say
/// which version it is, after why.
pub(crate) const VERSION_NOT_LEARNED: &str = "Cordelia could not find the version of the running \
                                   node. This command changes something, so Cordelia sends it \
                                   only to a node of the same version. Nothing was done.";

/// What a command that makes or asks for a recovery phrase says of a
/// node that is held up, after why the node is.
pub(crate) const NOT_WHILE_HELD_UP: &str = "The node cannot go on, and it would refuse what this \
                                 command sends it at the end. No recovery phrase was shown or \
                                 asked for, and nothing was done.";

/// How long a command that changes something waits for the node to say
/// which version it is: as long as it waits for the node to do what it
/// asks. A node that is busy answers late, and is not taken for one that
/// does not answer.
pub(crate) const VERSION_ASKED_FOR: std::time::Duration = std::time::Duration::from_secs(30);

/// Refuse a running node of another version than this command (decision
/// 2026-10-04 §10.1, rule 6; §16). A command that changes anything is
/// sent only to a node of its own version: a route of the same name may
/// mean another thing in another. The refusal is the note that says how
/// to restart the node.
///
/// The commands that change something are every `sync` command but
/// `status` and `off`, `restore`, `history
/// drop`, `init --new-key`, and
/// each command of a person's devices but `devices` with no act. Turning
/// sync off is sent to any node, and what only shows is answered beside
/// one, with the note ([`note_another_version`]).
///
/// **Where the node's version could not be learned, the command is
/// refused too:** the node did not answer, or what answered was no
/// status. A command that changes something is not sent to a node that
/// may be of any version.
pub(crate) fn refuse_another_version(config_path: &str) -> anyhow::Result<()> {
    refuse_by_version(&node_status(config_path, VERSION_ASKED_FOR))
}

/// Why the running node is of another version than this command, where it
/// is: what a command that has already changed something says, and not
/// that nothing was done. An error where the node cannot be asked.
pub(crate) fn node_of_another_version(config_path: &str) -> anyhow::Result<Option<String>> {
    let node = node_status(config_path, VERSION_ASKED_FOR)?;
    Ok(version_note(
        node["version"].as_str(),
        env!("CARGO_PKG_VERSION"),
    ))
}

/// [`refuse_another_version`], given what the node answered when it was
/// asked its status.
pub(crate) fn refuse_by_version(status: &anyhow::Result<serde_json::Value>) -> anyhow::Result<()> {
    let node = match status {
        Ok(node) => node,
        Err(why) => anyhow::bail!("{why}\n{VERSION_NOT_LEARNED}"),
    };
    match version_note(node["version"].as_str(), env!("CARGO_PKG_VERSION")) {
        None => Ok(()),
        Some(note) => {
            VERSION_NOTED.store(true, std::sync::atomic::Ordering::Relaxed);
            anyhow::bail!("{note}\n{NOT_SENT_TO_ANOTHER_VERSION}")
        }
    }
}

/// [`refuse_another_version`], and then refuse a node that is held up:
/// for a command that makes, shows or asks for a recovery phrase
/// (decision 2026-10-04 §10.1). A node that is held up refuses what such
/// a command hands it in the end, so the command asks how the node stands
/// first: no word of a phrase is shown, and none is asked for, where the
/// node would then refuse.
pub(crate) fn refuse_before_a_phrase(config_path: &str) -> anyhow::Result<()> {
    refuse_by_how_it_stands(&node_status(config_path, VERSION_ASKED_FOR))
}

/// [`refuse_before_a_phrase`], given what the node answered when it was
/// asked its status.
pub(crate) fn refuse_by_how_it_stands(
    status: &anyhow::Result<serde_json::Value>,
) -> anyhow::Result<()> {
    refuse_by_version(status)?;
    let held = status.as_ref().ok().and_then(|node| node.get("held"));
    match held {
        None | Some(serde_json::Value::Null) => Ok(()),
        Some(held) => {
            let why = held["why"].as_str().unwrap_or("The node does not say why.");
            anyhow::bail!("{why}\n{NOT_WHILE_HELD_UP}")
        }
    }
}

/// What a command finds of the lock on a data directory
/// ([`lock_of`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DirLock {
    /// A node holds it: one runs on the directory.
    Held,
    /// The file is there, and no node holds it: no node of a version that
    /// takes the lock runs there.
    Free,
    /// There is no file of the lock: no node of a version that takes the
    /// lock has run there, and one from before it may run there now.
    NoFile,
    /// It could not be asked (the volume knows no such lock, or the file
    /// cannot be opened): a node there runs without it, as it says in its
    /// log ([`lock_tried`]).
    NotAsked,
}

/// What a command finds of the lock on the data directory `data_dir` now
/// (decision 2026-10-04 §10.1): the lock that a node takes on the file
/// [`NODE_LOCK`] there before it opens its database, and holds for as
/// long as it runs. It is asked, and let go of at once: this process
/// keeps no lock, and a node that tries it in that moment tries again
/// ([`NODE_LOCK_WAIT_MS`]). Where the file is not there, none is made:
/// the command writes nothing in the directory.
///
/// **It is asked as the node takes it:** the file is opened for reading
/// and writing, and is nothing but a regular file. Where it is anything
/// else (a folder in its place), or cannot be opened so, a node there
/// could not take it either, and runs without it ([`lock_data_dir`]): the
/// lock could not be asked.
pub(crate) fn lock_of(data_dir: &std::path::Path) -> DirLock {
    let path = data_dir.join(NODE_LOCK);
    match std::fs::metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return DirLock::NoFile,
        Ok(found) if found.is_file() => {}
        _ => return DirLock::NotAsked,
    }
    let opened = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path);
    let Ok(file) = opened else {
        return DirLock::NotAsked;
    };
    match lock_tried(file.try_lock()) {
        Lock::AnotherNode => DirLock::Held,
        Lock::Held => DirLock::Free,
        Lock::NotTaken(_) => DirLock::NotAsked,
    }
}

/// What a command that opens the node's database itself says of a node of
/// another version that answers at its configuration's port, where the
/// data directory's lock tells nothing, after the note that says how to
/// restart it.
pub(crate) const NOT_OPENED_BESIDE_ANOTHER_VERSION: &str = "This command opens the node's database \
                                                 itself. It does not do that while a node of \
                                                 another version runs. Nothing was opened.";

/// Where the lock on the data directory of `config` tells nothing (there
/// is no file of it, or it could not be asked, [`DirLock`]), a node that
/// takes no lock may run there: one from before the lock, or one on a
/// volume that knows no locks. So the port of the configuration is asked,
/// as it was before there was a lock, for as long as a command waits for
/// a node. The note on a node of another version that answers there is
/// returned ([`version_note`]); `None` where none answers, or one of this
/// command's version does. Where the lock is held, or is there and free,
/// nothing is asked: the lock says it all.
pub(crate) fn another_version_with_no_lock(
    config: &Config,
    lock: DirLock,
    known: Known,
) -> Option<String> {
    if !matches!(lock, DirLock::NoFile | DirLock::NotAsked) {
        return None;
    }
    let asked;
    let node = match known {
        Known::Ask => {
            asked = local_api(config, false, "/api/v1/status", VERSION_ASKED_FOR).ok()?;
            &asked
        }
        Known::Answered(node) => node,
        Known::NotAsked => return None,
    };
    version_note(node["version"].as_str(), env!("CARGO_PKG_VERSION"))
}

/// Why the node at the configuration's port is held up, where it is held
/// by a step of its schema that did not finish (decision 2026-11-10 (older
/// kind), rule 9): what it says, asked once, or as it answered already.
pub(crate) fn held_by_a_step(config: &Config, known: Known) -> Option<String> {
    let asked;
    let node = match known {
        Known::Ask => {
            asked = local_api(config, false, "/api/v1/status", VERSION_ASKED_FOR).ok()?;
            &asked
        }
        Known::Answered(node) => node,
        Known::NotAsked => return None,
    };
    let held = &node["held"];
    (held["by"] == "step_failed").then(|| held["why"].as_str().map(str::to_string))?
}

/// What a command knows already of the node at its configuration's port,
/// where the lock tells nothing ([`another_version_with_no_lock`]).
#[derive(Debug, Clone, Copy)]
pub(crate) enum Known<'a> {
    /// Nothing: the port is asked.
    Ask,
    /// What it answered when it was asked its status: `cordelia status`
    /// asked it already, and it is not asked again.
    Answered(&'a serde_json::Value),
    /// The address is one that is not asked ([`not_the_nodes_own`]).
    NotAsked,
}

/// What a command that opens the node's database itself and writes says
/// where a node holds the lock on the data directory at `data_dir`, on
/// the system named: that nothing was opened, and the command that stops
/// the node first.
pub(crate) fn not_opened_beside_its_node(data_dir: &std::path::Path, os: &str) -> String {
    format!(
        "a node runs on the data directory {}, and this command opens the node's database \
         itself. Nothing was opened, and nothing was changed. Stop the node first, then run this \
         command again. Where the node runs as the service that the install script set up, this \
         command stops it:\n  {}",
        data_dir.display(),
        cordelia_api::commands::stop_command(os)
    )
}

/// What a command that reads the node's database itself says where a
/// node holds the lock on the data directory at `data_dir` and the
/// database is at schema version `found`, and not this command's `own`,
/// on the system named: the node is of another version, nothing was
/// opened, and the commands to run instead.
pub(crate) fn not_read_beside_another_version(
    data_dir: &std::path::Path,
    found: u32,
    own: u32,
    os: &str,
) -> String {
    format!(
        "a node of another version runs on the data directory {}. Its database is at schema \
         version {found}, and this command knows schema version {own}. This command opens the \
         node's database itself. It does not do that while a node of another version runs. \
         Nothing was opened. Run cordelia status to ask the node itself. Or restart the node, so \
         that it runs the version of this command:\n  {}",
        data_dir.display(),
        cordelia_api::commands::restart_command(os)
    )
}

/// Refuse a command that opens the node's database itself and writes
/// (`init` where it opens the database) where a node holds
/// the lock on the data directory `data_dir` (decision 2026-10-04 §10.1,
/// rule 6): opening runs the schema's steps, and would step the database
/// under the node; and what the command writes would be written under it.
/// Nothing is opened or written, and the refusal names the command that
/// stops the node ([`not_opened_beside_its_node`]).
///
/// **The lock is what is asked first:** a node that answers late,
/// answers with an error, or listens at another port than this command's
/// configuration names holds it all the same. Only where the lock tells
/// nothing is the port asked, and a node of another version there refuses
/// the command too ([`another_version_with_no_lock`]). Where the lock is
/// there and free, a node that runs on another data directory never
/// refuses it.
pub(crate) fn refuse_beside_its_node(config: &Config) -> anyhow::Result<()> {
    let data_dir = config.data_dir();
    let lock = lock_of(&data_dir);
    if lock == DirLock::Held {
        anyhow::bail!(
            "{}",
            not_opened_beside_its_node(&data_dir, std::env::consts::OS)
        );
    }
    match another_version_with_no_lock(config, lock, Known::Ask) {
        Some(note) => anyhow::bail!("{note}\n{NOT_OPENED_BESIDE_ANOTHER_VERSION}"),
        None => Ok(()),
    }
}

/// Open the node's database for a command that only reads it (`stats`,
/// `channels`, and what `cordelia status` says of what it stores),
/// asking the data directory's lock first (decision 2026-10-04 §10.1,
/// rule 6).
///
/// - **Where no node holds the lock,** it is opened as any command opens
///   it ([`open_database`]): its schema's steps are run. But where the
///   lock tells nothing and a node of another version answers at the port,
///   nothing is opened ([`another_version_with_no_lock`]).
/// - **Where a node holds it,** it is opened for reading only, and none of
///   the schema's steps is run: nothing is written beside the node. It is
///   read only where it stands at this command's schema version, which
///   the running node has stepped it to. One from a later version, or from
///   before alpha.19, is refused, as any command refuses it
///   ([`from_a_later_version`], [`from_an_earlier_version`]); at alpha.19's
///   the node is of another version, and nothing is opened
///   ([`not_read_beside_another_version`]).
pub(crate) fn open_to_read(config: &Config) -> anyhow::Result<rusqlite::Connection> {
    open_to_read_knowing(config, Known::Ask)
}

/// [`open_to_read`], where what the node at the port answered is known
/// already (`cordelia status` asked it): it is not asked again.
pub(crate) fn open_to_read_knowing(
    config: &Config,
    known: Known,
) -> anyhow::Result<rusqlite::Connection> {
    let data_dir = config.data_dir();
    let db_path = data_dir.join("cordelia.db");
    let lock = lock_of(&data_dir);
    if lock != DirLock::Held {
        if let Some(note) = another_version_with_no_lock(config, lock, known) {
            anyhow::bail!("{note}\n{NOT_OPENED_BESIDE_ANOTHER_VERSION}");
        }
        return open_database(&db_path, config);
    }
    let conn = rusqlite::Connection::open_with_flags(
        &db_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(std::time::Duration::from_secs(
        cordelia_core::protocol::STREAM_TIMEOUT_SECS,
    ))?;
    let found: u32 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
    let own = cordelia_storage::schema::SCHEMA_VERSION;
    if found > own {
        anyhow::bail!("{}", from_a_later_version(&db_path, found, own));
    }
    // A node of this version holds a database from before alpha.19 as it
    // found it (decision 2026-11-10 (older kind), rule 6).
    if found < cordelia_storage::schema::ALPHA_19_VERSION {
        anyhow::bail!("{}", from_an_earlier_version(&data_dir));
    }
    if found != own {
        // A node of this version whose step did not finish holds it at
        // the step before, and says so (rule 9): the command says the same.
        if let Some(why) = held_by_a_step(config, known) {
            anyhow::bail!("{why}");
        }
        anyhow::bail!(
            "{}",
            not_read_beside_another_version(&data_dir, found, own, std::env::consts::OS)
        );
    }
    Ok(conn)
}

/// Say, where the running node is another version than this command, that
/// it is, and how to restart it: for a command that only shows, or that
/// turns sync off, which is answered beside such a node all the same
/// (decision 2026-10-04 §10.1, rule 6).
pub(crate) fn note_another_version(config_path: &str) {
    if let Some(note) = node_version_note(config_path) {
        eprintln!("{note}\n");
        VERSION_NOTED.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

/// What to say when the running node is not the version this command is
/// (`own`). A node from before it reported its version reports none.
pub(crate) fn version_note(node: Option<&str>, own: &str) -> Option<String> {
    version_note_on(node, own, std::env::consts::OS)
}

/// [`version_note`], on the system named: the restart it names is that
/// system's ([`restart_command`]).
pub(crate) fn version_note_on(node: Option<&str>, own: &str, os: &str) -> Option<String> {
    // Which of the two is the older is not judged: version strings are
    // not compared, only found to differ.
    let after = format!(
        "They must be the same. A node keeps the version that it started with until it \
         restarts. Where it runs as the service that the install script set up, restart it \
         with this command:\n  {}\nOr stop it and start it again.",
        restart_command(os)
    );
    match node {
        Some(node) if node == own => None,
        Some(node) => Some(format!(
            "The running node is version {node} and this command is version {own}. {after}"
        )),
        None => Some(format!(
            "The running node is from before nodes said their version, and this command \
             is version {own}. {after}"
        )),
    }
}
