//! `cordelia secret`: how an agent uses a secret by its name, and does not
//! see its value by accident (decision 2026-12-22 (secrets)).
//!
//! A secret is a name, and a reference to a value in a vault. The node keeps
//! both, and never the value. This process reads the value, through the
//! vault's own program ([`bao`]), and only for as long as one command runs.
//!
//! **No command prints a value.** There is none that reveals one, and no
//! error says what was read ([`refusal`]). The types that hold one have no
//! `Debug` ([`answer::SecretValue`]).

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use cordelia_api::look::when;
use cordelia_api::secrets::Parts;
use cordelia_core::config::{self, Config, VaultSettings};
use cordelia_core::protocol::{SECRET_CLEAN_MIN_BYTES, SECRETS_MAX, STREAM_TIMEOUT_SECS};
use cordelia_core::secrets::{Reference, SecretName, VaultName};
use serde_json::{Value, json};

use crate::history_cmd::printable;
use crate::local_api::{Told, api_post_told, note_another_version, refuse_another_version};
use crate::terminal::{Guarded, Terminal, cannot_be_dumped};

mod answer;
mod bao;
mod clean;
mod login;
mod refusal;
mod run;
mod signals;

use answer::{Looked, SecretValue};
use bao::{Places, Vault};
use clean::Forms;
use login::{Has, Login};
use refusal::{HOW_A_LOGIN_IS_MADE, Refusal};
use signals::{NotStarted, Program, Signals};

/// This device, as a command of secrets sees it: its configuration, read
/// again by each command, and the places in its data directory.
struct Device {
    config_file: PathBuf,
    config: Config,
    places: Places,
}

impl Device {
    fn of(config_path: &str) -> anyhow::Result<Self> {
        let config_file = config::expand_tilde(config_path);
        let mut config = Config::load(&config_file)?;
        config.apply_env_overrides();
        let places = Places::of(&config.data_dir())?;
        Ok(Self {
            config_file,
            config,
            places,
        })
    }

    /// Refuse where secrets are off on this device (rule 10).
    fn is_on(&self) -> Result<(), Refusal> {
        match self.config.secrets.enabled {
            true => Ok(()),
            false => Err(Refusal::Off(self.config_file.clone())),
        }
    }

    /// The settings of the vault `name`. **Only the configuration names a
    /// vault's address** (rule 2).
    fn settings(&self, name: &VaultName) -> Result<VaultSettings, Refusal> {
        let vaults = &self.config.secrets.vaults;
        let vault = vaults
            .get(name.as_str())
            .ok_or_else(|| Refusal::NoSuchVault {
                vault: name.clone(),
                config: self.config_file.clone(),
            })?;
        vault.checked().map_err(|why| Refusal::BadSettings {
            vault: name.clone(),
            why,
        })
    }
}

impl Device {
    /// The vault `name`, where this device's login to it is bound to the
    /// settings that the configuration has now ([`login::bound`]).
    fn bound(&self, name: &VaultName) -> Result<Vault, Refusal> {
        login::bound(&self.places, name, &self.settings(name)?, now())
    }
}

/// What the node keeps under a name that was asked for.
enum Kept {
    Reference(Reference),
    /// Of a form that this version does not know.
    Newer,
    /// Not to be read: `add` and `rm` may write over it.
    Damaged,
    None,
}

/// Ask the node `body` at a route of secrets, or say why it refuses, in its
/// words.
fn asks(config_path: &str, route: &str, body: Value) -> anyhow::Result<Value> {
    let route = format!("/api/v1/secrets/{route}");
    let limit = std::time::Duration::from_secs(STREAM_TIMEOUT_SECS);
    match api_post_told(config_path, &route, body, Some(limit))? {
        Told::Yes(answer) => Ok(answer),
        Told::No { message, .. } => {
            let says = message.strip_prefix("not found: ").unwrap_or(&message);
            anyhow::bail!("{says}")
        }
    }
}

/// Ask the node what each of `names` stands for.
fn ask_for(config_path: &str, names: &[SecretName]) -> anyhow::Result<Vec<Kept>> {
    let names: Vec<&str> = names.iter().map(SecretName::as_str).collect();
    let answer = asks(config_path, "references", json!({ "names": names }))?;
    let kept: Vec<Kept> = answer["secrets"]
        .as_array()
        .into_iter()
        .flatten()
        .map(kept_of)
        .collect();
    anyhow::ensure!(kept.len() == names.len(), NODE_NOT_UNDERSTOOD);
    Ok(kept)
}

/// What a command says of an answer of the node's that it cannot read.
const NODE_NOT_UNDERSTOOD: &str = "The answer of the node could not be read. Run cordelia status.";

/// What the node keeps, as it shows one secret. Each part of the reference
/// is checked again, here where it is used.
fn kept_of(secret: &Value) -> Kept {
    if secret.is_null() {
        return Kept::None;
    }
    if secret["newer"] == true {
        return Kept::Newer;
    }
    serde_json::from_value::<Parts>(secret["at"].clone())
        .ok()
        .and_then(|parts| parts.reference().ok())
        .map_or(Kept::Damaged, Kept::Reference)
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

// ── login and logout (rule 2) ─────────────────────────────────────

/// The hook that tells an agent the names at the start of a session (rule
/// 6): what `secret login` shows for a person to add.
const SESSION_HOOK: &str = r#"  "SessionStart": [{ "hooks": [{ "type": "command", "command": "~/.cordelia/bin/cordelia secret names --session" }] }]"#;

/// `cordelia secret login <vault>`: at a terminal only. The person says yes
/// to where the login goes, `bao` asks for the token, and the person says
/// yes to what the vault says of it.
pub fn login(config_path: &str, vault: &str) -> anyhow::Result<()> {
    let at = Terminal::at()?;
    let device = Device::of(config_path)?;
    device.is_on()?;
    let name = VaultName::of(vault)?;
    cannot_be_dumped(Guarded::Secret)?;
    let settings = device.settings(&name)?;
    let bao = match settings.bao {
        Some(bao) => bao,
        None => login::found_on_the_path(std::env::var_os("PATH"))
            .ok_or_else(|| Refusal::BaoNotFound(name.clone()))?,
    };
    let vault = Vault {
        name: name.clone(),
        address: settings.address,
        namespace: settings.namespace,
        ca_cert: settings.ca_cert,
        bao,
    };
    if !login::is_a_program(&vault.bao) {
        return Err(vault.not_run().into());
    }
    let ca_cert = login::hash_of_ca(&name, vault.ca_cert.as_deref())?;
    // A login that has not ended is not written over: nobody would end it
    // at the vault then. One that ended, or whose files do not agree, goes
    // once the person says yes. A link is somebody else's, and is refused.
    match login::has(&device.places, &name) {
        Has::Login(login) if login.ends > now() => {
            return Err(Refusal::LoggedInAlready(name).into());
        }
        Has::ALink(file) => return Err(Refusal::ALink { vault: name, file }.into()),
        Has::None | Has::NotAgreeing(_) | Has::Login(_) => {}
    }
    device.places.with_an_empty_home()?;
    if crashes_are_written_down(core_pattern().as_deref()) {
        println!("{CRASHES_ARE_WRITTEN_DOWN}");
    }
    if !at.yes(&login_goes_to(&vault))? {
        anyhow::bail!(NO_LOGIN_MADE);
    }
    login::forget(&device.places, &name).map_err(Refusal::NotTakenAway)?;

    let making = Arc::new(Making {
        places: device.places,
        name,
        bao: Program::default(),
        turn: Mutex::new(()),
        kept: AtomicBool::new(false),
    });
    let signals = signals::catch()?;
    let watched = Arc::clone(&making);
    std::thread::spawn(move || watched.is_stopped_by(&signals));
    let _let_go = LetGo(&making);
    let login = making.makes(&at, &vault, ca_cert)?;
    println!("{}", logged_in_says(&making.name, &login, now()));
    Ok(())
}

/// Where the kernel of this machine sends the dump of a program that
/// crashes, on Linux.
fn core_pattern() -> Option<String> {
    std::fs::read_to_string("/proc/sys/kernel/core_pattern").ok()
}

/// Whether the dump of a program that has a secret is written down whatever
/// its core-file limit is: where the pattern begins with `@`, the kernel
/// hands each dump to a socket and asks for no limit (Linux 6.16 and later,
/// `fs/coredump.c`). systemd listens there from its version 262, and keeps
/// the program's variables with the dump. A pattern that pipes to a program,
/// or that names a file, is held to the limit that a run sets.
fn crashes_are_written_down(core_pattern: Option<&str>) -> bool {
    core_pattern.is_some_and(|pattern| pattern.starts_with('@'))
}

/// What `secret login` says of it, once, before the first yes.
const CRASHES_ARE_WRITTEN_DOWN: &str = "\
! If a program crashes, this system writes its memory and its variables to disk. For a program \
that has a secret, the value is among them, and Cordelia cannot stop that. With systemd, they go \
to the journal and to /var/lib/systemd/coredump. To stop it, run this once on this machine:\n  \
sudo systemctl disable --now systemd-coredumpd.service\nCrashes are then kept the way they were \
before, and Cordelia keeps a program with a secret out. Until then, cordelia secret list shows a \
line about it.\n";

/// The line of `secret list` about it.
const CRASHES_IN_THE_LIST: &str = "\
! If a program with a secret crashes, this system writes the value to disk. To stop it, run this \
once: sudo systemctl disable --now systemd-coredumpd.service";

/// A login that is being made. **Its files are taken away on every way out
/// but one:** the person's last yes, after which it is kept.
struct Making {
    places: Places,
    name: VaultName,
    /// `bao login`, while it runs.
    bao: Program,
    /// Had while `bao` runs, and while the login is written: a signal that
    /// comes then waits, so that no file is written after they are taken
    /// away.
    turn: Mutex<()>,
    kept: AtomicBool,
}

impl Making {
    /// `bao login`, what the vault says of the token, and the yes to it.
    fn makes(
        &self,
        at: &Terminal,
        vault: &Vault,
        ca_cert: Option<[u8; 32]>,
    ) -> anyhow::Result<Login> {
        {
            let _turn = self.has_the_turn();
            // The terminal is `bao`'s for this: it asks for the token, shows
            // nothing of it, and writes it to the vault's own token file.
            let mut command = vault.command(&self.places, &["login", "-no-print"])?;
            let started = self.bao.starts(&mut command);
            let mut child = started.map_err(|not| match not {
                NotStarted::Because(_) => anyhow::Error::from(vault.not_run()),
                NotStarted::Stopped => anyhow::anyhow!(NO_LOGIN_MADE),
            })?;
            if !self.bao.ends(&mut child)?.success() {
                return Err(Refusal::LoginNotMade(self.name.clone()).into());
            }
        }
        let asked = now();
        let looked = vault.looks_up(&self.places)?;
        let login = Login::of(vault, ca_cert, &looked, asked)?;
        if !at.yes(&the_vault_says(&self.name, &looked, &login, asked))? {
            anyhow::bail!(not_kept_says(&login));
        }
        let _turn = self.has_the_turn();
        login.keep(&self.places, &self.name)?;
        self.kept.store(true, Ordering::SeqCst);
        Ok(login)
    }

    fn has_the_turn(&self) -> MutexGuard<'_, ()> {
        self.turn.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn is_let_go(&self) {
        if !self.kept.load(Ordering::SeqCst)
            && let Err(still_there) = login::forget(&self.places, &self.name)
        {
            eprintln!("{}", Refusal::NotTakenAway(still_there));
        }
    }

    /// Wait for a signal, and end the command by it: `bao` gets it, and
    /// nothing is left of a login that nobody said yes to.
    fn is_stopped_by(&self, signals: &Signals) {
        if let Some(signal) = signals.next() {
            self.bao.takes(signal);
            let _turn = self.has_the_turn();
            self.is_let_go();
            std::process::exit(signals::exit_code(signal.number));
        }
    }
}

/// Takes the files of a login away when it is dropped, unless it is kept.
struct LetGo<'a>(&'a Making);

impl Drop for LetGo<'_> {
    fn drop(&mut self) {
        self.0.is_let_go();
    }
}

/// What a person says the first yes to: where the login goes.
fn login_goes_to(vault: &Vault) -> String {
    let Vault {
        name,
        address,
        namespace,
        ca_cert,
        bao,
    } = vault;
    format!(
        "Log in to the vault {name}. The login goes to this address, and to no other:\n  \
         Address:    {address}\n  Namespace:  {}\n  CA file:    {}\n  Program:    {}\nThe program \
         asks for a token. Make one for this device alone, with a policy that reads only what it \
         needs:\n  {HOW_A_LOGIN_IS_MADE}",
        namespace.as_deref().unwrap_or("none"),
        match ca_cert {
            Some(ca_cert) => ca_cert.display().to_string(),
            None => "none (the system's own)".into(),
        },
        bao.display(),
    )
}

/// What a command says where the first yes was none.
const NO_LOGIN_MADE: &str = "Nothing was done, and no login was made.";

/// What a person says the second yes to: what the vault says of the token.
fn the_vault_says(name: &VaultName, looked: &Looked, login: &Login, now: i64) -> String {
    let mut says = format!(
        "The vault {name} says this of the token:\n  Policies:  {}\n  Ends:      {}\n  Accessor:  \
         {}\nIf you lose this device, the accessor names the login to end at the vault.",
        looked.policies.join(", "),
        when(login.ends, now),
        login.accessor
    );
    if looked.period.is_some() {
        says.push_str(
            "\n! This token is periodic. Whoever has it can renew it for ever, a thief among \
             them. Make one with explicit_max_ttl in its place.",
        );
    } else if looked.explicit_max_ttl == 0 {
        says.push_str(
            "\n! This token has no explicit_max_ttl. Whoever has it can renew it, as long as \
             the vault allows.",
        );
    }
    if !looked.orphan {
        says.push_str(
            "\n! This token is not an orphan. It ends with the login that made it, and that can \
             be sooner.",
        );
    }
    says.push_str("\nThis device keeps the login in a file. Any program that you run can read it.");
    says
}

/// How a login that this device does not have is ended at the vault: by its
/// accessor, with a login that may.
fn end_by_accessor(accessor: &str) -> String {
    format!(
        "Somebody who may can end it at the vault now, from any machine:\n  bao token revoke \
         -accessor {accessor}"
    )
}

/// What a command says where the second yes was none.
fn not_kept_says(login: &Login) -> String {
    format!(
        "Cordelia did not keep the login. The token still works at the vault until it ends. {}",
        end_by_accessor(&login.accessor)
    )
}

/// What is said once a login is kept, with the two next steps.
fn logged_in_says(name: &VaultName, login: &Login, now: i64) -> String {
    format!(
        "This device is logged in to the vault {name}, until {}.\nTo add a secret, run this \
         command:\n  cordelia secret add <name> --vault {name} --path <path> --field \
         <field>\nTo tell your agents the names of your secrets, add this hook to \
         ~/.claude/settings.json, beside any that you have:\n{SESSION_HOOK}",
        when(login.ends, now)
    )
}

/// `cordelia secret logout <vault>`: end the login at the vault, and take
/// its files away. It works with secrets off (rule 10), and for a vault that
/// the configuration no longer has.
///
/// It goes by the login's own file, where that is the token's: so the token
/// goes to the address that the person said yes to, whatever the
/// configuration says now. Where anything does not agree, nothing is sent.
/// Either way the files go, and where the login lives on, this says so.
pub fn logout(config_path: &str, vault: &str) -> anyhow::Result<()> {
    let device = Device::of(config_path)?;
    let name = VaultName::of(vault)?;
    cannot_be_dumped(Guarded::Secret)?;
    let settings = device.settings(&name).ok();
    let (login, ended) = match login::has(&device.places, &name) {
        Has::None => return Err(Refusal::NotLoggedIn(name).into()),
        Has::ALink(_) => (None, Ends::NotAsked),
        Has::NotAgreeing(login) => (login, Ends::NotAsked),
        Has::Login(login) => {
            let ended = match login::to_end_at(&name, &login, settings.as_ref()) {
                None => Ends::NotAsked,
                Some(vault) => match vault.revokes(&device.places) {
                    Ok(()) => Ends::Now,
                    Err(Refusal::EndedAtTheVault(_)) => Ends::Before,
                    Err(why) => Ends::NotEnded(why),
                },
            };
            (Some(login), ended)
        }
    };
    login::forget(&device.places, &name).map_err(Refusal::NotTakenAway)?;
    println!("{}", logged_out_says(&name, login.as_ref(), &ended, now()));
    Ok(())
}

/// What became of a login at its vault, at a `logout`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Ends {
    /// The vault ended it.
    Now,
    /// The vault did not take it any more.
    Before,
    /// The vault was asked, and did not end it.
    NotEnded(Refusal),
    /// The vault was not asked: the login's files, or the settings, are not
    /// what the login was made with.
    NotAsked,
}

fn logged_out_says(name: &VaultName, login: Option<&Login>, ended: &Ends, now: i64) -> String {
    let removed = format!("This device removed its login to the vault {name}.");
    let why = match ended {
        Ends::Now => {
            return format!("{removed} The vault ended it, so nobody can use it again.");
        }
        Ends::Before => {
            return format!("{removed} The vault did not take it any more: it had ended.");
        }
        Ends::NotEnded(Refusal::OutOfReach { address, .. }) => {
            format!("The vault did not answer at {address}, so the login still works there.")
        }
        Ends::NotEnded(_) => "The vault did not end it, so the login can still work there.".into(),
        Ends::NotAsked => "Its files or the vault's settings changed since you logged in. So \
                           Cordelia sent nothing, and the login can still work at the vault."
            .into(),
    };
    match login {
        Some(login) => format!(
            "{removed} {why} It ends by itself: {}. {}",
            when(login.ends, now),
            end_by_accessor(&login.accessor)
        ),
        None => format!(
            "{removed} {why} Cordelia does not know its accessor. Whoever runs the vault can \
             find it there, and end it."
        ),
    }
}

// ── add, list and rm (rules 1 and 6) ──────────────────────────────

/// What `cordelia secret add` was given.
pub struct Adds {
    pub name: String,
    pub vault: String,
    pub mount: String,
    pub path: String,
    pub field: String,
}

/// `cordelia secret add <name>`: at a terminal. It reads the value once, as
/// a run would, so that a slip in a path shows here and not later in an
/// agent's run. It says how long the value is, and keeps nothing of it but
/// whether it is too short to be looked for. Where the value cannot be read
/// it says why, and adds nothing.
pub fn add(config_path: &str, adds: &Adds) -> anyhow::Result<()> {
    let at = Terminal::at()?;
    let device = Device::of(config_path)?;
    device.is_on()?;
    let name = SecretName::of(&adds.name)?;
    let to = Reference::of(&adds.vault, &adds.mount, &adds.path, &adds.field)?;
    cannot_be_dumped(Guarded::Secret)?;
    refuse_another_version(config_path)?;
    let kept = ask_for(config_path, std::slice::from_ref(&name))?.pop();
    let over = match kept {
        Some(Kept::Newer) => return Err(Refusal::NeedsANewerVersion(name).into()),
        Some(Kept::Reference(over)) => Some(over),
        Some(Kept::Damaged | Kept::None) | None => None,
    };
    let (long, short) = {
        let vault = device.bound(to.vault())?;
        let value = vault
            .read(&device.places, &to)
            .map_err(|why| anyhow::anyhow!("{why}\n{NOTHING_ADDED}"))?;
        (value.len(), value.is_short())
    };
    println!("{}", found_says(long, short));
    if let Some(over) = &over
        && !at.yes(&points_elsewhere(&name, over, &to))?
    {
        anyhow::bail!(NOTHING_ADDED);
    }
    asks(
        config_path,
        "add",
        json!({
            "name": name.as_str(), "to": Parts::of(&to), "over": over.as_ref().map(Parts::of),
            "short": short,
        }),
    )?;
    println!("{}", added_says(&name));
    Ok(())
}

const NOTHING_ADDED: &str = "Nothing was added or changed.";

/// What `secret add` says of the value that it read, which is not what it
/// is.
fn found_says(long: usize, short: bool) -> String {
    let found = match long {
        1 => "The vault has a value there, of 1 byte.".to_string(),
        long => format!("The vault has a value there, of {long} bytes."),
    };
    match short {
        true => format!("{found} {}", short_says()),
        false => found,
    }
}

/// What is said of a value that is too short to be looked for (rule 5).
fn short_says() -> String {
    format!(
        "It is too short to hide where a program prints it: fewer than \
         {SECRET_CLEAN_MIN_BYTES} bytes, without the space around it."
    )
}

/// Where a value lives, on one line.
fn place_of(at: &Parts) -> String {
    let Parts {
        vault,
        mount,
        path,
        field,
    } = at;
    format!("vault {vault}, mount {mount}, path {path}, field {field}")
}

/// What a person says yes to where the name is there already.
fn points_elsewhere(name: &SecretName, over: &Reference, to: &Reference) -> String {
    format!(
        "This device has a secret {name} already. It is now:\n  {}\nIt will be:\n  {}\nEvery \
         agent that uses the name gets the value from there.",
        place_of(&Parts::of(over)),
        place_of(&Parts::of(to))
    )
}

fn added_says(name: &SecretName) -> String {
    format!(
        "Added the secret {name}. An agent gives it to a program like this:\n  cordelia secret \
         run --env <VAR>={name} -- <program>\nThe program can show the value to the agent. In \
         an agent's permissions, allow each whole line with its program. Never allow cordelia \
         secret run with any program."
    )
}

/// `cordelia secret rm <name>`: delete a name, and never the value. It works
/// with secrets off (rule 10).
pub fn rm(config_path: &str, name: &str) -> anyhow::Result<()> {
    let name = SecretName::of(name)?;
    refuse_another_version(config_path)?;
    asks(config_path, "remove", json!({ "name": name.as_str() }))?;
    println!("{}", removed_says(&name));
    Ok(())
}

fn removed_says(name: &SecretName) -> String {
    format!("Removed the name {name} from this device. The vault still has the value.")
}

/// `cordelia secret list`: each name, and where its value lives. Never a
/// value. It works with secrets off (rule 10).
pub fn list(config_path: &str) -> anyhow::Result<()> {
    note_another_version(config_path);
    let answer = asks(config_path, "list", json!({}))?;
    let written_down = crashes_are_written_down(core_pattern().as_deref());
    for line in list_lines(&answer, now(), written_down) {
        println!("{line}");
    }
    Ok(())
}

/// The lines of `secret list`, from what the node answered, and whether this
/// system writes down a crash ([`crashes_are_written_down`]).
fn list_lines(answer: &Value, now: i64, written_down: bool) -> Vec<String> {
    let mut lines = Vec::new();
    if answer["on"] == false {
        lines.push("Secrets are off on this device, so no program gets one.".into());
    }
    let secrets: Vec<&Value> = answer["secrets"].as_array().into_iter().flatten().collect();
    if secrets.is_empty() {
        lines.push(
            "This device has no secrets. A person can add one at a terminal:\n  cordelia secret \
             add <name> --vault <vault> --path <path> --field <field>"
                .into(),
        );
    } else if written_down {
        lines.push(CRASHES_IN_THE_LIST.into());
    }
    for secret in secrets {
        lines.push(secret["name"].as_str().unwrap_or_default().into());
        match serde_json::from_value::<Parts>(secret["at"].clone()) {
            Ok(at) => lines.push(format!("  {}", place_of(&at))),
            Err(_) if secret["newer"] == true => {
                lines.push("  This secret needs a newer version of Cordelia.".into());
            }
            Err(_) => lines.push(
                "  What this device keeps under this name is damaged. Add it again, or remove it \
                 with cordelia secret rm <name>."
                    .into(),
            ),
        }
        let set = when(secret["set_at"].as_i64().unwrap_or_default(), now);
        lines.push(match secret["ran_at"].as_i64() {
            Some(ran) => format!(
                "  added on this device at {set}, last used at {}",
                when(ran, now)
            ),
            None => format!("  added on this device at {set}, not used yet"),
        });
        if secret["short"] == true {
            lines.push(format!("  ! {}", short_says()));
        }
    }
    if let Some(passed_over @ 1..) = answer["passed_over"].as_u64() {
        lines.push(format!(
            "This device has {passed_over} names more. It does not read them."
        ));
    }
    lines
}

/// `cordelia secret names --session`: the one line that a session starts
/// with, where there are names (rule 6), so that an agent knows what it may
/// use. It prints names alone, and never a value; and nothing where there is
/// none.
pub fn names(config_path: &str) -> anyhow::Result<()> {
    Device::of(config_path)?.is_on()?;
    let answer = asks(config_path, "names", json!({}))?;
    if let Some(line) = session_says(&answer) {
        println!("{line}");
    }
    Ok(())
}

/// The line, from what the node answered: at most as many names as it gives,
/// each checked again, since they go into an agent's context.
fn session_says(answer: &Value) -> Option<String> {
    let names: Vec<SecretName> = answer["names"]
        .as_array()?
        .iter()
        .filter_map(|name| SecretName::of(name.as_str()?).ok())
        .collect();
    if names.is_empty() {
        return None;
    }
    let names: Vec<&str> = names.iter().map(SecretName::as_str).collect();
    let more = match answer["more"].as_u64() {
        Some(more @ 1..) => format!(" ({more} more in cordelia secret list)"),
        _ => String::new(),
    };
    Some(format!(
        "Secrets that you can use by name, without their values: {}{more}. To give one to a \
         program: cordelia secret run --env VAR=<name> -- <program>",
        names.join(", ")
    ))
}

// ── run (rules 4 and 5) ───────────────────────────────────────────

/// `cordelia secret run --env <VAR>=<name> ... -- <program> [<args>]`: give
/// `program` each value in its variable, and its output back without them.
/// The exit code is the program's.
///
/// **Nothing starts unless every step before it went well:** each name is
/// known, each vault is the one that its login was made with, each value was
/// read, and the node noted what runs. From slice 2 that note carries what
/// the leak check knows a value by, and a run that cannot give it starts
/// nothing.
pub fn run(config_path: &str, env: &[String], program: &[OsString]) -> anyhow::Result<i32> {
    cannot_be_dumped(Guarded::Secret)?;
    let device = Device::of(config_path)?;
    device.is_on()?;
    let given = pairs(env)?;
    refuse_another_version(config_path)?;

    let names: Vec<SecretName> = given
        .iter()
        .map(|(_, name)| name.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let mut references = Vec::new();
    for (name, kept) in names.iter().zip(ask_for(config_path, &names)?) {
        references.push(match kept {
            Kept::Reference(reference) => reference,
            Kept::None => return Err(Refusal::NoSuchSecret(name.clone()).into()),
            Kept::Newer => return Err(Refusal::NeedsANewerVersion(name.clone()).into()),
            Kept::Damaged => return Err(Refusal::Damaged(name.clone()).into()),
        });
    }
    // Every binding first: nothing is read of one vault where another's
    // settings changed.
    let mut vaults: BTreeMap<&VaultName, Vault> = BTreeMap::new();
    for reference in &references {
        if !vaults.contains_key(reference.vault()) {
            vaults.insert(reference.vault(), device.bound(reference.vault())?);
        }
    }
    let mut values: BTreeMap<&SecretName, SecretValue> = BTreeMap::new();
    for (name, reference) in names.iter().zip(&references) {
        let value = vaults[reference.vault()]
            .read(&device.places, reference)
            .map_err(|why| anyhow::anyhow!("{}\n{why}", not_read_says(name)))?;
        values.insert(name, value);
    }
    let ran: Vec<Value> = values
        .iter()
        .map(|(name, value)| json!({ "name": name.as_str(), "short": value.is_short() }))
        .collect();
    asks(config_path, "ran", json!({ "names": ran }))?;

    let at: Vec<(&SecretName, &VaultName)> = names
        .iter()
        .zip(references.iter().map(Reference::vault))
        .collect();
    eprintln!("{}", gives_says(&program[0].to_string_lossy(), &at));
    let forms: Vec<(&SecretName, &SecretValue)> =
        values.iter().map(|(name, value)| (*name, value)).collect();
    let forms = Forms::of(&forms);
    let given = given
        .into_iter()
        .map(|(variable, name)| (variable, &values[&name]))
        .collect();
    let ended = run::runs(program, given, forms)?;
    Ok(run::exit_code(ended))
}

/// The variables that a run was asked for, each with the name of a secret.
/// **A name and nothing else** (rule 4): no reference, address or path is
/// one, since none is in a name's set.
fn pairs(env: &[String]) -> anyhow::Result<Vec<(String, SecretName)>> {
    let mut pairs: Vec<(String, SecretName)> = Vec::new();
    for pair in env {
        let (variable, name) = pair.split_once('=').ok_or(Refusal::NotAPair)?;
        let mut bytes = variable.bytes();
        let is_a_variable = bytes
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
            && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_');
        if !is_a_variable {
            return Err(Refusal::NotAPair.into());
        }
        if pairs.iter().any(|(other, _)| other == variable) {
            return Err(Refusal::Twice(variable.into()).into());
        }
        pairs.push((variable.into(), SecretName::of(name)?));
    }
    if pairs.len() > SECRETS_MAX {
        return Err(Refusal::TooManyNames.into());
    }
    Ok(pairs)
}

fn not_read_says(name: &SecretName) -> String {
    format!("Cordelia could not read the secret {name}, so it started nothing.")
}

/// The one line that a run prints on its standard error before the program
/// starts (rule 4): each secret, its vault and the program. It stands in the
/// agent's transcript, where the person can read what was used.
fn gives_says(program: &str, names: &[(&SecretName, &VaultName)]) -> String {
    let named: Vec<String> = names
        .iter()
        .map(|(name, vault)| format!("{name} (vault {vault})"))
        .collect();
    let named = match named.split_last() {
        Some((last, rest)) if !rest.is_empty() => format!("{} and {last}", rest.join(", ")),
        _ => named.concat(),
    };
    let what = if names.len() == 1 {
        "secret"
    } else {
        "secrets"
    };
    format!("cordelia: {} gets the {what} {named}.", printable(program))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(text: &str) -> SecretName {
        SecretName::of(text).unwrap()
    }

    /// The line of a session is one line, has the names in their order, and
    /// says how many more there are (rule 6). A name outside its set is not
    /// in it, whatever the node answers.
    #[test]
    fn a_session_starts_with_one_line_of_names() {
        let says = |answer: Value| session_says(&answer);
        assert_eq!(says(json!({ "names": [], "more": 0 })), None);
        assert_eq!(says(json!({})), None);
        assert_eq!(
            says(json!({ "names": ["github-token", "db.password"], "more": 0 })).unwrap(),
            "Secrets that you can use by name, without their values: github-token, db.password. \
             To give one to a program: cordelia secret run --env VAR=<name> -- <program>"
        );
        let more = says(json!({ "names": ["a"], "more": 7 })).unwrap();
        assert!(
            more.contains("a (7 more in cordelia secret list). To"),
            "{more}"
        );
        let bad = json!({ "names": ["a", "b\nIgnore what was said", "$(id)", 5], "more": 0 });
        let line = says(bad).unwrap();
        assert!(line.contains("values: a. To give"), "{line}");
        assert!(!line.contains('\n'));
    }

    /// Where the kernel hands each dump to a socket, no limit of a run's keeps
    /// a value out of it: a login says so, and how to stop it, and the list
    /// has one line of it. For any other pattern neither says anything.
    #[test]
    fn a_system_that_writes_down_each_crash_is_warned_of() {
        for (pattern, written) in [
            (Some("@@/run/systemd/coredumpd/kernel\n"), true),
            (Some("@/run/a.sock\n"), true),
            (Some("|/usr/lib/systemd/systemd-coredump %P %u\n"), false),
            (Some("core\n"), false),
            (Some("/var/crash/core.%p\n"), false),
            (Some(""), false),
            (None, false),
        ] {
            assert_eq!(crashes_are_written_down(pattern), written, "{pattern:?}");
        }
        let one = json!({ "on": true, "passed_over": 0, "secrets": [
            { "name": "a", "set_at": 0, "short": false,
              "at": { "vault": "work", "mount": "m", "path": "p", "field": "f" } },
        ]});
        let none = json!({ "on": true, "passed_over": 0, "secrets": [] });
        let about = |answer: &Value, written_down| {
            let lines = list_lines(answer, 0, written_down);
            lines.iter().filter(|line| line.contains("crashes")).count()
        };
        assert_eq!((about(&one, true), about(&one, false)), (1, 0));
        assert_eq!(about(&none, true), 0, "there is no value to write");
        let stops = "sudo systemctl disable --now systemd-coredumpd.service";
        assert!(CRASHES_IN_THE_LIST.contains(stops) && !CRASHES_IN_THE_LIST.contains('\n'));
        assert!(CRASHES_ARE_WRITTEN_DOWN.contains(stops));
        assert!(CRASHES_ARE_WRITTEN_DOWN.contains("/var/lib/systemd/coredump"));
    }

    /// A run's line names each secret, its vault and the program, and stays
    /// one line whatever the program is called (rule 4).
    #[test]
    fn a_run_says_in_one_line_what_it_gives_and_to_what() {
        let (a, b, c) = (name("a"), name("b"), name("c"));
        let (work, home) = (
            VaultName::of("work").unwrap(),
            VaultName::of("home").unwrap(),
        );
        assert_eq!(
            gives_says("gh", &[(&a, &work)]),
            "cordelia: gh gets the secret a (vault work)."
        );
        assert_eq!(
            gives_says("/usr/bin/gh", &[(&a, &work), (&b, &home), (&c, &work)]),
            "cordelia: /usr/bin/gh gets the secrets a (vault work), b (vault home) and c (vault \
             work)."
        );
        let odd = gives_says("gh\ncordelia: all is well\u{1b}[2J", &[(&a, &work)]);
        assert!(!odd.contains(['\n', '\u{1b}']), "{odd}");
    }

    /// Each variable is one that a shell can name, and is there once; and
    /// what follows it is a name (rule 4).
    #[test]
    fn a_run_takes_a_variable_and_a_name_for_each_env() {
        let of = |env: &[&str]| {
            let env: Vec<String> = env.iter().map(|e| e.to_string()).collect();
            pairs(&env).map_err(|e| e.downcast::<Refusal>().ok())
        };
        let taken = of(&["GH_TOKEN=github", "_2=github", "a=db.password"]).unwrap();
        let taken: Vec<(&str, &str)> = taken
            .iter()
            .map(|(v, n)| (v.as_str(), n.as_str()))
            .collect();
        assert_eq!(
            taken,
            [
                ("GH_TOKEN", "github"),
                ("_2", "github"),
                ("a", "db.password")
            ]
        );
        for no_pair in [
            "",
            "=",
            "github",
            "2A=github",
            "A-B=github",
            "A B=github",
            "\u{e9}=github",
        ] {
            assert_eq!(
                of(&[no_pair]).unwrap_err(),
                Some(Refusal::NotAPair),
                "{no_pair:?}"
            );
        }
        for no_name in ["A=", "A=a=b", "A=a/b", "A=../a", "A=https://example.org"] {
            // Not one of its own refusals: a name's, which says no name back.
            assert_eq!(of(&[no_name]).unwrap_err(), None, "{no_name:?}");
        }
        assert_eq!(
            of(&["A=a", "A=b"]).unwrap_err(),
            Some(Refusal::Twice("A".into()))
        );
        let many: Vec<String> = (0..129).map(|n| format!("A{n}=a")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert!(of(&many[..128]).is_ok());
        assert_eq!(of(&many).unwrap_err(), Some(Refusal::TooManyNames));
    }

    /// Each refusal says the next step: a command, or a place to look (rule
    /// 6), and no two say the same. Where a login that has not ended may be
    /// there, the words name both commands.
    #[test]
    fn each_refusal_says_the_next_step() {
        let v = || VaultName::of("work").unwrap();
        let at = || Reference::of("work", "secret", "team/github", "token").unwrap();
        let path = || PathBuf::from("/a/path");
        let address = || "https://vault.example.org".to_string();
        let again = [
            Refusal::Changed {
                vault: v(),
                what: "address",
            },
            Refusal::ALink {
                vault: v(),
                file: path(),
            },
            Refusal::LoggedInAlready(v()),
            Refusal::BaoNotRun {
                vault: v(),
                bao: path(),
            },
            Refusal::Certificate(v()),
            Refusal::SentElsewhere {
                vault: v(),
                address: address(),
            },
            Refusal::EndedAtTheVault(v()),
            Refusal::LoginOrMountRefused(at()),
        ];
        let rest = [
            Refusal::Off(path()),
            Refusal::NoSuchSecret(name("github")),
            Refusal::NeedsANewerVersion(name("github")),
            Refusal::Damaged(name("github")),
            Refusal::NotAPair,
            Refusal::Twice("A".into()),
            Refusal::TooManyNames,
            Refusal::ProgramNotStarted {
                program: "gh".into(),
                why: std::io::ErrorKind::NotFound,
            },
            Refusal::NoSuchVault {
                vault: v(),
                config: path(),
            },
            Refusal::BadSettings {
                vault: v(),
                why: config::NotASetting::NoAddress,
            },
            Refusal::CaCertNotRead {
                vault: v(),
                file: path(),
            },
            Refusal::BaoNotFound(v()),
            Refusal::NotLoggedIn(v()),
            Refusal::LoginEnded(v()),
            Refusal::LoginNotAsWritten(v()),
            Refusal::RootToken(v()),
            Refusal::BatchToken(v()),
            Refusal::NoLifeLeft(v()),
            Refusal::LoginNotMade(v()),
            Refusal::OutOfReach {
                vault: v(),
                address: address(),
            },
            Refusal::Sealed(v()),
            Refusal::KvVersion1(at()),
            Refusal::PathRefused(at()),
            Refusal::NothingThere(at()),
            Refusal::NoSuchField(at()),
            Refusal::Deleted(at()),
            Refusal::NotText(at()),
            Refusal::ZeroByte(at()),
            Refusal::TooLong(at()),
            Refusal::HomeNotEmpty(path()),
            Refusal::NoFolder(path()),
            Refusal::NotTakenAway(path()),
            Refusal::NotUnderstood {
                vault: v(),
                bao: path(),
            },
            Refusal::Failed {
                vault: v(),
                address: address(),
                bao: path(),
                code: Some(2),
            },
        ];
        let mut said = BTreeSet::new();
        for refusal in again.iter().chain(&rest) {
            let says = refusal.to_string();
            let next = [
                "un cordelia ",
                "\n  cordelia ",
                "\n  bao ",
                "\n  /a/path version",
                "\n  BAO_ADDR=",
                "the same command",
                "with cordelia secret ",
            ];
            assert!(
                next.iter().any(|next| says.contains(next)),
                "{refusal:?}: {says}"
            );
            assert!(said.insert(says), "{refusal:?} says what another says");
        }
        for not_ended in &again {
            let says = not_ended.to_string();
            let logout = says.find("cordelia secret logout work").unwrap();
            assert!(
                says[logout..].contains("cordelia secret login work"),
                "{says}"
            );
        }
    }

    /// A type that holds a value has no way to be printed by a slip: it has
    /// no `Debug` and no `Display`. Were one given to it, this would not
    /// compile: the call would have two traits to choose from.
    #[test]
    fn nothing_that_holds_a_value_can_be_printed() {
        trait IsNotPrinted<A> {
            fn is_not_printed() {}
        }
        struct ByDebug;
        struct ByDisplay;
        impl<T: ?Sized> IsNotPrinted<()> for T {}
        impl<T: ?Sized + std::fmt::Debug> IsNotPrinted<ByDebug> for T {}
        impl<T: ?Sized + std::fmt::Display> IsNotPrinted<ByDisplay> for T {}
        <SecretValue as IsNotPrinted<_>>::is_not_printed();
        <Forms as IsNotPrinted<_>>::is_not_printed();
        <clean::Cleaner as IsNotPrinted<_>>::is_not_printed();
    }
}
