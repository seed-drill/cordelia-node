//! `cordelia init`: the node's first setup, its data directory and database.
//! Moved out of `main.rs` whole.

use super::*;

/// What is said of a database from a later version than this one
/// (decision 2026-10-04 §10.1): where it is, both versions, that nothing
/// was changed, and the way on.
pub(crate) fn from_a_later_version(db_path: &std::path::Path, found: u32, own: u32) -> String {
    format!(
        "the database at {} is from a later version of Cordelia. It is at schema version \
         {found}. This is Cordelia {}, which knows schema version {own} and none after. Nothing \
         was changed. Install the later version again. Or, to go back to this version, put back \
         the database from before that one ran.",
        db_path.display(),
        env!("CARGO_PKG_VERSION"),
    )
}

/// What is said of a database from a Cordelia before 0.2.0-alpha.19, in
/// the words of decision 2026-11-10 (older kind), rule 6: that this
/// version cannot open it and changed nothing, and the two ways on, with
/// the data directory that holds it.
pub(crate) fn from_an_earlier_version(data_dir: &std::path::Path) -> String {
    format!(
        "This database is from a Cordelia before 0.2.0-alpha.19. This version cannot open it, \
         and changed nothing.\n\
         To keep it, install 0.2.0-alpha.19 (CORDELIA_VERSION=v0.2.0-alpha.19, for the install \
         command or a relay's image). Start it once. Then install this version again.\n\
         Or start again with no data. Move {} to another place, and run cordelia init. Then run \
         cordelia phrase on your first device. Or add this device from another device of yours. \
         Or run cordelia recover.",
        data_dir.display()
    )
}

/// What is said where a step of the schema did not finish (decision
/// 2026-11-10 (older kind), rule 9): that nothing was changed, and that
/// the step needs free room of about the size of the database, which is
/// what it most often lacked. The node tries again when it next starts.
pub(crate) fn a_step_did_not_finish(db_path: &std::path::Path, step: u32, why: &str) -> String {
    let bytes: u64 = ["", "-wal"]
        .iter()
        .filter_map(|ending| {
            let file = format!("{}{ending}", db_path.display());
            std::fs::metadata(file).ok().map(|found| found.len())
        })
        .sum();
    format!(
        "the database at {} could not move to this version. Schema step {step} did not finish \
         ({why}). Nothing was changed. The step needs free space on the disk of about the size of \
         the database, {} MB. Make that space, then start the node again. It tries again when it \
         starts.",
        db_path.display(),
        bytes.div_ceil(1_000_000).max(1),
    )
}

/// The data directory that holds the database at `db_path`.
pub(crate) fn data_dir_of(db_path: &std::path::Path) -> &std::path::Path {
    db_path.parent().unwrap_or(db_path)
}

/// What a command says of a database that this version is to change, and that
/// the node did not start on yet (decision 2026-12-24 (a copy before a step),
/// rule 1): that nothing was changed, and how the node is started, on the
/// system named.
pub(crate) fn a_step_is_the_nodes(db_path: &std::path::Path, os: &str) -> String {
    format!(
        "The database at {} is still as an earlier version of Cordelia left it. The node changes \
         it when it starts, and this command changed nothing. {}",
        db_path.display(),
        cordelia_api::commands::start_says(os)
    )
}

/// Open the node's database, as a command that opens it itself does, and set
/// on the connection what a node of the role that `config` gives keeps
/// ([`keeps_secure_delete`]). A new one is made. **One that a step is to
/// change is the node's to open first** ([`a_step_is_the_nodes`]), as the node
/// alone keeps a copy of it. **A database from a later version is
/// refused** (decision 2026-10-04 §10.1): the command names both
/// versions, and changes nothing. **So is one from before alpha.19**
/// (decision 2026-11-10 (older kind), rule 6), in that record's words.
pub(crate) fn open_database(
    db_path: &std::path::Path,
    config: &Config,
) -> anyhow::Result<rusqlite::Connection> {
    use cordelia_storage::StorageError;
    if cordelia_storage::db::waits_for_a_step(db_path) {
        anyhow::bail!("{}", a_step_is_the_nodes(db_path, std::env::consts::OS));
    }
    match cordelia_storage::db::open_as(db_path, keeps_secure_delete(&config.network.role)) {
        Ok(conn) => Ok(conn),
        Err(StorageError::LaterVersion { found, own }) => {
            anyhow::bail!("{}", from_a_later_version(db_path, found, own))
        }
        Err(StorageError::EarlierVersion { .. }) => {
            anyhow::bail!("{}", from_an_earlier_version(data_dir_of(db_path)))
        }
        Err(StorageError::StepFailed { step, why }) => {
            anyhow::bail!("{}", a_step_did_not_finish(db_path, step, &why))
        }
        Err(e) => Err(e.into()),
    }
}

/// Open the database as the node opens it when it starts (decision
/// 2026-10-04 §10.1), and keep a copy of one that a step changes (decision
/// 2026-12-24 (a copy before a step), rule 1). One from a later version is
/// refused, and so is one
/// from before alpha.19 (decision 2026-11-10 (older kind), rule 6), and
/// one whose schema step did not finish is left at the step before (rule
/// 9): a personal node then stays up, over a database of its own in
/// memory, held, with why (the second of what is returned), and tries the
/// step again when it next starts; a node of any other role does not
/// start without its database, and says why. The log says why once, and
/// names the step an earlier database is at. The connection is set as a
/// node of the role that `config` gives keeps it, before the schema's
/// steps run ([`keeps_secure_delete`]); a relay's has the automatic checkpoint off,
/// for it checkpoints on a timer of its own in a take of its lock of kind
/// Checkpoint (issue #224; [`relay_entries::kept_by`], the same test that
/// gives the node the relay's part that runs it).
pub(crate) fn open_the_nodes_database(
    db_path: &std::path::Path,
    config: &Config,
) -> anyhow::Result<(rusqlite::Connection, Option<cordelia_api::state::Held>)> {
    use cordelia_api::state::Held;
    let role = config.network.role.as_str();
    let secure_delete = keeps_secure_delete(role);
    let version = env!("CARGO_PKG_VERSION");
    match cordelia_storage::db::open_at_start(db_path, secure_delete, version) {
        Ok(conn) => {
            if relay_entries::kept_by(p2p::Role::of(role)) {
                cordelia_storage::db::automatic_checkpoint_off(&conn)?;
                // What a stop that was not clean left in the log is written
                // back now: the timer counts only the pages this connection
                // writes, and would leave it until as many are written again.
                if let Err(e) = cordelia_storage::db::checkpoint_passive(&conn) {
                    tracing::warn!(error = %e, "could not write the log back at the start");
                }
            }
            // A personal node writes over what an early version left in
            // free pages, once (decision 2026-12-23 (forgetting), rule 5).
            if secure_delete {
                match cordelia_storage::db::free_pages_written_over(&conn) {
                    Ok(true) => tracing::info!("wrote over what the database had freed before"),
                    Ok(false) => {}
                    Err(e) => tracing::warn!(
                        error = %e,
                        "could not write over what the database had freed: the next start will"
                    ),
                }
            }
            Ok((conn, None))
        }
        Err(e) => {
            let held = match e {
                cordelia_storage::StorageError::LaterVersion { found, own } => {
                    Held::LaterDatabase(from_a_later_version(db_path, found, own))
                }
                cordelia_storage::StorageError::EarlierVersion { found } => {
                    tracing::error!("the database is at schema step {found}");
                    Held::EarlierDatabase(from_an_earlier_version(data_dir_of(db_path)))
                }
                cordelia_storage::StorageError::StepFailed { step, why } => {
                    Held::StepFailed(a_step_did_not_finish(db_path, step, &why))
                }
                e => return Err(e.into()),
            };
            // Said once, here, for every role.
            tracing::error!("{}", held.says());
            if role != "personal" {
                anyhow::bail!("{}", held.says());
            }
            let conn = cordelia_storage::db::open_in_memory()?;
            if secure_delete {
                cordelia_storage::db::secure_delete_on(&conn)?;
            }
            Ok((conn, Some(held)))
        }
    }
}

/// Whether a node of `role` keeps SQLite's `secure_delete` on its store's
/// connection (decision 2026-10-09 §7.1, D10): a personal node does, from
/// before the schema's steps run, so that every row it deletes or moves,
/// of memory as of messages, is written over with zeros. A relay does
/// not, and pays nothing for it.
pub(crate) fn keeps_secure_delete(role: &str) -> bool {
    role == "personal"
}

/// What `cordelia init` made, or wrote again.
#[derive(Clone, Copy, Default)]
pub(crate) struct Made {
    pub(crate) key: bool,
    pub(crate) database: bool,
    pub(crate) config: Wrote,
}

/// Whether `cordelia init` wrote a file: where there was none, or again
/// in the place of the one there (`--force`).
#[derive(Clone, Copy, Default, PartialEq)]
pub(crate) enum Wrote {
    #[default]
    No,
    New,
    Again,
}

impl Wrote {
    /// A file written, where one `was_there` or not.
    pub(crate) fn over(was_there: bool) -> Self {
        match was_there {
            true => Wrote::Again,
            false => Wrote::New,
        }
    }
}

/// What `cordelia init` says when it succeeds. Run by a script
/// (`--non-interactive`), as the install script runs it: nothing, since
/// the script starts the node itself, as the service it sets up, and
/// says how in its own closing words. Run by a person: one line, of what
/// it made or wrote again and how the node is started, or that nothing
/// changed. `dir` is the data directory.
pub(crate) fn init_says(made: Made, dir: &str, by_a_script: bool) -> Option<String> {
    if by_a_script {
        return None;
    }
    let start = "Run cordelia start to begin.";
    if made.key && made.database {
        return Some(format!(
            "Made the ID and database of this device in {dir}. {start}"
        ));
    }
    let mut new: Vec<String> = Vec::new();
    let mut again: Vec<String> = Vec::new();
    for (it, what) in [(made.key, "ID"), (made.database, "database")] {
        if it {
            new.push(format!("this device's {what}"));
        }
    }
    match made.config {
        Wrote::New => new.push("this device's configuration file".into()),
        Wrote::Again => again.push("this device's configuration file".into()),
        Wrote::No => {}
    }
    let (new, again) = (
        cordelia_api::look::joined(&new),
        cordelia_api::look::joined(&again),
    );
    Some(match (new.is_empty(), again.is_empty()) {
        (true, true) => "This device has its ID and database already. Nothing changed.".into(),
        (false, true) => format!("Made {new}. {start}"),
        (true, false) => format!("Wrote {again} again. {start}"),
        (false, false) => format!("Made {new}, and wrote {again} again. {start}"),
    })
}

/// Whether anyone but its owner and its group may read, write or enter
/// what is at `path`: any bit of its mode that is everyone else's. A
/// directory that is shared with its group on purpose is not open to
/// others. What is not there is open to nobody.
#[cfg(unix)]
pub(crate) fn open_to_others(path: &std::path::Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).is_ok_and(|found| found.permissions().mode() & 0o007 != 0)
}

/// Where a system has no such modes, nothing is open to others.
#[cfg(not(unix))]
pub(crate) fn open_to_others(_: &std::path::Path) -> bool {
    false
}

/// What is said where the data directory at `dir` was open to others
/// ([`open_to_others`]), before what was done of it.
pub(crate) fn was_open_says(dir: &std::path::Path) -> String {
    format!(
        "Others than its owner and its group could read, write or enter the data directory {}",
        dir.display()
    )
}

/// Let only its owner read and write the file, or read, write and enter
/// the directory, at `path`: mode 0600 for a file and 0700 for a
/// directory.
#[cfg(unix)]
pub(crate) fn owners_alone(path: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = match std::fs::metadata(path)?.is_dir() {
        true => 0o700,
        false => 0o600,
    };
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

/// Whether what is at `path` is a symbolic link. **A mode is never set
/// through one:** what a link leads to is kept elsewhere, and is whoever
/// put it there's to set.
pub(crate) fn is_a_link(path: &std::path::Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|found| found.file_type().is_symlink())
}

/// Where a system has no such modes, there is none to set.
#[cfg(not(unix))]
pub(crate) fn owners_alone(_: &std::path::Path) -> std::io::Result<()> {
    Ok(())
}

/// What `cordelia init` says where the data directory at `dir` could not
/// be made its owner's alone: one line, with why. It then goes on.
pub(crate) fn not_private_says(dir: &std::path::Path, why: &std::io::Error) -> String {
    format!(
        "Could not make {} private: {why}. Other users of this machine may be able to read it.",
        dir.display()
    )
}

/// Make the data directory at `dir`, with every directory above it that
/// is missing, and let only its owner read, write or enter it (mode
/// 0700): it holds the device's key, the database and the node's socket.
/// **One that is there already is set so only where it is open to others
/// than its owner and its group** ([`open_to_others`]), as a node that
/// starts sets it ([`keep_private`]), and what is given back says so: a
/// directory shared with its group on purpose is left as it is. Nothing
/// in it is touched.
///
/// **Only a directory that cannot be made is an error.** Where its mode
/// cannot be set (the directory is another's, or its volume refuses the
/// change), the directory is used as it is, and this gives back what to
/// say of it ([`not_private_says`]). `set` sets the mode:
/// [`owners_alone`], but in the test of this.
pub(crate) fn private_data_dir(
    dir: &std::path::Path,
    set: impl FnOnce(&std::path::Path) -> std::io::Result<()>,
) -> std::io::Result<Option<String>> {
    let there = dir.is_dir();
    if there && !open_to_others(dir) {
        return Ok(None);
    }
    let mut made = std::fs::DirBuilder::new();
    made.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        made.mode(0o700);
    }
    made.create(dir)?;
    match set(dir) {
        Ok(()) if !there => Ok(None),
        Ok(()) => Ok(Some(format!(
            "{}. Now only its owner can use it (mode 0700).",
            was_open_says(dir)
        ))),
        Err(why) => Ok(Some(not_private_says(dir, &why))),
    }
}

/// What a node that starts does about a data directory that others than
/// its owner and its group can read, write or enter ([`open_to_others`]):
/// **it sets the directory to its owner's alone
/// (mode 0700), and with it the configuration file, where that file is
/// in the directory (mode 0600).** Nothing else's mode changes: not a
/// file in the directory that has its own mode already, and not a
/// configuration file that is kept elsewhere, which is whoever put it
/// there's to set. A configuration file in the directory that is a
/// symbolic link is kept elsewhere: neither the link nor what it leads
/// to is touched ([`is_a_link`]).
///
/// Returns what the node's log says of it, once: what was set, or what
/// could not be. `None` where the directory is open to no one but its
/// owner and its group (one shared with its group on purpose is left as
/// it is): nothing is looked at further, and nothing is said. A mode
/// that cannot be set keeps no node from starting.
#[cfg(unix)]
pub(crate) fn keep_private(
    data_dir: &std::path::Path,
    config_file: &std::path::Path,
) -> Option<String> {
    if !open_to_others(data_dir) {
        return None;
    }
    // The node's log keeps its words: only what a command prints is
    // written to rule 4 of decision 2026-12-19 (one model).
    let mut says = format!(
        "the data directory {} could be read, written or entered by others than its owner \
         and its group",
        data_dir.display()
    );
    match owners_alone(data_dir) {
        Ok(()) => says.push_str(": it is now its owner's alone (mode 0700)"),
        Err(e) => says.push_str(&format!(
            ", and could not be set to its owner's alone ({e})"
        )),
    }
    let in_it = config_file.starts_with(data_dir) && !is_a_link(config_file);
    if in_it && config_file.is_file() {
        match owners_alone(config_file) {
            Ok(()) => says.push_str(", and so is the configuration file in it (mode 0600)"),
            Err(e) => says.push_str(&format!(
                "; the configuration file in it could not be set so ({e})"
            )),
        }
    }
    Some(says)
}

pub(crate) fn cmd_init(
    config_path: &str,
    name: Option<String>,
    non_interactive: bool,
    force: bool,
) -> anyhow::Result<()> {
    let config_file = config::expand_tilde(config_path);
    let mut config = Config::load(&config_file).unwrap_or_default();
    config.apply_env_overrides();
    // `init` opens the database where it makes one, and with `--force`:
    // it opens none where a node holds the data directory's lock, and
    // writes nothing there either (decision 2026-10-04 §10.1, rule 6).
    if force || !config.data_dir().join("cordelia.db").exists() {
        refuse_beside_its_node(&config)?;
    }
    init_with(&config_file, config, name, non_interactive, force)
}

/// What `cordelia init` does, given the configuration as it stands and
/// the file that it is written to: the device's key,
/// the database and the configuration, each made where it is not there
/// (or made again with `force`).
///
/// **The data directory that this makes is its owner's alone (mode
/// 0700), and one that is there already is set so where it is open to
/// others than its owner and its group ([`private_data_dir`]). The
/// configuration file that this writes is its owner's alone (mode
/// 0600),** but one that it writes through a symbolic link. The key and
/// the database are each 0600.
pub(crate) fn init_with(
    config_file: &std::path::Path,
    mut config: Config,
    name: Option<String>,
    non_interactive: bool,
    force: bool,
) -> anyhow::Result<()> {
    let data_dir = config.data_dir();

    // A database that this command would open is opened before anything
    // is written: one from a later version is refused, and nothing is
    // changed (decision 2026-10-04 §10.1). One that a step is to change is the
    // node's to open: it is left as it is, and the rest is done.
    let db_path = data_dir.join("cordelia.db");
    let opens = force && !cordelia_storage::db::waits_for_a_step(&db_path);
    if db_path.exists() && opens {
        drop(open_database(&db_path, &config)?);
    }

    // The data directory is made its owner's alone before anything is
    // put in it. Where it cannot be made so, init says so and goes on.
    if let Some(says) = private_data_dir(&data_dir, owners_alone)? {
        eprintln!("{says}");
    }

    // What this run makes, or writes again: what it says at the end.
    let mut made = Made::default();

    // 1. Generate or load Ed25519 identity
    let identity_path = data_dir.join("identity.key");
    made.key = !identity_path.exists();
    let identity = if identity_path.exists() && !force {
        NodeIdentity::from_file(&identity_path)?
    } else {
        NodeIdentity::load_or_create(&identity_path)?
    };

    let pk = identity.public_key();
    let pk_bech32 = encode_public_key(&pk)?;

    // 2. Derive entity ID
    let entity_name = name.unwrap_or_else(default_entity_name);
    let suffix = identity.entity_id_suffix();
    let entity_id = format!("{entity_name}_{suffix}");

    // 3. Create database
    if !db_path.exists() || opens {
        made.database = !db_path.exists();
        let _conn = open_database(&db_path, &config)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o600))?;
        }
    }

    // No channel is made here. A device's channels are made from its
    // person's secret, once it follows a recovery phrase: `cordelia
    // phrase` on the first device, `add-device` there and `accept` here
    // on each one after (decision 2026-10-04 §5, §6).

    // 4. Write config
    config.identity.entity_id = entity_id.clone();
    config.identity.public_key = pk_bech32.clone();
    if !config_file.exists() || force {
        made.config = Wrote::over(config_file.exists());
        config.save(config_file)?;
        // The file that this wrote is its owner's alone to read. Where
        // it was written through a link, the file is kept elsewhere, and
        // its mode is left as it is.
        #[cfg(unix)]
        if !is_a_link(config_file) {
            owners_alone(config_file)?;
        }
    }

    // The key is `cordelia id`'s to print.
    let dir = short_path(&data_dir.display().to_string());
    if let Some(says) = init_says(made, &dir, non_interactive) {
        println!("{says}");
    }

    Ok(())
}

/// Default entity name: OS username, lowercased, non-alnum replaced with hyphens.
pub(crate) fn default_entity_name() -> String {
    let raw = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "node".into());

    let cleaned: String = raw
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();

    // Ensure it starts with a letter
    if cleaned.starts_with(|c: char| c.is_ascii_lowercase()) {
        cleaned
    } else {
        format!("node-{cleaned}")
    }
}
