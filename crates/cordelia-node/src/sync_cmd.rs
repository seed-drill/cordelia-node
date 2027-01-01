//! `cordelia sync` and the device commands (decision 2026-09-30-agent-memory-sync §3): the folders mapped, what they sync, and letting go.
//! Moved out of `main.rs` whole.

use super::*;

use cordelia_api::leaks::Whose;

//
// Thin clients of the running node's local API: all logic lives in the
// node (cordelia_api::membership), which must be started first.

/// A project's name in its one spelling: as a name's channel is made
/// from it, and as a project is found from its remote.
pub(crate) fn normalise_project(project: &str) -> String {
    cordelia_core::sync_name::tidy(project)
}

/// The name `map` was given, as it is sent to the node. A shell hands an
/// unquoted `~` over as the home directory's path, in whatever spelling
/// `$HOME` has (it may reach the directory through a link), so that path
/// is taken for `~`.
pub(crate) fn name_given(typed: &str, home_dir: &std::path::Path) -> String {
    let typed = typed.trim();
    let path = std::path::Path::new(typed);
    let is_home = path == home_dir
        || (path.is_absolute() && std::fs::canonicalize(path).is_ok_and(|real| real == home_dir));
    if is_home {
        cordelia_sync::claude::HOME_NAME.to_string()
    } else {
        normalise_project(typed)
    }
}

/// Whether the name `map` was given is the name the folder is mapped
/// under: none was given, or it is that name as it would be sent, or it
/// is that name as it is stored. (A name stored by an earlier version can
/// end in `.git`, which is taken off a name that is sent.)
pub(crate) fn is_the_name_it_has(
    typed: Option<&str>,
    home_dir: &std::path::Path,
    mapped: &str,
) -> bool {
    typed.is_none_or(|typed| {
        name_given(typed, home_dir) == mapped || typed.trim().to_lowercase() == mapped
    })
}

/// What `map` offers when the home directory is named with a name and
/// without `--home`: the command that was typed, with the flag.
///
/// - The name `~`, however a shell handed it over (see [`name_given`]):
///   `map` with the flag and no name, which is `~`.
/// - A name home memory can take: `map` with the flag and the name as it
///   was typed, quoted for a shell where it needs to be. Run, it maps
///   home under the name the typed command would have.
/// - Anything else is `Err`, with the name as typed: it is said to be
///   unusable, and no name is offered in its place.
pub(crate) fn home_offer(typed: &str, home_dir: &std::path::Path) -> Result<String, String> {
    let typed = typed.trim();
    let sent = name_given(typed, home_dir);
    if sent == cordelia_sync::claude::HOME_NAME {
        Ok("cordelia sync map ~ --home".to_string())
    } else if cordelia_api::sync::valid_sync_name(&sent) {
        Ok(format!("cordelia sync map ~ {} --home", shell_word(typed)))
    } else {
        Err(typed.to_string())
    }
}

/// The mapping a word names, if it names one: by the name as it is
/// stored, or else in its one spelling. (An earlier version could store a
/// name that ends in `.git`, which the one spelling takes off. Where one
/// mapping is stored as `x.git` and another as `x`, `x.git` names the
/// first.)
///
/// A word that ends in `/` is a folder, as a shell completes one, and
/// names no mapping.
pub(crate) fn mapping_named<'a>(
    mappings: &'a [(String, String)],
    word: &str,
) -> Option<&'a (String, String)> {
    let word = word.trim();
    if word.ends_with('/') {
        return None;
    }
    let as_stored = word.to_lowercase();
    let as_name = normalise_project(word);
    [as_stored, as_name]
        .iter()
        .find_map(|spelt| mappings.iter().find(|(_, name)| name == spelt))
}

/// The mapping of a folder, given the folder's spellings in the order
/// they are meant: the first spelling that is a mapping's folder decides.
/// So a folder that is mapped is found before the repository it is in,
/// whichever of the two was mapped first.
pub(crate) fn mapping_at<'a>(
    mappings: &'a [(String, String)],
    spellings: &[String],
) -> Option<&'a (String, String)> {
    spellings
        .iter()
        .find_map(|spelt| mappings.iter().find(|(folder, _)| folder == spelt))
}

/// The mappings as the node's own check takes them.
pub(crate) fn as_mappings(mappings: &[(String, String)]) -> Vec<cordelia_api::types::SyncMapping> {
    mappings
        .iter()
        .map(|(folder, name)| cordelia_api::types::SyncMapping {
            folder: folder.clone(),
            name: name.clone(),
        })
        .collect()
}

/// What a refusal of `map` says about syncing home memory, where no name
/// was given for it: `home on`, which puts home memory back under the name
/// it last had on this device, if the node would take that; and how to map
/// it under a name if it would not (another folder has that name now).
pub(crate) fn home_on_offer(
    last_name: Option<&str>,
    home_dir: &std::path::Path,
    mappings: &[(String, String)],
) -> String {
    let name = last_name.unwrap_or(cordelia_sync::claude::HOME_NAME);
    let request = cordelia_api::types::SyncMapRequest {
        folder: home_dir.display().to_string(),
        name: name.to_string(),
        home: true,
    };
    match cordelia_api::sync::check_mapping(&request, home_dir, &as_mappings(mappings)) {
        Ok(_) => "To sync home memory: cordelia sync home on".to_string(),
        Err(why) => format!(
            "Home memory cannot be put back as {} ({why}). To sync it under a name: \
             cordelia sync map ~ <name> --home",
            sync_label(name)
        ),
    }
}

/// What `map` does about a folder that is not already mapped as asked.
#[derive(Debug, PartialEq)]
pub(crate) enum MapStep {
    /// Ask the node. It takes the request, or refuses it for a reason
    /// that unmapping the folder would not change.
    Send,
    /// The folder is mapped under another name, and nothing else stands
    /// in the way: unmapping it first is the way.
    UnmapFirst(String),
}

/// Whether to advise an unmap. `request` is what would be sent, and
/// `mappings` what the node holds.
///
/// Unmapping is not free: the folder stops syncing, and forgets what it
/// agreed. So it is advised only when the request would be taken
/// once the folder was unmapped, which is asked of the node's own check
/// (`cordelia_api::sync::check_mapping`) with the folder's mapping left
/// out. A request that would be refused anyway is sent, and the node says
/// why.
pub(crate) fn map_step(
    request: &cordelia_api::types::SyncMapRequest,
    home_dir: &std::path::Path,
    mappings: &[(String, String)],
) -> MapStep {
    let Some((_, mapped)) = mappings
        .iter()
        .find(|(folder, _)| *folder == request.folder)
    else {
        return MapStep::Send;
    };
    let others: Vec<(String, String)> = mappings
        .iter()
        .filter(|(folder, _)| *folder != request.folder)
        .cloned()
        .collect();
    match cordelia_api::sync::check_mapping(request, home_dir, &as_mappings(&others)) {
        Ok(_) => MapStep::UnmapFirst(mapped.clone()),
        Err(_) => MapStep::Send,
    }
}

/// The sync settings of the running node. Sync must be on.
pub(crate) fn sync_settings(config_path: &str) -> anyhow::Result<serde_json::Value> {
    let current = api_post(config_path, "/api/v1/sync/status", serde_json::json!({}))?;
    if current["enabled"].as_bool() != Some(true) {
        anyhow::bail!("Sync is off. Run cordelia sync claude to turn it on.");
    }
    Ok(current)
}

/// The declared mappings in `settings`, as (folder, name).
pub(crate) fn declared_mappings(settings: &serde_json::Value) -> Vec<(String, String)> {
    let text = |v: &serde_json::Value| v.as_str().unwrap_or_default().to_string();
    settings["mappings"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|m| (text(&m["folder"]), text(&m["name"])))
        .collect()
}

/// The home directory as Claude Code sees it: a real path.
pub(crate) fn real_home() -> std::path::PathBuf {
    let home = std::env::var_os("HOME")
        .map(std::path::PathBuf::from)
        .unwrap_or_default();
    home.canonicalize().unwrap_or(home)
}

/// The name that `cordelia sync unmap <word>` asks the node to let go
/// of (decision 2026-10-04 §7.3): one that the device may hold by a
/// carry, with no folder mapped to it. It is asked only where the word
/// has nothing to do with a mapping, so that no folder is ever unmapped
/// by it: not where the word is a mapping's name or folder
/// (`names_a_mapping`), not where it is a mapping's name in another
/// spelling, and not where it ends in `/`, which is a folder as a shell
/// completes one.
pub(crate) fn name_to_let_go(
    word: &str,
    mappings: &[(String, String)],
    names_a_mapping: bool,
) -> Option<String> {
    if names_a_mapping || word.trim().ends_with('/') {
        return None;
    }
    let name = cordelia_core::sync_name::tidy(word);
    let mapped = mappings.iter().any(|(_, mapped)| *mapped == name);
    (!mapped && mapping_named(mappings, word).is_none()).then_some(name)
}

/// What `cordelia sync unmap <name>` says where the node let go of a
/// name that this device held by a carry, with no folder mapped to it
/// (decision 2026-10-04 §7.3). `alone` is whether the statement lists
/// this device alone: there is then no other device to keep anything of
/// the name, and nothing is said of one.
///
/// `versions` is how many versions of the name that this device signed
/// the node asked about, where it read the relays before it let go
/// (decision 2026-10-17 §4.2, §4.6): a relay held each of them. Where it
/// did not read them, on a device that has stopped, nothing is said of
/// what a relay held.
pub(crate) fn let_go_says(name: &str, alone: bool, versions: Option<u64>) -> String {
    let name = sync_label(name);
    let others = match alone {
        true => "",
        false => " Your other devices keep what they have of it.",
    };
    let held = match versions {
        Some(0) => "This device wrote none of its versions, so nothing is lost.".to_string(),
        Some(1) => "A relay had its 1 version just now, so nothing is lost.".to_string(),
        Some(n) => format!("A relay had each of its {n} versions just now, so nothing is lost."),
        None => format!(
            "This device no longer sends or fetches {name}. What it copied in and did not send \
             to a relay is not sent."
        ),
    };
    format!(
        "This device no longer has {name}. It had it from sync carry, with no folder mapped to \
         it. {held}{others}"
    )
}

/// What `cordelia sync unmap <name>` says after each round of the read
/// before a carried name is let go, where the read goes on (decision
/// 2026-10-17 §4.6): of each relay still read in part, what it has
/// handed so far, counted as a relay counts against its cap.
pub(crate) fn reading_says(name: &str, reading: &serde_json::Value) -> Vec<String> {
    let name = sync_label(name);
    let relays = reading["relays"].as_array().cloned().unwrap_or_default();
    relays
        .iter()
        .map(|relay| {
            let bytes = relay["bytes"].as_u64().unwrap_or(0);
            format!(
                "{}: {:.1} MiB of {name} read so far.",
                relay["relay"].as_str().unwrap_or("A relay"),
                bytes as f64 / (1024.0 * 1024.0)
            )
        })
        .collect()
}

/// Ask the node, by `ask`, to let go of `name`, a round of its read at a
/// time (decision 2026-10-17 §4.2): where the node answers that the read
/// goes on, what each relay has handed so far is said by `say`, and the
/// next round is asked for under the read's ID. Gives back the node's
/// last answer. `asks` is whether the command asks at a terminal: the
/// node then answers a name that it lets go only on the word `discard`
/// with what the command asks it by (§5.2), and refuses it otherwise.
pub(crate) fn let_go_round_by_round(
    name: &str,
    asks: bool,
    mut ask: impl FnMut(serde_json::Value) -> anyhow::Result<Told>,
    mut say: impl FnMut(String),
) -> anyhow::Result<Told> {
    let mut asking = serde_json::json!({ "folder": name, "asks": asks });
    loop {
        let asked = ask(asking)?;
        let Told::Yes(after) = &asked else {
            return Ok(asked);
        };
        let Some(read) = after["reading"]["read"].as_str() else {
            return Ok(asked);
        };
        for line in reading_says(name, &after["reading"]) {
            say(line);
        }
        asking = serde_json::json!({ "folder": name, "read": read, "asks": asks });
    }
}

/// What `cordelia sync unmap <name>` asks at a terminal where the node
/// lets the name go only on the word `discard` (decision 2026-10-17
/// §5.3): what the node said first (`said`, of the read or of the notes
/// of a device that has stopped), where the versions may still be
/// (`where`), and then the word, with no answer suggested.
pub(crate) fn discard_asks(name: &str, not_let_go: &serde_json::Value) -> String {
    let them = match not_let_go["versions"].as_u64() {
        Some(1) => "it",
        _ => "them",
    };
    format!(
        "{}\n\n{}\n  Type discard to remove {} from this device, and {them} with it. Anything \
         else keeps it: ",
        not_let_go["said"].as_str().unwrap_or_default(),
        not_let_go["where"].as_str().unwrap_or_default(),
        sync_label(name)
    )
}

/// What `cordelia sync unmap <name>` says where a word other than
/// `discard` was typed (decision 2026-10-17 §5.3), as for any yes not
/// given.
pub(crate) fn kept_on_another_word_says(name: &str) -> String {
    format!(
        "This device still has {}. Nothing changed.",
        sync_label(name)
    )
}

/// What `cordelia sync unmap <name>` says where the node let go of the
/// name on the word `discard` (decision 2026-10-17 §5.3): how many
/// versions that no relay held went with it, and, where the statement
/// lists another device (`alone` is false), that the others keep theirs.
/// On a device that has stopped (`stopped`), which read no relay, they
/// are what its own notes said it sent to none.
pub(crate) fn discarded_says(name: &str, gone: u64, alone: bool, stopped: bool) -> String {
    let which = match stopped {
        false => "that no relay had",
        true => "that its own notes said it sent to no relay",
    };
    let went = match gone {
        1 => format!("1 version {which} went"),
        n => format!("{n} versions {which} went"),
    };
    let others = match alone {
        true => "",
        false => " Your other devices keep what they have of it.",
    };
    format!(
        "This device no longer has {}, and {went} with it.{others}",
        sync_label(name)
    )
}

/// Ask the word `discard` at `at`, where the node answered `not_let_go`
/// of `name` (decision 2026-10-17 §5.2), and send it by `ask` with the
/// read's ID and the number shown. Gives back what the command says: the
/// name kept on any other word, Enter, or an input that ended; or let go.
/// The node's refusal of the word is this command's refusal.
pub(crate) fn discard_or_keep(
    at: &terminal::Terminal,
    name: &str,
    not_let_go: &serde_json::Value,
    ask: impl FnOnce(serde_json::Value) -> anyhow::Result<Told>,
) -> anyhow::Result<String> {
    let typed = at.answer(&discard_asks(name, not_let_go))?;
    if typed.as_deref() != Some("discard") {
        return Ok(kept_on_another_word_says(name));
    }
    let word = serde_json::json!({
        "folder": name,
        "read": not_let_go["read"],
        "versions": not_let_go["versions"],
        "word": "discard",
    });
    match ask(word)? {
        Told::Yes(after) => Ok(discarded_says(
            name,
            after["let_go_discarded"].as_u64().unwrap_or(0),
            after["let_go_alone"] == true,
            after["let_go_stopped"] == true,
        )),
        Told::No { message, .. } => anyhow::bail!("{message}"),
    }
}

/// What `cordelia sync unmap` says once a folder is unmapped, where the
/// node says that this device still holds the name that the folder was
/// mapped to (decision 2026-10-04 §16, decision 2026-10-17 §4.3, §4.6):
/// a carry or a recovery brought versions into the name, and it is held
/// as a carry holds a name. The unmapping of the name is what lets it
/// go, once a relay holds each version of it that this device signed.
/// `None` where the name went with its folder.
///
/// On a device that has stopped (`still_held_stopped`), nothing is ever
/// sent again: the unmapping of the name asks first where the device's own
/// notes say that it sent a version of it to no relay (§4.4).
pub(crate) fn still_held_says(after: &serde_json::Value) -> Option<String> {
    let name = after["still_held"].as_str()?;
    if after["still_held_stopped"] == true {
        return Some(format!(
            "This device still has {0}, because sync carry or a recovery copied versions into \
             it. This device has stopped, and sends nothing more. To remove {0} from this device, \
             run cordelia sync unmap {1}. Where this device's notes say that a version of {0} \
             went to no relay, that command asks first.",
            sync_label(name),
            shell_word(name)
        ));
    }
    let mut held = after["never"]["held"].as_array().into_iter().flatten();
    if held.any(|held| held["name"] == name) {
        return Some(format!(
            "This device still has {0}, because sync carry or a recovery copied versions into \
             it. It sends nothing of it. To remove {0} from this device, run cordelia sync unmap \
             {1}. Where this device's notes say that a version of {0} went to no relay, that \
             command asks first.",
            sync_label(name),
            shell_word(name)
        ));
    }
    Some(format!(
        "This device still has {}, because sync carry or a recovery copied versions into it. To \
         remove it from this device, run cordelia sync unmap {}. That command removes it once a \
         relay has each of its versions.",
        sync_label(name),
        shell_word(name)
    ))
}

/// What `cordelia sync unmap <name>` says of the node's answer where it
/// asked the node to let go of a name (decision 2026-10-04 §7.3). The
/// node let go of it: [`let_go_says`]. The node holds the name by a
/// carry and did not let go of it, because no relay held a version of
/// it that this device signed when it was read, or what was read has
/// changed since (decision 2026-10-17 §4.2, §4.6): the node's own words,
/// as this command's refusal. `None` where the node holds no such name:
/// the word names nothing of that kind.
pub(crate) fn let_go_answered(asked: &Told) -> Option<anyhow::Result<String>> {
    match asked {
        Told::Yes(after) => {
            let name = after["let_go"].as_str()?;
            let versions = after["let_go_versions"].as_u64();
            Some(Ok(let_go_says(
                name,
                after["let_go_alone"] == true,
                versions,
            )))
        }
        Told::No {
            status: 409,
            message,
        } => Some(Err(anyhow::anyhow!("{message}"))),
        Told::No { .. } => None,
    }
}

/// The mapping `cordelia sync unmap <word>` means, given the mapping whose
/// name the word is and the mapping whose folder it is. One word that
/// means two mappings is refused: it is not for the command to pick.
pub(crate) fn mapping_meant<'a>(
    word: &str,
    by_name: Option<&'a (String, String)>,
    by_folder: Option<&'a (String, String)>,
) -> anyhow::Result<&'a (String, String)> {
    match (by_name, by_folder) {
        (Some(named), Some(at)) if named.0 != at.0 => anyhow::bail!(
            "{word} is the name {} syncs under, and also a folder, which syncs as {}. \
             To unmap the folder: cordelia sync unmap {}. To unmap the other: \
             cordelia sync unmap {}.",
            short_path(&named.0),
            sync_label(&at.1),
            shell_arg(&at.0),
            shell_arg(&named.0)
        ),
        (Some(found), _) | (None, Some(found)) => Ok(found),
        (None, None) => anyhow::bail!(
            "{word} is not mapped on this device. Run cordelia sync status to see what is mapped."
        ),
    }
}

pub(crate) fn cmd_sync(config_path: &str, what: SyncCommand) -> anyhow::Result<()> {
    use cordelia_sync::claude::HOME_NAME;
    use cordelia_sync::discover::{self, Project};

    // A carry that a person asks for changes no setting, asks for the
    // recovery phrase where it takes what a removed key signed, and
    // prints what it did itself: it asks the node's version at its own
    // moment, after its terminal (decision 2026-10-04 §16).
    let what = match what {
        SyncCommand::Carry { name, from, phrase } => {
            // `--from` given, with or without a device after it.
            let from = (!from.is_empty()).then_some(from);
            return carry_cmd::carry(config_path, name, from, phrase);
        }
        // It asks the node's version at its own moment too: what takes
        // something off the list asks its terminal first.
        SyncCommand::Never { what, not, clear } => {
            return never_cmd::never(config_path, &what, not, clear);
        }
        other => other,
    };

    // What is no more is refused here, before anything is sent, and
    // before the node is asked anything at all (decision 2026-10-04
    // §10.1).
    if let Some(no_more) = refused_before_sending(&what) {
        anyhow::bail!("{no_more}");
    }
    // A node goes on running the version it was started as until it is
    // restarted, and a node of another version may take a request and
    // mean something else by it. So a command that changes anything is
    // not sent to one (decision 2026-10-04 §10.1, rule 6). Turning sync
    // off is sent to any node, and what only shows is answered beside
    // one: each with the note, said first.
    match &what {
        SyncCommand::Off | SyncCommand::Status => note_another_version(config_path),
        _ => refuse_another_version(config_path)?,
    }
    let set = |body: serde_json::Value| api_post(config_path, "/api/v1/sync/claude", body);
    // The settings generation a change left behind: the scope printed at
    // the end waits for a report made after it.
    let since: Option<u64>;
    match what {
        // Taken up above.
        SyncCommand::Carry { .. } | SyncCommand::Never { .. } => return Ok(()),
        SyncCommand::Claude {
            dir,
            mapped_only,
            no_home,
            reset,
            // Refused above, where either was given.
            all: _,
            exclude: _,
        } => {
            let mut body = serde_json::json!({ "enabled": true, "reset": reset });
            if let Some(dir) = dir {
                let path = config::expand_tilde(&dir);
                body["dir"] = std::fs::canonicalize(&path)
                    .unwrap_or(path)
                    .display()
                    .to_string()
                    .into();
            }
            // The only scope there is: sent as it always was, for a node
            // to store.
            if mapped_only {
                body["all"] = false.into();
            }
            if no_home {
                body["home"] = false.into();
            }
            // Nothing changes silently: say what this run changed.
            let before = api_post(config_path, "/api/v1/sync/status", serde_json::json!({}))?;
            let after = set(body)?;
            since = after["generation"].as_u64();
            for line in setting_changes(&before, &after) {
                println!("{line}");
            }
            if mapped_only {
                println!("{ONLY_MAPPED_FOLDERS_SYNC}");
            }
            println!();
        }
        SyncCommand::Map { folder, name, home } => {
            let given = std::fs::canonicalize(config::expand_tilde(&folder))
                .map_err(|e| anyhow::anyhow!("{folder}: {e}"))?;
            if !given.is_dir() {
                anyhow::bail!("{folder} is not a folder");
            }
            // Claude Code keeps one memory per repository, in the folder
            // of its main working tree: that is the folder to map. Where
            // git does not answer in time, no other folder is taken in its
            // place.
            let not_in_time = || {
                anyhow::anyhow!(
                    "git did not answer in time, so Cordelia cannot find the folder with the \
                     memory of {}. Nothing was mapped.",
                    short_path(&given.display().to_string())
                )
            };
            let Some(root) = discover::memory_root_by(&given, discover::git_deadline()) else {
                return Err(not_in_time());
            };
            let mapped_folder = root.display().to_string();
            let home_dir = real_home();
            let is_home = root == home_dir;
            let settings = sync_settings(config_path)?;
            let mappings = declared_mappings(&settings);
            let home_on = || home_on_offer(settings["home_name"].as_str(), &home_dir, &mappings);
            let mapped = mappings
                .iter()
                .find(|(folder, _)| *folder == mapped_folder)
                .map(|(_, name)| name.clone());
            // The name asked for, as it would be sent.
            let asked = name.as_deref().map(|typed| name_given(typed, &home_dir));
            // Mapped already, and no name given, or the name it has: there
            // is nothing to change, and the name it has is the answer. It
            // is never refused, not for a flag left out either.
            let already = mapped
                .clone()
                .filter(|mapped| is_the_name_it_has(name.as_deref(), &home_dir, mapped));
            // What is said of a folder mapped under another name, once
            // nothing else stands in the way of the request.
            let unmap_first = |mapped: &str| {
                anyhow::anyhow!(
                    "{0} is already mapped to {1}. To sync it under another name, unmap it \
                     first: cordelia sync unmap {2}",
                    short_path(&mapped_folder),
                    sync_label(mapped),
                    shell_arg(&mapped_folder)
                )
            };
            if let Some(mapped) = already {
                println!(
                    "{} is already mapped to {}. Nothing changed.",
                    short_path(&mapped_folder),
                    sync_label(&mapped)
                );
                return Ok(());
            } else {
                // `map` checks when it is run: it is not sent where it
                // would sync another folder than one that was found
                // (decision 2026-10-04 §10.1).
                let machine = cordelia_api::found::ThisMachine;
                if let Some(why) = map_would_sync_another(&given, &root, &settings, &machine) {
                    anyhow::bail!("{why}");
                }
                // Home memory syncs only when it is asked for, and by
                // naming the home directory itself: never by a slip, and
                // never because a folder inside it was named.
                let names_home = given == home_dir;
                // The first two refusals say how to sync home memory
                // under the name it last had here: the name that was
                // given, if any, was for another folder.
                if home && !names_home {
                    anyhow::bail!("--home is for the home directory itself. {}", home_on());
                }
                if is_home && !names_home {
                    anyhow::bail!(
                        "Claude Code keeps the memory for {} with your home directory's, because \
                         your home directory is a git repository. {}",
                        given.display(),
                        home_on()
                    );
                }
                if is_home && !home {
                    // No name: the name home memory last had on this
                    // device.
                    let Some(typed) = name.as_deref() else {
                        anyhow::bail!("that is your home directory. {}", home_on());
                    };
                    let command = home_offer(typed, &home_dir).map_err(|name| {
                        anyhow::anyhow!(
                            "that is your home directory, and it cannot sync under the name \
                             {name:?}. Use lower-case letters, digits and . _ - / ~ + % @. Do \
                             not start the name with - or ~. To sync home memory under a name: \
                             cordelia sync map ~ <name> --home"
                        )
                    })?;
                    // The command offered is one the node would take: it
                    // is asked here, of the same check, with the flag.
                    let with_flag = cordelia_api::types::SyncMapRequest {
                        folder: mapped_folder.clone(),
                        name: asked.clone().unwrap_or_default(),
                        home: true,
                    };
                    // Mapped under another name, and nothing else in the
                    // way. The command as typed would be refused for the
                    // flag once home was unmapped, so both steps are said
                    // at once, after saying that this is the home
                    // directory: if naming it was a slip, nothing is
                    // unmapped for it.
                    if let MapStep::UnmapFirst(mapped) = map_step(&with_flag, &home_dir, &mappings)
                    {
                        anyhow::bail!(
                            "that is your home directory, and it is already mapped to {}. To \
                             sync home memory under another name, run these two commands:\n  \
                             cordelia sync unmap {}\n  {command}",
                            sync_label(&mapped),
                            shell_arg(&mapped_folder)
                        );
                    }
                    let held = as_mappings(&mappings);
                    match cordelia_api::sync::check_mapping(&with_flag, &home_dir, &held) {
                        Ok(_) => anyhow::bail!(
                            "that is your home directory. To sync home memory: {command}"
                        ),
                        Err(why) => anyhow::bail!(
                            "that is your home directory, and it cannot sync under that \
                             name: {why}"
                        ),
                    }
                }
                let name = match asked {
                    Some(name) => name,
                    None if is_home => HOME_NAME.to_string(),
                    None => {
                        let needs_name = |why: &str| {
                            anyhow::anyhow!(
                                "{0} {why}, so it needs a name: cordelia sync map {0} <name>\n\
                                 Use the same name on your other devices.",
                                shell_arg(&mapped_folder)
                            )
                        };
                        // Where git does not answer in time, no name is
                        // taken: the folder is not taken to have none.
                        let project =
                            discover::project_by(&root, &home_dir, discover::git_deadline())
                                .ok_or_else(not_in_time)?;
                        match project {
                            Some(Project::Repo(remote))
                                if cordelia_api::sync::valid_sync_name(&remote) =>
                            {
                                remote
                            }
                            Some(Project::Repo(remote)) => {
                                return Err(needs_name(&format!(
                                    "has a remote that does not make a usable name ({remote})"
                                )));
                            }
                            _ => return Err(needs_name("is not a git project with a remote")),
                        }
                    }
                };
                let request = cordelia_api::types::SyncMapRequest {
                    folder: mapped_folder.clone(),
                    name: name.clone(),
                    home: is_home,
                };
                if let MapStep::UnmapFirst(mapped) = map_step(&request, &home_dir, &mappings) {
                    return Err(unmap_first(&mapped));
                }
                let settings = maps(config_path, &request)?;
                // Claude Code keeps one memory for a repository, shared by
                // its folders and worktrees: a folder of one maps the
                // repository, and the line says so.
                let of = match root != given {
                    true => format!(
                        " (the repository of {})",
                        short_path(&given.display().to_string())
                    ),
                    false => String::new(),
                };
                println!(
                    "Mapped {}{of} to {}.",
                    short_path(&mapped_folder),
                    sync_label(&name)
                );
                // What the mapping carried for the name, from what the
                // relays hold of the generations that this device left.
                let carried = &settings["carried"];
                let lines = carry_cmd::carried_lines(carried).into_iter();
                for line in lines.chain(carry_cmd::the_rest_says(carried)) {
                    println!("{line}");
                }
                // Say so when the folder synced may not be the one Claude Code
                // uses, rather than report "syncing" and leave it to be found.
                let claude_dir = settings["dir"].as_str().unwrap_or_default();
                if discover::memory_root_is_assumed(&given) {
                    println!(
                        "Note: this is a submodule, or a worktree of a bare repository. Cordelia \
                         does not know where Claude Code keeps memory for those. Make sure that \
                         it uses {}.",
                        discover::claude_folder(std::path::Path::new(claude_dir), &root)
                            .map(|f| short_path(&f.display().to_string()))
                            .unwrap_or_default()
                    );
                }
                // `map` says what it did, and not what syncs: `sync status`
                // lists that. A device that sends nothing says so, with
                // why, once its node has looked under the new mapping.
                let generation = settings["generation"].as_u64();
                let after = sync_status_since(config_path, generation)?;
                if report_since(&after, generation)
                    && let Some(why) = after["report"]["publishes_nothing"].as_str()
                {
                    println!("Nothing is sent from this device: {why}");
                }
                return Ok(());
            }
        }
        SyncCommand::Unmap { folder } => {
            let settings = api_post(config_path, "/api/v1/sync/status", serde_json::json!({}))?;
            let mappings = declared_mappings(&settings);
            // A name; or a folder, which may be any folder of a mapped
            // repository, or one that is no longer on disk.
            let by_name = mapping_named(&mappings, &folder);
            let by_folder = {
                let trimmed = match folder.trim_end_matches('/') {
                    "" => "/",
                    other => other,
                };
                let path = config::expand_tilde(trimmed);
                // The folder as typed, then its real path, then the
                // repository it is in, where git answers in time.
                let mut spellings = vec![path.display().to_string()];
                if let Ok(real) = std::fs::canonicalize(&path) {
                    spellings.push(real.display().to_string());
                    if let Some(root) = discover::memory_root_by(&real, discover::git_deadline()) {
                        spellings.push(root.display().to_string());
                    }
                }
                mapping_at(&mappings, &spellings)
            };
            // A word that names no mapping may be a name that this
            // device holds by a carry, with no folder mapped to it: the
            // node lets go of such a name, and says that it did
            // (decision 2026-10-04 §7.3), with sync on or off. Where it
            // does not, the word names nothing here, as before.
            let names_a_mapping = by_name.is_some() || by_folder.is_some();
            //
            // The node reads the name's channel at the relays before it
            // lets it go, a round at each request (decision 2026-10-17
            // §4.2): where the read goes on, it says how far it has read,
            // and is asked for the next round.
            //
            // Where the node lets the name go only on the word `discard`
            // (decision 2026-10-17 §5.2), the word is asked at a terminal,
            // and never without one: the node then refuses, and says how.
            if let Some(name) = name_to_let_go(&folder, &mappings, names_a_mapping) {
                let at = terminal::Terminal::at().ok();
                let unmap = |asking| api_post_told(config_path, "/api/v1/sync/unmap", asking, None);
                let asked =
                    let_go_round_by_round(&name, at.is_some(), unmap, |line| println!("{line}"))?;
                if let (Some(at), Told::Yes(after)) = (&at, &asked)
                    && after["not_let_go"].is_object()
                {
                    println!(
                        "{}",
                        discard_or_keep(at, &name, &after["not_let_go"], unmap)?
                    );
                    return Ok(());
                }
                if let Some(said) = let_go_answered(&asked) {
                    println!("{}", said?);
                    return Ok(());
                }
            }
            // A word that ends in `/` is a folder. If it is not a mapped
            // one, and is a mapping's name without the `/`, say so.
            if by_folder.is_none()
                && let Some((named, name)) =
                    mapping_named(&mappings, folder.trim().trim_end_matches('/'))
                && by_name.is_none()
            {
                anyhow::bail!(
                    "{folder} ends with /, so it names a folder. That folder is not mapped on \
                     this device. To unmap {}, which syncs as {}: cordelia sync unmap {}",
                    short_path(named),
                    sync_label(name),
                    shell_word(name)
                );
            }
            let (mapped, name) = mapping_meant(&folder, by_name, by_folder)?;
            let after = api_post(
                config_path,
                "/api/v1/sync/unmap",
                serde_json::json!({ "folder": mapped }),
            )?;
            println!(
                "This device no longer syncs {} ({}). Its files stay where they are.",
                short_path(mapped),
                sync_label(name)
            );
            if let Some(still_held) = still_held_says(&after) {
                println!("{still_held}");
            }
            if never_cmd::is_held(&settings, mapped) {
                println!("{}", never_cmd::SENT_BEFORE_STAYS);
            }
            // It returns once the node has looked under the change, as
            // it always has: what is asked next sees the folder gone.
            sync_status_since(config_path, after["generation"].as_u64())?;
            return Ok(());
        }
        SyncCommand::Off => {
            set(serde_json::json!({ "enabled": false }))?;
            println!("Sync is off. Files already synced stay where they are.");
            println!(
                "When you turn sync on again, what you changed or deleted here meanwhile goes to \
                 your other devices. To change a folder on this machine only, unmap it with \
                 cordelia sync unmap <folder>."
            );
            return Ok(());
        }
        SyncCommand::Status => {
            since = None;
        }
        SyncCommand::Home { state } => {
            let on = state == "on";
            // The home directory's mapping, whatever name it has.
            let home_dir = real_home().display().to_string();
            let mapped_as = |settings: &serde_json::Value| {
                declared_mappings(settings)
                    .into_iter()
                    .find(|(folder, _)| *folder == home_dir)
                    .map(|(_, name)| name)
            };
            let before = sync_settings(config_path)?;
            let after = if on && mapped_as(&before).is_none() {
                // On maps it: under the name it last had here, so that
                // off and on again leaves it in the channel it was in.
                // Mapping it is also what turns the setting on, in one
                // step.
                let name = before["home_name"].as_str().unwrap_or(HOME_NAME);
                let request = cordelia_api::types::SyncMapRequest {
                    folder: home_dir.clone(),
                    name: name.into(),
                    home: true,
                };
                maps(config_path, &request).map_err(|e| match e.to_string() {
                    // No other name would help where the never-sync list
                    // rules home memory out.
                    says if says.starts_with(cordelia_api::never::NOTHING_MAPPED) => e,
                    _ => anyhow::anyhow!(
                        "home memory was not mapped as {}: {e}\nTo map it under a name: \
                         cordelia sync map ~ <name> --home",
                        sync_label(name)
                    ),
                })?
            } else {
                // Off unmaps it as well.
                set(serde_json::json!({ "enabled": true, "home": on }))?
            };
            // Said from what the node holds now, not from what was asked.
            match mapped_as(&after) {
                Some(name) if on && name != HOME_NAME => println!(
                    "Home-folder memory syncs on this device, as {}.",
                    sync_label(&name)
                ),
                Some(_) if on => println!("Home-folder memory syncs on this device."),
                None if !on => println!("Home-folder memory is not synced on this device."),
                Some(name) => anyhow::bail!(
                    "home memory is still mapped on this device (as {}). The node did not unmap \
                     it. To unmap it: cordelia sync unmap {}",
                    sync_label(&name),
                    shell_word(&name)
                ),
                None => anyhow::bail!("home memory could not be mapped"),
            }
            return Ok(());
        }
        // Refused above, before anything was sent.
        SyncCommand::Exclude { .. } | SyncCommand::Include { .. } => return Ok(()),
    }
    print_sync_scope(config_path, since)
}

/// Ask the node to map a folder, home memory's among them: what it holds
/// after. A device that comes to sync a name carries it first, before the node
/// answers, so this waits for as long as that may take (decision 2026-10-04
/// §7.3). Each command that maps a folder asks here, so that none gives up
/// sooner than another.
fn maps(
    config_path: &str,
    request: &cordelia_api::types::SyncMapRequest,
) -> anyhow::Result<serde_json::Value> {
    api_post_within(
        config_path,
        "/api/v1/sync/map",
        serde_json::json!({
            "folder": request.folder,
            "name": request.name,
            "home": request.home,
        }),
        Some(carry_cmd::MAP_WAITS),
    )
}

/// A row as it is safe to print (decision 2026-10-04 §16): each cell with
/// its control characters, the marks that change the direction text is
/// laid out in, and what cannot be seen and is no part of ordinary
/// writing, shown as escapes, as local history prints a name. A
/// folder, a directory and a name are whatever is on the disk or in a
/// transcript: none of them moves the cursor or hides a line.
pub(crate) fn printable_row(row: Vec<String>) -> Vec<String> {
    row.iter()
        .map(|cell| history_cmd::printable(cell))
        .collect()
}

/// What `--mapped-only` says: it is taken, and changes nothing that syncs.
pub(crate) const ONLY_MAPPED_FOLDERS_SYNC: &str =
    "Only mapped folders sync. There is no other scope.";

/// What is said in the place of an exclusion, where one is asked for.
pub(crate) const NOTHING_LEFT_TO_EXCLUDE: &str = "there is nothing to exclude. Only mapped folders \
    sync, and nothing changed. To stop the sync of a mapped folder: cordelia sync unmap \
    <folder>. To sync one: cordelia sync map <folder>. To say what must never sync: cordelia sync \
    never <folder>.";

/// What a `sync` command asks for that is no more, where it does
/// (decision 2026-10-04 §10.1): the words it is refused with, before
/// anything is sent to the node. Everything found no longer syncs, so
/// `--all` is refused; and with nothing synced that is not mapped, there
/// is nothing to exclude or to include.
pub(crate) fn refused_before_sending(what: &SyncCommand) -> Option<&'static str> {
    match what {
        SyncCommand::Claude { all: true, .. } => {
            Some(cordelia_api::sync::EVERYTHING_FOUND_IS_REFUSED)
        }
        SyncCommand::Claude { exclude, .. } if !exclude.is_empty() => Some(NOTHING_LEFT_TO_EXCLUDE),
        SyncCommand::Exclude { .. } | SyncCommand::Include { .. } => Some(NOTHING_LEFT_TO_EXCLUDE),
        _ => None,
    }
}

/// What a run of `cordelia sync claude` changed, one line each, from the
/// settings before and after it.
pub(crate) fn setting_changes(
    before: &serde_json::Value,
    after: &serde_json::Value,
) -> Vec<String> {
    let mut out = Vec::new();
    let was_on = before["enabled"].as_bool() == Some(true);
    if !was_on {
        out.push("Sync turned on.".to_string());
    }

    let dir = |v: &serde_json::Value| v["dir"].as_str().map(short_path);
    if let Some(now) = dir(after)
        && dir(before).as_ref() != Some(&now)
    {
        out.push(match dir(before) {
            Some(was) => format!("Claude Code directory: {now} (was {was})."),
            None => format!("Claude Code directory: {now}."),
        });
    }

    let home = |v: &serde_json::Value| v["home"].as_bool() != Some(false);
    if home(after) != home(before) {
        out.push(if home(after) {
            "Home memory: no longer kept off this device.".to_string()
        } else {
            "Home memory: kept off this device.".to_string()
        });
    }

    let mapped = declared_mappings(after);
    for (folder, name) in declared_mappings(before) {
        if !mapped.iter().any(|(f, _)| *f == folder) {
            out.push(format!(
                "Unmapped: {} ({}).",
                short_path(&folder),
                sync_label(&name)
            ));
        }
    }

    if was_on && out.is_empty() {
        out.push("No settings changed.".to_string());
    }
    out
}

/// When a folder last received and last sent a memory, as people read it.
pub(crate) fn folder_activity(folder: &serde_json::Value) -> String {
    let ago = |v: &serde_json::Value| {
        v.as_str()
            .and_then(|at| chrono::DateTime::parse_from_rfc3339(at).ok())
            .map(|at| {
                indicator::ago((chrono::Utc::now() - at.with_timezone(&chrono::Utc)).num_seconds())
            })
    };
    match (
        ago(&folder["last_pulled_at"]),
        ago(&folder["last_published_at"]),
    ) {
        (Some(received), Some(sent)) => format!("received {received}, sent {sent}"),
        (Some(received), None) => format!("received {received}"),
        (None, Some(sent)) => format!("sent {sent}"),
        (None, None) => String::new(),
    }
}

/// A sync name as people read it.
pub(crate) fn sync_label(name: &str) -> String {
    if name == cordelia_sync::claude::HOME_NAME {
        "home memory".to_string()
    } else {
        name.to_string()
    }
}

/// `path` with the home directory written as `~`.
pub(crate) fn short_path(path: &str) -> String {
    let home = real_home().display().to_string();
    match path.strip_prefix(&home) {
        Some(rest) if home.len() > 1 && (rest.is_empty() || rest.starts_with('/')) => {
            format!("~{rest}")
        }
        _ => path.to_string(),
    }
}

/// `path` as an argument to paste into a shell: with the home directory as
/// `~`, quoted where it needs to be.
pub(crate) fn shell_arg(path: &str) -> String {
    shell_quoted(&short_path(path))
}

/// A word as a shell argument: as it is where that is safe, quoted
/// otherwise. Names from other devices are printed inside commands to
/// copy, so nothing in one may be read by the shell.
pub(crate) fn shell_word(word: &str) -> String {
    let plain = !word.is_empty()
        && !word.starts_with('-')
        && word
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-+@".contains(&b));
    if plain {
        word.to_string()
    } else {
        format!("'{}'", word.replace('\'', "'\\''"))
    }
}

/// A path that may start with `~/` as a shell argument. The `~/` stays
/// outside the quotes, where the shell expands it.
pub(crate) fn shell_quoted(path: &str) -> String {
    let plain = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/._-+".contains(&b))
    };
    let quote = |s: &str| format!("'{}'", s.replace('\'', "'\\''"));
    match path.strip_prefix("~/") {
        _ if path == "~" => path.to_string(),
        Some(rest) if plain(rest) => path.to_string(),
        Some(rest) => format!("~/{}", quote(rest)),
        None if plain(path) => path.to_string(),
        None => quote(path),
    }
}

/// Print rows in columns as wide as their widest cell, indented.
pub(crate) fn print_columns(rows: &[Vec<String>]) {
    let columns = rows.iter().map(Vec::len).max().unwrap_or(0);
    let widths: Vec<usize> = (0..columns)
        .map(|col| {
            rows.iter()
                .filter_map(|r| r.get(col))
                .map(|cell| cell.chars().count())
                .max()
                .unwrap_or(0)
        })
        .collect();
    for row in rows {
        let line: String = row
            .iter()
            .zip(&widths)
            .map(|(cell, width)| format!("  {cell:<width$}"))
            .collect();
        println!("{}", line.trim_end());
    }
}

/// The command that maps a folder which was found, or a reason in its
/// place: one row of the list of what is found and not syncing, from the
/// entry as the node carries it (decision 2026-10-04 §10.1).
///
/// **A command is printed only where it maps what was found:** where the
/// entry says that `cordelia sync map`, given its directory, would sync
/// that folder. Otherwise the reason stands in its place. For a memory
/// tree laid out by hand there is no command at all: the row says that
/// the layout cannot be mapped, and where the memory is.
///
/// `home_name` is the name home memory last had on this device, and
/// `available` the names that this person's other devices sync.
///
/// What a row holds of what was found is printed as local history prints
/// a name ([`printable_row`]).
pub(crate) fn found_row(
    found: &serde_json::Value,
    home_name: Option<&str>,
    available: &[String],
) -> Vec<String> {
    printable_row(found_row_as_stored(found, home_name, available))
}

/// [`found_row`], with every string as it is stored.
pub(crate) fn found_row_as_stored(
    found: &serde_json::Value,
    home_name: Option<&str>,
    available: &[String],
) -> Vec<String> {
    use cordelia_sync::claude::HOME_NAME;
    let folder = found["folder"].as_str().unwrap_or_default();
    let name = found["name"].as_str();
    let says = found["says"].as_str();
    let is = |key: &str| found[key].as_bool() == Some(true);
    let Some(cwd) = found["cwd"].as_str().filter(|_| is("mappable")) else {
        if found["why_not"].as_str() == Some("laid_out_by_hand") {
            return vec![
                format!("{}/memory", short_path(folder)),
                "this layout cannot be mapped".to_string(),
            ];
        }
        // An entry that says nothing of whether it can be mapped is from
        // a node that does not say: no command is made up for it.
        let reason = says
            .unwrap_or("the node does not say if cordelia sync map can sync it. Restart the node.");
        return match found["directory"].as_str().or(found["cwd"].as_str()) {
            Some(directory) => vec![
                short_path(directory),
                name.map_or_else(|| "not a git project".to_string(), sync_label),
                reason.to_string(),
            ],
            None => vec![short_path(folder), reason.to_string()],
        };
    };
    let (mut what, command) = if is("home") {
        // Under the name it last had here, if it had another: mapped as
        // `~` it would go to another channel.
        match home_name {
            Some(last) if last != HOME_NAME => (
                format!("{} (last synced as {last})", sync_label(HOME_NAME)),
                "cordelia sync home on".to_string(),
            ),
            _ => (
                sync_label(HOME_NAME),
                "cordelia sync map ~ --home".to_string(),
            ),
        }
    } else if is("needs_name") {
        (
            says.unwrap_or("needs a name").to_string(),
            format!("cordelia sync map {} <name>", shell_arg(cwd)),
        )
    } else {
        (
            name.unwrap_or_default().to_string(),
            format!("cordelia sync map {}", shell_arg(cwd)),
        )
    };
    // Not said of a home that last synced under another name: what the
    // other devices sync is `~`, and turning home on here would not join
    // that.
    if name.is_some_and(|name| available.iter().any(|other| other == name))
        && !command.ends_with("sync home on")
    {
        what.push_str(" (your other devices sync it)");
    }
    vec![short_path(cwd), what, command]
}

/// The folders that the node lists as found and not syncing, and those
/// that its notice names, from its status: each as Claude Code's folder,
/// its directory, and the reason that stands in the place of a command
/// for it, where it has one. An entry's directory is under `cwd` where
/// `cordelia sync map` would sync its folder, and under `directory`
/// where it would not.
pub(crate) fn found_and_named(status: &serde_json::Value) -> Vec<(&str, &str, Option<&str>)> {
    let found = status["report"]["unmapped"].as_array();
    let named = status["notice"]["folders"].as_array();
    found
        .into_iter()
        .chain(named)
        .flatten()
        .filter_map(|entry| {
            let directory = entry["cwd"].as_str().or(entry["directory"].as_str())?;
            Some((entry["folder"].as_str()?, directory, entry["says"].as_str()))
        })
        .collect()
}

/// Why `cordelia sync map` is not sent, where it would sync another
/// folder than one that was found (decision 2026-10-04 §10.1). `map`
/// checks whenever it is run, however the command was come by: it reads
/// what the node lists as found and what its notice names, and where one
/// of them has the directory that was given (`given`, or `root`, the
/// directory whose folder holds its memory), and a Claude Code folder
/// other than the one `map` would sync, it is refused with the reason,
/// and with what clears it ([`cordelia_api::found::in_the_way`]).
///
/// A command copied from earlier output, or typed from memory, would
/// otherwise map another folder: Claude Code's own folder for the
/// directory of a tree laid out by hand, where that folder is not there,
/// or the folder of a repository that has appeared above the directory
/// since it was found.
pub(crate) fn map_would_sync_another(
    given: &std::path::Path,
    root: &std::path::Path,
    status: &serde_json::Value,
    machine: &dyn cordelia_api::found::Machine,
) -> Option<String> {
    use cordelia_api::found;
    let claude_dir = std::path::Path::new(status["dir"].as_str()?);
    let would_sync = found::claude_folder(claude_dir, root)?;
    let listed = found_and_named(status);
    let pairs = || {
        listed
            .iter()
            .map(|(folder, directory, _)| (*folder, *directory))
    };
    let to_map = |asked| found::ToMap {
        given: asked,
        would_sync: &would_sync,
        claude_dir,
    };
    let (asked, (folder, recorded)) = [given, root].into_iter().find_map(|asked| {
        found::in_the_way(&to_map(asked), pairs(), machine).map(|entry| (asked, entry))
    })?;
    // Where the folder was found for the directory that was given, and
    // Claude Code now keeps that directory's memory with a repository
    // that contains it, that is the reason: what the node said of the
    // folder was said before. Otherwise, the reason the node gave.
    let reason = match asked == given && root != given {
        true => Some(found::WhyNot::MemoryElsewhere(root.to_path_buf()).says()),
        false => listed
            .iter()
            .find(|(of, directory, _)| *of == folder && *directory == recorded)
            .and_then(|(_, _, says)| *says)
            .map(str::to_string),
    };
    let mut why = found::map_refused(&to_map(asked), folder, reason.as_deref(), machine);
    // The memory that Claude Code keeps with the repository is mapped by
    // the repository's own directory.
    if asked != root {
        why.push_str(&format!(
            " To sync the memory that Claude Code keeps with {} as it is: cordelia sync map {}",
            root.display(),
            shell_arg(&root.display().to_string())
        ));
    }
    // It names a folder and a directory as they are on the disk: they
    // are printed as local history prints a name.
    Some(history_cmd::printable(&why))
}

/// Whether the sync status `resp` holds a report made under the settings
/// generation `since` or a later one.
pub(crate) fn report_since(resp: &serde_json::Value, since: Option<u64>) -> bool {
    !resp["report"].is_null() && resp["report"]["generation"].as_u64() >= since
}

/// The sync status. After a change (`since` is the settings generation
/// it left), and with sync on, it waits briefly for a report made under
/// the new settings: a cycle that was already running reports the old
/// ones.
pub(crate) fn sync_status_since(
    config_path: &str,
    since: Option<u64>,
) -> anyhow::Result<serde_json::Value> {
    let status = || api_post(config_path, "/api/v1/sync/status", serde_json::json!({}));
    let mut resp = status()?;
    if resp["enabled"].as_bool() != Some(true) {
        return Ok(resp);
    }
    for _ in 0..80 {
        if report_since(&resp, since) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
        resp = status()?;
    }
    Ok(resp)
}

/// Print what syncs on this device, what was found and is not syncing, and
/// what this person's other devices sync, from a report made under the
/// settings generation `since` where one comes in time
/// ([`sync_status_since`]).
pub(crate) fn print_sync_scope(config_path: &str, since: Option<u64>) -> anyhow::Result<()> {
    let resp = sync_status_since(config_path, since)?;
    // First, and with sync off too: a message is checked as a file is.
    if resp["no_check_key"] == true {
        let mut config = Config::load(&config::expand_tilde(config_path))?;
        config.apply_env_overrides();
        let folder = config.data_dir().join("secrets");
        println!("{}", no_check_key_says(&folder, std::env::consts::OS));
    }
    // What never syncs here, last: it stands with sync off too.
    let never = || {
        let lines = never_cmd::list_lines(&resp, &real_home());
        if !lines.is_empty() {
            println!();
        }
        for line in lines {
            println!("{line}");
        }
    };
    if resp["enabled"].as_bool() != Some(true) {
        println!("Sync is off. Run cordelia sync claude to turn it on.");
        never();
        return Ok(());
    }

    let text = |v: &serde_json::Value| v.as_str().unwrap_or_default().to_string();
    let list = |v: &serde_json::Value| v.as_array().cloned().unwrap_or_default();
    // A file's name, or a line or a path that may hold one: another device
    // may have chosen it (decision 2026-10-04 §16).
    let named = |v: &serde_json::Value| history_cmd::printable(&text(v));

    println!(
        "Cordelia syncs Claude Code memory in {}",
        short_path(&text(&resp["dir"]))
    );
    let report = &resp["report"];
    if !report_since(&resp, since) {
        println!("  (Not finished. Run cordelia sync status again in a few seconds.)");
        return Ok(());
    }

    // A device that follows no recovery phrase, or has stopped, publishes
    // nothing: its folders are listed, and what is in them stays here.
    let stays_here = report["publishes_nothing"].as_str();
    if let Some(why) = stays_here {
        println!("  Nothing is sent from this device: {why}");
    }
    let folders = list(&report["folders"]);
    if folders.is_empty() {
        println!("  Nothing syncs yet.");
    }
    let mut rows: Vec<Vec<String>> = Vec::new();
    for f in &folders {
        let place = match f["cwd"].as_str() {
            Some(cwd) => short_path(cwd),
            None => short_path(&text(&f["folder"])),
        };
        rows.push(printable_row(vec![
            place,
            sync_label(&text(&f["project"])),
            match stays_here {
                Some(_) => "stays on this machine".to_string(),
                None => folder_state(f),
            },
            folder_activity(f),
        ]));
    }
    print_columns(&rows);
    if let Some(says) = first_read_says(&folders) {
        println!("  {says}");
    }
    // Each folder's subscriptions to shared channels (decision 2026-10-10
    // §5.1), where it subscribes to any.
    let shared =
        api_post(config_path, "/api/v1/shared/list", serde_json::json!({})).unwrap_or_default();
    for f in &folders {
        let agent = text(&f["project"]);
        let names: Vec<String> = list(&shared["subscriptions"])
            .iter()
            .filter(|row| row["agent"].as_str() == Some(agent.as_str()))
            .map(|row| sync_label(&text(&row["channel"])))
            .collect();
        if !names.is_empty() {
            println!(
                "  {}: subscribes to: {}",
                sync_label(&agent),
                names.join(", ")
            );
        }
    }
    for f in &folders {
        for s in list(&f["skipped"]) {
            println!(
                "  not synced (not a plain text file that Cordelia can sync): {}/memory/{}",
                short_path(&named(&f["folder"])),
                named(&s)
            );
        }
        for s in list(&f["too_large"]) {
            println!(
                "  not synced (its name and its text are larger than 60 KB): {}/memory/{}",
                short_path(&named(&f["folder"])),
                named(&s)
            );
        }
        for s in list(&f["unread"]) {
            println!(
                "  not readable here (update Cordelia on this device): {}/memory/{}",
                short_path(&named(&f["folder"])),
                named(&s)
            );
        }
        let more = f["unread_more"].as_u64().unwrap_or(0);
        if more > 0 {
            println!(
                "  not readable here (update Cordelia on this device): {more} more in {}",
                sync_label(&named(&f["project"]))
            );
        }
        for line in stopped_by_secrets(f) {
            println!("  {line}");
        }
        for c in list(&f["conflict_files"]) {
            println!("  conflict to merge: {}", short_path(&named(&c)));
        }
    }
    if let Some(file) = resp["checking"].as_str() {
        println!("  {}", checking_says(file));
    }

    // What the other devices sync is marked where it was found here, and
    // listed on its own only when it was not.
    let available: Vec<String> = list(&report["available"]).iter().map(text).collect();
    let unmapped = list(&report["unmapped"]);
    if !unmapped.is_empty() {
        println!();
        println!("Found on this machine, not synced:");
        let rows: Vec<Vec<String>> = unmapped
            .iter()
            .map(|found| found_row(found, resp["home_name"].as_str(), &available))
            .collect();
        print_columns(&rows);
    }

    let home_dir = real_home().display().to_string();
    let home_here: Option<String> = declared_mappings(&resp)
        .into_iter()
        .find(|(folder, _)| *folder == home_dir)
        .map(|(_, name)| name);
    let elsewhere: Vec<Vec<String>> = available
        .iter()
        .filter(|name| {
            !unmapped
                .iter()
                .any(|u| u["name"].as_str() == Some(name.as_str()))
        })
        .map(|name| {
            let command = if strings(&resp["never"]["names"]).contains(name) {
                "it is on your never-sync list".to_string()
            } else if name == cordelia_sync::claude::HOME_NAME {
                home_memory_elsewhere(home_here.as_deref(), resp["home_name"].as_str())
            } else {
                format!("cordelia sync map <folder> {}", shell_word(name))
            };
            vec![sync_label(name), command]
        })
        .collect();
    if !elsewhere.is_empty() {
        println!();
        println!("Synced by your other devices, not by this one:");
        print_columns(&elsewhere);
    }

    // Said only where nothing syncs, or a folder was found that does not:
    // there is then one to map.
    if folders.is_empty() || !unmapped.is_empty() {
        println!();
        println!("Only mapped folders sync. Run cordelia sync map <folder> to sync one.");
    }
    never();
    for e in list(&report["errors"]) {
        println!("error: {}", named(&e));
    }
    Ok(())
}

/// What the status says of each file of a folder's report that a secret's
/// value stops (decision 2026-12-22 (secrets), rule 7).
pub(crate) fn stopped_by_secrets(folder: &serde_json::Value) -> Vec<String> {
    let memory = format!("{}/memory", folder["folder"].as_str().unwrap_or_default());
    let stopped = folder["holds_a_secret"].as_array().into_iter().flatten();
    stopped
        .map(|one| {
            let file = one["file"].as_str().unwrap_or_default();
            let path = history_cmd::printable(&format!("{memory}/{file}"));
            let kept = one["whose"].as_str().unwrap_or_default();
            // A later version may know of values that are neither.
            let whose = match Whose::read(kept) {
                Some(whose) => whose.to_string(),
                None => format!("the secret {}", history_cmd::printable(kept)),
            };
            let too_long = one["took_too_long"] == true;
            match one["needs_clear"] == true {
                true => needs_clear_says(&path, &whose, too_long),
                false => stopped_says(&path, &whose, too_long),
            }
        })
        .collect()
}

/// What the status says of a file that a secret's value stops, and what a
/// person does about it. Nothing is lost: the file stays as it is here.
fn stopped_says(path: &str, whose: &str, took_too_long: bool) -> String {
    let shown = short_path(path);
    let let_go = format!("cordelia secret clear {}", shell_arg(path));
    match took_too_long {
        false => format!(
            "not synced (it has the value of {whose} in it): {shown}\n    Write the name in the place \
             of the value. The file syncs then.\n    If this is not the secret, run {let_go}"
        ),
        true => format!(
            "not synced (the check for secrets took too long): {shown}\n    Most of that time was \
             for {whose}. Split the file into smaller ones.\n    Or run {let_go}\n    Then \
             Cordelia does not look for that secret in this file."
        ),
    }
}

/// What the status says of a file that only a person lets go: the node has
/// forgotten the value, and cannot see that it is out of the file.
fn needs_clear_says(path: &str, whose: &str, took_too_long: bool) -> String {
    let (shown, let_go) = (short_path(path), shell_arg(path));
    match took_too_long {
        false => format!(
            "not synced (it had the value of {whose} in it): {shown}\n    If the value is still \
             in the file, take it out. Then run cordelia secret clear {let_go}"
        ),
        true => format!(
            "not synced (the check for secrets took too long): {shown}\n    Most of that time was \
             for {whose}. If a secret is in the file, take it out. Then run cordelia secret clear \
             {let_go}"
        ),
    }
}

/// What the status says where the node should look for the values of secrets
/// and has no key to do so (the same rule), and what a person does about it.
/// `folder` is where the key is. No command puts it right: an agent runs what
/// it reads, and the folder can be somebody else's trap.
fn no_check_key_says(folder: &std::path::Path, os: &str) -> String {
    format!(
        "Cordelia does not look for the values of your secrets in memory files and messages now. \
         The node could not read what it needs for that when it started, and its log says why.\n\
         A person must look at this folder, and an agent must not change it:\n  {}\nIt must be \
         your own folder, closed to all other users, and not a link. So must each file in it. \
         Then restart the node:\n{}\n",
        history_cmd::printable(&folder.display().to_string()),
        cordelia_api::commands::restart_says(os)
    )
}

/// What the status says while a check takes long enough to notice.
fn checking_says(file: &str) -> String {
    let file = short_path(&history_cmd::printable(file));
    format!("Cordelia is checking a file for secrets: {file}")
}

/// What `cordelia sync status` says under the `folders` of a report while one
/// of them is read for the first time, and some of its files came (#489): how
/// long that takes, by what a relay gives a device in a minute, and why none
/// of them is in the folder yet. So nothing is said of a folder that was just
/// mapped to a name with no memory yet.
pub(crate) fn first_read_says(folders: &[serde_json::Value]) -> Option<String> {
    let megabytes = cordelia_core::protocol::PUSH_BYTES_PER_PEER_PER_MINUTE / (1024 * 1024);
    let came = folders.iter().any(|f| f["files_so_far"].as_u64() > Some(0));
    came.then(|| {
        format!(
            "It takes about a minute to fetch {megabytes} MB of memory. A folder gets its files \
             when all of them are here."
        )
    })
}

/// What a folder's row in `cordelia sync status` says of it, from its
/// report: why it does not sync, or that it does, and how many of its
/// files could not be synced in the last cycle. (The first five are
/// named, each with why, among the errors at the end, and the rest are
/// counted there.)
pub(crate) fn folder_state(folder: &serde_json::Value) -> String {
    if let Some(error) = folder["error"].as_str() {
        return format!("error: {error}");
    }
    if folder["waiting"].as_bool() == Some(true) {
        let waits = "waits for its channel from a relay";
        return match folder["files_so_far"].as_u64() {
            None | Some(0) => waits.to_string(),
            Some(1) => format!("{waits}, 1 file so far"),
            Some(n) => format!("{waits}, {n} files so far"),
        };
    }
    let listed = folder["failed"].as_array().map_or(0, Vec::len) as u64;
    match listed + folder["failed_more"].as_u64().unwrap_or(0) {
        0 => "syncs".to_string(),
        1 => "syncs, but 1 file did not sync".to_string(),
        n => format!("syncs, but {n} files did not sync"),
    }
}
