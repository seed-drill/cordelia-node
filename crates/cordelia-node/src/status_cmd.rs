//! `cordelia status`: how sync stands, gathered from the node and said.
//! Moved out of `main.rs` whole.

use super::*;

use cordelia_node::api_socket;

/// What the plain status says under `Memory:`, worked out from `facts`
/// without the holds of shared channels, without the hold of agents held for
/// their person, and without that of the removed devices that may have used a vault
/// ([`vaults_held`]); the holds said on the line `Shared:`, one for
/// each channel, where they hold (decision 2026-10-10 §9; decision
/// 2026-11-11 (plain words), rule 2); and the notes said on that line too,
/// under them (decision 2026-12-19 (one model), rule 2). The ambers and
/// the notes of the repositories this device follows are said under each
/// repository (decision 2026-11-06 (joining), rule 7), and the hold of
/// agents by [`messages_held`].
pub(crate) fn memory_and_shared(
    facts: &indicator::Facts,
) -> (
    indicator::Shown,
    Vec<indicator::Holds>,
    Vec<indicator::Holds>,
) {
    let all = indicator::shown(facts);
    let shared = all.holds.into_iter().filter(indicator::is_shared).collect();
    let notes = all
        .notes
        .into_iter()
        .filter(|note| note.what != indicator::REPOSITORY_HOLD)
        .collect();
    let mut without = facts.clone();
    without.devices.removed_holds_shared.clear();
    without.devices.reset_waits.clear();
    without.devices.reset_by_its_maker.clear();
    without.devices.paused.clear();
    without.devices.reset_not_read.clear();
    without.devices.repository_ambers.clear();
    without.devices.used_vaults.clear();
    without.devices.could_open.clear();
    without.held_pairs = 0;
    (indicator::shown(&without), shared, notes)
}

/// A hold or a note as `cordelia status --json` gives it, in `holds` or
/// `notes` (decision 2026-12-19 (one model), §4): its level, null for a
/// note; what it is and says; who ends it, `you` or `other`; the devices of
/// other people it waits for, none for `you`; and the command that ends
/// it, or null.
pub(crate) fn holds_json(holds: &indicator::Holds) -> serde_json::Value {
    serde_json::json!({
        "level": holds.level.map(indicator::Level::as_str),
        "what": holds.what,
        "says": holds.says,
        "acts": holds.acts.as_str(),
        "others": holds.acts.others(),
        "command": holds.command,
    })
}

/// The line of the copy of the database from before an upgrade, for as long as
/// it is there (decision 2026-12-24 (a copy before a step), rule 4): which
/// version it is from before, and until when it is kept.
pub(crate) fn copy_line(copy: &cordelia_storage::before_step::Copy) -> String {
    let long = match copy.until {
        Some(at) => format!("until {}", cordelia_api::sharing::date_of(at)),
        None => "for 7 days from the next connection".to_string(),
    };
    format!(
        "  Copy:      the database from before version {}, kept {long}. The README says how to go \
         back.",
        copy.before
    )
}

/// The hold of agents held for their person, where it holds: said on a
/// line of its own, `Messages:`, and not under `Memory:` (decision
/// 2026-10-25, rule 4).
pub(crate) fn messages_held(facts: &indicator::Facts) -> Option<indicator::Holds> {
    indicator::shown(facts)
        .holds
        .into_iter()
        .find(indicator::is_messages_held)
}

/// The hold of the removed devices that may have used a vault (decision 2026-12-22
/// (secrets), rule 9), or that could open the secrets that Cordelia keeps (the native lock's
/// rule 6), where it holds: on a line of its own, `Secrets:`.
pub(crate) fn vaults_held(facts: &indicator::Facts) -> Option<indicator::Holds> {
    let mut holds = indicator::shown(facts).holds.into_iter();
    holds.find(|holds| holds.what == indicator::USED_VAULTS_HOLD)
}

pub(crate) fn cmd_status(
    config_path: &str,
    line: bool,
    json: bool,
    waybar: bool,
    verbose: bool,
) -> anyhow::Result<()> {
    let mut status = gather_status(config_path);
    // The state, the level, and what the line says: the level is worked
    // out here, in the command, and nowhere else (decision 2026-10-04
    // §10.1).
    let shown = indicator::shown(&status.facts);
    let (state, level, summary) = (shown.state, shown.level, shown.summary.clone());
    // Everything that holds beside what the line says: a tooltip and the
    // plain status list it all.
    let also: Vec<String> = shown
        .holds
        .iter()
        .filter(|holds| holds.says != summary)
        .map(indicator::Holds::detail)
        .collect();

    if waybar {
        let mut details = also.clone();
        if let Some(why) = &status.not_asked {
            details.push(format!("Not asked: {why}"));
        }
        if let Some(why) = status.held() {
            details.push(format!("Cannot go on: {why}"));
        }
        if status.facts.running {
            // Every relay the device is connected to, as the node lists
            // them: not its hot peers, of which there are at most
            // `HOT_MAX`. A relay node is set up with no relay: its line
            // counts its hot peers, as it did.
            let relays = match status.facts.role.as_str() {
                "personal" => relays_connected(config_path),
                _ => Some(status.facts.peers_hot as usize),
            };
            if let Some(relays) = relays {
                details.push(match relays {
                    0 => "Relays: none connected".to_string(),
                    n => format!("Relays: {n} connected"),
                });
            }
            if status.facts.outbox_waiting > 0 {
                details.push(format!("To send: {}", status.facts.outbox_waiting));
            }
        }
        if let Some(sync) = &status.sync {
            let folders = folders_that_sync(&sync["report"]).count();
            if folders > 0 {
                details.push(format!("Folders that sync: {folders}"));
            }
            if let Some(at) = sync["last_change_at"]
                .as_str()
                .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
            {
                let secs = (chrono::Utc::now() - at.with_timezone(&chrono::Utc)).num_seconds();
                details.push(format!("Last change: {}", indicator::ago(secs)));
            }
        }
        for c in &status.facts.conflicts {
            details.push(format!("Conflict: {c}"));
        }
        for file in &status.facts.too_large {
            details.push(format!("Too large to sync: {file}"));
        }
        details.extend(status.facts.holds_a_secret.iter().cloned());
        for e in &status.facts.errors {
            details.push(format!("Error: {e}"));
        }
        let text = indicator::bar(state, level, &summary, &details);
        if !text.is_empty() {
            println!("{text}");
        }
        return Ok(());
    }

    if line {
        let color = std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty());
        let unread = status.live.as_ref().and_then(indicator::unread_says);
        let summary = indicator::with_unread(&summary, unread.as_deref());
        let text = indicator::line(state, level, &summary, color);
        if !text.is_empty() {
            // Its colour is its own.
            out::as_it_is(&format!("{text}\n"))?;
        }
        return Ok(());
    }
    if json {
        // The connected peers and the relays, for panels.
        let peers = match status.facts.running {
            true => peers_now(config_path),
            false => None,
        };
        println!(
            "{}",
            out::json(&status_json(&status, &shown, peers.as_ref()))?
        );
        return Ok(());
    }

    let config_file = config::expand_tilde(config_path);
    let mut config = Config::load(&config_file)?;
    config.apply_env_overrides();
    let data_dir = config.data_dir();

    let identity_path = data_dir.join("identity.key");
    if !identity_path.exists() {
        println!("Cordelia is not set up on this device. Run cordelia init.");
        return Ok(());
    }

    let identity = NodeIdentity::from_file(&identity_path)?;
    let pk = identity.public_key();
    let pk_bech32 = encode_public_key(&pk)?;

    // The plain status says one line for each area when all is well: the
    // node, memory, the devices and each repository followed. What waits
    // or is wrong shows in full; `-v` shows the rest (issue #338).
    if verbose {
        println!("Cordelia v{}", env!("CARGO_PKG_VERSION"));
        println!();
        println!("Identity:");
        println!("  Entity ID:  {}", config.identity.entity_id);
        println!("  Device ID:  {pk_bech32}");
        println!("  Data dir:   {}", data_dir.display());
    }

    // DB stats
    let db_path = data_dir.join("cordelia.db");
    // A database from a later version is not opened: the status says so,
    // and goes on to what the node says of itself (decision 2026-10-04
    // §10.1). Where a node holds the data directory's lock, it is read
    // without the schema's steps, and not at all beside a node of
    // another version (rule 6, [`open_to_read`]). What the node answered
    // the status is used again, where the lock tells nothing: it is not
    // asked twice.
    let known = match (&status.live, &status.not_asked) {
        (Some(live), _) => Known::Answered(live),
        (None, Some(_)) => Known::NotAsked,
        (None, None) => Known::Ask,
    };
    let opened = db_path
        .exists()
        .then(|| open_to_read_knowing(&config, known));
    // A database not read is said in the plain status too.
    let not_read = matches!(&opened, Some(Err(_)));
    if let Some(Err(why)) = &opened {
        if verbose {
            println!();
        }
        println!("Storage:");
        println!("  Not read:  {why}");
    }
    if verbose && let Some(Ok(conn)) = opened {
        let db_size = std::fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0);

        println!();
        println!("Storage:");
        // A personal node holds names, each with its channel from the
        // person's secret. A relay holds channels (decision 2026-11-10
        // (older kind), rule 3).
        if config.network.role == "personal" {
            let names = cordelia_storage::person::names(&conn)?;
            println!("  Names:     {}", names.len());
        } else {
            let channels = cordelia_storage::relay::count_held(&conn)?;
            println!("  Channels:  {channels}");
        }
        println!("  DB size:   {} KB", db_size / 1024);
    }

    if verbose {
        println!();
        println!("Config:");
        println!("  Socket:    {}", api_socket::path_of(&data_dir).display());
        if config.network.accepts_inbound() {
            println!("  P2P port:  {}", config.node.p2p_port);
        } else {
            println!("  P2P:       outbound only (it listens on no port)");
        }
        println!("  Role:      {}", config.network.role);
    }

    // The node's lines are headed where another section shows above them.
    if verbose || not_read {
        println!();
        println!("Node:");
    }
    // With no relay connected, why is said for each. That is asked for then
    // alone.
    let hot = |live: &serde_json::Value| live["peers_hot"].as_u64().unwrap_or(0);
    if config.network.role == "personal" && status.live.as_ref().is_some_and(|live| hot(live) == 0)
    {
        status.peers = peers_now(config_path);
    }
    match &status.live {
        Some(live) => {
            // What this device says of itself and its person's devices
            // (decision 2026-10-04 §5.1, §5.2, §8).
            let person = match config.network.role == "personal" {
                true => {
                    let timeout = std::time::Duration::from_secs(3);
                    let asked_again =
                        || local_api(&config, true, "/api/v1/devices/list", timeout).ok();
                    status.person.clone().or_else(asked_again)
                }
                false => None,
            };
            let now = chrono::Utc::now().timestamp();
            let lines = node_lines(
                &status,
                live,
                &config.network.role,
                person.as_ref(),
                verbose,
                now,
            );
            for line in lines {
                println!("{line}");
            }
        }
        // A node that could not be asked is not said to be stopped.
        None => match &status.not_asked {
            None if status.facts.slow => println!("{SLOW_LINE}"),
            None => println!("{}", not_running_line(std::env::consts::OS)),
            Some(why) => println!("  Running:   not asked: {why}"),
        },
    }
    if let Some(copy) = &status.copy {
        println!("{}", copy_line(copy));
    }

    Ok(())
}

/// What `cordelia status --json` says, from what was gathered: what a panel
/// draws, and what the menu is made from ([`crate::menu`]). `peers` is the
/// node's answer about its peers and relays, where it gave one.
pub(crate) fn status_json(
    status: &GatheredStatus,
    shown: &indicator::Shown,
    peers: Option<&serde_json::Value>,
) -> serde_json::Value {
    let holds: Vec<serde_json::Value> = shown.holds.iter().map(holds_json).collect();
    let notes: Vec<serde_json::Value> = shown.notes.iter().map(holds_json).collect();
    let mut out = serde_json::json!({
        "state": shown.state.as_str(),
        // The level: `red`, `amber`, or null where none holds. A
        // panel draws it, and works nothing out itself.
        "level": shown.level.map(indicator::Level::as_str),
        // The first thing of that level; with no level, what the
        // state says.
        "summary": shown.summary,
        // Everything that holds, red first, each with its level.
        "holds": holds,
        // What only other people end, with no level: no part of
        // `level` or `summary`.
        "notes": notes,
        "version": env!("CARGO_PKG_VERSION"),
        "running": status.facts.running,
    });
    if let Some(device) = &status.device {
        out["device"] = device.clone().into();
        out["role"] = status.facts.role.clone().into();
    }
    // A node that could not be asked runs where it holds the data
    // directory's lock, as one of a version before the socket does:
    // the install script restarts a node that runs and says no version
    // (decision 2026-12-23 (socket), rule 7). Where the lock does not
    // say, `running` says neither. `not_asked` says why.
    if let Some(why) = &status.not_asked {
        out["running"] = match status.holds_the_lock {
            true => true.into(),
            false => serde_json::Value::Null,
        };
        out["not_asked"] = why.clone().into();
    }
    // A node that did not answer in time is not said to be stopped, nor
    // to run: `running` is what the node said, so it is null where it
    // did not say its status (decision 2026-12-23 (socket), rule 8).
    if status.facts.slow {
        out["slow"] = true.into();
        if !status.facts.running {
            out["running"] = serde_json::Value::Null;
        }
    }
    // The same as the plain status's line of it ([`copy_line`]).
    if let Some(copy) = &status.copy {
        let until = copy
            .until
            .and_then(|at| chrono::DateTime::from_timestamp(at, 0));
        out["database_copy"] = serde_json::json!({
            "path": copy.path,
            "before": copy.before,
            "until": until.map(|at| at.to_rfc3339()),
        });
    }
    if let Some(live) = &status.live {
        // Why the node is held up, where it is: by what, and why.
        if !live["held"].is_null() {
            out["held"] = live["held"].clone();
        }
        // The node's own version: `version` above is this command's.
        out["node_version"] = live["version"].clone();
        out["uptime_secs"] = live["uptime_secs"].clone();
        // For how long no relay has been connected, by the node's
        // own clock: null while one is (decision 2026-10-04 §10.1).
        out["no_relay_secs"] = live["no_relay_secs"].clone();
        out["peers"] = serde_json::json!({
            "hot": live["peers_hot"],
            "warm": live["peers_warm"],
        });
        out["outbox_waiting"] = live["outbox_waiting"].clone();
        // What the node says of messages between its person's agents,
        // as it gave it, where it gives it (decision 2026-10-09 §8):
        // here alone, and in nothing the level is worked out from.
        if live["messages"].is_object() {
            out["messages"] = live["messages"].clone();
        }
        // What the node says of the shared channels, as it gave it,
        // where it gives it (decision 2026-10-10 §9): apart from
        // `messages`, never mixed in one count. The holds and notes
        // read a few facts of it alone: a removed device that holds a
        // channel, a reset after the update, and each amber line of a
        // repository followed (decision 2026-11-06 (joining), rule 7;
        // [`indicator::shared`]).
        if live["shared"].is_object() {
            out["shared"] = live["shared"].clone();
        }
    }
    if let Some(sync) = &status.sync {
        let report = &sync["report"];
        // One entry per synced folder: what a panel lists and toggles
        // ([`folders_that_sync`]).
        let projects: Vec<serde_json::Value> = folders_that_sync(report)
            .map(|f| {
                serde_json::json!({
                    "project": f["project"],
                    "folder": f["folder"],
                    "cwd": f["cwd"],
                    "mapped": f["mapped"],
                    "channel": f["channel_id"],
                    "waiting": f["waiting"],
                    // Of a first read alone: null of any other folder.
                    "files_so_far": f["files_so_far"],
                    "last_pulled_at": f["last_pulled_at"],
                    "last_published_at": f["last_published_at"],
                    "error": f["error"],
                    "conflicts": f["conflict_files"],
                    "too_large": f["too_large"],
                    // Files that a later version of Cordelia may have
                    // written: those known by name, and how many more.
                    "unread": strings(&f["unread"]),
                    "unread_more": f["unread_more"].as_u64().unwrap_or(0),
                    "holds_a_secret": f["holds_a_secret"],
                    // Files that could not be synced in the last
                    // cycle, each with why: always a list. Past the
                    // first hundred they are only counted.
                    "failed": f["failed"].as_array().cloned().unwrap_or_default(),
                    "failed_more": f["failed_more"].as_u64().unwrap_or(0),
                })
            })
            .collect();
        out["sync"] = serde_json::json!({
            "enabled": sync["enabled"],
            "dir": sync["dir"],
            "all": sync["all"],
            "mappings": sync["mappings"],
            "home": sync["home"],
            "home_name": sync["home_name"],
            "exclude": sync["exclude"],
            "unmapped": report["unmapped"],
            "available": report["available"],
            "last_cycle_at": report["at"],
            "last_change_at": sync["last_change_at"],
            "folders": folders_that_sync(report).count(),
            "projects": projects,
            "projects_waiting": status.facts.projects_waiting,
            "conflicts": status.facts.conflicts,
            // Why nothing is published from this device, where
            // nothing is, and where it stands under a phrase.
            "publishes_nothing": report["publishes_nothing"],
            "stands": sync["stands"],
            "unsynced": report["unsynced"],
            "excluded": report["excluded"],
            "errors": status.facts.errors,
        });
    }
    // The connected peers and this person's devices, for panels.
    if let Some(peers) = peers {
        out["peers"]["list"] = peers["peers"].clone();
        out["peers"]["relays"] = peers["relays"].clone();
    }
    // What this device holds of its person, under a recovery phrase
    // (decision 2026-10-04 §8): where it stands, what it says in
    // words, and what it is to tell a person.
    if let Some(person) = &status.person {
        out["person"] = person.clone();
    }
    out
}

/// The node's peers, and the relays it is set up with, where it answers in
/// time.
fn peers_now(config_path: &str) -> Option<serde_json::Value> {
    let mut config = Config::load(&config::expand_tilde(config_path)).ok()?;
    config.apply_env_overrides();
    local_api(&config, false, "/api/v1/peers", ASKED_FOR).ok()
}

/// The lines of `cordelia status` of a node that runs, as it answered
/// (`live`), with what this device holds of its person, at `now`. With
/// `verbose`, every line. Plain, one line for each area when all is well
/// (issue #338): whether it runs, memory, the devices, and each repository
/// followed in one line where it is in step. What waits or is wrong shows
/// in full: another version, no peer, with where each relay stands while none
/// is connected (decision 2026-12-31, rule 9), a hold, memory's other holds, a
/// shared channel's, conflicts and errors, what is said of the devices, of
/// messages, and each repository not in step. A relay keeps its peers.
/// Each is printed as a name is (decision 2026-10-04 §16): another device
/// chose some of what they say, a conflict file's name among it.
pub(crate) fn node_lines(
    status: &GatheredStatus,
    live: &serde_json::Value,
    role: &str,
    person: Option<&serde_json::Value>,
    verbose: bool,
    now: i64,
) -> Vec<String> {
    let n = |k: &str| live[k].as_u64().unwrap_or(0);
    let mut lines = vec![format!(
        "  Running:   yes, up {}",
        format_uptime(n("uptime_secs"))
    )];
    if let Some(note) = version_note(live["version"].as_str(), env!("CARGO_PKG_VERSION")) {
        lines.push(format!("  Version:   {note}"));
    }
    // A relay's peers are its work; a device with none is reached by no
    // relay, which the level does not say where nothing is mapped.
    if verbose || role != "personal" || n("peers_hot") == 0 {
        lines.push(format!(
            "  Peers:     {} hot, {} warm",
            n("peers_hot"),
            n("peers_warm")
        ));
    }
    if role == "personal"
        && let Some(peers) = &status.peers
    {
        lines.extend(relay_lines(peers));
    }
    // Nothing counts sync errors in this version: always 0.
    if verbose {
        lines.push(format!("  Sync errors: {}", n("sync_errors")));
    }
    // A node that is held up says why (decision 2026-10-04 §10.1).
    if let Some(why) = status.held() {
        lines.push(format!(
            "  Problem:   the node cannot go on: {}",
            mid_line(why)
        ));
    }
    if role != "personal" {
        return as_printed(lines);
    }
    // The hold of a shared channel is said on a line of its own,
    // `Shared:`, and not under `Memory:` (decision 2026-10-10 §9; the
    // words of a change, rule 5): what `Memory:` says is worked out
    // without it.
    let (memory, shared, notes) = memory_and_shared(&status.facts);
    lines.push(memory_line(&memory.summary));
    for more in memory
        .holds
        .iter()
        .filter(|holds| holds.says != memory.summary)
        .map(indicator::Holds::detail)
    {
        lines.push(format!("    also:     {more}"));
    }
    // Each is the node's notice of its channel, word for word, which is
    // then said here once (decision 2026-11-11 (plain words)).
    let said_shared: Vec<String> = shared
        .iter()
        .chain(&notes)
        .map(|holds| history_cmd::printable(indicator::without_shared(&holds.says)))
        .collect();
    // Then the notes, under the lines that have a level: what only other
    // people end (decision 2026-12-19 (one model), rule 2). Those of a
    // repository are said under it, below.
    for shared in shared.iter().chain(&notes) {
        lines.push(shared_line(&shared.says));
    }
    for c in &status.facts.conflicts {
        lines.push(format!("    conflict: {c}"));
    }
    for e in &status.facts.errors {
        lines.push(format!("    error:    {e}"));
    }
    // What this device says of itself and its person's devices (decision
    // 2026-10-04 §5.1, §5.2, §8).
    if let Some(person) = person {
        let (short, says) = person_cmd::status_lines(person, verbose);
        lines.push(format!("  Devices:   {short}"));
        for line in says.iter().filter(|line| !said_shared.contains(line)) {
            lines.push(format!("    {line}"));
        }
    }
    // That a removed device may have used a vault, right after the devices.
    if let Some(held) = vaults_held(&status.facts) {
        let says = held.says.strip_prefix("secrets: ").unwrap_or(&held.says);
        lines.push(format!("  Secrets:   {says}"));
    }
    // What is said of messages, together: agents held for their person,
    // then each bound a person set for a pair that is in force, and is not
    // the usual hold (decision 2026-10-25, rule 4), and that the display is
    // on (decision 2026-12-26 (a display), rule 5).
    if let Some(held) = messages_held(&status.facts) {
        lines.push(messages_line(&held.says));
    }
    lines.extend(msg_cmd::status_bound_lines(&live["messages"], now));
    lines.extend(msg_cmd::status_display_line(&live["messages"]));
    // Last, each repository this device follows, with its lines, its
    // ambers among them (decision 2026-11-06 (joining), rule 7): one line
    // where it is in step.
    for repository in person_cmd::list(&live["shared"], "repositories") {
        let said = shared_cmd::repository_lines(repository, verbose, false, now);
        for (n, line) in said.iter().enumerate() {
            let line = history_cmd::printable(line);
            match n {
                0 => lines.push(format!("  Subscribed: {line}")),
                _ => lines.push(format!("  {line}")),
            }
        }
    }
    as_printed(lines)
}

/// Where each relay stands, as `cordelia peers` says it, while none is
/// connected: which addresses the device tried, and how each ended. None while
/// one is connected.
fn relay_lines(peers: &serde_json::Value) -> Vec<String> {
    let relays = peers["relays"].as_array().into_iter().flatten();
    if relays.clone().any(|relay| relay["state"] == "connected") {
        return Vec::new();
    }
    relays
        .map(|relay| format!("  Relay:     {}", relay_line(relay)))
        .collect()
}

/// Each line as a name is printed: one line, whatever is in it.
fn as_printed(lines: Vec<String>) -> Vec<String> {
    lines
        .iter()
        .map(|line| history_cmd::printable(line))
        .collect()
}

/// `why` put after a colon in a line: a sentence that starts with a
/// capital, as "This database ...", starts small there.
pub(crate) fn mid_line(why: &str) -> String {
    let mut chars = why.chars();
    match (chars.next(), chars.next()) {
        (Some(first), Some(second)) if first.is_uppercase() && second.is_lowercase() => first
            .to_lowercase()
            .chain(why[first.len_utf8()..].chars())
            .collect(),
        _ => why.to_string(),
    }
}

/// The line of `cordelia status` where the node is not running, on the
/// system named: how it is started there
/// ([`cordelia_api::commands::start_says`]).
pub(crate) fn not_running_line(os: &str) -> String {
    format!(
        "  Running:   no. {}",
        cordelia_api::commands::start_says(os)
    )
}

/// The line of `cordelia status` of a node that took the connection and did
/// not answer in time ([`is_slow`]). It is not to be started. The line of a
/// bar and `--json` say the same of it ([`indicator::State::Busy`]).
pub(crate) const SLOW_LINE: &str =
    "  Running:   yes, but it did not answer in time. It can be busy.";

/// What the folders of a sync report say, for the level: how many sync,
/// what conflicts and what is too large in them, how many wait, and how many
/// files came so far of those that are read for the first time (#489).
pub(crate) fn folder_facts(facts: &mut indicator::Facts, report: &serde_json::Value) {
    let Some(folders) = report["folders"].as_array() else {
        return;
    };
    facts.folders = folders_that_sync(report).count();
    for f in folders {
        facts.conflicts.extend(strings(&f["conflict_files"]));
        let folder = f["folder"].as_str().unwrap_or_default();
        facts.too_large.extend(
            strings(&f["too_large"])
                .into_iter()
                .map(|name| format!("{folder}/memory/{name}")),
        );
        facts.unread_files +=
            strings(&f["unread"]).len() + f["unread_more"].as_u64().unwrap_or(0) as usize;
        facts.holds_a_secret.extend(stopped_by_secrets(f));
        // A folder that does not sync waits for nothing.
        if f["waiting"].as_bool().unwrap_or(false) && syncs(f) {
            facts.projects_waiting += 1;
            facts.files_so_far += f["files_so_far"].as_u64().unwrap_or(0);
        }
    }
}

/// What the node says of its never-sync list, for the level
/// (cordelia-node#50), at `now` in seconds: it says itself which folders the
/// list holds, and why. A node that says nothing of a list has none.
///
/// **A folder that git does not tell of is held at once, and red only once
/// that has lasted for a minute,** as long as a status waits before it says
/// that sync has stalled: a git that is slow as the machine starts turns
/// nothing red.
pub(crate) fn never_facts(facts: &mut indicator::Facts, never: &serde_json::Value, now: i64) {
    facts.never_not_read = never["read"] == false;
    for held in never["held"].as_array().into_iter().flatten() {
        // Unmapped, it is as a person was told to have it.
        if held["mapped"] == false || held["why"] == "not_read" {
            continue;
        }
        if !never_shows(held, now) {
            facts.never_waits += 1;
            continue;
        }
        let text = |key: &str| history_cmd::printable(held[key].as_str().unwrap_or_default());
        facts.never_held.push(indicator::NeverHeld {
            folder: shell_arg(&text("folder")),
            says: text("says"),
            git: held["why"]["not_told"][0]
                .as_str()
                .map(|at| shell_arg(&history_cmd::printable(at))),
        });
    }
}

/// Whether a folder that the never-sync list holds is red ([`never_facts`]).
pub(crate) fn never_shows(held: &serde_json::Value, now: i64) -> bool {
    let lasted = now - held["since"].as_i64().unwrap_or(now);
    let not_told = held["why"]["not_told"].is_array();
    held["why"]["by"].is_array() || not_told && lasted > indicator::STALE_REPORT_SECS
}

/// The strings of a list, where it is one.
pub(crate) fn strings(v: &serde_json::Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|s| s.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

/// The folders of a sync report that sync. Only a mapped folder syncs. A
/// report that an earlier version stored, which a node held at its first
/// start goes on giving, can list folders that synced there when every
/// folder found did: those are left out.
pub(crate) fn folders_that_sync(
    report: &serde_json::Value,
) -> impl Iterator<Item = &serde_json::Value> {
    report["folders"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|f| syncs(f))
}

/// Whether a folder of a sync report syncs: it is mapped. A report of a
/// version before a folder said whether it was mapped listed only folders
/// that synced, so a folder that does not say is taken to be mapped.
pub(crate) fn syncs(folder: &serde_json::Value) -> bool {
    folder["mapped"].as_bool() != Some(false)
}

/// How many of the relays the node is set up with are connected, as it
/// lists them (`GET /api/v1/peers`). `None` where it did not answer.
pub(crate) fn relays_connected(config_path: &str) -> Option<usize> {
    let mut config = Config::load(&config::expand_tilde(config_path)).ok()?;
    config.apply_env_overrides();
    let timeout = std::time::Duration::from_secs(1);
    let peers = local_api(&config, false, "/api/v1/peers", timeout).ok()?;
    let relays = peers["relays"].as_array()?;
    Some(
        relays
            .iter()
            .filter(|relay| relay["state"] == "connected")
            .count(),
    )
}

/// What `cordelia status` knows about this device and its running node.
pub(crate) struct GatheredStatus {
    pub(crate) facts: indicator::Facts,
    /// This device's public key (bech32), once initialised.
    pub(crate) device: Option<String>,
    /// `GET /api/v1/status` from the running node.
    pub(crate) live: Option<serde_json::Value>,
    /// `POST /api/v1/sync/status` from the running node.
    pub(crate) sync: Option<serde_json::Value>,
    /// Why the node could not be asked, where that is not merely that
    /// none answers ([`cannot_ask_says`]).
    pub(crate) not_asked: Option<String>,
    /// A node that could not be asked holds the data directory's lock: one
    /// runs.
    pub(crate) holds_the_lock: bool,
    /// `POST /api/v1/devices/list` from the running node, where it is a
    /// personal one: what it holds of its person.
    pub(crate) person: Option<serde_json::Value>,
    /// `GET /api/v1/peers`, where the menu gathers, or where the plain status
    /// of a device has no peer.
    pub(crate) peers: Option<serde_json::Value>,
    /// The copy of the database from before an upgrade, as the data directory
    /// has it, whether or not a node runs.
    pub(crate) copy: Option<cordelia_storage::before_step::Copy>,
}

/// How long a status waits for each answer of the node.
const ASKED_FOR: std::time::Duration = std::time::Duration::from_secs(1);

/// How long a gathering waits for the node.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Waits {
    /// So long for each answer: `cordelia status`.
    ForEach(std::time::Duration),
    /// Until then for all the answers together: the menu
    /// (cordelia-node#50, point 2). It asks for the peers too, and each
    /// answer that did not come makes the node a busy one. So does each that
    /// is an error, but from a node that is held up, which refuses some.
    ForAll(std::time::Instant),
}

impl Waits {
    /// How long the next answer may take.
    fn left(self) -> std::time::Duration {
        match self {
            Waits::ForEach(limit) => limit,
            Waits::ForAll(until) => until.saturating_duration_since(std::time::Instant::now()),
        }
    }
}

impl GatheredStatus {
    /// Why the running node is held up, in its own words, where it is
    /// (decision 2026-10-04 §10.1).
    fn held(&self) -> Option<&str> {
        self.live.as_ref()?["held"]["why"].as_str()
    }
}

/// Collect the facts for [`indicator::derive`] without failing: a missing
/// config, an uninitialised device or a stopped node are states to report,
/// not errors. Status bars call this often, so the node gets a short
/// timeout.
pub(crate) fn gather_status(config_path: &str) -> GatheredStatus {
    gather_status_by(config_path, Waits::ForEach(ASKED_FOR))
}

/// [`gather_status`], with as long as `waits` gives the node.
pub(crate) fn gather_status_by(config_path: &str, waits: Waits) -> GatheredStatus {
    let for_all = matches!(waits, Waits::ForAll(_));
    let mut out = GatheredStatus {
        facts: indicator::Facts::default(),
        device: None,
        live: None,
        sync: None,
        not_asked: None,
        holds_the_lock: false,
        person: None,
        peers: None,
        copy: None,
    };
    let Ok(mut config) = Config::load(&config::expand_tilde(config_path)) else {
        return out;
    };
    config.apply_env_overrides();
    out.facts.role = config.network.role.clone();
    let Ok(identity) = NodeIdentity::from_file(&config.data_dir().join("identity.key")) else {
        return out;
    };
    out.facts.initialised = true;
    out.copy = cordelia_storage::before_step::copy(&config.data_dir().join("cordelia.db"));
    out.device = encode_public_key(&identity.public_key()).ok();

    // Ask for `path`, for as long as is left.
    let ask = |path: &str, body: Option<serde_json::Value>| {
        let method = if body.is_some() { "POST" } else { "GET" };
        let limit = Some(waits.left());
        api_socket::ask(&config.data_dir(), method, path, body.as_ref(), limit)
    };
    let nothing = || Some(serde_json::json!({}));
    let answered = ask("/api/v1/status", None);
    let live = match answered.map(|answered| (answered.is_success(), answered.json())) {
        Ok((true, Some(live))) => live,
        // It runs, since it answered, and did not say its status.
        Ok(_) => {
            out.facts.slow = true;
            return out;
        }
        Err(why) => {
            out.not_asked = cannot_ask_says(&config, &why);
            out.facts.not_asked = out.not_asked.is_some();
            out.facts.slow = is_slow(&config, &why);
            out.holds_the_lock = lock_of(&config.data_dir()) == DirLock::Held;
            return out;
        }
    };
    indicator::running(&mut out.facts, &live);
    out.live = Some(live);

    let answers_all = out.held().is_none();
    let did_not_come = |answered: &Result<api_socket::Answered, _>| match answered {
        Ok(answered) => for_all && answers_all && !answered.is_success(),
        Err(_) => for_all,
    };
    let answered = ask("/api/v1/sync/status", nothing());
    // Where it answered its status and not this in time, sync is not said
    // to be off: whether it is on is not known.
    let personal = out.facts.role == "personal";
    out.facts.slow = personal
        && match &answered {
            Err(why) if !for_all => is_slow(&config, why),
            answered => did_not_come(answered),
        };
    let is_error = answered.as_ref().is_ok_and(|sync| !sync.is_success());
    out.facts.sync_not_told = is_error && answers_all;
    let sync = answered.ok().filter(|sync| sync.is_success());
    if let Some(sync) = sync.and_then(|sync| sync.json()) {
        let report = &sync["report"];
        out.facts.sync_enabled = sync["enabled"].as_bool().unwrap_or(false);
        out.facts.mapped = sync["mappings"].as_array().map_or(0, Vec::len);
        out.facts.stands = sync["stands"].as_str().unwrap_or_default().to_string();
        out.facts.report_age_secs = report["at"]
            .as_str()
            .and_then(|at| chrono::DateTime::parse_from_rfc3339(at).ok())
            .map(|at| (chrono::Utc::now() - at.with_timezone(&chrono::Utc)).num_seconds());
        // For how long the node has stored none, by its own clock.
        out.facts.no_report_secs = sync["no_report_secs"].as_u64();
        out.facts.no_check_key = sync["no_check_key"] == true;
        out.facts.errors = strings(&report["errors"]);
        folder_facts(&mut out.facts, report);
        let now = chrono::Utc::now().timestamp();
        never_facts(&mut out.facts, &sync["never"], now);
        out.sync = Some(sync);
    }
    // What the node holds of this person's devices (decision 2026-10-04
    // §8): a level goes by it. It is asked with a body that asks for
    // nothing more: how much the device has sent to no relay is worked
    // out by the node only where a request asks for it, and a status is
    // run every few seconds (§16).
    if personal {
        let answered = ask("/api/v1/devices/list", nothing());
        out.facts.slow |= did_not_come(&answered);
        let person = answered.ok().filter(|answered| answered.is_success());
        if let Some(person) = person.and_then(|answered| answered.json()) {
            out.facts.devices = devices_facts(&person, chrono::Utc::now().timestamp());
            out.person = Some(person);
        }
    }
    if for_all && personal {
        let answered = ask("/api/v1/peers", None);
        out.facts.slow |= did_not_come(&answered);
        let peers = answered.ok().filter(|answered| answered.is_success());
        out.peers = peers.and_then(|answered| answered.json());
    }
    // The one fact of the shared channels that sets a level: a removed
    // device that still holds one (decision 2026-10-10 §9, property 16).
    if let Some(live) = &out.live {
        let now = chrono::Utc::now().timestamp();
        indicator::shared(&mut out.facts.devices, &live["shared"], now);
    }
    if let Some(sync) = &out.sync {
        let person = out.person.as_ref().unwrap_or(&serde_json::Value::Null);
        out.facts.channel = channel_facts(&sync["report"], person, out.device.as_deref());
    }
    out
}

/// What the personal channel holds, from the last cycle's report, with
/// each key that signed part of it named as the node's look at the
/// person's devices names it (decision 2026-10-19 §2, rules 3 to 5).
/// `this_device` is this device's key. `None` where the report holds
/// none: nothing is summed here.
pub(crate) fn channel_facts(
    report: &serde_json::Value,
    person: &serde_json::Value,
    this_device: Option<&str>,
) -> Option<indicator::Channel> {
    let read = report.get("personal_channel")?;
    let named = |key: &str| {
        let listed = person["devices"].as_array().into_iter().flatten();
        let added = person["added"].as_array().into_iter().flatten();
        listed
            .chain(added)
            .find(|device| device["key"] == key)
            .and_then(|device| device["label"].as_str())
            .map(history_cmd::printable)
            .unwrap_or_default()
    };
    let by = read["by"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|signed| {
            let key = signed["key"].as_str()?;
            let words_of_key = cordelia_crypto::bech32::decode_public_key(key)
                .ok()
                .map(|key| cordelia_crypto::fingerprint::shown(&key))?;
            Some(indicator::Signer {
                key: key.to_string(),
                this_device: Some(key) == this_device,
                label: named(key),
                words_of_key,
                words: signed["words"].as_u64().unwrap_or(0),
                not_words: signed["not_words"].as_u64().unwrap_or(0),
            })
        })
        .collect();
    Some(indicator::Channel {
        total: read["total"].as_u64()?,
        words: read["words"].as_u64().unwrap_or(0),
        by,
    })
}

/// What a status goes by of a person's devices, from the node's look at
/// them (`POST /api/v1/devices/list`) at `now`, in seconds
/// ([`indicator::Devices`]).
pub(crate) fn devices_facts(person: &serde_json::Value, now: i64) -> indicator::Devices {
    let list = |key: &str| person[key].as_array().into_iter().flatten();
    // A device as a line names it: the name you gave it, or its words.
    let named = |device: &serde_json::Value| {
        indicator::device_named(
            device["label"].as_str().unwrap_or_default(),
            device["words"].as_str().unwrap_or_default(),
        )
    };
    let ago = |at: &serde_json::Value| at.as_i64().map(|at| now.saturating_sub(at).max(0) as u64);
    let change = person["change"].as_u64();
    let applied_secs = ago(&person["applied_at"]);
    // A removal stands where the change that this device applied removed
    // a key that the statement before had not, as the node kept it then:
    // a renewal removes nobody, though it lists every key removed so
    // far. It is not applied by a device that does not say it has
    // applied that statement.
    let removal = person["removed_a_key"] == true;
    let not_by_all = list("devices").any(|device| device["applied"].as_u64() != change);
    let said_left = list("devices").chain(list("added"));
    indicator::Devices {
        not_applied: person["state"] == "applied" && person["cannot_go_on"].is_string(),
        change_not_read: person["change_not_read"] == true,
        takes_no_write: person["takes_no_write"] == true,
        removal_not_applied_secs: applied_secs.filter(|_| removal && not_by_all),
        // Each device it removed, by name (decision 2026-11-11 (plain
        // words), rule 2).
        removed_named: list("newly_removed").map(named).collect(),
        // A head set aside on a device that goes on (decision 2026-10-24
        // (removal), rule 11): from the newest.
        set_aside_secs: match person["state"] == "applied" {
            true => list("set_aside")
                .filter_map(|head| ago(&head["set_aside_at"]))
                .min(),
            false => None,
        },
        planted_by: list("notices")
            .filter(|notice| notice["kind"] == "planted")
            .filter(|notice| notice["device"]["key"] != person["this_device"])
            .map(|notice| named(&notice["device"]))
            .collect(),
        planted_here: list("notices").any(|notice| {
            notice["kind"] == "planted" && notice["device"]["key"] == person["this_device"]
        }),
        added_not_cleared: list("notices")
            .filter(|notice| notice["kind"] == "added")
            .count(),
        // But this device, where a notice is of its own addition: the line
        // says that from this device's view.
        added_named: list("notices")
            .filter(|notice| notice["kind"] == "added" && notice["device"].is_object())
            .filter(|notice| notice["device"]["key"] != person["this_device"])
            .map(|notice| named(&notice["device"]))
            .collect(),
        added_this_device: list("notices").any(|notice| {
            notice["kind"] == "added" && notice["device"]["key"] == person["this_device"]
        }),
        short: person["short"].as_str().unwrap_or_default().to_string(),
        said_left: said_left.filter(|device| device["left"] == true).count(),
        // What is known of each relay's reach, as the node put it
        // (decision 2026-10-19 §1, rule 11): nothing of it is worked out
        // again here.
        not_known_to_hold: list("relays")
            .filter(|relay| relay["reach"]["holds"] == "lacks")
            .filter_map(|relay| {
                Some(indicator::NotKnown {
                    lacking_secs: relay["reach"]["lacking_secs"].as_u64()?,
                    said_secs: ago(&relay["reach"]["answered_at"]),
                    // The line says so (decision 2026-10-24, rule 7).
                    out_of_reach: relay["reach"]["class"] == "out_lacking",
                })
            })
            .collect(),
        known_since_secs: ago(&person["relays_known_since"]),
        out_of_reach_secs: list("relays")
            .filter(|relay| relay["reach"]["class"] == "out_holding")
            .filter_map(|relay| ago(&relay["reach"]["out_of_reach_since"]))
            .collect(),
        one_reached: list("relays").any(|relay| relay["reach"]["reached"] == true),
        // A relay at which no read of everything has ended for fifteen
        // minutes (decision 2026-10-19 §4, rule 15).
        reads_short: list("relays")
            .filter(|relay| relay["read_short_since"].is_i64())
            .count(),
        no_room_secs: list("relays")
            .filter_map(|relay| ago(&relay["no_room_at"]))
            .collect(),
        // Only a name that a device which still counts had listed: one
        // that only a device which counts no longer had listed is in
        // `cordelia devices`, and in no level.
        names_not_listed: list("names_not_listed")
            .filter(|name| name["by"].as_array().is_some_and(|by| !by.is_empty()))
            .count(),
        applied_secs,
        names_to_go: person["names"]["to_go"].as_array().map_or(0, Vec::len),
        to_go_secs: ago(&person["names"]["to_go_since"]),
        carried_to_go: person["names"]["carried_to_go"]
            .as_array()
            .map_or(0, Vec::len),
        carried_to_go_secs: ago(&person["names"]["carried_to_go_since"]),
        carried_named: person["names"]["carried_to_go"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|name| name.as_str())
            .map(cordelia_api::messages::cleaned)
            .collect(),
        // From the status's `shared` object, not from the look
        // ([`indicator::shared`]).
        removed_holds_shared_secs: None,
        removed_holds_shared: Vec::new(),
        repository_ambers: Vec::new(),
        // Where the update stands (decision 2026-12-16 (post-quantum
        // seals), rules 9 and 12).
        finish_update: person["finish_update"] == true,
        not_updated: list("not_updated").map(named).collect(),
        // From the status's `shared` object ([`indicator::shared`]).
        reset_waits: Vec::new(),
        reset_by_its_maker: Vec::new(),
        paused: Vec::new(),
        reset_not_read: Vec::new(),
        used_vaults: removed_devices(person, "secrets_to_do"),
        could_open: removed_devices(person, "secrets_to_change"),
    }
}

/// Each device under `field` of the node's look, as a person is shown it: one that they removed
/// here and that may have used a vault (decision 2026-12-22 (secrets), rule 9), or that could
/// open the secrets that Cordelia keeps (the native lock's rule 6), until they say that all is
/// done.
pub(crate) fn removed_devices(person: &serde_json::Value, field: &str) -> Vec<String> {
    let devices = person[field].as_array().into_iter().flatten();
    let text = |device: &serde_json::Value, field: &str| {
        device[field].as_str().unwrap_or_default().to_string()
    };
    devices
        .map(|device| indicator::device_named(&text(device, "label"), &text(device, "words")))
        .collect()
}

/// `3h 12m`, `4m 05s`, `40s`.
pub(crate) fn format_uptime(secs: u64) -> String {
    let (h, m, s) = (secs / 3600, secs / 60 % 60, secs % 60);
    if h > 0 {
        format!("{h}h {m:02}m")
    } else if m > 0 {
        format!("{m}m {s:02}s")
    } else {
        format!("{s}s")
    }
}
