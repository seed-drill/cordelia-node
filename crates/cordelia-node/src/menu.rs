//! The menu of a bar, worked out from what the status says
//! (cordelia-node#50): `cordelia menu --json` prints it, and a bar draws
//! it and works nothing out.
//!
//! **[`menu`] decides nothing about what holds.** The state, the level,
//! what holds and its words are the status's ([`crate::indicator`]). A row
//! about one of those takes the level that the status gave it, and a row
//! that opens others takes the gravest in it. What a row may do is one
//! table ([`acts`]), and a row that would do anything else does nothing.
//!
//! It holds no message's text, sender, time or ID, and no secret.
//!
//! The form is in `docs/specs/channels-api.md` §3.21. A field of it is
//! never taken away, and never comes to mean something else.

pub(crate) mod acts;
#[cfg(test)]
mod tests;

use std::path::Path;

use serde::Serialize;
use serde_json::Value;

use cordelia_api::messages::{cleaned, cut};
use cordelia_api::never::{self, Never};
use cordelia_core::protocol::{MENU_ASKS_MILLIS, MENU_LIST_ROWS, MENU_NAME_CHARS};

use crate::indicator::{self, Level, State};
use crate::{
    Waits, folder_state, format_uptime, gather_status_by, real_home, status_json, sync_label,
};
use acts::{Ask, Do};

/// The form's number. It goes up only for a break that security forces.
const SCHEMA: u32 = 1;

/// What the menu is made from.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Seen<'a> {
    /// What `cordelia status --json` says.
    pub(crate) status: &'a Value,
    /// What never syncs on this device, which that does not carry.
    pub(crate) never: &'a Never,
    /// The home directory, a real path.
    pub(crate) home: &'a Path,
    /// The time, in seconds.
    pub(crate) now: i64,
}

/// `cordelia menu --json`: what the status says now, as a menu. It asks the
/// node what `cordelia status --json` asks, with one limit for all of it. A
/// node that is stopped, busy, held up, not set up or of another version is
/// a menu to print, and no error.
pub(crate) fn cmd_menu(config_path: &str) -> anyhow::Result<()> {
    let until = std::time::Instant::now() + std::time::Duration::from_millis(MENU_ASKS_MILLIS);
    let gathered = gather_status_by(config_path, Waits::ForAll(until));
    let shown = indicator::shown(&gathered.facts);
    let never = gathered.sync.as_ref().map(Never::answered);
    let menu = menu(&Seen {
        status: &status_json(&gathered, &shown, gathered.peers.as_ref()),
        never: &never.unwrap_or_default(),
        home: &real_home(),
        now: chrono::Utc::now().timestamp(),
    });
    println!("{}", crate::out::json(&menu)?);
    Ok(())
}

/// The whole menu.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub(crate) struct Menu {
    pub(crate) schema: u32,
    /// The bar's icon ([`indicator::icon`]).
    pub(crate) icon: &'static str,
    /// Its words, where the pointer rests on it.
    pub(crate) tip: String,
    pub(crate) rows: Vec<Row>,
}

/// One row.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub(crate) struct Row {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub(crate) title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) checked: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) level: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) icon: Option<&'static str>,
    /// A line between rows, and nothing else.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub(crate) line: bool,
    #[serde(rename = "do", skip_serializing_if = "Option::is_none")]
    pub(crate) does: Option<Do>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) rows: Vec<Row>,
}

impl Row {
    fn says(title: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            ..Self::default()
        }
    }

    fn line() -> Self {
        Self {
            line: true,
            ..Self::default()
        }
    }

    fn detail(self, detail: impl Into<String>) -> Self {
        let detail: String = detail.into();
        Self {
            detail: (!detail.is_empty()).then_some(detail),
            ..self
        }
    }

    fn checked(self, checked: bool) -> Self {
        Self {
            checked: Some(checked),
            ..self
        }
    }

    fn level(self, level: Option<Level>) -> Self {
        Self {
            level: level.map(Level::as_str),
            ..self
        }
    }

    fn icon(self, icon: &'static str) -> Self {
        Self {
            icon: Some(icon),
            ..self
        }
    }

    fn does(self, does: Option<Do>) -> Self {
        Self { does, ..self }
    }

    /// The row opens `rows`, and has the gravest level in them, so that it
    /// hides nothing.
    fn opens(self, rows: Vec<Row>) -> Self {
        let within = |level: Level| rows.iter().any(|row| row.level == Some(level.as_str()));
        let gravest = [Level::Red, Level::Amber].into_iter().find(|l| within(*l));
        let level = match self.level {
            Some(own) if own == Level::Red.as_str() => Some(own),
            own => gravest.map(Level::as_str).or(own),
        };
        Self {
            rows,
            level,
            ..self
        }
    }
}

// ── Text, as a row holds it ──────────────────────────────────────────

/// A text of the status's as one line with nothing in it that cannot be
/// seen: some of it another person chose.
fn plain(text: &str) -> String {
    let spaced = |c: char| match c.is_whitespace() {
        true => ' ',
        false => c,
    };
    let text: String = text.chars().map(spaced).collect();
    cleaned(&text).trim().to_string()
}

/// A name or a path as a row shows it: [`plain`], and cut in its middle,
/// where it is long, since both of its ends say which it is.
fn named(name: &str) -> String {
    let name = plain(name);
    if name.is_empty() {
        return "(no name)".into();
    }
    let count = name.chars().count();
    if count <= MENU_NAME_CHARS {
        return name;
    }
    let half = (MENU_NAME_CHARS - 1) / 2;
    let end: String = name.chars().skip(count - half).collect();
    format!("{}…{end}", cut(&name, half).0)
}

/// `text` with a capital to begin with.
fn sentence(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

/// A line of the status as a row: its first sentence, and what follows on
/// the second line. A name in quotes is not cut in two.
fn said(says: &str) -> Row {
    in_two(&sentence(&plain(says)))
}

/// `says` as a row, in two where it is more than one sentence.
fn in_two(says: &str) -> Row {
    let ends = says.match_indices(". ").map(|(at, _)| at).find(|at| {
        let quotes = says[..*at].matches('"').count();
        quotes.is_multiple_of(2)
    });
    match ends {
        Some(at) => Row::says(&says[..=at]).detail(&says[at + 2..]),
        None => Row::says(says),
    }
}

/// `1 folder`, `2 folders`.
fn counted(n: usize, one: &str) -> String {
    match n {
        1 => format!("1 {one}"),
        n => format!("{n} {one}s"),
    }
}

/// The parts that say anything, as sentences on one line.
fn sentences(parts: &[String]) -> String {
    let parts = parts.iter().filter(|part| !part.is_empty());
    let parts: Vec<String> = parts.map(|p| sentence(p.trim_end_matches('.'))).collect();
    parts.join(". ")
}

fn list<'a>(value: &'a Value, key: &str) -> impl Iterator<Item = &'a Value> {
    value[key].as_array().into_iter().flatten()
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap_or_default()
}

/// At most [`MENU_LIST_ROWS`] of `rows`, and then one that opens all of
/// them in a terminal, by `command`.
fn at_most(mut rows: Vec<Row>, command: &[&str]) -> Vec<Row> {
    let more = rows.len().saturating_sub(MENU_LIST_ROWS);
    if more > 0 {
        rows.truncate(MENU_LIST_ROWS);
        rows.push(
            Row::says(format!("{more} more"))
                .detail("Shows the whole list in a terminal")
                .does(Do::terminal(command)),
        );
    }
    rows
}

// ── The menu ─────────────────────────────────────────────────────────

const STATUS: &[&str] = &["status"];
const SYNC_STATUS: &[&str] = &["sync", "status"];
const DEVICES: &[&str] = &["devices"];
const PEERS: &[&str] = &["peers"];
/// It names each member of a repository's channel, and each channel.
const SHARED_LIST: &[&str] = &["shared", "list"];

/// The menu of what `seen` says.
pub(crate) fn menu(seen: &Seen) -> Menu {
    let status = seen.status;
    let state = State::named(text(status, "state")).unwrap_or(State::Uninitialised);
    let level = Level::named(text(status, "level"));
    let waits = indicator::unread_by_a_person(status);
    let reached = status["peers"]["hot"].as_u64().unwrap_or(0) > 0;
    let icon = indicator::icon(state, level, waits > 0 && reached);
    let mut parts = vec![match state {
        State::Uninitialised => NOT_SET_UP.to_string(),
        _ => format!("Cordelia: {}", plain(text(status, "summary"))),
    }];
    if seen.is_late() && state != State::Busy {
        parts.push("The node is busy".into());
    }
    if waits > 0 {
        parts.push(waits_says(waits));
    }
    Menu {
        schema: SCHEMA,
        icon,
        tip: sentences(&parts),
        rows: seen.rows(state, level, waits),
    }
}

/// What home memory is.
const ABOUT_HOME: &str = "What Claude remembers outside any project";

/// What is said of a device with no key yet.
const NOT_SET_UP: &str = "Cordelia is not set up on this device";

/// How many messages wait for the person, and no more of them.
fn waits_says(n: u64) -> String {
    match n {
        1 => "1 message waits for you".into(),
        n => format!("{n} messages wait for you"),
    }
}

impl Seen<'_> {
    /// Whether something that was asked did not come in time.
    fn is_late(&self) -> bool {
        self.status["slow"] == true
    }

    /// Whether the node takes a change from this command: it refuses one
    /// while it is held up, and a command refuses to send one to a node of
    /// another version. A row that would be refused does nothing.
    fn takes_changes(&self) -> bool {
        self.status["held"].is_null() && !self.is_another_version()
    }

    fn is_another_version(&self) -> bool {
        let node = &self.status["node_version"];
        node.is_string() && *node != self.status["version"]
    }

    /// The gravest level of what the status holds under one of `whats`.
    fn level_of(&self, whats: &[&str]) -> Option<Level> {
        let levels = || {
            let holds = list(self.status, "holds");
            holds
                .filter(|hold| whats.contains(&text(hold, "what")))
                .filter_map(|hold| Level::named(text(hold, "level")))
        };
        levels().find(|l| *l == Level::Red).or(levels().next())
    }

    /// `path` as a person reads it: from `~`.
    fn short(&self, path: &str) -> String {
        cordelia_api::found::from_home(Path::new(path), Some(self.home))
    }

    fn rows(&self, state: State, level: Option<Level>, waits: u64) -> Vec<Row> {
        let mut rows = self.head(state, level);
        let full_status = Row::says("Full status")
            .detail("Opens a terminal that runs cordelia status")
            .does(Do::terminal(STATUS));
        if state == State::Uninitialised {
            return rows;
        }
        if state == State::Stopped {
            rows.push(Row::line());
            rows.push(
                Row::says("Start Cordelia")
                    .detail("It keeps memory the same on all your devices")
                    .does(Some(Do::Start { start: true })),
            );
        }
        if self.status["running"] == true && self.status["role"] == "personal" {
            rows.extend(self.messages(waits));
            for more in [self.memory(), self.channels(), self.relays_and_devices()] {
                if !more.is_empty() {
                    rows.push(Row::line());
                    rows.extend(more);
                }
            }
        }
        rows.push(Row::line());
        rows.push(full_status);
        rows
    }

    /// What holds, or that all is well, and then the notes.
    fn head(&self, state: State, level: Option<Level>) -> Vec<Row> {
        let status = self.status;
        let holds: Vec<&Value> = list(status, "holds").collect();
        let mut rows: Vec<Row> = Vec::new();
        for hold in &holds {
            let mut row = said(text(hold, "says")).level(Level::named(text(hold, "level")));
            if hold["what"] == "conflicts" {
                row = row.opens(self.conflicts());
            }
            rows.push(row);
        }
        // What did not come in time is left out below, and is said here.
        if self.is_late() {
            rows.push(
                Row::says("The node is busy")
                    .detail("What it did not say in time is not shown here."),
            );
        } else if holds.is_empty() {
            rows.push(match state {
                State::Uninitialised => {
                    Row::says(NOT_SET_UP).detail("Run cordelia init in a terminal")
                }
                State::Synced if status["role"] == "personal" => Row::says("Everything is in sync"),
                // It has no level where the status gives none, but the red
                // of the bar has its row (`indicator::icon`).
                State::Attention if level.is_none() => {
                    said(text(status, "summary")).level(Some(Level::Red))
                }
                _ => said(text(status, "summary")),
            });
        }
        rows = at_most(rows, STATUS);
        let notes = list(status, "notes").map(|note| said(text(note, "says")));
        rows.extend(at_most(notes.collect(), STATUS));
        // The status says it itself where folders are mapped.
        if self.is_another_version() {
            const REFUSES: &str = "Until you restart the node, it takes no change but sync off.";
            let says_so = |hold: &&Value| hold["what"] == "other_version";
            match holds.iter().position(says_so) {
                Some(at) if at < rows.len() => rows[at].detail = Some(REFUSES.into()),
                _ => rows.push(Row::says("The node is another version").detail(REFUSES)),
            }
        }
        rows
    }

    /// Each conflict copy, to open.
    fn conflicts(&self) -> Vec<Row> {
        let sync = &self.status["sync"];
        let copies = list(sync, "conflicts").filter_map(Value::as_str);
        let rows = copies.map(|copy| {
            let at = Path::new(copy);
            let file = at.file_name().and_then(|name| name.to_str());
            // It opens only in the memory folder of a folder that is mapped.
            let project = list(sync, "projects").find(|project| {
                let memory = Path::new(text(project, "folder")).join("memory");
                at.parent() == Some(memory.as_path())
            });
            let row = Row::says(named(file.unwrap_or(copy)));
            match project {
                Some(project) => row
                    .detail(format!(
                        "In {}. Merge it into the file, then delete this copy.",
                        named(&sync_label(text(project, "project")))
                    ))
                    .does(Do::open_conflict(copy)),
                None => row,
            }
        });
        at_most(rows.collect(), SYNC_STATUS)
    }

    /// How many messages wait, and the way to them. With the person's
    /// display on, the bar's own window is always the way. None where the
    /// node says nothing of messages, as on a device with no phrase: that
    /// there are none is then not said.
    fn messages(&self, waits: u64) -> Option<Row> {
        if waits == 0 && !self.status["messages"].is_object() {
            return None;
        }
        let row = match waits {
            0 => Row::says("No new messages"),
            n => Row::says(waits_says(n)),
        };
        let does = match self.status["messages"]["display"]["on"] == true {
            true => Some(Do::Messages { messages: true }),
            false => Do::terminal(&["msg", "log"]).filter(|_| waits > 0),
        };
        Some(row.icon("messages").does(does))
    }

    // ── Memory ───────────────────────────────────────────────────────

    /// The one row of memory. None where the node did not say how sync
    /// stands: that it is off is then not said.
    fn memory(&self) -> Vec<Row> {
        let sync = &self.status["sync"];
        let Some(on) = sync["enabled"].as_bool() else {
            return Vec::new();
        };
        let mut rows = Vec::new();
        let ago = |at: &str| {
            let at = chrono::DateTime::parse_from_rfc3339(at).ok()?;
            Some(indicator::ago(self.now - at.timestamp()))
        };
        if let Some(ago) = ago(text(sync, "last_change_at")) {
            rows.push(Row::says(format!("Last change: {ago}")));
        }
        let switch = match on {
            true => Do::run(&["sync", "off"]),
            false => Do::run(&["sync", "claude"]).filter(|_| self.takes_changes()),
        };
        rows.push(
            Row::says("Sync memory on this device")
                .checked(on)
                .does(switch),
        );
        let mappings: Vec<&Value> = list(sync, "mappings").collect();
        if on {
            rows.push(Row::line());
            rows.extend(self.folders(&mappings));
            let waiting = self.status["outbox_waiting"].as_u64().unwrap_or(0);
            if waiting > 0 {
                rows.push(Row::says(format!("Waiting to send: {waiting}")));
            }
            let more = self.other_folders();
            if !more.is_empty() {
                rows.push(Row::line());
                rows.extend(more);
            }
        }
        rows.extend(self.never_synced());
        let folders = counted(mappings.len(), "folder");
        let title = match (on, mappings.len()) {
            (false, _) => "Memory does not sync on this device".to_string(),
            (true, 0) => "No folder syncs yet".into(),
            (true, 1) if self.sends_nothing() => format!("{folders} is mapped, and stays here"),
            (true, _) if self.sends_nothing() => format!("{folders} are mapped, and stay here"),
            (true, _) => format!("Memory syncs for {folders}"),
        };
        vec![Row::says(title).icon("memory").opens(rows)]
    }

    /// Whether nothing is sent from this device: a folder is then mapped,
    /// and is not said to sync.
    fn sends_nothing(&self) -> bool {
        let sync = &self.status["sync"];
        let stands = text(sync, "stands");
        sync["publishes_nothing"].is_string() || !(stands.is_empty() || stands == "applied")
    }

    fn is_home(&self, mapping: &Value) -> bool {
        Path::new(text(mapping, "folder")) == self.home
    }

    /// Home memory, with a switch, and then each folder that is mapped.
    fn folders(&self, mappings: &[&Value]) -> Vec<Row> {
        let change = |does: Option<Do>| does.filter(|_| self.takes_changes());
        let sync = &self.status["sync"];
        let mut rows = Vec::new();
        match mappings.iter().find(|mapping| self.is_home(mapping)) {
            Some(mapping) => {
                let ask = Ask {
                    question: "Stop the sync of home memory here?".into(),
                    detail: "Its files stay.".into(),
                    yes: "Stop the sync".into(),
                };
                rows.push(
                    self.folder("Home memory".into(), mapping)
                        .does(change(Do::run_after(&["sync", "home", "off"], ask))),
                );
            }
            // Nothing offers what the list rules out: the list says it.
            None if self.never_has(Some(self.home), text(sync, "home_name")) => {}
            None => {
                let elsewhere = list(sync, "available").any(|name| name == "~");
                let ask = Ask {
                    question: "Sync home memory here?".into(),
                    detail: format!("{ABOUT_HOME}. It goes to your other devices that sync it."),
                    yes: "Sync it".into(),
                };
                rows.push(
                    Row::says("Home memory")
                        .detail(match elsewhere {
                            true => "Your other devices sync it",
                            false => ABOUT_HOME,
                        })
                        .checked(false)
                        .does(change(Do::run_after(&["sync", "home", "on"], ask))),
                );
            }
        }
        let others = mappings.iter().filter(|mapping| !self.is_home(mapping));
        let folders = others.map(|mapping| {
            let folder = text(mapping, "folder");
            let shown = self.short(folder);
            let ask = Ask {
                question: "Stop the sync of this folder here?".into(),
                detail: format!("{shown}. Its files stay."),
                yes: "Stop the sync".into(),
            };
            self.folder(named(&shown), mapping)
                .does(change(Do::run_after(&["sync", "unmap", folder], ask)))
        });
        rows.extend(at_most(folders.collect(), SYNC_STATUS));
        rows
    }

    /// A folder that is mapped, with what the last cycle said of it, and
    /// the level that the status gave that.
    fn folder(&self, title: String, mapping: &Value) -> Row {
        let name = text(mapping, "name");
        let label = named(&sync_label(name));
        let mut report = list(&self.status["sync"], "projects");
        let report = report
            .find(|project| project["project"] == name)
            .unwrap_or(&Value::Null);
        let too_large = list(report, "too_large").count();
        let stands = folder_state(report);
        let mut says = vec![match (self.sends_nothing(), stands.as_str()) {
            (true, _) => format!("Mapped as {label}. It stays on this device"),
            (false, "syncs") if name == "~" => ABOUT_HOME.into(),
            (false, "syncs") => format!("Syncs as {label}"),
            (false, other) => plain(other),
        }];
        if too_large > 0 {
            says.push(format!("{} too large to sync", counted(too_large, "file")));
        }
        let ruled_out = self.never_has(Some(Path::new(text(mapping, "folder"))), name);
        // The status's word for each thing that is so of this folder.
        let whats: Vec<&str> = [
            (report["error"].is_string(), "errors"),
            (list(report, "failed").count() > 0, "errors"),
            (too_large > 0, "too_large"),
            (list(report, "conflicts").count() > 0, "conflicts"),
            (ruled_out, "never_syncs"),
        ]
        .into_iter()
        .filter_map(|(is_so, what)| is_so.then_some(what))
        .collect();
        Row::says(title)
            .detail(sentences(&says))
            .checked(true)
            .level(self.level_of(&whats))
    }

    /// Whether the never-sync list rules out `folder`, or the name `name`.
    fn never_has(&self, folder: Option<&Path>, name: &str) -> bool {
        let folder = folder.map(|folder| folder.display().to_string());
        let name = (!name.is_empty()).then_some(name);
        self.never
            .rules_out(folder.as_deref(), name, Some(self.home))
            .is_some()
    }

    /// The folders found here that do not sync, and the names that only
    /// other devices sync: one row that opens them. What the never-sync
    /// list rules out is in neither.
    fn other_folders(&self) -> Vec<Row> {
        let sync = &self.status["sync"];
        // Home memory has a row of its own, and what never syncs is listed.
        let found: Vec<&Value> = list(sync, "unmapped")
            .filter(|found| found["home"] != true && found["name"] != "~")
            .filter(|found| !text(found, "why_not").starts_with("never"))
            .collect();
        let can = |found: &&&Value| found["mappable"] == true && found["cwd"].is_string();
        let mut rows: Vec<Row> = found.iter().filter(can).map(|f| self.offered(f)).collect();
        rows = at_most(rows, SYNC_STATUS);
        let elsewhere: Vec<Row> = list(sync, "available")
            .filter_map(Value::as_str)
            .filter(|name| *name != "~" && !self.never_has(None, name))
            .filter(|name| !found.iter().any(|found| found["name"] == *name))
            .map(|name| {
                Row::says(named(name))
                    .detail("Put a folder in the command. Run it in a terminal.")
                    .does(Do::copy(&["sync", "map", "<folder>", name]))
            })
            .collect();
        if !elsewhere.is_empty() {
            if !rows.is_empty() {
                rows.push(Row::line());
            }
            rows.push(Row::says("On your other devices"));
            rows.extend(at_most(elsewhere, SYNC_STATUS));
        }
        let cannot = found.iter().filter(|found| !can(found)).count();
        if cannot > 0 {
            if !rows.is_empty() {
                rows.push(Row::line());
            }
            rows.push(
                Row::says(format!("{} here cannot sync", counted(cannot, "folder")))
                    .detail("Shows why in a terminal")
                    .does(Do::terminal(SYNC_STATUS)),
            );
        }
        if rows.is_empty() {
            return rows;
        }
        let title = match found.len() {
            0 => "Sync another folder".to_string(),
            1 => "1 other folder does not sync".into(),
            n => format!("{n} other folders do not sync"),
        };
        vec![Row::says(title).opens(rows)]
    }

    /// A folder that was found, with the command that maps it: run after a
    /// yes, or copied where a person has to give it a name.
    fn offered(&self, found: &Value) -> Row {
        let folder = text(found, "cwd");
        let shown = self.short(folder);
        let own = match found["needs_name"] == true {
            true => self.name_of_its_own(folder),
            false => Some(plain(text(found, "name"))),
        };
        let Some(name) = own else {
            let why = plain(text(found, "says"));
            return Row::says(named(&shown))
                .detail(sentences(&[
                    why,
                    "Put a name in the command. Run it in a terminal".into(),
                ]))
                .does(Do::copy(&["sync", "map", folder, "<name>"]));
        };
        let elsewhere = list(&self.status["sync"], "available").any(|other| *other == *name);
        let mut says = format!("Would sync as {}", named(&name));
        if elsewhere {
            says.push_str(". Your other devices sync it");
        }
        let ask = Ask {
            question: "Sync this folder here?".into(),
            detail: format!(
                "{shown}, as {}. It goes to your other devices that sync that name.",
                named(&name)
            ),
            yes: "Sync it".into(),
        };
        let command: &[&str] = match found["needs_name"] == true {
            true => &["sync", "map", folder, &name],
            false => &["sync", "map", folder],
        };
        Row::says(named(&shown))
            .detail(says)
            .does(Do::run_after(command, ask).filter(|_| self.takes_changes()))
    }

    /// The name that a folder with none is offered under: its own, in the
    /// characters that a name may have. None where nothing is left, or
    /// where the node would refuse it here.
    fn name_of_its_own(&self, folder: &str) -> Option<String> {
        let own = Path::new(folder).file_name()?.to_str()?.to_lowercase();
        let kept = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || "._".contains(c);
        let words = own
            .split(|c: char| !kept(c))
            .filter(|word| !word.is_empty());
        let name = words.collect::<Vec<_>>().join("-");
        let has_a_letter = name.contains(|c: char| c.is_ascii_alphanumeric());
        let taken = list(&self.status["sync"], "mappings").any(|mapping| mapping["name"] == *name);
        let usable = has_a_letter
            && cordelia_core::sync_name::tidy(&name) == name
            && cordelia_api::sync::valid_sync_name(&name);
        (usable && !taken && !self.never_has(None, &name)).then_some(name)
    }

    /// The never-sync list, to read. The menu changes nothing in it.
    fn never_synced(&self) -> Vec<Row> {
        let Never::Read(entries) = self.never else {
            // What holds says so.
            return Vec::new();
        };
        if entries.is_empty() {
            return Vec::new();
        }
        let shown = |entry: &String| Row::says(named(&never::shown(entry, Some(self.home))));
        let rows = at_most(entries.iter().map(shown).collect(), SYNC_STATUS);
        vec![
            Row::line(),
            Row::says(format!("Never synced here: {}", entries.len()))
                .detail("cordelia sync never changes the list")
                .opens(rows),
        ]
    }

    // ── Shared channels ──────────────────────────────────────────────

    /// The shared channels under a heading, each with its members where a
    /// repository lists them (cordelia-menu#46): the short name in the
    /// row, and the whole name first in what it opens.
    fn channels(&self) -> Vec<Row> {
        let shared = &self.status["shared"];
        let repositories: Vec<&Value> = list(shared, "repositories").collect();
        let name_of = |repository: &Value| match text(repository, "name") {
            "" => text(repository, "identity").to_string(),
            name => name.to_string(),
        };
        let followed: Vec<String> = repositories.iter().map(|r| name_of(r)).collect();
        let others: Vec<&str> = list(shared, "channels")
            .map(|channel| text(channel, "name"))
            .filter(|name| !name.is_empty() && !followed.iter().any(|f| f == name))
            .collect();
        let all: Vec<&str> = followed
            .iter()
            .map(String::as_str)
            .chain(others.iter().copied())
            .collect();
        let mut rows = Vec::new();
        for (repository, name) in repositories.iter().zip(&followed) {
            rows.push(self.followed(repository, name, &all));
        }
        for name in others {
            let row = Row::says(short_name(name, &all)).icon("channel");
            rows.push(match whole_name(name) {
                whole if whole == row.title => row,
                whole => row.opens(vec![Row::says(whole)]),
            });
        }
        if rows.is_empty() {
            return rows;
        }
        let mut under = vec![Row::says("Shared channels")];
        under.extend(at_most(rows, SHARED_LIST));
        under
    }

    /// A channel whose members a repository lists.
    fn followed(&self, repository: &Value, name: &str, all: &[&str]) -> Row {
        let members: Vec<&Value> = list(repository, "members").collect();
        let not_in = members.iter().filter(|m| m["in"] == false).count();
        let own_key = text(self.status, "device");
        let each = members.iter().map(|member| {
            let label = match plain(text(member, "label")) {
                label if label.is_empty() => plain(text(member, "words")),
                label => label,
            };
            let mut title = named(&label);
            if !own_key.is_empty() && member["key"] == own_key {
                title.push_str(" (this device)");
            }
            let row = Row::says(title);
            match member["in"].as_bool() {
                Some(true) => row.checked(true),
                Some(false) => row.detail("Not in the channel yet"),
                None => row,
            }
        });
        let mut rows = vec![Row::says(whole_name(name)), Row::line()];
        rows.extend(at_most(each.collect(), SHARED_LIST));
        // The status says which of its lines are amber: each is a hold, but
        // those that only other people end.
        let lines: Vec<Row> = list(repository, "lines")
            .map(|line| {
                let is_note = indicator::is_repository_note(text(line, "word"));
                let amber = line["amber"] == true && !is_note;
                // It can begin with a device's name, which gets no capital.
                in_two(&plain(text(line, "says"))).level(amber.then_some(Level::Amber))
            })
            .collect();
        if !lines.is_empty() {
            rows.push(Row::line());
            rows.extend(at_most(lines, STATUS));
        }
        // How old the list is, in the status's words.
        if let Some(read) = repository["read"]["says"].as_str() {
            rows.push(Row::line());
            rows.push(said(read));
        }
        let mut detail = vec![counted(members.len(), "device")];
        if not_in > 0 {
            detail.push(format!("{not_in} not in yet"));
        }
        Row::says(short_name(name, all))
            .detail(sentences(&detail))
            .icon("channel")
            .opens(rows)
    }

    // ── Relays and devices ───────────────────────────────────────────

    fn relays_and_devices(&self) -> Vec<Row> {
        let mut rows = self.relays();
        rows.extend(self.devices());
        rows
    }

    /// The relays this device is set up with. None where the node did not
    /// say them.
    fn relays(&self) -> Vec<Row> {
        let status = self.status;
        let Some(relays) = status["peers"]["relays"].as_array() else {
            return Vec::new();
        };
        let up = relays.iter().filter(|r| r["state"] == "connected").count();
        let title = match (up, relays.len()) {
            (0, _) => "Not connected".to_string(),
            (up, all) if up < all => format!("Connected to {up} of {} relays", all),
            _ => "Connected".into(),
        };
        let rows = relays.iter().map(|relay| {
            let host = text(relay, "host");
            let mut stands = list(&status["person"], "relays");
            let stands = stands
                .find(|at| at["relay"] == host)
                .unwrap_or(&Value::Null);
            let connected = relay["state"] == "connected";
            let mut says = vec![match (connected, stands["connected_secs"].as_u64()) {
                (true, Some(secs)) => format!("Connected for {}", format_uptime(secs)),
                _ => plain(text(relay, "state")),
            }];
            if let Some(why) = relay["error"].as_str().filter(|_| !connected) {
                says.push(plain(why));
            }
            match stands["holds_latest"].as_bool() {
                Some(true) => says.push("Has the latest change to your devices".into()),
                Some(false) => says.push("May not have the latest change to your devices".into()),
                None => {}
            }
            for said in ["no_room", "read_short"] {
                says.push(plain(text(stands, said)));
            }
            const OF_REACH: [&str; 4] = [
                "no_relay",
                "relay_out_of_reach",
                "relay_without_latest",
                "relay_version",
            ];
            let mut whats: Vec<&str> = Vec::new();
            if !connected {
                whats.extend(OF_REACH);
            }
            if stands["no_room"].is_string() {
                whats.push("relay_no_room");
            }
            if stands["read_short"].is_string() {
                whats.push("relay_reads_short");
            }
            Row::says(named(host))
                .detail(sentences(&says))
                .level(self.level_of(&whats))
        });
        let rows = at_most(rows.collect(), PEERS);
        vec![Row::says(title).opens(rows)]
    }

    /// The person's devices. None where the node did not say them in time,
    /// or does not say them while it is held up.
    fn devices(&self) -> Vec<Row> {
        let person = &self.status["person"];
        if !person.is_object() {
            return Vec::new();
        }
        let key = text(self.status, "device");
        let mut rows: Vec<Row> = Vec::new();
        let no_phrase = person["state"] == "no_phrase";
        if no_phrase {
            rows.push(Row::says(
                "Memory stays on this device until you run one of these:",
            ));
            for (command, detail) in [
                (&["phrase"][..], "Only if you have never made a phrase"),
                (
                    &["accept", "<device ID>"],
                    "After add-device on a device that has the phrase",
                ),
                (
                    &["recover"],
                    "If you lost every device. Do not make a new phrase.",
                ),
            ] {
                rows.push(
                    Row::says(format!("cordelia {}", command.join(" ")))
                        .detail(detail)
                        .does(Do::copy(command)),
                );
            }
            rows.push(
                Row::says("This device's ID")
                    .detail("For add-device there")
                    .does(Do::copy_key(key)),
            );
        } else if let Some(why) = person["cannot_go_on"].as_str() {
            rows.push(said(why).level(self.level_of(&["stopped"])));
        }
        let listed: Vec<&Value> = list(person, "devices").collect();
        let added: Vec<&Value> = list(person, "added").collect();
        let one = |device: &&Value| {
            // The words as they are read out, with no capital.
            let words = plain(text(device, "words"));
            let mut says = Vec::new();
            if device["left"] == true {
                says.push("Has left".into());
            }
            if let Some(by) = device["by"].as_object() {
                let by = by.get("label").and_then(Value::as_str).unwrap_or_default();
                if !by.is_empty() {
                    says.push(format!("Added from {}", named(by)));
                }
            }
            if device["counted"] == false {
                says.push(format!("Not counted: {}", plain(text(device, "why_not"))));
            }
            let own = device["this_device"] == true;
            if own {
                says.push("Copies its device ID".into());
            }
            let name = device_name(device);
            Row::says(match own {
                true => format!("{name} (this device)"),
                false => name,
            })
            .detail(match says.is_empty() {
                true => words,
                false => format!("{words}. {}", sentences(&says)),
            })
            .does(Do::copy_key(key).filter(|_| own))
        };
        rows.extend(at_most(listed.iter().map(one).collect(), DEVICES));
        if !added.is_empty() {
            rows.push(Row::says("Added since the last change"));
            rows.extend(at_most(added.iter().map(one).collect(), DEVICES));
        }
        let notices: Vec<Row> = list(person, "notices")
            .map(|notice| said(text(notice, "says")).level(self.level_of(&[text(notice, "kind")])))
            .collect();
        if !notices.is_empty() {
            rows.push(Row::line());
            rows.extend(at_most(notices, DEVICES));
            rows.push(
                Row::says("Clear these notices")
                    .detail("Copies the command. Run it in a terminal.")
                    .does(Do::copy(&["devices", "--clear"])),
            );
        }
        if person["may_add"] == true {
            rows.push(Row::line());
            rows.push(
                Row::says("Add a device")
                    .detail("Copies the command. Put in its device ID and a name, and run it.")
                    .does(Do::copy(&["add-device", "<device ID>", "--name", "<name>"])),
            );
        }
        let all = || listed.iter().chain(&added);
        let own = all().find(|device| device["this_device"] == true);
        let others: Vec<String> = all()
            .filter(|device| device["this_device"] != true && device["left"] != true)
            .map(|device| device_name(device))
            .collect();
        let row = Row::says("Your devices");
        let row = match (own, others.is_empty()) {
            _ if no_phrase => row,
            (Some(own), true) => row.detail(format!("{}, and no other yet", device_name(own))),
            (Some(own), false) => row.detail(format!(
                "{}, and also {}",
                device_name(own),
                cordelia_api::look::named_few(&others, others.len(), "", "")
            )),
            (None, _) => row,
        };
        vec![row.opens(rows)]
    }
}

/// A device as a row names it: the name the person gave it, or the words
/// of its key.
fn device_name(device: &Value) -> String {
    match plain(text(device, "label")) {
        label if label.is_empty() => plain(text(device, "words")),
        label => named(&label),
    }
}

/// A shared channel's whole name, as `owner/name`. A node writes the host
/// before it for a channel that this device does not hold yet.
fn whole_name(name: &str) -> String {
    let name = plain(name);
    let whole = name
        .strip_prefix("github.com/")
        .filter(|rest| !rest.is_empty());
    named(whole.unwrap_or(&name))
}

/// The last part of a shared channel's name, or the whole of it where two
/// of `all` would read the same.
fn short_name(name: &str, all: &[&str]) -> String {
    let last = |whole: &str| whole.rsplit('/').next().unwrap_or(whole).to_string();
    let whole = whole_name(name);
    let short = last(&whole);
    let same = |other: &&str| {
        let other = whole_name(other);
        other != whole && last(&other) == short
    };
    match short.is_empty() || all.iter().any(same) {
        true => whole,
        false => short,
    }
}
