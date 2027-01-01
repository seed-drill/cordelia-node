//! One state, one level and a short summary of this device's memory
//! sync, for status bars: `cordelia status --line` (the Claude Code status
//! line) and `cordelia status --json` (bar widgets and scripts).
//!
//! **The level is worked out here, in the command, and nowhere else**
//! (decision 2026-10-04 §10.1): red, amber or none. Only the command
//! knows whether the running node is its own version. A panel draws the
//! level that `--json` gives it, and works nothing out itself.
//!
//! - **Red** is what a person should act on now. **Amber** is what a
//!   person should know of, and need not act on in the folders. Two lists
//!   decide, and not a principle ([`holds`]).
//! - **Who acts sets whether there is a level** (decision 2026-12-19 (one
//!   model), rules 1 and 2): each hold says who ends it ([`Acts`]), and the
//!   command that ends it, where there is one. A hold that only other
//!   people can end is a **note**: it has no level, the line and the bar
//!   do not show it, and the plain status and `--json` say it apart.
//! - **The level is the gravest that holds, and the line shows the first
//!   thing of that level** ([`shown`]), so that the mark and the words
//!   never disagree. A tooltip lists everything that holds.
//! - **The state is worked out as it was** ([`derive`]), whatever the
//!   level, for a panel that draws from it alone.
//! - **Before any level:** a device that is not set up, a node that is
//!   stopped, was not asked or did not answer in time, and a relay or a
//!   bootnode are states of their own, with no level. A level is for a
//!   personal node that runs.
//! - **What is about folders needs sync on, something mapped and a
//!   report. What is about a person's devices holds wherever this device
//!   follows a phrase,** with sync on or off, and with or without a folder
//!   mapped: a device that maps nothing is still one of the person's. **A
//!   node that is held up is red whatever sync says.**
//! - **The line and the level never disagree:** where a state is
//!   `attention` and there is no level, the line and the bar draw as they
//!   did before there was one ([`line`], [`bar`]).

use crate::history_cmd::printable;

/// A sync report older than this means the adapter has stopped cycling
/// (it runs every `cordelia_sync::claude::CYCLE_SECS`).
pub const STALE_REPORT_SECS: i64 = 60;

/// What the state is derived from.
#[derive(Debug, Default, Clone)]
pub struct Facts {
    /// `cordelia init` has run on this device.
    pub initialised: bool,
    /// The node answers on its local API.
    pub running: bool,
    /// The node could not be asked: the one that runs has no socket, as
    /// one of a version before it, or the socket is another user's
    /// (decision 2026-12-23 (socket), rules 2 and 7). It is then not said
    /// to be stopped.
    pub not_asked: bool,
    /// The node took the connection, and no whole answer came in time: to
    /// the question of its status, and `running` is then false, or to that
    /// of its sync. Nothing is known then of what was asked, so nothing is
    /// said of it: not that the node stopped, nor that sync is off
    /// (decision 2026-12-23 (socket), rule 8).
    pub slow: bool,
    /// The node answered that question of its sync with an error: whether sync
    /// is on is not known then either.
    pub sync_not_told: bool,
    pub role: String,
    pub peers_hot: u64,
    /// What was written here and a relay has not been sent yet: how many
    /// of the device's own channels have something waiting.
    pub outbox_waiting: u64,
    /// `cordelia sync claude` is on.
    pub sync_enabled: bool,
    /// Age of the last sync cycle's report, by the wall clock; `None`
    /// before the first cycle.
    pub report_age_secs: Option<i64>,
    /// For how long the node has stored no report, in seconds, by its
    /// own clock, which does not run while the machine sleeps: since the
    /// later of its start and the last report it stored. `None` beside a
    /// node that does not say.
    pub no_report_secs: Option<u64>,
    pub errors: Vec<String>,
    /// Conflict files waiting for someone to merge them.
    pub conflicts: Vec<String>,
    /// Memory files that are too large to sync (full paths).
    pub too_large: Vec<String>,
    /// How many memory files have an entry over them that a later version of
    /// Cordelia may have written, and this one cannot read (decision
    /// 2026-12-24 (no clean break)).
    pub unread_files: usize,
    /// Memory files that are not synced because of a secret's value
    /// (decision 2026-12-22 (secrets), rule 7), each in words, with its path.
    pub holds_a_secret: Vec<String>,
    /// The node should look for the values of secrets, and has no key to do so
    /// (the same rule).
    pub no_check_key: bool,
    /// Folders that wait for their channel to be fetched from a relay
    /// before their first cycle there (decision 2026-10-04 §6).
    pub projects_waiting: usize,
    /// How many files came so far of those of them that are read for the
    /// first time (#489). 0 where none came, and beside a node that does not
    /// say.
    pub files_so_far: u64,
    /// Where the device stands under a recovery phrase, as the node says
    /// it: `no_phrase`, `applied`, or why it has stopped (`fork`,
    /// `removed`, `not_listed`, `not_opened`, `closed`). Empty where the node did
    /// not say.
    pub stands: String,
    /// Folders the last cycle synced or is waiting to sync.
    pub folders: usize,
    /// What the node is held up by, as it says it, where it is (decision
    /// 2026-10-04 §10.1): `later_database` where its database is from a
    /// later version, `step_failed` where a step of its schema did not
    /// finish, or `earlier_database` where it is from a Cordelia
    /// before alpha.19 (decision 2026-11-10 (older kind), rule 6). It runs
    /// no cycle and no pass meanwhile.
    pub held: Option<String>,
    /// How many folders are mapped, as the node's settings have them.
    pub mapped: usize,
    /// For how long the node has run, in seconds, where it says.
    pub uptime_secs: Option<u64>,
    /// For how long no relay has been connected, in seconds, by the
    /// node's own clock, which does not run while the machine sleeps.
    /// `None` while one is connected, and beside a node that does not
    /// say: a missing relay then gives no level.
    pub no_relay_secs: Option<u64>,
    /// The relays that the node cannot use, since each and this device run
    /// versions that do not work together (decision 2026-12-24 (no clean
    /// break), rule 8): what is said of each, after `memory: `.
    pub relays_of_another_version: Vec<String>,
    /// The running node is another version than this command.
    pub other_version: bool,
    /// What the node says of this person's devices.
    pub devices: Devices,
    /// The mapped folders that the never-sync list holds (cordelia-node#50).
    pub never_held: Vec<NeverHeld>,
    /// How many mapped folders were not asked of it yet, or git has not told
    /// of for a moment. No more is said of them than before a first cycle.
    pub never_waits: usize,
    /// The never-sync list cannot be read, so nothing syncs and nothing can
    /// be mapped.
    pub never_not_read: bool,
    /// What the personal channel holds, from the last report that read
    /// it, with the device that signed each part where the node names it
    /// (decision 2026-10-19 §2). `None` where the report holds none.
    pub channel: Option<Channel>,
    /// The pairs of the person's agents held now, waiting for the person
    /// to read their messages, as the node counts them by the test a send
    /// makes (`held_pairs` of the status's `messages`, decision
    /// 2026-10-25, rule 4). 0 where none, or the node does not say.
    pub held_pairs: u64,
}

/// A mapped folder that the never-sync list holds, as the node says it.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct NeverHeld {
    /// The folder, as a shell argument of `cordelia sync unmap`.
    pub folder: String,
    /// Why it does not sync: the entry that covers it is in it.
    pub says: String,
    /// The repository of which git does not say which project it is, as a
    /// shell argument, where that is why. Where it is not, the folder is on
    /// the list, and unmapping it ends this.
    pub git: Option<String>,
}

/// What the personal channel holds, as a relay counts it, as the last
/// cycle that read it found (decision 2026-10-19 §2, rules 2 to 4).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Channel {
    /// The channel's total, in bytes.
    pub total: u64,
    /// Of it, the bytes that are words.
    pub words: u64,
    /// Each key that signed an entry of it.
    pub by: Vec<Signer>,
}

/// A key that signed part of the personal channel, as a status names it.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Signer {
    /// The key, as a device's key is written.
    pub key: String,
    /// Whether it is this device's.
    pub this_device: bool,
    /// The label it is known by, made printable; empty where the node
    /// knows none.
    pub label: String,
    /// The first four words of its key's fingerprint.
    pub words_of_key: String,
    /// Its bytes of words.
    pub words: u64,
    /// Its bytes of what is not a word.
    pub not_words: u64,
}

impl Channel {
    /// Whether the channel is past the line (decision 2026-10-19 §2, rule
    /// 3): what the warning and the sizes of `cordelia devices` turn on.
    pub fn past_the_line(&self) -> bool {
        self.total > cordelia_core::protocol::PERSONAL_CHANNEL_WARN_BYTES
    }

    /// What the warning says (decision 2026-10-19 §2, rule 4): the first
    /// of its four forms that holds. A key has filled most of the channel
    /// where it signed more than half of what is not words, and what it
    /// signed that is not words is more than a quarter of the total; in
    /// honest use what is not a word is far less than a quarter of the
    /// line, so only the third form shows. With it, the one command its
    /// words name, where they name one (decision 2026-12-19 (one model),
    /// rule 1).
    pub fn warning(&self) -> (String, Option<String>) {
        let not_words = self.total.saturating_sub(self.words);
        let filled = |signer: &&Signer| {
            signer.not_words.saturating_mul(2) > not_words
                && signer.not_words.saturating_mul(4) > self.total
        };
        let other = self.by.iter().filter(|s| !s.this_device).find(filled);
        if let Some(other) = other {
            // By the name you gave it, or by its words where you gave
            // none: `remove-device` shows the words before its yes
            // (decision 2026-11-11 (plain words), rule 4).
            let command = format!("cordelia remove-device {}", other.key);
            return (
                format!(
                    "memory: {} filled most of what your devices keep at a relay. If it is not \
                     yours, or you no longer use it, run {command}.",
                    device_named(&other.label, &other.words_of_key),
                ),
                Some(command),
            );
        }
        if self.by.iter().filter(|s| s.this_device).any(|s| filled(&s)) {
            let says = "memory: this device filled most of what your devices keep at a relay. If \
                        you no longer use it, remove it from another of your devices.";
            return (says.into(), None);
        }
        if self.words.saturating_mul(2) >= self.total {
            let says = "memory: you sync nearly as many names as a relay can keep for your \
                        devices. A name that you add now may not reach your other devices. Stop \
                        the sync of each name that you no longer need, on every device that \
                        syncs it. Their room comes back slowly, after at least 90 days. Or \
                        remove a device that you no longer use. Its room comes back at once.";
            return (says.into(), None);
        }
        let says = "memory: what your devices keep at a relay is nearly full. Run cordelia \
                    devices to see how much each device keeps there.";
        (says.into(), Some("cordelia devices".into()))
    }
}

/// What a status goes by of a person's devices (decision 2026-10-04 §8,
/// §10.1), as the node's look at them gives it. Nothing of it holds where
/// the node did not say.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Devices {
    /// The device has applied a statement, and was answered with a
    /// change that it could not apply: it sends nothing and takes
    /// nothing until it can.
    pub not_applied: bool,
    /// And that change is one that this version cannot read (decision
    /// 2026-12-24 (no clean break), rule 9).
    pub change_not_read: bool,
    /// Or it is no change that stops the device, but its store, which takes no
    /// write (the same rule).
    pub takes_no_write: bool,
    /// A removal stands that some device has not applied: for how long,
    /// in seconds, since this device applied it. `None` where none does,
    /// or where this device does not know since when.
    pub removal_not_applied_secs: Option<u64>,
    /// The devices that removal removed, as a line names them
    /// ([`device_named`]): empty where the node does not say which.
    pub removed_named: Vec<String>,
    /// The device goes on with a head set aside (decision 2026-10-24
    /// (removal), rule 11): how long ago, in seconds, it set aside the
    /// newest. `None` where it sets none aside, or is closed.
    pub set_aside_secs: Option<u64>,
    /// The other devices whose key signed what no version of Cordelia writes,
    /// as a line names them, and whether this device's did (decision
    /// 2026-10-04 §2.3). Not those whose notice was cleared.
    pub planted_by: Vec<String>,
    pub planted_here: bool,
    /// How many devices were added since the last change and are not
    /// cleared.
    pub added_not_cleared: usize,
    /// Those devices, but this one, as a line names them
    /// ([`device_named`]), where the node names them: the line names them,
    /// and not a count (decision 2026-11-11 (plain words), rule 2).
    pub added_named: Vec<String>,
    /// Whether this device is among them: it was added, and is told so.
    pub added_this_device: bool,
    /// What the node's look says first of where this device stands
    /// (`short`), where it says: which way on a device that has stopped
    /// has ([`stopped_says`]).
    pub short: String,
    /// How many devices have said that they left.
    pub said_left: usize,
    /// Each relay that is not known to hold the latest change (decision
    /// 2026-10-19 §1), connected or not. A relay in the third state is not
    /// among them.
    pub not_known_to_hold: Vec<NotKnown>,
    /// How long ago, in seconds, the later of when this device came to
    /// keep the change entry it keeps and when this version first started
    /// on its database: a relay not known to hold the latest change is
    /// amber for seven days from it. `None` where the node did not say.
    pub known_since_secs: Option<u64>,
    /// For each relay that holds the latest change and is out of reach:
    /// for how long it has been out of reach, in seconds.
    pub out_of_reach_secs: Vec<u64>,
    /// How many relays are reached and have let no whole pass read
    /// everything to its end for fifteen minutes, with nothing new from them
    /// (decision 2026-10-19 §4, rule 15).
    pub reads_short: usize,
    /// Whether a relay is reached: a connection to it is open, and it
    /// answered the latest show of the kept entry on it.
    pub one_reached: bool,
    /// For each relay that has refused something for room, or for the
    /// address's allowance: how long ago it last did, in seconds.
    pub no_room_secs: Vec<u64>,
    /// How many names that a device which still counts had listed are
    /// listed by no device yet in the generation applied. A name that
    /// only a device which counts no longer had listed is not among them:
    /// it is in `cordelia devices`, and in no level.
    pub names_not_listed: usize,
    /// For how long this device has applied the change, in seconds,
    /// where it knows.
    pub applied_secs: Option<u64>,
    /// How many names this device has still to send.
    pub names_to_go: usize,
    /// For how long the first of them has waited, in seconds.
    pub to_go_secs: Option<u64>,
    /// How many of those names the device holds by a carry that a person
    /// asked for, or by a recovery, with no folder mapped to them: what
    /// was brought in there waits whatever sync says.
    pub carried_to_go: usize,
    /// For how long the first of those has waited, in seconds.
    pub carried_to_go_secs: Option<u64>,
    /// Those names, where the node gives them.
    pub carried_named: Vec<String>,
    /// How long ago, in seconds, this device applied a statement that
    /// removed a key that held a shared channel which the person still
    /// holds and has not made anew and moved from, or dropped: a channel
    /// not yet clean (decision 2026-10-10 §9; decision 2026-10-24, rule
    /// 25). The latest such, where there are several. `None` where none.
    pub removed_holds_shared_secs: Option<u64>,
    /// The shared channels not yet clean that the status names, each with
    /// the removed devices that still have it: those of a removal applied
    /// within the seven days. The status says one line for each (decision
    /// 2026-11-11 (plain words), rules 2 and 3).
    pub removed_holds_shared: Vec<HeldShared>,
    /// Each amber line of a repository this device follows (decision
    /// 2026-11-06 (joining), rules 4.5 to 4.7, 5 and 6): the joining
    /// record's ambers, by the person's ruling of 6 November, each with its
    /// word, by which [`holds`] works out who acts.
    pub repository_ambers: Vec<RepositoryLine>,
    /// Whether this device stands on a change of an old layout, until the
    /// person renews (decision 2026-12-16 (post-quantum seals), rule 12).
    pub finish_update: bool,
    /// The person's other devices that have no new key at this device's
    /// relays yet, as a line names a device ([`device_named`]; rule 9).
    pub not_updated: Vec<String>,
    /// Each shared channel that this device's person made and that waits
    /// for its reset after the update, with the devices that have no new
    /// key yet (rule 13).
    pub reset_waits: Vec<ResetWaits>,
    /// Each shared channel that another person made and that waits for its
    /// maker to reset it after the update (rule 13), by its name: a note
    /// (decision 2026-12-19 (one model), rule 2).
    pub reset_by_its_maker: Vec<String>,
    /// What the node says of each shared channel that a reset pauses on this
    /// device, until the person leaves it or stays (decision 2026-10-24
    /// (removal), rule 26).
    pub paused: Vec<SharedSays>,
    /// What the node says of each reset that this device made and that no
    /// relay stored, so that nobody else read it (rule 23).
    pub reset_not_read: Vec<SharedSays>,
    /// Each device that the person removed here and that may have used a vault, as a
    /// line names it ([`device_named`]), until they say that all is done (decision
    /// 2026-12-22 (secrets), rule 9).
    pub used_vaults: Vec<String>,
    /// Each that could open the secrets that Cordelia keeps itself, by the same (decision
    /// 2026-12-22 (native lock), rule 6).
    pub could_open: Vec<String>,
}

/// What the node says of a shared channel, for a hold that the person ends.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SharedSays {
    /// What is so, and what to do.
    pub says: String,
    /// The same, short.
    pub short: String,
    /// The command that ends it, where there is one alone.
    pub command: Option<String>,
}

impl SharedSays {
    /// The hold `what` of it: amber, as the person ends it.
    fn holds(&self, what: &'static str) -> Holds {
        Holds {
            command: self.command.clone(),
            ..Holds::amber(what, repository_says(&self.says))
        }
        .said_short(repository_says(&self.short))
    }
}

/// A shared channel the person made that waits for its reset after the
/// update (decision 2026-12-16 (post-quantum seals), rule 13).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ResetWaits {
    pub channel: String,
    /// Each device it waits for, as a line names a device, and whether it
    /// is one of the person's own. Where the node does not say, each is
    /// taken to be the person's own: a hold is never made a note on a
    /// guess (decision 2026-12-19 (one model), rule 2).
    pub devices: Vec<(String, bool)>,
}

impl ResetWaits {
    /// Who ends the wait (rule 2): the person, where one of the devices
    /// it waits for is the person's own, who updates it; else the other
    /// people, whose devices it names.
    pub fn acts(&self) -> Acts {
        match self.devices.is_empty() || self.devices.iter().any(|(_, own)| *own) {
            true => Acts::You,
            false => Acts::Other(self.named()),
        }
    }

    /// Each device it waits for, as a line names a device.
    pub fn named(&self) -> Vec<String> {
        self.devices
            .iter()
            .map(|(named, _)| named.clone())
            .collect()
    }
}

/// An amber line of a repository this device follows: its word, what it
/// says, and the label of each device it waits for, where it names one.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RepositoryLine {
    pub word: String,
    pub says: String,
    pub waits_for: Vec<String>,
}

/// A shared channel not yet clean, as the status names it: by its name,
/// with each removed device that still has it, as a line names a device
/// ([`device_named`]). No device where the node names none: the channel
/// was first held after the removal (issue #279).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct HeldShared {
    pub channel: String,
    pub devices: Vec<String>,
    /// Whether sync is off here, so that this device resets none.
    pub sync_off: bool,
}

// A device in a line of the status, as every line of it names one: by
// its fingerprint words, then the name you gave it, quoted, or by its
// words alone where you gave none. A line names a device it tells of, a
// removed one, one added or one that fills the room, always so: each is a
// device you decide about, and its name may be another's (decision
// 2026-11-11 (plain words), rule 4). And things a line names, a few and
// then how many more (rule 2).
pub use cordelia_api::look::{named_device as device_named, named_few};

/// A relay that is not known to hold the latest change, as a status goes
/// by it (decision 2026-10-19, rule 11).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct NotKnown {
    /// For how long it has lacked the change, in seconds, by the node's
    /// own clock: from the later of when it came to lack it, the node's
    /// start, a sleep and the change of the kept entry.
    pub lacking_secs: u64,
    /// How long ago its latest answer about the kept entry was, in
    /// seconds, where it gave one: a relay that held the change and then
    /// says that it has no room for it is said for seven days from that.
    pub said_secs: Option<u64>,
    /// Whether it is out of reach (decision 2026-10-24, rule 7): the line
    /// says so.
    pub out_of_reach: bool,
}

/// How grave what holds is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    /// What a person should act on now.
    Red,
    /// What a person should know of, and need not act on in the folders.
    Amber,
}

impl Level {
    /// The name used in `cordelia status --json`, and as a class of the
    /// bar form.
    pub fn as_str(self) -> &'static str {
        match self {
            Level::Red => "red",
            Level::Amber => "amber",
        }
    }

    /// The level that a status calls `name`.
    pub fn named(name: &str) -> Option<Self> {
        [Self::Red, Self::Amber]
            .into_iter()
            .find(|level| level.as_str() == name)
    }
}

/// Who ends a hold (decision 2026-12-19 (one model), rule 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Acts {
    /// The person: the hold keeps the level that its list gives it.
    You,
    /// Only other people: the hold is a note, with no level (rule 2). The
    /// names of the devices of other people that it waits for, where the
    /// node names them.
    Other(Vec<String>),
}

impl Acts {
    /// The name used in `cordelia status --json`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Acts::You => "you",
            Acts::Other(_) => "other",
        }
    }

    /// The devices of other people that it waits for: none for `you`.
    pub fn others(&self) -> &[String] {
        match self {
            Acts::You => &[],
            Acts::Other(others) => others,
        }
    }
}

/// One thing that holds, of the two lists, or a note.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Holds {
    /// Its level, from its list, where the person ends it; none for a
    /// note, which only other people end (decision 2026-12-19 (one model),
    /// rule 2).
    pub level: Option<Level>,
    /// What it is, in a word, for whoever reads a status by a program.
    pub what: &'static str,
    /// What the line says of it.
    pub says: String,
    /// Who ends it.
    pub acts: Acts,
    /// The command that ends it, where there is one.
    pub command: Option<String>,
    /// What the line says of it where it is the summary, if that is shorter
    /// than `says`.
    pub short: Option<String>,
}

/// What the line says, without its first word "memory": what a tooltip
/// and the plain status say beside their own label (decision 2026-10-24,
/// rule 5).
pub fn without_memory(says: &str) -> &str {
    says.strip_prefix("memory: ")
        .or_else(|| says.strip_prefix("memory "))
        .unwrap_or(says)
}

/// What the line says of the one fact of a shared channel that sets a
/// level (decision 2026-10-10 §9), for one channel not reset on this
/// device since a removal, each of which is made anew once (decision
/// 2026-10-24, rule 23): which removed devices can still read there, that
/// this device sends nothing there, and the one command (decision
/// 2026-11-11 (plain words), rules 2 and 3). The words are the node's
/// notice of the channel, word for word, which the plain status then says
/// once. A channel first held after the removal names no device.
pub fn removed_holds_shared_says(held: &HeldShared) -> String {
    format!(
        "shared: {}",
        cordelia_api::shared_anew::not_clean_named_line(
            &held.channel,
            &held.devices,
            !held.sync_off
        )
    )
}

/// The same, short, for the line where it is the summary (`--line`, and a
/// panel's header): who can still read there, the first removed device
/// and how many more, and the one command; that this device sends nothing
/// there is said in the status and its notice.
pub fn removed_holds_shared_summary(held: &HeldShared) -> String {
    let shown = cordelia_api::messages::cleaned(&held.channel);
    let word = cordelia_api::shared_routes::shell_word(&held.channel);
    // With sync off it resets none, so turning it on comes first.
    let (stops, resets) = match held.sync_off {
        true => (
            "Sync is off here. To stop that, run cordelia sync claude first.".to_string(),
            "Sync is off here. Run cordelia sync claude first.".to_string(),
        ),
        false => (
            format!("To stop that, run cordelia shared reset {word}."),
            format!("To reset it, run cordelia shared reset {word}."),
        ),
    };
    match held.devices.first() {
        Some(first) => format!(
            "shared: \"{shown}\": {}, which you removed, can still read new messages there. \
             {stops}",
            named_few(
                std::slice::from_ref(first),
                held.devices.len(),
                "",
                "devices"
            )
        ),
        None => {
            format!("shared: you did not reset \"{shown}\" after you removed a device. {resets}")
        }
    }
}

/// The word of that hold, which the plain status says on a line of its
/// own, `Shared:`, and not under `Memory:` (decision 2026-10-10 §9; the
/// words of a change, rule 5).
pub const SHARED_HOLD: &str = "shared_removed_device_holds";

/// The hold of the removed devices that may have used a vault (decision 2026-12-22
/// (secrets), rule 9), or that could open the secrets that Cordelia keeps (the native lock's
/// rule 6), which the plain status says on a line of its own, `Secrets:`.
pub const USED_VAULTS_HOLD: &str = "secrets_removed_device";

/// The command that shows what there is to do, and takes the yes.
const SHOWS_WHAT_TO_DO: &str = "cordelia secret removed";

/// What a status says of the removed devices that may have used a vault, and what a
/// removal and a recovery end with. It names no vault: a device can have used one that
/// this one does not know of.
pub fn used_vaults_says(devices: &[String]) -> String {
    let them = if devices.len() == 1 { "it" } else { "them" };
    format!(
        "{} may have used your vaults before you removed {them}. To see what to do, run \
         {SHOWS_WHAT_TO_DO}.",
        named_few(devices, devices.len(), "a device", "devices")
    )
}

/// What a status says of the removed devices that could open the secrets that Cordelia keeps
/// itself, and what a removal and a recovery end with.
pub fn could_open_says(devices: &[String]) -> String {
    let them = if devices.len() == 1 { "it" } else { "them" };
    format!(
        "{} could open your secrets until you removed {them}. To see which to change, run \
         {SHOWS_WHAT_TO_DO}.",
        named_few(devices, devices.len(), "a device", "devices")
    )
}

/// The one line of the removed devices: of the vaults that they may have used, and else of the
/// secrets that they could open. **The vaults come first,** since a login that nobody ended still
/// works. The one command shows both.
pub fn removed_devices_say(used_vaults: &[String], could_open: &[String]) -> Option<String> {
    match (used_vaults.is_empty(), could_open.is_empty()) {
        (false, _) => Some(used_vaults_says(used_vaults)),
        (true, false) => Some(could_open_says(could_open)),
        (true, true) => None,
    }
}

/// What the plain status says on its line `Shared:`: the hold's words
/// without their first word, as `Memory:` says its own.
pub fn without_shared(says: &str) -> &str {
    says.strip_prefix("shared: ").unwrap_or(says)
}

/// Whether `holds` is said on the line `Shared:`: the one hold of a
/// removed device that holds a shared channel, and each of a reset after
/// the update.
pub fn is_shared(holds: &Holds) -> bool {
    [
        SHARED_HOLD,
        RESET_WAITS_HOLD,
        RESET_BY_ITS_MAKER_HOLD,
        RESET_NOT_READ_HOLD,
        PAUSED_HOLD,
    ]
    .contains(&holds.what)
}

/// The word of each amber of a repository this device follows (decision
/// 2026-11-06 (joining), rule 6), which the plain status says under the
/// repository and not under `Memory:`.
pub const REPOSITORY_HOLD: &str = "shared_repository";

/// The words of the amber lines of a repository that only other people
/// end, which are notes (decision 2026-12-19 (one model), rule 2, which
/// amends the ruling of 6 November for these two): a key on the list left
/// out of the channel, which waits for that device to write there or for
/// a pull request; and the channel the list names, which no device of the
/// person's holds or can move to, until a member shares it.
pub const REPOSITORY_NOTES: [&str; 2] = ["left_out", "left_out_of_it"];

/// Whether a line of a repository whose word is `word` is a note: the
/// plain status and `shared list` say it with no amber mark.
pub fn is_repository_note(word: &str) -> bool {
    REPOSITORY_NOTES.contains(&word)
}

/// What the line says of an amber line of a repository: its words, after
/// `shared: `.
pub fn repository_says(says: &str) -> String {
    format!("shared: {says}")
}

impl Holds {
    /// A hold that its list gives `level`, and that `acts` ends: a note,
    /// with no level, where only other people end it (decision 2026-12-19
    /// (one model), rule 2).
    pub fn new(level: Level, what: &'static str, says: impl Into<String>, acts: Acts) -> Self {
        Self {
            level: match acts {
                Acts::You => Some(level),
                Acts::Other(_) => None,
            },
            what,
            says: says.into(),
            acts,
            command: None,
            short: None,
        }
    }

    /// A hold of the red list, which the person ends.
    pub fn red(what: &'static str, says: impl Into<String>) -> Self {
        Self::new(Level::Red, what, says, Acts::You)
    }

    /// A hold of the amber list, which the person ends.
    pub fn amber(what: &'static str, says: impl Into<String>) -> Self {
        Self::new(Level::Amber, what, says, Acts::You)
    }

    /// A note: what only other people end, of no list, with no level.
    pub fn note(what: &'static str, says: impl Into<String>, others: Vec<String>) -> Self {
        Self {
            level: None,
            what,
            says: says.into(),
            acts: Acts::Other(others),
            command: None,
            short: None,
        }
    }

    /// The same, with the command that ends it.
    pub fn ended_by(self, command: impl Into<String>) -> Self {
        Self {
            command: Some(command.into()),
            ..self
        }
    }

    /// The same, with what the line says where it is the summary.
    pub fn said_short(self, short: impl Into<String>) -> Self {
        Self {
            short: Some(short.into()),
            ..self
        }
    }

    /// Whether it is a note: only other people end it, and it has no
    /// level.
    pub fn is_note(&self) -> bool {
        matches!(self.acts, Acts::Other(_))
    }

    /// What a tooltip and the plain status say of it, beside the line:
    /// what the line would say, without its first word. A note has no
    /// level, and its words alone.
    pub fn detail(&self) -> String {
        let said = without_memory(&self.says);
        match self.level {
            Some(Level::Red) => format!("Needs you: {said}"),
            Some(Level::Amber) => format!("To know: {said}"),
            None => said.to_string(),
        }
    }
}

/// What `cordelia status` shows: the state, the level, the line's words,
/// and everything that holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shown {
    pub state: State,
    /// The gravest level that holds, or none.
    pub level: Option<Level>,
    /// The first thing of that level, short where it has a short form
    /// ([`Holds::short`]); with no level, what the state says.
    pub summary: String,
    /// Everything that holds and has a level, red first, each list in its
    /// order: what the person ends.
    pub holds: Vec<Holds>,
    /// The notes, in their order: what only other people end, with no
    /// level (decision 2026-12-19 (one model), rule 2).
    pub notes: Vec<Holds>,
}

/// A thing that will pass by itself is amber once it has lasted this
/// long.
const AMBER_WAIT_SECS: u64 = cordelia_core::protocol::STATUS_AMBER_WAIT_SECS;

/// A removal that some device has not applied is amber for this long
/// after this device applied it.
const REMOVAL_SHOWN_SECS: u64 =
    cordelia_core::protocol::REMOVAL_NOT_APPLIED_SHOWN_DAYS as u64 * 24 * 60 * 60;

/// A relay not known to hold the latest change is amber for this long
/// (decision 2026-10-19, rule 11): as long as a removal that some device
/// has not applied.
const RELAY_NOT_KNOWN_SHOWN_SECS: u64 = REMOVAL_SHOWN_SECS;

/// Names that no device lists yet in the new generation are amber for
/// this long after this device applied the change: as long as a removal
/// that some device has not applied.
const NOT_LISTED_SHOWN_SECS: u64 = REMOVAL_SHOWN_SECS;

/// A relay's refusal for room is taken to stand for this long.
const NO_ROOM_STANDS_SECS: u64 = cordelia_core::protocol::NO_ROOM_STANDS_SECS;

/// Whether the sync cycle has stalled: there is a report, and the node
/// has stored none for longer than a cycle takes, **counted from the
/// later of its start and the last it stored, by the node's own clock**
/// (decision 2026-10-04 §10.1).
///
/// One clock is read for both halves. A cycle counts as stalled from the
/// node's start, and not from the time of a report that an earlier run
/// stored: otherwise every start after a stop of more than a minute
/// would be stalled for some seconds. And the node's own clock does not
/// run while the machine sleeps: a machine that wakes is not stalled for
/// the time it slept, until its next cycle.
///
/// Beside a node that does not say for how long it has stored none, the
/// report's age is read by the wall clock, and the node's start by its
/// own, as an earlier version read them.
fn stalled(f: &Facts) -> bool {
    if f.report_age_secs.is_none() {
        return false;
    }
    if let Some(secs) = f.no_report_secs {
        return secs > STALE_REPORT_SECS as u64;
    }
    let old = f.report_age_secs.is_some_and(|age| age > STALE_REPORT_SECS);
    old && f.uptime_secs.is_none_or(|up| up > STALE_REPORT_SECS as u64)
}

/// Why a device that has stopped syncs nothing, as the line says it:
/// `f.stands` is where the node says it stands, and the look's few words
/// (`f.devices.short`) say which way on there is, as `cordelia devices`
/// says it: `renew` where a device you removed has the secret, `settle`
/// where changes were made separately, and none where this device itself
/// was removed (`init --new-key`, which `Devices:` says). Where the look
/// does not say, no command. `None` where it has not stopped.
fn stopped_says(f: &Facts) -> Option<&'static str> {
    use cordelia_api::look::{CLOSED_SHORT, REMOVED_AS_KNOWN_SHORT, short_why};
    let short = f.devices.short.as_str();
    let renew = "memory sync stopped: a device that you removed still has the secret that this \
                 device uses. Run cordelia renew.";
    Some(match f.stands.as_str() {
        // Decision 2026-10-24 (removal), rules 2, 4 and 10: closed, stored
        // as a fork was, or applied under a change that is not clear.
        "fork" | "closed" if short == REMOVED_AS_KNOWN_SHORT => {
            "memory sync stopped: this device was removed"
        }
        // Neither command below runs without room on the disk (decision
        // 2026-12-25 (full disk), rule 3).
        "fork" | "closed" if f.devices.takes_no_write => TAKES_NO_WRITE_SAYS,
        "fork" | "closed" if short == CLOSED_SHORT => renew,
        "fork" if short == short_why(cordelia_storage::person::State::Fork) => {
            "memory sync stopped: two changes to your devices were made separately. Run cordelia \
             settle."
        }
        "fork" => {
            "memory sync stopped: a device that you removed has the secret of each change that \
             includes this device"
        }
        "closed" => {
            "memory sync stopped: a device that you removed still has the secret that this device \
             uses"
        }
        "removed" => "memory sync stopped: this device was removed",
        "not_listed" => {
            "memory sync stopped: this device is not in the last change to your devices"
        }
        "not_opened" => "memory sync stopped: this device could not open a change to your devices",
        _ => return None,
    })
}

/// Why a node is held up, as the line says it: `by` is what the node
/// says it is held up by.
fn held_says(by: &str) -> &'static str {
    match by {
        "later_database" => "memory sync stopped: the database is from a later version",
        // Decision 2026-11-10 (older kind), rule 6.
        "earlier_database" => "memory sync stopped: the database is from before 0.2.0-alpha.19",
        // Rule 9 of the same record.
        "step_failed" => "memory sync stopped: a step of the database did not finish",
        _ => "memory sync stopped: the node cannot go on",
    }
}

/// What a device that follows no phrase says in the line (decision
/// 2026-11-10 (older kind), rule 9).
const NO_PHRASE_SAYS: &str = "memory stays here because this device has no recovery phrase yet";

/// What the line says where the never-sync list cannot be read
/// (cordelia-node#50): what is on it, and whether it syncs, is not known.
const NEVER_NOT_READ_SAYS: &str = "memory: this version cannot read your never-sync list, so no \
                                   folder syncs. Update Cordelia on this device. If that \
                                   does not help, run cordelia sync never.";

/// What the line says of a device that was answered with a change that
/// it could not apply.
const NOT_APPLIED_SAYS: &str =
    "memory sync stopped: this device could not use a change to your devices";

/// And of one that was answered with a change that this version cannot read
/// (decision 2026-12-24 (no clean break), rule 9).
const NOT_READ_SAYS: &str = "memory sync stopped: this version cannot read a change to your \
                             devices. Update Cordelia on this device. If that does not change \
                             this, run cordelia devices.";

/// And of one whose store takes no write (the same rule).
const TAKES_NO_WRITE_SAYS: &str = "memory sync stopped: this device cannot write to its disk. Make \
                                   room on the disk, or run cordelia devices to see why.";

/// Which of the three it is.
fn not_applied_says(d: &Devices) -> &'static str {
    match (d.takes_no_write, d.change_not_read) {
        (true, _) => TAKES_NO_WRITE_SAYS,
        (false, true) => NOT_READ_SAYS,
        (false, false) => NOT_APPLIED_SAYS,
    }
}

/// What the line says of a device that stands on a change of an old
/// layout, until the person renews (decision 2026-12-16 (post-quantum
/// seals), rule 12).
pub const FINISH_UPDATE_SAYS: &str = "memory: to finish the update, run cordelia renew";

/// What the line says of the person's devices that have no new key yet
/// (decision 2026-12-16 (post-quantum seals), rule 9): nothing is sealed
/// to them until they update.
pub fn not_updated_says(devices: &[String]) -> String {
    let named = named_few(devices, devices.len(), "a device", "devices");
    match devices.len() {
        1 => format!("memory: {named} is not updated yet"),
        _ => format!("memory: {named} are not updated yet"),
    }
}

/// What the line says of a shared channel that the person made and that
/// waits for its reset after the update (decision 2026-12-16
/// (post-quantum seals), rule 13): it is reset once each device named has
/// a new key. Said on the line `Shared:`, as [`SHARED_HOLD`] is.
pub fn reset_waits_says(waits: &ResetWaits) -> String {
    format!(
        "shared: {}",
        cordelia_api::shared_anew::reset_waits_line(&waits.channel, &waits.named())
    )
}

/// The word of that hold: amber where a device of the person's own waits,
/// and a note where only other people's devices wait (decision 2026-12-19
/// (one model), rule 2, which amends rule 13 of decision 2026-12-16).
pub const RESET_WAITS_HOLD: &str = "shared_reset_waits";

/// What the line says of a shared channel that another person made and
/// that waits for its maker to reset it after the update (decision
/// 2026-12-16 (post-quantum seals), rule 13), on the line `Shared:`.
pub fn reset_by_its_maker_says(channel: &str) -> String {
    format!(
        "shared: {}",
        cordelia_api::shared_anew::reset_by_its_maker_line(channel)
    )
}

/// The word of that note (decision 2026-12-19 (one model), rule 2): it
/// had no level before, and was said outside the model.
pub const RESET_BY_ITS_MAKER_HOLD: &str = "shared_reset_by_its_maker";

/// The word of the hold of a shared channel that a reset pauses (decision
/// 2026-10-24 (removal), rule 26), on the line `Shared:`. Amber: the person's
/// agents wait there until the person acts (decision 2026-10-10, property 16,
/// as overturned on 23 December).
pub const PAUSED_HOLD: &str = "shared_paused";

/// The word of the hold of a reset that this device made and that no relay
/// stored (decision 2026-10-24 (removal), rule 23), on the line `Shared:`.
/// Amber: the other people still write where a removed device can read, until
/// the person asks one of them to reset the channel (property 16, the same).
pub const RESET_NOT_READ_HOLD: &str = "shared_reset_not_read";

/// What is said where this device's own key signed what no version of
/// Cordelia writes. `cordelia devices` says the rest.
const PLANTED_HERE_SAYS: &str =
    "memory: someone else may have a copy of this device. To see why, run cordelia devices.";

/// What is said where the key of `devices`, others of the person's, did.
fn planted_says(devices: &str) -> String {
    format!("memory: someone else may use {devices}. To see why, run cordelia devices.")
}

/// The command that resets the shared channel `channel`.
fn reset_command(channel: &str) -> String {
    format!(
        "cordelia shared reset {}",
        cordelia_api::shared_routes::shell_word(channel)
    )
}

/// Everything that holds, of the two lists, in their order: red first
/// (decision 2026-10-04 §10.1). None before any level: on a device that
/// is not set up, beside a node that is stopped or was not asked, and on
/// a relay or a bootnode.
///
/// **Red,** in this order. The first four hold whatever sync says, and
/// the rest with sync on:
/// 1. this device has stopped: it was removed, or is in no list, or is
///    in a fork, or was answered with a change that it could not open or
///    apply;
/// 2. the node is held up: its database is from a later version, or
///    from before alpha.19;
/// 3. a device's key signed what no version of Cordelia writes, so somebody
///    else may have it (decision 2026-10-04 §2.3): until the person removes
///    that device, or clears it. It holds whatever sync says;
/// 4. the device stands on a change of an old layout, and the person has
///    not renewed (decision 2026-12-16 (post-quantum seals), rule 12);
/// 5. it follows no phrase, where something is mapped: nothing it holds
///    syncs until a person acts; and after it, a folder that the
///    never-sync list holds, or that list where it cannot be read
///    (cordelia-node#50);
/// 6. sync errors, a file that could not be synced among them;
/// 7. a cycle that has stalled;
/// 8. conflict files;
/// 9. files too large.
///
/// **Amber,** in this order. What is about folders holds only with sync
/// on, something mapped and a report: with none of them, nothing would
/// move anyway. What is about a person's devices holds wherever this
/// device follows a phrase, with sync on or off, and with or without a
/// folder mapped. **And on any personal node that runs,** a relay that it
/// cannot use, since the two run versions that do not work together (decision
/// 2026-12-24 (no clean break), rule 8): after the first of these where no
/// relay is connected, and after all of them where one is.
/// 0. the personal channel past the line, as the last report that read
///    it found (decision 2026-10-19 §2, rule 3): first, above every line
///    that the overflow itself can cause;
/// 1. no relay connected for more than five minutes, by the node's own
///    clock;
/// 2. entries that relays keep refusing;
/// 3. a running node that is not the version this command is;
/// 4. a removal that some device has not applied, for seven days from
///    when this device applied it; a head set aside by a device that goes
///    on, for seven days from when it was set aside (decision 2026-10-24
///    (removal), rule 11); after them, the devices that the person removed here
///    and that may have used a vault, until they say that all is done (decision
///    2026-12-22 (secrets), rule 9); then a removed device that still
///    holds a shared channel the person has not made anew, for seven days
///    from when this device applied that removal (decision 2026-10-10 §9);
///    and what waits for its person after a reset (property 16 there, as
///    overturned on 23 December): each reset of this device's own that no
///    relay stored, and each shared channel that a reset pauses;
/// 5. a device added since the last change that nobody has cleared;
/// 6. a device that has said it left; and each of the person's devices
///    that has no new key yet (decision 2026-12-16 (post-quantum seals),
///    rule 9), and each shared channel the person made that waits for
///    its reset after the update, naming the devices (rule 13);
/// 7. names that a recovery, or a carry by command, holds with no folder
///    mapped to them, and of which what was brought in is not yet sent,
///    for more than five minutes: a machine that has just recovered maps
///    nothing, and may have sync off;
/// 8. a relay not known to hold the latest change, connected or not,
///    once it has lacked it for more than five minutes by the node's own
///    clock, and for seven days from the latest of when this device came
///    to keep the change entry, when this version first started on it,
///    and that relay's latest answer about the entry (decision 2026-10-19,
///    rule 11): after that it is in `cordelia
///    devices` only. A relay in the third state is not counted;
/// 9. a relay that refuses a new channel for room, or for the address's
///    allowance;
/// 10. names that a device which still counts had listed and that no
///     device lists in the new generation, once that has lasted for more
///     than five minutes, and for seven days from when this device
///     applied the change: after that they are in `cordelia devices`
///     only, as a removal is, so that a device in a drawer does not keep
///     every line amber for good; or names not yet sent, for more than
///     five minutes: those of them that the seventh does not say; and
///     after them, files that a later version may have written (decision
///     2026-12-24 (no clean break)): whoever has a device's key chooses
///     whether it holds, so it hides nothing about a person's devices;
/// 11. a relay that holds the latest change and is out of reach, while
///     another is reached: the least of them, and one that can last for
///     good, so it comes last and hides nothing (rule 11); and after it, a
///     relay that is reached and has let no read of everything end for
///     fifteen minutes (rule 15);
/// 12. pairs of the person's agents held, waiting for the person to read
///     their messages (decision 2026-10-25, rule 4): below every hold
///     about the person's devices and memory, so that it hides none of
///     them, with sync on or off, wherever the node counts one;
/// 13. each amber line of a repository this device follows (decision
///     2026-11-06 (joining), rules 4.5 to 4.7, 5 and 6): a key that
///     joined, a key dropped from the list, a changed channel line, rule
///     1's gate, a new channel line to put in the list, a key left out
///     that its channel line does not name, and a device of the person's
///     left out of the channel the list names. The person ruled on 6
///     November that these ambers stand beside the one of decision
///     2026-10-10 §9, property 16. Last, so that they hide nothing of the
///     person's own, with sync on or off.
///
/// What is about folders (0 to 3, and 9 to 11) holds only with sync on,
/// something mapped and a report; the eighth, as 4 to 7, wherever this
/// device follows a phrase.
///
/// **Each says who ends it, and the command that ends it, where there is
/// one** (decision 2026-12-19 (one model), rules 1 and 2). The person ends
/// every hold but these, which only other people end, and which are
/// **notes**, with no level, in the places above: a shared channel the
/// person made that waits for its reset after the update where every
/// device it waits for is another person's (6); a shared channel another
/// person made that waits for its maker's reset (after 6); and the lines
/// of a repository `left_out` and `left_out_of_it` (13). [`shown`] keeps
/// them apart.
pub fn holds(f: &Facts) -> Vec<Holds> {
    let mut out: Vec<Holds> = Vec::new();
    let personal_and_running = f.initialised && !f.not_asked && f.running && f.role == "personal";
    if !personal_and_running {
        return out;
    }
    let on = f.sync_enabled;
    let report = f.report_age_secs.is_some();
    // What is about folders: nothing of it moves with sync off, with
    // nothing mapped, or before a first report.
    let of_folders = on && f.mapped > 0 && report;
    // What is about a person's devices: wherever the device follows a
    // phrase.
    let follows_a_phrase = f.stands != "no_phrase";
    let count = |n: usize, one: &str| format!("{n} {}", plural(n as u64, one));

    // Whatever sync says: a device that has stopped, and a node that is
    // held up. Nothing here asks whether sync is on: a node that is held
    // up refuses the request that would say so.
    if let Some(says) = stopped_says(f) {
        // The one command its words name, where they name one: their
        // last sentence.
        let command = ["cordelia renew", "cordelia settle"]
            .into_iter()
            .find(|command| says.trim_end_matches('.').ends_with(command));
        out.push(match command {
            Some(command) => Holds::red("stopped", says).ended_by(command),
            None => Holds::red("stopped", says),
        });
    } else if f.devices.not_applied {
        out.push(Holds::red("stopped", not_applied_says(&f.devices)));
    }
    if let Some(by) = f.held.as_deref() {
        out.push(Holds::red("held", held_says(by)));
    }
    // Before the update: that one waits, and somebody may use the device now.
    if follows_a_phrase && f.devices.planted_here {
        out.push(Holds::red("planted", PLANTED_HERE_SAYS));
    }
    if follows_a_phrase && !f.devices.planted_by.is_empty() {
        let by = &f.devices.planted_by;
        let devices = named_few(by, by.len(), "a device", "devices");
        out.push(Holds::red("planted", planted_says(&devices)));
    }
    // A device of the version before, taken over, on a change of an old
    // layout: red until the person renews (decision 2026-12-16
    // (post-quantum seals), rule 12). Not on one that has stopped, which
    // cannot renew.
    if f.stands == "applied" && !f.devices.not_applied && f.devices.finish_update {
        out.push(Holds::red("update", FINISH_UPDATE_SAYS).ended_by("cordelia renew"));
    }
    if on {
        if f.stands == "no_phrase" && f.mapped > 0 {
            out.push(Holds::red("no_phrase", NO_PHRASE_SAYS));
        }
        // A folder that the never-sync list holds (cordelia-node#50).
        match f.never_held.as_slice() {
            [] => {}
            [NeverHeld { folder, says, git }] => {
                let says = format!("memory: {folder} does not sync: {says}.");
                let command = format!("cordelia sync unmap {folder}");
                out.push(match git {
                    None => Holds::red("never_held", format!("{says} To unmap it, run {command}."))
                        .ended_by(command),
                    Some(at) => Holds::red(
                        "never_held",
                        format!("{says} To see what git says, run git -C {at} remote -v."),
                    ),
                });
            }
            several => out.push(Holds::red(
                "never_held",
                format!(
                    "memory: {} folders do not sync, for your never-sync list. To see why, run \
                     cordelia sync never.",
                    several.len()
                ),
            )),
        }
        if f.never_not_read {
            out.push(Holds::red("never_not_read", NEVER_NOT_READ_SAYS));
        }
        if !f.errors.is_empty() {
            out.push(Holds::red("errors", "memory sync error"));
        }
        if stalled(f) {
            out.push(Holds::red("stalled", "memory sync stalled"));
        }
        if !f.conflicts.is_empty() {
            let conflicts = count(f.conflicts.len(), "conflict");
            out.push(Holds::red("conflicts", format!("memory: {conflicts}")));
        }
        if !f.too_large.is_empty() {
            let files = count(f.too_large.len(), "file");
            out.push(Holds::red(
                "too_large",
                format!("memory: {files} too large"),
            ));
        }
        if !f.holds_a_secret.is_empty() {
            let says = holds_a_secret_says(f.holds_a_secret.len());
            out.push(Holds::red("holds_a_secret", says));
        }
    }
    // Whatever sync says: a message is checked too.
    if f.no_check_key {
        out.push(Holds::red("no_check_key", NO_CHECK_KEY_SAYS).ended_by("cordelia sync status"));
    }

    let long = |secs: &u64| *secs > AMBER_WAIT_SECS;
    let d = &f.devices;
    if of_folders {
        // First among the amber memory lines, above every line that the
        // overflow itself can cause, so that the line a person sees names
        // the cause (decision 2026-10-19 §2, rule 3).
        if let Some(channel) = f.channel.as_ref().filter(|c| c.past_the_line()) {
            let (says, command) = channel.warning();
            let holds = Holds::amber("channel_nearly_full", says);
            out.push(match command {
                Some(command) => holds.ended_by(command),
                None => holds,
            });
        }
    }
    // Whatever is mapped. With no relay connected, before the line that says
    // only so: it says why, and what ends it. Beside one that is, it is last
    // (below).
    let of_another_version = || {
        let each = f.relays_of_another_version.iter();
        each.map(|says| Holds::amber("relay_version", format!("memory: {says}")))
    };
    if f.peers_hot == 0 {
        out.extend(of_another_version());
    }
    if of_folders {
        if let Some(secs) = f.no_relay_secs.filter(long) {
            out.push(Holds::amber(
                "no_relay",
                format!("memory: no relay for {} minutes", secs / 60),
            ));
        }
        if f.other_version {
            out.push(Holds::amber(
                "other_version",
                "memory: the node is another version. Restart it.",
            ));
        }
    }
    if follows_a_phrase {
        if d.removal_not_applied_secs
            .is_some_and(|secs| secs <= REMOVAL_SHOWN_SECS)
        {
            let removed = named_few(
                &d.removed_named,
                d.removed_named.len().max(1),
                "a device",
                "devices",
            );
            out.push(Holds::amber(
                "removal_not_applied",
                format!("memory: not every device knows yet that you removed {removed}"),
            ));
        }
        if d.set_aside_secs
            .is_some_and(|secs| secs <= REMOVAL_SHOWN_SECS)
        {
            out.push(Holds::amber(
                "set_aside",
                "memory: this device put aside a change to your devices that another device made \
                 separately",
            ));
        }
        // Until the person ends the login of a removed device, whoever has that
        // device can read the vault (decision 2026-12-22 (secrets), rule 9). So it
        // stands until they say that it is done, with no number of days, and above
        // the shared channels.
        if let Some(says) = removed_devices_say(&d.used_vaults, &d.could_open) {
            let says = format!("secrets: {says}");
            out.push(Holds::amber(USED_VAULTS_HOLD, says).ended_by(SHOWS_WHAT_TO_DO));
        }
        // The one fact of a shared channel that sets a level (decision
        // 2026-10-10 §9, property 16): a removed device still holds a
        // shared channel that the person has not made anew, for seven days
        // from when this device applied the removal. A fact about the
        // person's own removal, and about nothing a shared channel holds.
        // The person ends it now, with the reset: it stays amber (decision
        // 2026-12-19 (one model), rule 2).
        if d.removed_holds_shared_secs
            .is_some_and(|secs| secs <= REMOVAL_SHOWN_SECS)
        {
            for held in &d.removed_holds_shared {
                out.push(
                    Holds::amber(SHARED_HOLD, removed_holds_shared_says(held))
                        .ended_by(reset_command(&held.channel))
                        .said_short(removed_holds_shared_summary(held)),
                );
            }
        }
        // After a reset of the person's own that nobody else read, and then
        // each shared channel that a reset pauses.
        for says in &d.reset_not_read {
            out.push(says.holds(RESET_NOT_READ_HOLD));
        }
        for says in &d.paused {
            out.push(says.holds(PAUSED_HOLD));
        }
        // A shared channel the person made that waits for its reset after
        // the update (decision 2026-12-16 (post-quantum seals), rule 13):
        // amber where a device of the person's own waits, which the person
        // updates; a note where only other people's devices wait (decision
        // 2026-12-19 (one model), rule 2).
        for waits in &d.reset_waits {
            out.push(Holds::new(
                Level::Amber,
                RESET_WAITS_HOLD,
                reset_waits_says(waits),
                waits.acts(),
            ));
        }
        // A shared channel another person made, which waits for its maker:
        // a note. Where the maker left it, the person resets it.
        for channel in &d.reset_by_its_maker {
            out.push(
                Holds::note(
                    RESET_BY_ITS_MAKER_HOLD,
                    reset_by_its_maker_says(channel),
                    Vec::new(),
                )
                .ended_by(reset_command(channel)),
            );
        }
        // Said from this device's view: where it alone was added, that it
        // was; else the others, by name. Of others, two ways out, and so no
        // one command.
        let others =
            d.added_not_cleared - usize::from(d.added_this_device).min(d.added_not_cleared);
        if others > 0 {
            let devices = named_few(&d.added_named, others, "a device", "devices");
            let (was, them) = match others {
                1 => ("was", "it"),
                _ => ("were", "them"),
            };
            out.push(Holds::amber(
                "added",
                format!(
                    "memory: {devices} {was} added. If you did not add {them}, remove {them}. If \
                     you did, run cordelia devices --clear."
                ),
            ));
        } else if d.added_not_cleared > 0 {
            out.push(
                Holds::amber(
                    "added",
                    "memory: this device was added to your devices. To mark that seen, run \
                     cordelia devices --clear.",
                )
                .ended_by("cordelia devices --clear"),
            );
        }
        match d.said_left {
            0 => {}
            1 => out.push(Holds::amber("left", "memory: a device left")),
            n => out.push(Holds::amber("left", format!("memory: {n} devices left"))),
        }
        if !d.not_updated.is_empty() {
            out.push(Holds::amber(
                "not_updated",
                not_updated_says(&d.not_updated),
            ));
        }
        // What a recovery, or a carry by command, brought in and has
        // not yet sent: no folder is mapped to those names, so nothing
        // of them turns on what sync says.
        if d.carried_to_go > 0 && d.carried_to_go_secs.as_ref().is_some_and(long) {
            let names = named_few(&d.carried_named, d.carried_to_go, "1 name", "names");
            out.push(Holds::amber(
                "carried",
                format!("memory: {names} copied over, not yet sent"),
            ));
        }
        // A relay that lacks the change, connected or not: nothing else
        // stands once the command that made the change has ended
        // (decision 2026-10-19, rule 11). For seven days from the later of
        // when this device came to keep the entry and the relay's latest
        // answer about it, so that a relay that this site can never reach
        // does not hide what comes after it for good, and one that says it
        // lacks the entry long after is said all the same.
        let within = |secs: &u64| *secs <= RELAY_NOT_KNOWN_SHOWN_SECS;
        let still_shown = |relay: &&NotKnown| {
            d.known_since_secs.is_none_or(|secs| within(&secs))
                || relay.said_secs.as_ref().is_some_and(within)
        };
        let lacking: Vec<&NotKnown> = d
            .not_known_to_hold
            .iter()
            .filter(|relay| long(&relay.lacking_secs))
            .filter(still_shown)
            .collect();
        // Each that is out of reach is said so (decision 2026-10-24, rule
        // 7): the count, its place and its days do not change.
        let out_of_reach = lacking.iter().filter(|relay| relay.out_of_reach).count();
        // Which relays, and how many, `cordelia devices` says (decision
        // 2026-11-11 (plain words), rule 4).
        let said = match (lacking.len(), out_of_reach) {
            (0, _) => None,
            (1, 0) => Some(format!("memory: a relay may not have {LATEST}")),
            (_, 0) => Some(format!("memory: some relays may not have {LATEST}")),
            (1, _) => Some(format!(
                "memory: a relay is out of reach and may not have {LATEST}"
            )),
            (n, out) if out == n => Some(format!(
                "memory: some relays are out of reach and may not have {LATEST}"
            )),
            (_, 1) => Some(format!(
                "memory: some relays may not have {LATEST}, and one of them is out of reach"
            )),
            (_, _) => Some(format!(
                "memory: some relays may not have {LATEST}, and some of them are out of reach"
            )),
        };
        if let Some(said) = said {
            out.push(Holds::amber("relay_without_latest", said));
        }
    }
    if of_folders {
        folders_after(f, &mut out);
    }
    // Then agents held for their person, who alone ends it.
    if f.held_pairs > 0 {
        out.push(Holds::amber(MESSAGES_HOLD, MESSAGES_HELD_SAYS).ended_by("cordelia msg log"));
    }
    // Last, so that they hide nothing of the person's own: the ambers of
    // the repositories this device follows (decision 2026-11-06 (joining),
    // rule 6, by the person's ruling of 6 November), but those that only
    // other people end, which are notes (decision 2026-12-19 (one model),
    // rule 2).
    for line in &f.devices.repository_ambers {
        let says = repository_says(&line.says);
        out.push(match is_repository_note(&line.word) {
            true => Holds::note(REPOSITORY_HOLD, says, line.waits_for.clone()),
            false => Holds::amber(REPOSITORY_HOLD, says),
        });
    }
    // With another relay connected everything still syncs, and this can last
    // for good, as where the relay is somebody else's: so it hides nothing.
    if f.peers_hot > 0 {
        out.extend(of_another_version());
    }
    out
}

/// What a relay may lack, as the lines of relays say it.
const LATEST: &str = "the latest change to your devices";

/// The hold of agents that wait for their person (decision 2026-10-25,
/// rule 4).
pub const MESSAGES_HOLD: &str = "messages_held";

/// Whether `holds` is the hold of agents that wait for their person.
pub fn is_messages_held(holds: &Holds) -> bool {
    holds.what == MESSAGES_HOLD
}

/// What the line says where pairs of the person's agents are held: "you"
/// are the one who ends it, by reading. It names no count, which the
/// status's `held_pairs` carries: a pair may be of an agent and every
/// agent.
pub const MESSAGES_HELD_SAYS: &str =
    "your agents wait for you to read their messages. Run cordelia msg log.";

/// The amber of folders after a person's devices (9 to 11 of [`holds`]),
/// pushed onto `out`.
fn folders_after(f: &Facts, out: &mut Vec<Holds>) {
    let mut amber = |what: &'static str, says: String| out.push(Holds::amber(what, says));
    let long = |secs: &u64| *secs > AMBER_WAIT_SECS;
    let count = |n: usize, one: &str| format!("{n} {}", plural(n as u64, one));
    let d = &f.devices;
    if d.no_room_secs.iter().any(|ago| *ago <= NO_ROOM_STANDS_SECS) {
        amber("relay_no_room", "memory: a relay has no room".into());
    }
    let shown_still = |secs: &u64| long(secs) && *secs <= NOT_LISTED_SHOWN_SECS;
    let not_listed = d.names_not_listed > 0 && d.applied_secs.as_ref().is_some_and(shown_still);
    // The names that a carry holds with no folder are said above, and
    // not a second time here.
    let of_folders_to_go = d.names_to_go.saturating_sub(d.carried_to_go);
    let not_sent = of_folders_to_go > 0 && d.to_go_secs.as_ref().is_some_and(long);
    if not_listed {
        let names = count(d.names_not_listed, "name");
        amber("names", format!("memory: no device syncs {names} yet"));
    } else if not_sent {
        let names = count(of_folders_to_go, "name");
        amber("names", format!("memory: {names} not yet sent"));
    }
    if f.unread_files > 0 {
        let files = count(f.unread_files, "file");
        amber(
            "unread_files",
            format!("memory: {files} not readable here. Update Cordelia on this device."),
        );
    }
    // The warning of the ruling (decision 2026-10-19 §0, rule 11): said
    // only while another relay is reached, and so never beside "no relay".
    match d.out_of_reach_secs.as_slice() {
        _ if !d.one_reached => {}
        [] => {}
        [secs] => {
            // Rounded up: a relay that has just come to be out of reach is
            // so for a minute, and not for none.
            let minutes = secs.div_ceil(60).max(1);
            amber(
                "relay_out_of_reach",
                format!(
                    "memory: a relay out of reach for {minutes} {}",
                    plural(minutes, "minute")
                ),
            )
        }
        several => amber(
            "relay_out_of_reach",
            format!("memory: {} relays out of reach", several.len()),
        ),
    }
    // And a relay that answers, and never to the end (rule 15).
    match d.reads_short {
        0 => {}
        1 => amber(
            "relay_reads_short",
            "memory: a relay does not give this device everything".into(),
        ),
        n => amber(
            "relay_reads_short",
            format!("memory: {n} relays do not give this device everything"),
        ),
    }
}

/// What the facts take from the running node's status (`GET
/// /api/v1/status`), `live`: that it runs, and what it says of itself and
/// of what waits to be sent.
///
/// **Of its `messages` object only `held_pairs` is taken** (decision
/// 2026-10-25, rule 4): pairs of agents held for their person set an
/// amber hold. Nothing else of messages raises the level, appears among
/// the holds, or changes the line or the bar (decision 2026-10-09 §8,
/// C13). `cordelia status --json` carries the object as the node gave it.
pub fn running(f: &mut Facts, live: &serde_json::Value) {
    f.running = true;
    f.uptime_secs = live["uptime_secs"].as_u64();
    // By the node's own clock. A node that does not say gives none.
    f.no_relay_secs = live["no_relay_secs"].as_u64();
    // Only the command knows that the node is another version than it.
    f.other_version = live["version"].as_str() != Some(env!("CARGO_PKG_VERSION"));
    f.held = live["held"]["by"].as_str().map(str::to_string);
    f.relays_of_another_version = live["relays_of_another_version"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|relay| {
            let host = printable(relay["relay"].as_str()?);
            let own = relay["own"] == true;
            Some(cordelia_api::look::versions_apart(&host, own))
        })
        .collect();
    f.peers_hot = live["peers_hot"].as_u64().unwrap_or(0);
    f.outbox_waiting = live["outbox_waiting"].as_u64().unwrap_or(0);
    f.held_pairs = live["messages"]["held_pairs"].as_u64().unwrap_or(0);
}

/// What the facts take from the status's `shared` object (decision
/// 2026-10-10 §9, property 16), at `now` in seconds: **only
/// `removed_device_holds`,** each removed device that still holds shared
/// channels the person has not made anew, with since when; **each channel
/// of `reset_waits` and `reset_by_its_maker`,** owed a reset after the
/// update (decision 2026-12-16 (post-quantum seals), rule 13), with each
/// device a channel waits for and whether it is the person's own; **what is
/// said of each channel of `paused`, and of each reset of `reset_not_read`**
/// (decision 2026-10-24 (removal), rules 26 and 23); **and each line of
/// `repositories` that is amber,** with its word, the joining record's ambers,
/// by the person's ruling of 6 November (decision 2026-11-06 (joining), rule
/// 6). Nothing else of the object is read here:
/// nothing else a shared channel holds, waits for or is refused sets a
/// level or appears among the holds and notes. The line's count of
/// messages unread by a person is read apart ([`unread_shared_says`]) and
/// is in no fact.
pub fn shared(devices: &mut Devices, shared: &serde_json::Value, now: i64) {
    fn list(value: &serde_json::Value) -> impl Iterator<Item = &serde_json::Value> {
        value.as_array().into_iter().flatten()
    }
    let text = |value: &serde_json::Value| value.as_str().unwrap_or_default().to_string();
    devices.reset_waits = list(&shared["reset_waits"])
        .map(|waits| ResetWaits {
            channel: text(&waits["channel"]),
            // Each device, and whether it is the person's own. A node that
            // does not say which are gives the devices alone: each is taken
            // to be the person's own.
            devices: match waits["waits_for"].as_array() {
                Some(waits_for) => waits_for
                    .iter()
                    .map(|device| (text(&device["device"]), device["own"] != false))
                    .collect(),
                None => list(&waits["devices"])
                    .filter_map(|device| device.as_str())
                    .map(|device| (device.to_string(), true))
                    .collect(),
            },
        })
        .collect();
    devices.reset_by_its_maker = list(&shared["reset_by_its_maker"])
        .filter_map(|waits| waits["channel"].as_str().map(str::to_string))
        .collect();
    let said = |of: &serde_json::Value| -> Vec<SharedSays> {
        list(of)
            .filter_map(|one| {
                let says = one["says"].as_str()?;
                Some(SharedSays {
                    says: says.to_string(),
                    short: one["short"].as_str().unwrap_or(says).to_string(),
                    command: one["command"].as_str().map(str::to_string),
                })
            })
            .collect()
    };
    devices.paused = said(&shared["paused"]);
    devices.reset_not_read = said(&shared["reset_not_read"]);
    devices.repository_ambers = list(&shared["repositories"])
        .flat_map(|repository| list(&repository["lines"]))
        .filter(|line| line["amber"] == true)
        .filter_map(|line| {
            Some(RepositoryLine {
                word: text(&line["word"]),
                says: line["says"].as_str()?.to_string(),
                waits_for: list(&line["waits_for"])
                    .filter_map(|label| label.as_str().map(str::to_string))
                    .collect(),
            })
        })
        .collect();
    let mut latest: Option<u64> = None;
    let mut named: Vec<HeldShared> = Vec::new();
    for holds in shared["removed_device_holds"]
        .as_array()
        .into_iter()
        .flatten()
    {
        let Some(since) = holds["since"]
            .as_str()
            .and_then(|at| chrono::DateTime::parse_from_rfc3339(at).ok())
        else {
            continue;
        };
        let ago = now.saturating_sub(since.timestamp()).max(0) as u64;
        latest = Some(latest.map_or(ago, |latest| latest.min(ago)));
        if ago > REMOVAL_SHOWN_SECS {
            continue;
        }
        // Each removed device alone, by the name the person gave it
        // (decision 2026-11-11 (plain words), rule 2).
        let devices: Vec<String> = holds["devices"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|device| {
                device_named(
                    device["label"].as_str().unwrap_or_default(),
                    device["words"].as_str().unwrap_or_default(),
                )
            })
            .collect();
        for channel in holds["channels"].as_array().into_iter().flatten() {
            let Some(channel) = channel.as_str() else {
                continue;
            };
            // A channel named twice is said once, with each device.
            match named.iter_mut().find(|held| held.channel == channel) {
                Some(held) => {
                    for device in &devices {
                        if !held.devices.contains(device) {
                            held.devices.push(device.clone());
                        }
                    }
                }
                None => named.push(HeldShared {
                    channel: channel.to_string(),
                    devices: devices.clone(),
                    sync_off: holds["sync_on"] == false,
                }),
            }
        }
    }
    devices.removed_holds_shared_secs = latest;
    devices.removed_holds_shared = named;
}

/// What `cordelia status` shows (see the module's documentation): the
/// state as it always was, the gravest level that holds, and for the
/// line the first thing of that level, or what the state says where
/// there is none.
///
/// The notes are kept apart (decision 2026-12-19 (one model), rule 2): the
/// level, and the line's words, come from the holds alone.
pub fn shown(f: &Facts) -> Shown {
    let (state, of_the_state) = derive(f);
    let (notes, holds): (Vec<Holds>, Vec<Holds>) = holds(f).into_iter().partition(Holds::is_note);
    let first = |level: Level| holds.iter().find(|holds| holds.level == Some(level));
    let gravest = first(Level::Red).or_else(|| first(Level::Amber));
    // A hold of a shared channel is said short there (decision 2026-11-11
    // (plain words)).
    let summary = match gravest {
        Some(holds) => holds.short.as_ref().unwrap_or(&holds.says).clone(),
        None => of_the_state,
    };
    Shown {
        state,
        level: gravest.and_then(|holds| holds.level),
        summary,
        holds,
        notes,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Connected, everything written here has reached a relay.
    Synced,
    /// Connected, still sending, joining a project, or starting.
    Syncing,
    /// Running but no relay connected; changes wait here.
    Offline,
    /// Needs the person: a conflict to merge, or sync errors.
    Attention,
    /// The node runs but syncs nothing: `cordelia sync claude` is off, or
    /// no folder is mapped.
    Off,
    /// The node runs, and did not answer in time. It has no level, and no
    /// command ends it (decision 2026-12-23 (socket), rule 8).
    Busy,
    /// Set up, but the node is not running.
    Stopped,
    /// `cordelia init` has not run: nothing to show.
    Uninitialised,
}

impl State {
    /// The name used in `cordelia status --json`.
    pub fn as_str(self) -> &'static str {
        match self {
            State::Synced => "synced",
            State::Syncing => "syncing",
            State::Offline => "offline",
            State::Attention => "attention",
            State::Off => "off",
            State::Busy => "busy",
            State::Stopped => "stopped",
            State::Uninitialised => "uninitialised",
        }
    }

    /// The state that a status calls `name`.
    pub fn named(name: &str) -> Option<Self> {
        use State::*;
        [
            Synced,
            Syncing,
            Offline,
            Attention,
            Off,
            Busy,
            Stopped,
            Uninitialised,
        ]
        .into_iter()
        .find(|state| state.as_str() == name)
    }
}

/// What the line says of a node that did not answer in time.
const BUSY_SAYS: &str = "memory: the node is busy";

/// And of one that answered with an error where it was asked how sync stands.
const SYNC_NOT_TOLD_SAYS: &str = "memory: the node did not say if sync is on";

/// The state and a short summary ("memory synced", "memory: 1 conflict"):
/// the state as a panel that draws from it alone has always been given
/// it, and what the line says where no level holds ([`shown`]).
pub fn derive(f: &Facts) -> (State, String) {
    use State::*;
    if !f.initialised {
        return (Uninitialised, "cordelia not set up".into());
    }
    if f.not_asked {
        return (
            Attention,
            "memory: the node was not asked. Run cordelia status.".into(),
        );
    }
    if !f.running {
        return match f.slow {
            true => (Busy, BUSY_SAYS.into()),
            false => (Stopped, "memory: node stopped".into()),
        };
    }
    if f.role != "personal" {
        return match f.peers_hot {
            0 => (Offline, format!("{}: no peers", f.role)),
            n => (Synced, format!("{}: {n} {}", f.role, plural(n, "peer"))),
        };
    }
    // A node that is held up runs no cycle and no pass, with sync on or
    // off, and refuses what would change anything (decision 2026-10-04
    // §10.1): `cordelia status` says why.
    if let Some(by) = f.held.as_deref() {
        return (Attention, held_says(by).into());
    }
    // A device that has stopped needs the person, with sync on or off
    // (decision 2026-10-04 §10.1): it was removed, or is in no list, or
    // is in a fork, or was answered with a change that it could not open
    // or apply. It is one of the person's devices whatever it syncs, and
    // is never said to be synced, or resting.
    if let Some(says) = stopped_says(f) {
        return (Attention, says.into());
    }
    if f.devices.not_applied {
        return (Attention, not_applied_says(&f.devices).into());
    }
    // Only a device that has applied a statement publishes anything
    // (decision 2026-10-04 §5.2). **With no phrase, sync on and something
    // mapped, the state is `attention`** (decision 2026-10-04 §10.1), so
    // that a panel which draws from the state alone does not show the
    // device as synced: nothing it holds syncs until a person acts. A
    // device that is not to be added turns sync off.
    let no_phrase = f.stands == "no_phrase";
    if no_phrase && f.sync_enabled && f.mapped > 0 {
        return (Attention, NO_PHRASE_SAYS.into());
    }
    let (state, says) = of_its_folders(f);
    // With sync off, or nothing mapped, the state is what it would be
    // without that, and the words still say it. What needs the person is
    // said first.
    if no_phrase && state != Attention {
        return (state, NO_PHRASE_SAYS.into());
    }
    (state, says)
}

/// The state of a personal node that runs, is not held up and has not
/// stopped, by what it says of its folders ([`derive`]).
fn of_its_folders(f: &Facts) -> (State, String) {
    use State::*;
    // It did not say whether sync is on.
    if f.slow {
        return (Busy, BUSY_SAYS.into());
    }
    if f.sync_not_told {
        return (Busy, SYNC_NOT_TOLD_SAYS.into());
    }
    if !f.sync_enabled {
        return (Off, "memory sync off".into());
    }
    if !f.errors.is_empty() {
        return (Attention, "memory sync error".into());
    }
    if !f.never_held.is_empty() || f.never_not_read {
        return (Attention, "memory: a folder does not sync".into());
    }
    match f.report_age_secs {
        None => {
            return (Syncing, "memory sync starts".into());
        }
        Some(_) if stalled(f) => {
            return (Attention, "memory sync stalled".into());
        }
        Some(_) => {}
    }
    // A conflict and a file too large are counted from every folder of
    // the report, so they are said where nothing syncs, as `holds` says
    // them.
    if !f.conflicts.is_empty() {
        let n = f.conflicts.len() as u64;
        return (Attention, format!("memory: {n} {}", plural(n, "conflict")));
    }
    if !f.too_large.is_empty() {
        let n = f.too_large.len() as u64;
        return (
            Attention,
            format!("memory: {n} {} too large", plural(n, "file")),
        );
    }
    if !f.holds_a_secret.is_empty() {
        return (Attention, holds_a_secret_says(f.holds_a_secret.len()));
    }
    if f.no_check_key {
        return (Attention, NO_CHECK_KEY_SAYS.into());
    }
    if f.folders == 0 {
        return (Off, "memory: nothing mapped".into());
    }
    if f.peers_hot == 0 {
        return match f.outbox_waiting {
            0 => (Offline, "memory offline".into()),
            n => (Offline, format!("memory offline, {n} to send")),
        };
    }
    // What is to fetch is said before what is to send: what one relay handed
    // waits to go to the other (#489). And with how far a first read is.
    if f.projects_waiting > 0 {
        let n = f.projects_waiting as u64;
        let folders = format!("memory: {n} {} to fetch", plural(n, "folder"));
        let says = match f.files_so_far {
            0 => folders,
            files => format!("{folders}, {files} {} so far", plural(files, "file")),
        };
        return (Syncing, says);
    }
    if f.outbox_waiting > 0 {
        return (Syncing, format!("memory: {} to send", f.outbox_waiting));
    }
    // Not yet asked of the never-sync list, it had no cycle here either.
    if f.never_waits > 0 {
        return (Syncing, "memory sync starts".into());
    }
    (Synced, "memory synced".into())
}

/// The memory files that a secret stops, in a line.
fn holds_a_secret_says(files: usize) -> String {
    match files {
        1 => "memory: a secret stops 1 file".into(),
        n => format!("memory: a secret stops {n} files"),
    }
}

/// The node does not look for the values of secrets, in a line.
const NO_CHECK_KEY_SAYS: &str =
    "memory: not checked for the values of secrets: run cordelia sync status";

/// The mark of amber: the line's, and that of each amber line the plain
/// status says of a repository followed.
pub const AMBER_MARK: &str = "◆";

/// The mark of messages that wait for a person in shared channels.
pub const UNREAD_MARK: &str = "✉";

/// What the line adds of the shared channels: the messages that wait for
/// a person to read them, from `unread_by_a_person` of each of the
/// status's `shared.channels` (the person's ruling of 15 November, which
/// overturns decision 2026-10-09 §8, C13, and decision 2026-10-10 §9,
/// property 16, for these alone). One channel is named; more are counted.
/// `None` where nothing waits. It sets no level, is no hold, and is not
/// in `summary`: only `--line` shows it ([`with_unread`]).
pub fn unread_shared_says(shared: &serde_json::Value) -> Option<String> {
    let waiting: Vec<(&str, u64)> = shared["channels"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|channel| {
            let n = channel["unread_by_a_person"].as_u64()?;
            (n > 0).then_some((channel["name"].as_str()?, n))
        })
        .collect();
    let total: u64 = waiting.iter().map(|(_, n)| n).sum();
    match waiting.as_slice() {
        [] => None,
        [(name, n)] => Some(format!("{UNREAD_MARK} {n} in {name}")),
        more => Some(format!(
            "{UNREAD_MARK} {total} in {} shared channels",
            more.len()
        )),
    }
}

/// What the line adds of every message that waits for a person: those of
/// the person's own agents (`messages.unread_by_a_person` of the status)
/// and those of shared channels ([`unread_shared_says`]), by the owner's
/// rulings of 15 and 24 November 2026. Only the person's own: "✉ 3 from
/// your agents"; only shared channels: as [`unread_shared_says`] says;
/// both: "✉ 5 to read". `None` where nothing waits. It sets no level.
pub fn unread_says(live: &serde_json::Value) -> Option<String> {
    let own = live["messages"]["unread_by_a_person"].as_u64().unwrap_or(0);
    match (own, unread_shared_says(&live["shared"])) {
        (0, shared) => shared,
        (own, None) => Some(format!("{UNREAD_MARK} {own} from your agents")),
        (_, Some(_)) => Some(format!(
            "{UNREAD_MARK} {} to read",
            unread_by_a_person(live)
        )),
    }
}

/// How many messages wait for the person to read them: those of their own
/// agents, and those of the shared channels.
pub fn unread_by_a_person(live: &serde_json::Value) -> u64 {
    let own = live["messages"]["unread_by_a_person"].as_u64().unwrap_or(0);
    let shared = live["shared"]["channels"].as_array().into_iter().flatten();
    let shared: u64 = shared
        .filter(|channel| channel["name"].is_string())
        .filter_map(|channel| channel["unread_by_a_person"].as_u64())
        .sum();
    own.saturating_add(shared)
}

/// The line's summary, with what waits unread in shared channels after it.
pub fn with_unread(summary: &str, unread: Option<&str>) -> String {
    match unread {
        Some(unread) => format!("{summary} · {unread}"),
        None => summary.to_string(),
    }
}

/// One line for a status bar: a mark and the summary, coloured unless
/// `color` is false. Empty when there is nothing to show.
///
/// The mark and its colour go by the level, where one holds: red has the
/// mark that attention always had. **Amber has a mark of its own:**
/// "sending" is drawn yellow, and amber must not look like it. With no
/// level they go by the state, as they always did.
/// The summary may hold a name that another person chose: it is shown as
/// a name is printed, so the only escape in the line is its colour.
pub fn line(state: State, level: Option<Level>, summary: &str, color: bool) -> String {
    let summary = printable(summary);
    let (mark, code) = match (level, state) {
        (_, State::Uninitialised) => return String::new(),
        (Some(Level::Red), _) => ("▲", "31"),          // red
        (Some(Level::Amber), _) => (AMBER_MARK, "33"), // yellow, and its own mark
        (None, State::Synced) => ("●", "32"),          // green
        (None, State::Syncing | State::Busy) => ("◐", "33"), // yellow
        (None, State::Attention) => ("▲", "31"),       // red
        (None, State::Offline | State::Off | State::Stopped) => ("○", "2"), // dim
    };
    if color {
        format!("\x1b[{code}m{mark} {summary}\x1b[0m")
    } else {
        format!("{mark} {summary}")
    }
}

/// A line as text in Pango's markup, each name in it as it is printed.
fn in_markup(line: &str) -> String {
    printable(line)
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// What a bar shows: an icon, a tooltip, and the state and the level as
/// classes.
///
/// The JSON is the shape Waybar's custom modules take, which Omarchy's bar
/// reads too: `text`, `tooltip` and `class`. The class is the state name,
/// and with a level the level's name after it (`red`, `amber`). **`active`,
/// which Omarchy highlights, is added with red; and, where there is no
/// level, with the state `attention`, as it was before there was a
/// level:** no state lost its highlight, and the bar never rests while
/// the line is red. Amber is never `active`. The icons are Nerd Font
/// glyphs: a level has its own, and with none the state has.
/// Empty when there is nothing to show.
///
/// **The tooltip is markup,** as Waybar reads one by default: what is not
/// valid it does not show at all, and a name may hold a `<` or a `&`. A
/// bar that shows it as plain text shows `&lt;` there.
pub fn bar(state: State, level: Option<Level>, summary: &str, details: &[String]) -> String {
    let icon = match (level, state) {
        (_, State::Uninitialised) => return String::new(),
        (Some(Level::Red), _) => "\u{f0026}",   // alert
        (Some(Level::Amber), _) => "\u{f002a}", // alert, in outline
        (None, State::Synced) => "\u{f09d1}",   // brain
        (None, State::Syncing | State::Busy) => "\u{f04e6}", // sync
        (None, State::Offline) => "\u{f0164}",  // cloud off
        (None, State::Attention) => "\u{f0026}", // alert
        (None, State::Off | State::Stopped) => "\u{f04b2}", // sleep
    };
    let mut tooltip = format!("Cordelia: {}", in_markup(summary));
    for line in details {
        tooltip.push('\n');
        tooltip.push_str(&in_markup(line));
    }
    let class = match level {
        Some(Level::Red) => serde_json::json!([state.as_str(), "red", "active"]),
        Some(Level::Amber) => serde_json::json!([state.as_str(), "amber"]),
        None if state == State::Attention => serde_json::json!([state.as_str(), "active"]),
        None => serde_json::json!(state.as_str()),
    };
    serde_json::json!({ "text": icon, "tooltip": tooltip, "class": class }).to_string()
}

/// The icon of a bar that draws the menu, by its name: the first that
/// holds counts (cordelia-node#50, point 1). `message` is whether messages
/// wait for the person and a relay is connected. A state that needs the
/// person is red with no level too, as in [`line()`] and [`bar`]. A busy
/// node is at work, and there is nothing for the person to do.
pub fn icon(state: State, level: Option<Level>, message: bool) -> &'static str {
    match (level, state) {
        (Some(Level::Red), _) | (None, State::Attention) => "red",
        (Some(Level::Amber), _) => "amber",
        (None, _) if message => "message",
        (None, State::Synced) => "synced",
        (None, State::Syncing | State::Busy) => "syncing",
        (None, State::Offline) => "offline",
        (None, State::Off | State::Stopped | State::Uninitialised) => "stopped",
    }
}

/// `3m ago`, `2h ago`, `5d ago`, for a time `secs` seconds in the past.
pub fn ago(secs: i64) -> String {
    match secs.max(0) {
        s if s < 60 => "just now".into(),
        s if s < 3600 => format!("{}m ago", s / 60),
        s if s < 86_400 => format!("{}h ago", s / 3600),
        s => format!("{}d ago", s / 86_400),
    }
}

fn plural(n: u64, word: &str) -> String {
    if n == 1 {
        word.to_string()
    } else {
        format!("{word}s")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synced() -> Facts {
        Facts {
            initialised: true,
            running: true,
            role: "personal".into(),
            peers_hot: 2,
            sync_enabled: true,
            report_age_secs: Some(3),
            folders: 2,
            mapped: 2,
            uptime_secs: Some(3_600),
            stands: "applied".into(),
            ..Default::default()
        }
    }

    /// What is shown of a synced device with one thing changed.
    fn with(edit: &dyn Fn(&mut Facts)) -> Shown {
        let mut f = synced();
        edit(&mut f);
        shown(&f)
    }

    /// What holds, each in a word, in the order it is listed.
    fn whats(shown: &Shown) -> Vec<&'static str> {
        shown.holds.iter().map(|holds| holds.what).collect()
    }

    type Edit = &'static dyn Fn(&mut Facts);

    /// Each thing of the red list, alone: what makes it, its word, and
    /// what the line says of it.
    const RED: [(Edit, &str, &str); 17] = [
        (
            &|f| f.stands = "removed".into(),
            "stopped",
            "memory sync stopped: this device was removed",
        ),
        (
            &|f| f.stands = "not_listed".into(),
            "stopped",
            "memory sync stopped: this device is not in the last change to your devices",
        ),
        (
            &|f| f.stands = "fork".into(),
            "stopped",
            "memory sync stopped: a device that you removed has the secret of each change that \
             includes this device",
        ),
        (
            &|f| f.stands = "not_opened".into(),
            "stopped",
            "memory sync stopped: this device could not open a change to your devices",
        ),
        (
            &|f| f.devices.not_applied = true,
            "stopped",
            "memory sync stopped: this device could not use a change to your devices",
        ),
        (
            &|f| f.held = Some("earlier_database".into()),
            "held",
            "memory sync stopped: the database is from before 0.2.0-alpha.19",
        ),
        (
            &|f| f.devices.finish_update = true,
            "update",
            "memory: to finish the update, run cordelia renew",
        ),
        (
            &|f| f.devices.planted_by = vec![device_named("tablet", "a b c d")],
            "planted",
            "memory: someone else may use (a b c d) \"tablet\". To see why, run cordelia devices.",
        ),
        (
            &|f| f.stands = "no_phrase".into(),
            "no_phrase",
            "memory stays here because this device has no recovery phrase yet",
        ),
        (
            &|f| f.never_held = vec![never_held("~/client", None)],
            "never_held",
            "memory: ~/client does not sync: your never-sync list has lab. To unmap it, run \
             cordelia sync unmap ~/client.",
        ),
        (
            &|f| f.never_not_read = true,
            "never_not_read",
            "memory: this version cannot read your never-sync list, so no folder syncs. Update \
             Cordelia on this device. If that does not help, run cordelia sync never.",
        ),
        (
            &|f| f.errors = vec!["x".into()],
            "errors",
            "memory sync error",
        ),
        (
            &|f| f.holds_a_secret = vec!["x".into()],
            "holds_a_secret",
            "memory: a secret stops 1 file",
        ),
        (
            &|f| f.report_age_secs = Some(STALE_REPORT_SECS + 1),
            "stalled",
            "memory sync stalled",
        ),
        (
            &|f| f.conflicts = vec!["a".into(), "b".into()],
            "conflicts",
            "memory: 2 conflicts",
        ),
        (
            &|f| f.too_large = vec!["a.md".into()],
            "too_large",
            "memory: 1 file too large",
        ),
        (
            &|f| f.no_check_key = true,
            "no_check_key",
            "memory: not checked for the values of secrets: run cordelia sync status",
        ),
    ];

    /// Each thing of the amber list, alone, in the list's order.
    const AMBER: [(Edit, &str, &str); 14] = [
        (
            &|f| {
                f.relays_of_another_version = vec![cordelia_api::look::versions_apart(
                    "relay.example.org:9474",
                    true,
                )];
            },
            "relay_version",
            "memory: relay.example.org:9474 and this device run versions that do not work \
             together. Update Cordelia on this device, or on the relay.",
        ),
        (
            &|f| {
                f.peers_hot = 0;
                f.no_relay_secs = Some(360);
            },
            "no_relay",
            "memory: no relay for 6 minutes",
        ),
        (
            &|f| f.other_version = true,
            "other_version",
            "memory: the node is another version. Restart it.",
        ),
        (
            &|f| f.devices.removal_not_applied_secs = Some(3_600),
            "removal_not_applied",
            "memory: not every device knows yet that you removed a device",
        ),
        (
            &|f| f.devices.added_not_cleared = 1,
            "added",
            "memory: a device was added. If you did not add it, remove it. If you did, run \
             cordelia devices --clear.",
        ),
        (
            &|f| f.devices.said_left = 1,
            "left",
            "memory: a device left",
        ),
        (
            &|f| {
                f.devices.names_to_go = 1;
                f.devices.carried_to_go = 1;
                f.devices.carried_to_go_secs = Some(400);
            },
            "carried",
            "memory: 1 name copied over, not yet sent",
        ),
        (
            &|f| f.devices.not_known_to_hold = lacking_for(&[10, 400]),
            "relay_without_latest",
            "memory: a relay may not have the latest change to your devices",
        ),
        (
            &|f| f.devices.no_room_secs = vec![30],
            "relay_no_room",
            "memory: a relay has no room",
        ),
        (
            &|f| {
                f.devices.names_not_listed = 2;
                f.devices.applied_secs = Some(400);
            },
            "names",
            "memory: no device syncs 2 names yet",
        ),
        (
            &|f| {
                f.devices.names_to_go = 1;
                f.devices.to_go_secs = Some(400);
            },
            "names",
            "memory: 1 name not yet sent",
        ),
        (
            &|f| f.unread_files = 2,
            "unread_files",
            "memory: 2 files not readable here. Update Cordelia on this device.",
        ),
        (
            &|f| {
                f.devices.out_of_reach_secs = vec![420];
                f.devices.one_reached = true;
            },
            "relay_out_of_reach",
            "memory: a relay out of reach for 7 minutes",
        ),
        (
            &|f| f.devices.reads_short = 1,
            "relay_reads_short",
            "memory: a relay does not give this device everything",
        ),
    ];

    /// The things of the amber list that are about a person's devices:
    /// the rest of it is about folders.
    const OF_DEVICES: [&str; 5] = [
        "removal_not_applied",
        "added",
        "left",
        "carried",
        "relay_without_latest",
    ];

    /// What has no level, as it always was: each says its own.
    const NO_LEVEL: [(Edit, State, &str); 6] = [
        (
            &|f| f.report_age_secs = None,
            State::Syncing,
            "memory sync starts",
        ),
        (
            &|f| {
                f.folders = 0;
                f.mapped = 0;
            },
            State::Off,
            "memory: nothing mapped",
        ),
        (&|f| f.peers_hot = 0, State::Offline, "memory offline"),
        (
            &|f| f.outbox_waiting = 4,
            State::Syncing,
            "memory: 4 to send",
        ),
        (
            &|f| f.projects_waiting = 1,
            State::Syncing,
            "memory: 1 folder to fetch",
        ),
        (&|_| {}, State::Synced, "memory synced"),
    ];

    /// For each thing that the two lists name, the level (decision
    /// 2026-10-04 §10.1): red for what a person should act on now, amber
    /// for what a person should know of. And none otherwise, with what
    /// the state says, as it always was.
    #[test]
    fn each_thing_of_the_two_lists_has_its_level() {
        for (edit, what, says) in RED {
            let shown = with(edit);
            assert_eq!(shown.level, Some(Level::Red), "{what}");
            assert_eq!(whats(&shown), [what]);
            assert_eq!(shown.summary, says);
        }
        for (edit, what, says) in AMBER {
            let shown = with(edit);
            assert_eq!(shown.level, Some(Level::Amber), "{what}");
            assert_eq!(whats(&shown), [what]);
            assert_eq!(shown.summary, says);
        }
        for (edit, state, says) in NO_LEVEL {
            let shown = with(edit);
            assert_eq!(shown.level, None, "{says}");
            assert!(shown.holds.is_empty(), "{says}");
            assert_eq!((shown.state, shown.summary.as_str()), (state, says));
        }
        // A node that is held up by a database from a later version.
        let later = with(&|f| f.held = Some("later_database".into()));
        assert_eq!(later.level, Some(Level::Red));
        assert_eq!(
            later.summary,
            "memory sync stopped: the database is from a later version"
        );
        // More than one of a kind is counted.
        let several = with(&|f| {
            f.devices.said_left = 2;
            f.devices.added_not_cleared = 3;
            f.devices.not_known_to_hold = lacking_for(&[400, 500]);
        });
        let says: Vec<&str> = several.holds.iter().map(|h| h.says.as_str()).collect();
        assert_eq!(
            says,
            [
                "memory: 3 devices were added. If you did not add them, remove them. If you did, \
                 run cordelia devices --clear.",
                "memory: 2 devices left",
                "memory: some relays may not have the latest change to your devices",
            ]
        );
    }

    fn never_held(folder: &str, git: Option<&str>) -> NeverHeld {
        NeverHeld {
            folder: folder.into(),
            says: "your never-sync list has lab".into(),
            git: git.map(str::to_string),
        }
    }

    /// A folder that the never-sync list holds is red, and named with the
    /// entry that covers it; more than one are counted, with where they are
    /// listed (cordelia-node#50). The command that ends it is named only
    /// where the folder is on the list. The device is not said to be synced;
    /// one that is only still to be checked is no more than syncing. With
    /// sync off nothing syncs.
    #[test]
    fn a_folder_that_the_never_sync_list_holds_is_red() {
        let one = |f: &mut Facts| f.never_held = vec![never_held("~/'Client Work'", None)];
        let shown_one = with(&one);
        let command = Some("cordelia sync unmap ~/'Client Work'");
        assert_eq!(shown_one.holds[0].command.as_deref(), command);
        assert_eq!(shown_one.holds[0].acts, Acts::You);
        assert_eq!(shown_one.state, State::Attention);
        let not_told = with(&|f| f.never_held = vec![never_held("a", Some("/srv/a"))]);
        assert_eq!(not_told.level, Some(Level::Red));
        assert_eq!(not_told.holds[0].command, None);
        assert!(
            not_told.summary.ends_with("run git -C /srv/a remote -v."),
            "{}",
            not_told.summary
        );
        let two = with(&|f| f.never_held = vec![never_held("a", None), never_held("b", None)]);
        assert_eq!(two.level, Some(Level::Red));
        assert_eq!(
            two.summary,
            "memory: 2 folders do not sync, for your never-sync list. To see why, run cordelia \
             sync never."
        );
        let waits = with(&|f| f.never_waits = 1);
        assert_eq!((waits.state, waits.level), (State::Syncing, None));
        assert_eq!(waits.summary, "memory sync starts");
        let off = with(&|f| {
            one(f);
            f.never_not_read = true;
            f.sync_enabled = false;
        });
        assert_eq!(off.level, None);
    }

    /// The order of the red list, and of the amber list after it
    /// (decision 2026-10-04 §10.1): with everything holding at once,
    /// each is listed in its place, and the line says the first.
    #[test]
    fn the_two_lists_are_in_their_order() {
        let everything = |f: &mut Facts| {
            for (edit, _, _) in RED.iter().skip(5).chain(AMBER.iter()) {
                edit(f);
            }
        };
        // A device that has stopped (it stands as one thing at a time).
        let stopped = with(&|f| {
            everything(f);
            f.stands = "removed".into();
        });
        let amber = [
            "relay_version",
            "no_relay",
            "other_version",
            "removal_not_applied",
            "added",
            "left",
            "carried",
            "relay_without_latest",
            "relay_no_room",
            "names",
            "unread_files",
            "relay_out_of_reach",
            "relay_reads_short",
        ];
        let red = [
            "stopped",
            "held",
            "planted",
            "never_held",
            "never_not_read",
            "errors",
            "stalled",
            "conflicts",
            "too_large",
            "holds_a_secret",
            "no_check_key",
        ];
        let both: Vec<&str> = red.iter().chain(amber.iter()).copied().collect();
        assert_eq!(whats(&stopped), both);
        assert_eq!(stopped.level, Some(Level::Red));
        assert_eq!(
            stopped.summary,
            "memory sync stopped: this device was removed"
        );
        // One that follows no phrase: after the node's being held up,
        // and ahead of everything else.
        let no_phrase = with(&everything);
        let mut red_with_no_phrase = red.to_vec();
        // What another of the person's devices signed: here there is none.
        red_with_no_phrase.retain(|what| *what != "planted");
        red_with_no_phrase[0] = "held";
        red_with_no_phrase[1] = "no_phrase";
        let as_many = red_with_no_phrase.len();
        assert_eq!(whats(&no_phrase)[..as_many], red_with_no_phrase);
        // Answered with a change that it could not apply, with nothing
        // else of the device's own: in the first place too.
        let not_applied = with(&|f| {
            everything(f);
            f.stands = "applied".into();
            f.devices.not_applied = true;
        });
        assert_eq!(whats(&not_applied)[..3], ["stopped", "held", "planted"]);
        // A device on a change of an old layout: after the node's being
        // held up and after a device that somebody else may use, and ahead
        // of what sync says (decision 2026-12-16 (post-quantum seals), rule 12).
        let update = with(&|f| {
            everything(f);
            f.stands = "applied".into();
        });
        assert_eq!(whats(&update)[..3], ["held", "planted", "update"]);

        // The amber list alone, in its order, says its first.
        let all_amber = with(&|f| {
            for (edit, _, _) in AMBER {
                edit(f);
            }
        });
        assert_eq!(whats(&all_amber), amber);
        assert_eq!(all_amber.level, Some(Level::Amber));
        assert_eq!(all_amber.summary, AMBER[0].2);
        // Names not yet listed are said before names not yet sent, and
        // the lines of a relay that is not well after everything.
        let says: Vec<&str> = all_amber.holds.iter().map(|h| h.says.as_str()).collect();
        assert_eq!(
            says[says.len() - 4..],
            [
                "memory: no device syncs 2 names yet",
                "memory: 2 files not readable here. Update Cordelia on this device.",
                "memory: a relay out of reach for 7 minutes",
                "memory: a relay does not give this device everything"
            ]
        );
    }

    /// A device of the version before, taken over, stands on a change of
    /// an old layout until the person renews, and is red all that time
    /// (decision 2026-12-16 (post-quantum seals), rule 12): whatever sync
    /// says, and not on a device that has stopped. The person's devices
    /// that have no new key yet are amber, by name (rule 9), and so is a
    /// shared channel the person made that waits for one (rule 13), on the
    /// line `Shared:`.
    #[test]
    fn the_update_is_red_until_renew() {
        let red = with(&|f| f.devices.finish_update = true);
        assert_eq!(red.level, Some(Level::Red));
        assert_eq!(whats(&red), ["update"]);
        assert_eq!(
            red.summary,
            "memory: to finish the update, run cordelia renew"
        );
        assert_eq!(red.summary, FINISH_UPDATE_SAYS);
        let off = with(&|f| {
            f.devices.finish_update = true;
            f.sync_enabled = false;
        });
        assert_eq!(whats(&off), ["update"]);
        // Renewed: nothing holds.
        assert!(with(&|_| {}).holds.is_empty());
        for stopped in ["removed", "not_listed", "fork", "not_opened", "no_phrase"] {
            let shown = with(&|f| {
                f.devices.finish_update = true;
                f.stands = stopped.into();
            });
            assert!(!whats(&shown).contains(&"update"), "{stopped}");
        }

        let one = with(&|f| f.devices.not_updated = vec!["(a b c d) \"phone\"".into()]);
        assert_eq!(one.level, Some(Level::Amber));
        assert_eq!(whats(&one), ["not_updated"]);
        assert_eq!(
            one.summary,
            "memory: (a b c d) \"phone\" is not updated yet"
        );
        let two = with(&|f| f.devices.not_updated = vec!["a".into(), "b".into()]);
        assert_eq!(two.summary, "memory: a and b are not updated yet");

        // A device of the person's own waits: amber, and the person
        // updates it (decision 2026-12-19 (one model), rule 2).
        let waits = with(&|f| {
            f.devices.reset_waits = vec![ResetWaits {
                channel: "ours".into(),
                devices: vec![("your own device (a b c d e f) \"phone\"".into(), true)],
            }]
        });
        assert_eq!(waits.level, Some(Level::Amber));
        assert_eq!(whats(&waits), [RESET_WAITS_HOLD]);
        assert!(is_shared(&waits.holds[0]));
        assert_eq!(
            waits.summary,
            "shared: \"ours\" is not reset yet: your own device (a b c d e f) \"phone\" is not \
             updated"
        );
        // Read from the status's `shared` object, with whether each device
        // is the person's own; one that does not say is taken to be.
        let mut devices = Devices::default();
        let object = serde_json::json!({ "reset_waits": [
            { "channel": "ours", "devices": ["a", "b"], "says": "x",
              "waits_for": [{ "device": "a", "own": false }, { "device": "b", "own": true }] },
            { "channel": "old", "devices": ["c"], "says": "x" },
        ]});
        shared(&mut devices, &object, 0);
        assert_eq!(
            devices.reset_waits,
            [
                ResetWaits {
                    channel: "ours".into(),
                    devices: vec![("a".into(), false), ("b".into(), true)],
                },
                ResetWaits {
                    channel: "old".into(),
                    devices: vec![("c".into(), true)],
                },
            ]
        );
    }

    // ── Who acts (decision 2026-12-19 (one model)) ──────────────────

    /// Another person's device, as a line names it.
    const ALICE: &str = "(able bake cold dune east fair) \"alice\"";

    /// A shared channel the person made that waits for its reset after
    /// the update, for `devices`, each with whether it is the person's own.
    fn waits_for(devices: &[(&str, bool)]) -> ResetWaits {
        ResetWaits {
            channel: "ours".into(),
            devices: devices
                .iter()
                .map(|(named, own)| (named.to_string(), *own))
                .collect(),
        }
    }

    /// An amber line of a repository, of `word`, that waits for `waits_for`.
    fn repository_line(word: &str, waits_for: &[&str]) -> RepositoryLine {
        RepositoryLine {
            word: word.into(),
            says: format!("the line of {word}"),
            waits_for: waits_for.iter().map(|label| label.to_string()).collect(),
        }
    }

    /// Each `what` says who ends it (decision 2026-12-19 (one model), rules
    /// 1 and 2), alone on a synced device: the person ends each hold of the
    /// two lists, and it keeps its level; what only other people end is a
    /// note, with no level, in `notes` and not in `holds`, and the level
    /// and the line are what they are with nothing.
    #[test]
    fn each_what_says_who_ends_it() {
        type Case = (
            Box<dyn Fn(&mut Facts)>,
            &'static str,
            Acts,
            Option<&'static str>,
        );
        fn you(edit: impl Fn(&mut Facts) + 'static, what: &'static str) -> Case {
            (Box::new(edit), what, Acts::You, None)
        }
        let mut cases: Vec<Case> = Vec::new();
        for (edit, what, _) in RED.iter().chain(AMBER.iter()) {
            cases.push(match *what {
                "never_held" => (
                    Box::new(*edit),
                    *what,
                    Acts::You,
                    Some("cordelia sync unmap ~/client"),
                ),
                what => you(*edit, what),
            });
        }
        let renews: Case = (
            Box::new(|f: &mut Facts| f.devices.finish_update = true),
            "update",
            Acts::You,
            Some("cordelia renew"),
        );
        cases.push(renews);
        cases.push((
            Box::new(|f: &mut Facts| f.channel = Some(channel_of(12 * 1024 * 1024, 0, WORD))),
            "channel_nearly_full",
            Acts::You,
            None,
        ));
        cases.push(you(|f| f.devices.set_aside_secs = Some(60), "set_aside"));
        cases.push((
            Box::new(|f: &mut Facts| f.devices.used_vaults = vec!["x".into()]),
            USED_VAULTS_HOLD,
            Acts::You,
            Some("cordelia secret removed"),
        ));
        cases.push((
            Box::new(|f: &mut Facts| {
                f.devices.removed_holds_shared = vec![HeldShared {
                    channel: "ours".into(),
                    devices: vec![ALICE.into()],
                    sync_off: false,
                }];
                f.devices.removed_holds_shared_secs = Some(60);
            }),
            SHARED_HOLD,
            Acts::You,
            Some("cordelia shared reset ours"),
        ));
        // A device of the person's own waits, alone or beside another
        // person's: the person updates it.
        cases.push((
            Box::new(|f: &mut Facts| f.devices.reset_waits = vec![waits_for(&[("phone", true)])]),
            RESET_WAITS_HOLD,
            Acts::You,
            None,
        ));
        cases.push((
            Box::new(|f: &mut Facts| {
                f.devices.reset_waits = vec![waits_for(&[(ALICE, false), ("phone", true)])]
            }),
            RESET_WAITS_HOLD,
            Acts::You,
            None,
        ));
        // Only another person's device waits: a note, naming it.
        cases.push((
            Box::new(|f: &mut Facts| f.devices.reset_waits = vec![waits_for(&[(ALICE, false)])]),
            RESET_WAITS_HOLD,
            Acts::Other(vec![ALICE.into()]),
            None,
        ));
        cases.push((
            Box::new(|f: &mut Facts| f.devices.reset_by_its_maker = vec!["theirs".into()]),
            RESET_BY_ITS_MAKER_HOLD,
            Acts::Other(Vec::new()),
            Some("cordelia shared reset theirs"),
        ));
        for command in [None, Some("cordelia shared move ours")] {
            let paused = shared_says("x", command);
            cases.push((
                Box::new(move |f: &mut Facts| f.devices.paused = vec![paused.clone()]),
                PAUSED_HOLD,
                Acts::You,
                command,
            ));
        }
        cases.push(you(
            |f| f.devices.reset_not_read = vec![shared_says("x", None)],
            RESET_NOT_READ_HOLD,
        ));
        cases.push(you(
            |f| f.devices.not_updated = vec!["phone".into()],
            "not_updated",
        ));
        cases.push((
            Box::new(|f: &mut Facts| f.held_pairs = 1),
            MESSAGES_HOLD,
            Acts::You,
            Some("cordelia msg log"),
        ));
        for word in [
            "joined",
            "line_changed",
            "no_longer_listed",
            "put_the_line",
            "made_anew_at_removal",
            "not_said",
            "yes_needed",
            "names_moved",
            "names_dropped",
            "offer_read",
        ] {
            cases.push((
                Box::new(move |f: &mut Facts| {
                    f.devices.repository_ambers = vec![repository_line(word, &[])]
                }),
                REPOSITORY_HOLD,
                Acts::You,
                None,
            ));
        }
        // The two lines of a repository that only other people end.
        cases.push((
            Box::new(|f: &mut Facts| {
                f.devices.repository_ambers = vec![repository_line("left_out", &["carol-tablet"])]
            }),
            REPOSITORY_HOLD,
            Acts::Other(vec!["carol-tablet".into()]),
            None,
        ));
        cases.push((
            Box::new(|f: &mut Facts| {
                f.devices.repository_ambers = vec![repository_line("left_out_of_it", &[])]
            }),
            REPOSITORY_HOLD,
            Acts::Other(Vec::new()),
            None,
        ));

        let nothing = with(&|_| {});
        for (edit, what, acts, command) in &cases {
            let mut f = synced();
            edit(&mut f);
            let all = holds(&f);
            let it = all.iter().find(|holds| holds.what == *what);
            let it = it.unwrap_or_else(|| panic!("{what}: {all:?}"));
            assert_eq!(&it.acts, acts, "{what}");
            let shown = shown(&f);
            match acts {
                Acts::You => {
                    assert!(it.level.is_some(), "{what}");
                    assert!(shown.holds.contains(it), "{what}");
                    assert!(shown.notes.is_empty(), "{what}: {:?}", shown.notes);
                }
                Acts::Other(_) => {
                    assert_eq!(it.level, None, "{what}");
                    assert_eq!(shown.notes, std::slice::from_ref(it), "{what}");
                    assert!(shown.holds.is_empty(), "{what}: {:?}", shown.holds);
                    // No level, and the line says what it says with
                    // nothing.
                    assert_eq!(
                        (shown.level, shown.state, &shown.summary),
                        (None, nothing.state, &nothing.summary),
                        "{what}"
                    );
                    assert_eq!(
                        line(shown.state, shown.level, &shown.summary, false),
                        "● memory synced",
                        "{what}"
                    );
                }
            }
            if let Some(command) = command {
                assert_eq!(it.command.as_deref(), Some(*command), "{what}");
            }
        }
        // `stopped` names the one command of its words, where they name
        // one; `added` of other devices has two ways out, and so none.
        let renew = with(&|f| {
            f.stands = "closed".into();
            f.devices.short = cordelia_api::look::CLOSED_SHORT.into();
        });
        assert_eq!(renew.holds[0].command.as_deref(), Some("cordelia renew"));
        assert_eq!(
            with(&|f| f.stands = "removed".into()).holds[0].command,
            None
        );
        assert_eq!(
            with(&|f| f.devices.added_not_cleared = 1).holds[0].command,
            None
        );
    }

    /// The removed devices that may have used a vault are amber, on one line, until the
    /// person says that all is done: with sync on or off, for as long as it takes, and
    /// above what a removed device can read in a shared channel (decision 2026-12-22
    /// (secrets), rule 9). It names the devices and the one command.
    #[test]
    fn a_removed_device_that_may_have_used_a_vault_is_amber_until_it_is_done() {
        let laptop = "(a b c d) \"laptop\"".to_string();
        let with_it = |f: &mut Facts| {
            f.devices.used_vaults = vec![laptop.clone()];
            f.devices.applied_secs = Some(400 * 24 * 60 * 60);
            f.devices.removed_holds_shared = vec![HeldShared {
                channel: "ours".into(),
                devices: vec!["x".into()],
                sync_off: false,
            }];
            f.devices.removed_holds_shared_secs = Some(60);
        };
        for sync in [true, false] {
            let shown = with(&|f| {
                with_it(f);
                f.sync_enabled = sync;
            });
            assert_eq!(shown.level, Some(Level::Amber), "{sync}");
            assert_eq!(
                shown.summary,
                "secrets: (a b c d) \"laptop\" may have used your vaults before you removed it. To \
                 see what to do, run cordelia secret removed."
            );
            let what: Vec<&str> = shown.holds.iter().map(|holds| holds.what).collect();
            assert_eq!(what, [USED_VAULTS_HOLD, SHARED_HOLD]);
        }
        assert_eq!(
            used_vaults_says(&[laptop.clone(), "the device (e f g h)".into()]),
            "(a b c d) \"laptop\" and the device (e f g h) may have used your vaults before you \
             removed them. To see what to do, run cordelia secret removed."
        );
        // One that could open the secrets that Cordelia keeps is on that line, where none may have
        // used a vault.
        let could_open = |f: &mut Facts| f.devices.could_open = vec!["(a b c d) \"laptop\"".into()];
        let opened = with(&could_open);
        assert_eq!(opened.level, Some(Level::Amber));
        assert_eq!(
            opened.summary,
            "secrets: (a b c d) \"laptop\" could open your secrets until you removed it. To see \
             which to change, run cordelia secret removed."
        );
        assert_eq!(opened.holds[0].what, USED_VAULTS_HOLD);
        let both = with(&|f| {
            could_open(f);
            with_it(f);
        });
        assert!(
            both.summary.contains("used your vaults"),
            "{}",
            both.summary
        );
        assert_eq!(both.holds.len(), 2);
        let none = with(&|f| f.stands = "no_phrase".into());
        assert!(
            none.holds
                .iter()
                .all(|holds| holds.what != USED_VAULTS_HOLD)
        );
    }

    fn shared_says(says: &str, command: Option<&str>) -> SharedSays {
        SharedSays {
            says: says.into(),
            short: format!("{says}, short"),
            command: command.map(str::to_string),
        }
    }

    /// A channel that a reset pauses, and a reset that nobody else read, set
    /// the level: amber, with the command that ends it where there is one
    /// (decision 2026-10-10, property 16, as overturned on 23 December; T16).
    /// The line says each short, by its own words, also where a removed device
    /// still holds another channel after its seven days: that is no hold any
    /// more, and is not what the line says. A hold of the seven days comes
    /// first. The plain status says each whole, on a line `Shared:`.
    #[test]
    fn a_channel_that_waits_for_its_person_after_a_reset_is_amber() {
        let object = serde_json::json!({
            "paused": [
                { "channel": "review", "says": "p, long", "short": "p",
                  "command": "cordelia shared move review" },
                { "channel": "other", "says": "q, long", "short": "q", "command": null },
            ],
            "reset_not_read": [{ "says": "r, long", "short": "r" }],
        });
        let after = |removed_days: Option<u64>| {
            let mut f = synced();
            shared(&mut f.devices, &object, 0);
            if let Some(days) = removed_days {
                f.devices.removed_holds_shared = vec![HeldShared {
                    channel: "ours".into(),
                    devices: vec![ALICE.into()],
                    sync_off: false,
                }];
                f.devices.removed_holds_shared_secs = Some(days * 86_400);
            }
            shown(&f)
        };
        for removed_days in [None, Some(8)] {
            let all = after(removed_days);
            assert_eq!(all.level, Some(Level::Amber));
            assert_eq!(whats(&all), [RESET_NOT_READ_HOLD, PAUSED_HOLD, PAUSED_HOLD]);
            assert!(all.notes.is_empty());
            assert_eq!(all.summary, "shared: r");
            let says: Vec<&str> = all.holds.iter().map(|one| one.says.as_str()).collect();
            assert_eq!(
                says,
                ["shared: r, long", "shared: p, long", "shared: q, long"]
            );
            let commands: Vec<_> = all.holds.iter().map(|one| one.command.as_deref()).collect();
            assert_eq!(commands, [None, Some("cordelia shared move review"), None]);
            assert!(all.holds.iter().all(is_shared));
            assert_eq!(
                line(all.state, all.level, &all.summary, false),
                "◆ shared: r"
            );
        }
        let first = after(Some(6));
        assert_eq!(whats(&first)[0], SHARED_HOLD);
        assert!(
            first.summary.starts_with("shared: \"ours\": "),
            "{}",
            first.summary
        );
        // Said by a node that gives no short form: whole.
        let mut f = synced();
        shared(
            &mut f.devices,
            &serde_json::json!({ "paused": [{ "says": "p" }] }),
            0,
        );
        assert_eq!(shown(&f).summary, "shared: p");
    }

    /// A note sets no level and is not on the line or the bar (decision
    /// 2026-12-19 (one model), rule 2): beside an amber hold, the level and
    /// the line are that hold's; beside a red one, the red's; the
    /// tooltip's details are of the holds alone.
    #[test]
    fn a_note_sets_no_level_and_is_not_on_the_line() {
        let notes = |f: &mut Facts| {
            f.devices.reset_waits = vec![waits_for(&[(ALICE, false)])];
            f.devices.reset_by_its_maker = vec!["theirs".into()];
            f.devices.repository_ambers = vec![
                repository_line("left_out", &["carol-tablet"]),
                repository_line("left_out_of_it", &[]),
            ];
        };
        let alone = with(&notes);
        assert_eq!(alone.level, None);
        assert!(alone.holds.is_empty());
        assert_eq!(
            alone.notes.iter().map(|note| note.what).collect::<Vec<_>>(),
            [
                RESET_WAITS_HOLD,
                RESET_BY_ITS_MAKER_HOLD,
                REPOSITORY_HOLD,
                REPOSITORY_HOLD
            ]
        );
        assert_eq!(alone.summary, "memory synced");
        let bar: serde_json::Value =
            serde_json::from_str(&bar(alone.state, alone.level, &alone.summary, &[])).unwrap();
        assert_eq!(bar["class"], "synced");
        // Beside an amber hold, and a red one.
        let amber = with(&|f| {
            notes(f);
            f.devices.said_left = 1;
        });
        assert_eq!(amber.level, Some(Level::Amber));
        assert_eq!(amber.summary, "memory: a device left");
        assert_eq!(whats(&amber), ["left"]);
        assert_eq!(amber.notes.len(), 4);
        let red = with(&|f| {
            notes(f);
            f.conflicts = vec!["a".into()];
        });
        assert_eq!(red.level, Some(Level::Red));
        assert_eq!(whats(&red), ["conflicts"]);
        // A note's detail has no word of a level.
        assert_eq!(alone.notes[1].detail(), reset_by_its_maker_says("theirs"));
    }

    /// `shared_reset_waits` for a device of the person's own is amber, and
    /// for another person's device a note (decision 2026-12-19 (one
    /// model), rule 2, which amends rule 13 of decision 2026-12-16), as the
    /// status's `shared` object says which devices are the person's own.
    #[test]
    fn a_reset_that_waits_on_another_person_is_a_note() {
        let object = |own: bool| {
            serde_json::json!({ "reset_waits": [{
                "channel": "ours", "devices": [ALICE], "says": "x",
                "waits_for": [{ "device": ALICE, "own": own }],
            }]})
        };
        let of = |object: serde_json::Value| with(&move |f| shared(&mut f.devices, &object, 0));
        let own = of(object(true));
        assert_eq!(own.level, Some(Level::Amber));
        assert_eq!(whats(&own), [RESET_WAITS_HOLD]);
        let another = of(object(false));
        assert_eq!(another.level, None);
        assert!(another.holds.is_empty());
        assert_eq!(another.notes[0].acts, Acts::Other(vec![ALICE.into()]));
        assert_eq!(
            another.notes[0].says,
            format!("shared: \"ours\" is not reset yet: {ALICE} is not updated")
        );
        // A node that does not say whose devices they are: amber.
        let not_said = of(serde_json::json!({ "reset_waits": [
            { "channel": "ours", "devices": [ALICE], "says": "x" },
        ]}));
        assert_eq!(not_said.level, Some(Level::Amber));
        // A channel another person made, and the lines of a repository,
        // as the object gives them.
        let read = of(serde_json::json!({
            "reset_by_its_maker": [{ "channel": "theirs", "says": "x" }],
            "repositories": [{ "lines": [
                { "word": "left_out", "says": "a", "amber": true, "waits_for": ["carol-tablet"] },
                { "word": "left_out_of_it", "says": "b", "amber": true },
                { "word": "joined", "says": "c", "amber": true },
                { "word": "handing", "says": "d", "amber": false },
            ]}],
        }));
        assert_eq!(read.level, Some(Level::Amber));
        assert_eq!(whats(&read), [REPOSITORY_HOLD]);
        assert_eq!(read.holds[0].says, "shared: c");
        let notes: Vec<(&str, &Acts)> = read
            .notes
            .iter()
            .map(|note| (note.says.as_str(), &note.acts))
            .collect();
        assert_eq!(
            notes,
            [
                (
                    reset_by_its_maker_says("theirs").as_str(),
                    &Acts::Other(Vec::new())
                ),
                ("shared: a", &Acts::Other(vec!["carol-tablet".into()])),
                ("shared: b", &Acts::Other(Vec::new())),
            ]
        );
    }

    // ── The personal channel near a relay's room (decision 2026-10-19) ─

    /// The four forms of the warning, word for word (decision 2026-10-19
    /// §2, rule 4).
    const ANOTHER_FILLED: &str = "memory: (able bake cold dune) \"laptop\" filled most of \
        what your devices keep at a relay. If it is not yours, or you no longer use it, run \
        cordelia remove-device cordelia1laptopkey.";
    const THIS_FILLED: &str = "memory: this device filled most of what your devices keep \
        at a relay. If you no longer use it, remove it from another of your devices.";
    const NAMES_FILL: &str = "memory: you sync nearly as many names as a relay can keep for \
        your devices. A name that you add now may not reach your other devices. Stop the sync of \
        each name that you no longer need, on every device that syncs it. Their room comes back \
        slowly, after at least 90 days. Or remove a device that you no longer use. Its room comes \
        back at once.";
    const NEARLY_FULL: &str = "memory: what your devices keep at a relay is nearly full. Run \
        cordelia devices to see how much each device keeps there.";

    /// What one word is counted as.
    const WORD: u64 = 1_280;

    /// A channel of `words` bytes of words, whose bytes that are not
    /// words are signed by this device (`this`) and by the laptop
    /// (`laptop`).
    fn channel_of(words: u64, this: u64, laptop: u64) -> Channel {
        Channel {
            total: words + this + laptop,
            words,
            by: vec![
                Signer {
                    key: "cordelia1thiskey".into(),
                    this_device: true,
                    label: "desktop".into(),
                    words_of_key: "acid baby cage dart".into(),
                    words: words / 2,
                    not_words: this,
                },
                Signer {
                    key: "cordelia1laptopkey".into(),
                    this_device: false,
                    label: "laptop".into(),
                    words_of_key: "able bake cold dune".into(),
                    words: words - words / 2,
                    not_words: laptop,
                },
            ],
        }
    }

    /// The status turns amber where the personal channel passes the line,
    /// 12 MiB, and not at it (decision 2026-10-19 §2, rule 3): 12,583,168
    /// bytes is the first total past it that a store can hold (every
    /// total is a multiple of 256). Like the other memory lines it shows
    /// with sync on and a folder mapped, and not otherwise.
    #[test]
    fn the_status_is_amber_past_the_line() {
        let line = cordelia_core::protocol::PERSONAL_CHANNEL_WARN_BYTES;
        assert_eq!(line, 12_582_912);
        let at = |total: u64| {
            move |f: &mut Facts| {
                f.channel = Some(Channel {
                    total,
                    words: total,
                    by: Vec::new(),
                })
            }
        };
        let past = with(&at(line + 256));
        assert_eq!(past.level, Some(Level::Amber));
        assert_eq!(whats(&past), ["channel_nearly_full"]);
        assert_eq!(past.summary, NAMES_FILL);
        let on_it = with(&at(line));
        assert_eq!(on_it.level, None);
        assert!(on_it.holds.is_empty());
        assert_eq!(on_it.summary, "memory synced");
        // None with sync off, and none with no folder mapped.
        let off = with(&|f| {
            at(line + 256)(f);
            f.sync_enabled = false;
        });
        assert!(!whats(&off).contains(&"channel_nearly_full"), "{off:?}");
        let nothing_mapped = with(&|f| {
            at(line + 256)(f);
            f.mapped = 0;
            f.folders = 0;
        });
        assert!(nothing_mapped.holds.is_empty(), "{nothing_mapped:?}");
        // Nor with no report that read the channel.
        assert!(with(&|f| f.channel = None).holds.is_empty());
    }

    /// The warning is first among the amber memory lines (decision
    /// 2026-10-19 §2, rule 3): with the channel past the line, each of the
    /// others is made to hold in turn, and the line shown is the warning
    /// each time, with the other line after it.
    #[test]
    fn the_warning_is_shown_before_every_other_amber_memory_line() {
        assert_eq!(AMBER.len(), 14);
        let past = channel_of(12 * 1024 * 1024, 0, WORD);
        assert!(past.past_the_line());
        for (edit, what, says) in AMBER {
            let shown = with(&|f| {
                f.channel = Some(past.clone());
                edit(f);
            });
            assert_eq!(shown.level, Some(Level::Amber), "{what}");
            assert_eq!(shown.summary, NAMES_FILL, "with {what}");
            assert_eq!(whats(&shown), ["channel_nearly_full", what]);
            assert_eq!(shown.holds[1].says, says);
        }
        // Everything amber at once: the warning first.
        let all = with(&|f| {
            f.channel = Some(past.clone());
            for (edit, _, _) in AMBER {
                edit(f);
            }
        });
        assert_eq!(whats(&all)[0], "channel_nearly_full");
        assert_eq!(all.summary, NAMES_FILL);
    }

    /// What the warning says depends on what fills the channel (decision
    /// 2026-10-19 §2, rule 4): the first form that holds. Another device
    /// with more than half of what is not words, and more than a quarter
    /// of the total, is named, with the command that removes it; at
    /// exactly half, or at exactly a quarter, it is not. This device in
    /// its place has a form of its own. Words at half the total or more
    /// give the form of names; and below half, with no device past half
    /// of the rest, the last form.
    #[test]
    fn the_warning_says_what_fills_the_channel() {
        let half_of_not_words = 4_000 * WORD;
        // Words below half the total in each of these.
        let words = 2_000 * WORD;
        // Another device with half of what is not words and one entry
        // more, and more than a quarter of the total.
        let another = channel_of(words, half_of_not_words - WORD, half_of_not_words + WORD);
        assert!(another.past_the_line());
        assert!(4 * (half_of_not_words + WORD) > another.total);
        assert_eq!(another.warning().0, ANOTHER_FILLED);
        // The one command its words name (decision 2026-12-19 (one model),
        // rule 1).
        assert_eq!(
            another.warning().1.as_deref(),
            Some("cordelia remove-device cordelia1laptopkey")
        );
        // At exactly half of what is not words: not named.
        let at_half = channel_of(words, half_of_not_words, half_of_not_words);
        assert_eq!(at_half.warning().0, NEARLY_FULL);
        assert_eq!(at_half.warning().1.as_deref(), Some("cordelia devices"));
        // At exactly a quarter of the total, though past half of what is
        // not words: not named. The words are then past half the total.
        let quarter = 2_500 * WORD;
        let at_a_quarter = channel_of(5_500 * WORD, 2_000 * WORD, quarter);
        assert_eq!(4 * quarter, at_a_quarter.total);
        assert!(2 * quarter > at_a_quarter.total - at_a_quarter.words);
        assert_eq!(at_a_quarter.warning().0, NAMES_FILL);
        // One entry over the quarter, of the same total: named.
        let over_a_quarter = channel_of(5_499 * WORD, 2_000 * WORD, quarter + WORD);
        assert_eq!(over_a_quarter.total, at_a_quarter.total);
        assert_eq!(over_a_quarter.warning().0, ANOTHER_FILLED);
        // This device in its place.
        let this = channel_of(words, half_of_not_words + WORD, half_of_not_words - WORD);
        assert_eq!(this.warning().0, THIS_FILLED);
        // Words at exactly half the total, what is not words shared.
        let names = channel_of(8_000 * WORD, 4_000 * WORD, 4_000 * WORD);
        assert_eq!(2 * names.words, names.total);
        assert_eq!(names.warning().0, NAMES_FILL);
        // Words below half, with two devices each at half of the rest.
        let neither = channel_of(8_000 * WORD - WORD, 4_000 * WORD, 4_000 * WORD);
        assert!(2 * neither.words < neither.total);
        assert_eq!(neither.warning().0, NEARLY_FULL);
        // A device with no name from you is named by the words of its
        // key; one with a name, by its words and then its name, quoted, as
        // no words can be forged in it (decision 2026-11-11 (plain words),
        // rule 4): `remove-device` asks of it.
        let mut no_label = another.clone();
        no_label.by[1].label.clear();
        assert!(
            no_label
                .warning()
                .0
                .starts_with("memory: the device (able bake cold dune) filled")
        );
        let mut forged = another.clone();
        forged.by[1].label = "x\" (acid baby cage dart".into();
        assert!(
            forged
                .warning()
                .0
                .starts_with("memory: (able bake cold dune) \"x\\\" (acid baby cage dart\" filled"),
            "{}",
            forged.warning().0
        );
        // And the status says it.
        let shown = with(&|f| f.channel = Some(another.clone()));
        assert_eq!(shown.summary, ANOTHER_FILLED);
    }

    /// The level is the gravest that holds, and the line shows the first
    /// thing of that level (decision 2026-10-04 §10.1): for each pair of
    /// one red thing, one amber thing and one thing of no level, the
    /// level is the graver and the line is that thing's. So the mark and
    /// the words never disagree.
    #[test]
    fn the_level_is_the_gravest_and_the_line_is_its_first_thing() {
        // Things that can hold together with any other here: where a
        // thing of no level is "nothing mapped" or "starting", there is
        // no amber at all, which has its own test.
        let none = &NO_LEVEL[2..];
        for (red, _, red_says) in RED {
            for (amber, amber_what, _) in AMBER {
                for (plain, _, _) in none {
                    let shown = with(&|f| {
                        plain(f);
                        amber(f);
                        red(f);
                    });
                    assert_eq!(shown.level, Some(Level::Red), "{red_says}");
                    assert_eq!(shown.summary, red_says, "with {amber_what}");
                    // The tooltip has everything: the amber thing too.
                    // (What is about a person's devices holds only where
                    // the device follows a phrase.)
                    let no_phrase = whats(&shown).contains(&"no_phrase");
                    if !(no_phrase && OF_DEVICES.contains(&amber_what)) {
                        assert!(whats(&shown).contains(&amber_what), "{red_says}");
                    }
                }
            }
        }
        for (amber, _, amber_says) in AMBER {
            for (plain, _, plain_says) in none {
                let shown = with(&|f| {
                    plain(f);
                    amber(f);
                });
                assert_eq!(shown.level, Some(Level::Amber), "{amber_says}");
                assert_eq!(shown.summary, amber_says, "with {plain_says}");
            }
        }
        // A conflict beside no relay for six minutes: red, the conflict.
        let both = with(&|f| {
            f.peers_hot = 0;
            f.no_relay_secs = Some(360);
            f.conflicts = vec!["a".into()];
        });
        assert_eq!(both.level, Some(Level::Red));
        assert_eq!(both.summary, "memory: 1 conflict");
        assert_eq!(whats(&both), ["conflicts", "no_relay"]);
    }

    /// Before any level (decision 2026-10-04 §10.1): a device that is not
    /// set up, a node that is stopped or was not asked, a relay and a
    /// bootnode are states of their own, shown as they always were, with
    /// no level, whatever else is said of them.
    #[test]
    fn what_is_not_a_personal_node_that_runs_has_no_level() {
        let everything = |f: &mut Facts| {
            for (edit, _, _) in RED.iter().skip(5).chain(AMBER.iter()) {
                edit(f);
            }
        };
        let cases: [(Edit, State, &str); 6] = [
            (
                &|f| f.initialised = false,
                State::Uninitialised,
                "cordelia not set up",
            ),
            (
                &|f| f.running = false,
                State::Stopped,
                "memory: node stopped",
            ),
            (
                &|f| {
                    f.running = false;
                    f.slow = true;
                },
                State::Busy,
                "memory: the node is busy",
            ),
            (
                &|f| {
                    f.running = false;
                    f.not_asked = true;
                },
                State::Attention,
                "memory: the node was not asked. Run cordelia status.",
            ),
            (
                &|f| f.role = "relay".into(),
                State::Offline,
                "relay: no peers",
            ),
            (
                &|f| f.role = "bootnode".into(),
                State::Offline,
                "bootnode: no peers",
            ),
        ];
        for (edit, state, says) in cases {
            for stands in ["applied", "removed", "no_phrase"] {
                let shown = with(&|f| {
                    everything(f);
                    f.stands = stands.into();
                    edit(f);
                });
                assert_eq!(shown.level, None, "{says}");
                assert!(shown.holds.is_empty(), "{says}");
                assert_eq!((shown.state, shown.summary.as_str()), (state, says));
            }
        }
    }

    /// A node that is held up is red whatever sync says (decision
    /// 2026-10-04 §10.1): its database is of a later version, or from
    /// before alpha.19 (decision 2026-11-10 (older kind), rule 6). Nothing
    /// asks whether sync is on first: a node that is held refuses the
    /// request that would say so, and the command then knows neither
    /// whether sync is on, nor what is mapped, nor where the device
    /// stands.
    #[test]
    fn a_node_that_is_held_up_is_red_whatever_sync_says() {
        for (by, says) in [
            (
                "later_database",
                "memory sync stopped: the database is from a later version",
            ),
            (
                "earlier_database",
                "memory sync stopped: the database is from before 0.2.0-alpha.19",
            ),
        ] {
            let held = |edit: &dyn Fn(&mut Facts)| {
                with(&|f| {
                    f.held = Some(by.into());
                    edit(f);
                })
            };
            let cases: [&dyn Fn(&mut Facts); 5] = [
                &|_| {},
                &|f| f.sync_enabled = false,
                &|f| {
                    f.sync_enabled = false;
                    f.mapped = 0;
                    f.folders = 0;
                },
                &|f| f.stands = "no_phrase".into(),
                // As the command has it beside a node that refuses every
                // request but that of its status.
                &|f| {
                    *f = Facts {
                        initialised: true,
                        running: true,
                        role: "personal".into(),
                        held: f.held.clone(),
                        ..Default::default()
                    }
                },
            ];
            for edit in cases {
                let shown = held(edit);
                assert_eq!(
                    (shown.level, shown.state),
                    (Some(Level::Red), State::Attention),
                    "{by}"
                );
                assert_eq!(shown.summary, says);
                assert!(whats(&shown).contains(&"held"), "{by}");
            }
            // With sync off it is all that holds.
            assert_eq!(whats(&held(&|f| f.sync_enabled = false)), ["held"]);
        }
    }

    /// What is about a person's devices holds wherever this device
    /// follows a phrase, with sync on or off, and with or without a
    /// folder mapped or a report (decision 2026-10-04 §10.1): red for a
    /// device that has stopped, with the state `attention`; amber for a
    /// removal that some device has not applied, an addition that nobody
    /// cleared, and a device that said it left. A device that maps
    /// nothing is still one of the person's. What is about folders needs
    /// sync on, something mapped and a report: none of it holds
    /// otherwise.
    #[test]
    fn what_is_about_a_persons_devices_holds_whatever_sync_says() {
        let wheres: [(Edit, &str); 4] = [
            (&|f| f.sync_enabled = false, "sync off"),
            (
                &|f| {
                    f.mapped = 0;
                    f.folders = 0;
                },
                "nothing mapped",
            ),
            (&|f| f.report_age_secs = None, "no report yet"),
            (
                &|f| {
                    f.sync_enabled = false;
                    f.mapped = 0;
                    f.folders = 0;
                    f.report_age_secs = None;
                },
                "none of the three",
            ),
        ];
        for (place, where_) in wheres {
            // Red, and `attention`: each way a device has stopped.
            for (stopped, what, says) in &RED[..5] {
                let shown = with(&|f| {
                    stopped(f);
                    place(f);
                });
                assert_eq!(
                    (shown.level, shown.state),
                    (Some(Level::Red), State::Attention),
                    "{says}, {where_}"
                );
                assert_eq!(shown.summary, *says, "{where_}");
                assert_eq!(whats(&shown), [*what], "{where_}");
            }
            // Amber: each of the five, alone, with the state as it is
            // without it.
            for (amber, what, says) in &AMBER[3..8] {
                let without = with(place);
                let shown = with(&|f| {
                    amber(f);
                    place(f);
                });
                assert_eq!(shown.level, Some(Level::Amber), "{says}, {where_}");
                assert_eq!(shown.summary, *says, "{where_}");
                assert_eq!(whats(&shown), [*what], "{where_}");
                assert_eq!(shown.state, without.state, "{where_}");
            }
            // Everything amber at once: a relay of another version, which
            // holds on any device, the five in their order, and nothing that
            // is about folders.
            let all = with(&|f| {
                for (edit, _, _) in AMBER {
                    edit(f);
                }
                place(f);
            });
            assert_eq!(whats(&all)[0], "relay_version", "{where_}");
            assert_eq!(whats(&all)[1..], OF_DEVICES, "{where_}");
            // A device that follows no phrase is no person's: none of
            // them holds there.
            let no_phrase = with(&|f| {
                for (edit, _, _) in AMBER {
                    edit(f);
                }
                place(f);
                f.stands = "no_phrase".into();
            });
            let held = whats(&no_phrase);
            assert!(
                OF_DEVICES.iter().all(|what| !held.contains(what)),
                "{where_}"
            );
        }
        // With sync off, the line says the first of them, and the state
        // is `off` still.
        let off = with(&|f| {
            f.sync_enabled = false;
            f.devices.added_not_cleared = 1;
        });
        assert_eq!(
            (off.state, off.level, off.summary.as_str()),
            (
                State::Off,
                Some(Level::Amber),
                "memory: a device was added. If you did not add it, remove it. If you did, run \
                 cordelia devices --clear."
            )
        );
        // Sync off with errors, conflicts and no relay:
        // nothing of folders holds, and the line says off.
        let off = with(&|f| {
            for (edit, _, _) in RED[9..16].iter().chain(&AMBER[1..3]).chain(&AMBER[8..]) {
                edit(f);
            }
            f.sync_enabled = false;
        });
        assert_eq!((off.level, off.state), (None, State::Off));
        assert!(off.holds.is_empty());
        assert_eq!(off.summary, "memory sync off");
        // Whether the values of secrets are looked for is not about folders
        // alone: a message is checked too.
        let off = with(&|f| {
            f.no_check_key = true;
            f.sync_enabled = false;
        });
        assert_eq!((off.level, off.state), (Some(Level::Red), State::Off));
        assert_eq!(whats(&off), ["no_check_key"]);
    }

    /// Where this device was answered with a change that it could not
    /// apply, the state is `attention`, and not `synced` (decision
    /// 2026-10-04 §10.1): it sends nothing and takes nothing until it
    /// can. So it is with sync off, and with nothing mapped; and a node
    /// that is held up, or a device that has stopped for good, says that
    /// first.
    #[test]
    fn a_device_that_could_not_apply_a_change_is_attention_and_not_synced() {
        let says = "memory sync stopped: this device could not use a change to your devices";
        let not_applied = |edit: &dyn Fn(&mut Facts)| {
            let mut f = synced();
            f.devices.not_applied = true;
            edit(&mut f);
            derive(&f)
        };
        assert_eq!(not_applied(&|_| {}), (State::Attention, says.into()));
        // One that this version cannot read is red too, and says to update
        // (decision 2026-12-24 (no clean break), rule 9).
        let not_read = with(&|f| {
            f.devices.not_applied = true;
            f.devices.change_not_read = true;
        });
        assert_eq!(whats(&not_read), ["stopped"]);
        assert_eq!(not_read.level, Some(Level::Red));
        assert_eq!(not_read.summary, NOT_READ_SAYS);
        assert_eq!(not_read.state, State::Attention);
        // So is a store that takes no write, though no change came.
        let no_write = with(&|f| {
            f.devices.not_applied = true;
            f.devices.takes_no_write = true;
        });
        assert_eq!(whats(&no_write), ["stopped"]);
        assert_eq!(no_write.level, Some(Level::Red));
        assert_eq!(no_write.summary, TAKES_NO_WRITE_SAYS);
        // And a device that is closed and has no room for the rest of a removal
        // (decision 2026-12-25 (full disk), rule 3): `cordelia renew` needs room
        // too.
        for stands in ["fork", "closed"] {
            let closed = with(&|f| {
                f.stands = stands.into();
                f.devices.short = cordelia_api::look::CLOSED_SHORT.into();
                f.devices.takes_no_write = true;
            });
            assert_eq!(whats(&closed), ["stopped"]);
            assert_eq!(closed.level, Some(Level::Red));
            assert_eq!(closed.summary, TAKES_NO_WRITE_SAYS);
        }
        assert_eq!(
            not_applied(&|f| f.sync_enabled = false),
            (State::Attention, says.into())
        );
        assert_eq!(
            not_applied(&|f| {
                f.mapped = 0;
                f.folders = 0;
            }),
            (State::Attention, says.into())
        );
        assert_eq!(
            not_applied(&|f| f.errors = vec!["x".into()]),
            (State::Attention, says.into())
        );
        assert_eq!(
            not_applied(&|f| f.stands = "fork".into()).1,
            "memory sync stopped: a device that you removed has the secret of each change that \
             includes this device"
        );
        assert_eq!(
            not_applied(&|f| f.held = Some("earlier_database".into())).1,
            "memory sync stopped: the database is from before 0.2.0-alpha.19"
        );
        // Without it, synced.
        assert_eq!(derive(&synced()).0, State::Synced);
    }

    /// The line and the level never disagree, and no state lost its
    /// highlight (decision 2026-10-04 §10.1). Over every pair of things
    /// that can be said of a node, with sync on and off, with and without
    /// a folder mapped, and under a phrase and under none: where the
    /// state is `attention`, either a level holds or the line and the bar
    /// draw as they did before there was a level, in red and `active`;
    /// with red the line is red and the bar `active`; with amber the line
    /// has amber's mark and the bar is not `active`; and with no level
    /// and another state nothing is highlighted.
    #[test]
    fn the_line_and_the_level_never_disagree() {
        let things: Vec<Edit> = RED
            .iter()
            .map(|(edit, _, _)| *edit)
            .chain(AMBER.iter().map(|(edit, _, _)| *edit))
            .chain(NO_LEVEL.iter().map(|(edit, _, _)| *edit))
            .chain([
                (&|f: &mut Facts| f.running = false) as Edit,
                &|f: &mut Facts| f.not_asked = true,
                &|f: &mut Facts| f.role = "relay".into(),
            ])
            .collect();
        let places: [Edit; 5] = [
            &|_| {},
            &|f| f.sync_enabled = false,
            &|f| {
                f.mapped = 0;
                f.folders = 0;
            },
            &|f| {
                if f.stands == "applied" {
                    f.stands = "no_phrase".into();
                }
            },
            &|f| {
                f.sync_enabled = false;
                if f.stands == "applied" {
                    f.stands = "no_phrase".into();
                }
            },
        ];
        let (mut seen, mut attention_alone) = (0, 0);
        for one in &things {
            for other in &things {
                for place in places {
                    let shown = with(&|f| {
                        one(f);
                        other(f);
                        place(f);
                    });
                    let line = line(shown.state, shown.level, "x", false);
                    let drawn: serde_json::Value =
                        serde_json::from_str(&bar(shown.state, shown.level, "x", &[])).unwrap();
                    let active = drawn["class"]
                        .as_array()
                        .is_some_and(|class| class.iter().any(|class| class == "active"));
                    let red = line.starts_with('▲');
                    match (shown.level, shown.state) {
                        (Some(Level::Red), _) => assert!(red && active, "{shown:?}"),
                        (Some(Level::Amber), _) => {
                            assert!(line.starts_with('◆') && !active, "{shown:?}")
                        }
                        (None, State::Attention) => {
                            attention_alone += 1;
                            assert!(red && active, "{shown:?}");
                        }
                        (None, _) => assert!(!red && !active, "{shown:?}"),
                    }
                    // With a level, the line says a thing of that level.
                    if let Some(level) = shown.level {
                        let first = shown.holds.iter().find(|holds| holds.level == Some(level));
                        assert_eq!(Some(&shown.summary), first.map(|holds| &holds.says));
                    }
                    seen += 1;
                }
            }
        }
        assert_eq!(seen, things.len() * things.len() * places.len());
        // A node that was not asked is `attention` with no level: it is
        // drawn as it always was.
        assert!(attention_alone > 0);
    }

    /// With nothing mapped, or with no report yet, there is no amber of
    /// folders: nothing would move anyway (decision 2026-10-04 §10.1).
    /// Red is red all the same: errors and a stalled cycle.
    #[test]
    fn with_nothing_mapped_or_no_report_yet_there_is_no_amber_of_folders() {
        let of_folders = |f: &mut Facts| {
            for (edit, _, _) in AMBER[1..3].iter().chain(&AMBER[8..]) {
                edit(f);
            }
        };
        let nothing_mapped = with(&|f| {
            of_folders(f);
            f.mapped = 0;
            f.folders = 0;
        });
        assert_eq!(nothing_mapped.level, None);
        assert!(nothing_mapped.holds.is_empty());
        assert_eq!(nothing_mapped.summary, "memory: nothing mapped");
        // No relay for six minutes with nothing mapped: no level, and
        // the line says that nothing is mapped.
        let no_relay = with(&|f| {
            f.mapped = 0;
            f.folders = 0;
            f.peers_hot = 0;
            f.no_relay_secs = Some(360);
        });
        assert_eq!((no_relay.level, no_relay.state), (None, State::Off));
        assert_eq!(no_relay.summary, "memory: nothing mapped");
        let no_report = with(&|f| {
            of_folders(f);
            f.report_age_secs = None;
        });
        assert_eq!(no_report.level, None);
        assert_eq!(no_report.summary, "memory sync starts");
        // Each thing of folders needs all three: with one of them
        // missing, none holds.
        for (edit, what, _) in AMBER[1..3].iter().chain(&AMBER[8..]) {
            for missing in [
                (&|f: &mut Facts| f.mapped = 0) as &dyn Fn(&mut Facts),
                &|f: &mut Facts| f.report_age_secs = None,
                &|f: &mut Facts| f.sync_enabled = false,
            ] {
                let shown = with(&|f| {
                    edit(f);
                    missing(f);
                });
                assert!(!whats(&shown).contains(what), "{what}");
            }
        }

        // Red with nothing mapped: errors, and a stalled cycle.
        for (edit, what) in [
            (
                (&|f: &mut Facts| f.errors = vec!["x".into()]) as &dyn Fn(&mut Facts),
                "errors",
            ),
            (
                &|f: &mut Facts| f.report_age_secs = Some(STALE_REPORT_SECS + 1),
                "stalled",
            ),
        ] {
            let shown = with(&|f| {
                of_folders(f);
                f.mapped = 0;
                f.folders = 0;
                edit(f);
            });
            assert_eq!(shown.level, Some(Level::Red), "{what}");
            assert_eq!(whats(&shown), [what]);
        }
    }

    /// A device that follows no phrase is red, and its state `attention`,
    /// only with sync on and something mapped (decision 2026-10-04
    /// §10.1): nothing it holds syncs until a person acts. With sync off,
    /// or nothing mapped, the state is what it would be without that, and
    /// the words still say it: "no recovery phrase yet".
    #[test]
    fn no_phrase_is_red_only_with_sync_on_and_something_mapped() {
        let no_phrase = |edit: &dyn Fn(&mut Facts)| {
            with(&|f| {
                f.stands = "no_phrase".into();
                edit(f);
            })
        };
        let new_install = "memory stays here because this device has no recovery phrase yet";
        let mapped = no_phrase(&|_| {});
        assert_eq!(
            (mapped.level, mapped.state, mapped.summary.as_str()),
            (Some(Level::Red), State::Attention, new_install)
        );
        // Nothing mapped: off, as it would be, and the words say it.
        let nothing = no_phrase(&|f| {
            f.mapped = 0;
            f.folders = 0;
        });
        assert_eq!(
            (nothing.level, nothing.state, nothing.summary.as_str()),
            (None, State::Off, new_install)
        );
        assert!(nothing.holds.is_empty());
        // Sync off: off, and the words say it; with something mapped,
        // and with nothing.
        for mapped in [2, 0] {
            let off = no_phrase(&|f| {
                f.sync_enabled = false;
                f.mapped = mapped;
            });
            assert_eq!(
                (off.level, off.state, off.summary.as_str()),
                (None, State::Off, new_install)
            );
        }
        // Nothing mapped and no report yet: starting, as it would be.
        let starting = no_phrase(&|f| {
            f.mapped = 0;
            f.folders = 0;
            f.report_age_secs = None;
        });
        assert_eq!(
            (starting.level, starting.state, starting.summary.as_str()),
            (None, State::Syncing, new_install)
        );
        // What needs the person with nothing mapped is said first.
        let error = no_phrase(&|f| {
            f.mapped = 0;
            f.errors = vec!["x".into()];
        });
        assert_eq!(
            (error.level, error.state, error.summary.as_str()),
            (Some(Level::Red), State::Attention, "memory sync error")
        );
    }

    /// A conflict and a file too large in a report whose folders do not
    /// sync: the state says them as the level does, and not "nothing
    /// mapped".
    #[test]
    fn the_state_says_a_conflict_where_no_folder_of_the_report_syncs() {
        let agree = |edit: &dyn Fn(&mut Facts), says: &str| {
            let mut f = synced();
            f.folders = 0;
            edit(&mut f);
            let shown = shown(&f);
            assert_eq!(derive(&f), (State::Attention, says.into()), "{f:?}");
            assert_eq!(
                (shown.level, shown.summary.as_str()),
                (Some(Level::Red), says)
            );
        };
        for mapped in [0, 1] {
            agree(
                &|f| {
                    f.mapped = mapped;
                    f.conflicts = vec!["x".into()];
                },
                "memory: 1 conflict",
            );
            agree(
                &|f| {
                    f.mapped = mapped;
                    f.too_large = vec!["a/memory/b.md".into()];
                },
                "memory: 1 file too large",
            );
        }
    }

    /// The waits (decision 2026-10-04 §10.1). No relay: none at four
    /// minutes, amber at six, by the node's own clock; none beside a node
    /// that does not say since when. A relay not known to hold the latest
    /// change: amber once it has lacked it for more than five minutes
    /// (decision 2026-10-19, rule 11). Names not yet in the new generation, or not yet
    /// sent: amber after more than five minutes, and the first of them
    /// for seven days from when the change was applied. A removal that some
    /// device has not applied: amber for its first seven days. A relay's
    /// refusal for room: while it is recent.
    #[test]
    fn what_passes_by_itself_is_amber_only_once_it_has_lasted() {
        let level = |edit: &dyn Fn(&mut Facts)| with(edit).level;
        let amber = Some(Level::Amber);
        let offline = |secs: Option<u64>| {
            level(&|f| {
                f.peers_hot = 0;
                f.no_relay_secs = secs;
            })
        };
        assert_eq!(offline(Some(240)), None);
        assert_eq!(offline(Some(300)), None);
        assert_eq!(offline(Some(301)), amber);
        assert_eq!(offline(Some(360)), amber);
        // A node that does not say since when: a missing relay gives no
        // level, however long it may have been.
        assert_eq!(offline(None), None);
        assert_eq!(
            with(&|f| {
                f.peers_hot = 0;
                f.no_relay_secs = Some(240);
            })
            .summary,
            "memory offline"
        );

        let without_latest =
            |secs: u64| level(&|f| f.devices.not_known_to_hold = lacking_for(&[secs]));
        assert_eq!(without_latest(10), None);
        assert_eq!(without_latest(300), None);
        assert_eq!(without_latest(301), amber);

        let not_listed = |secs: Option<u64>| {
            level(&|f| {
                f.devices.names_not_listed = 1;
                f.devices.applied_secs = secs;
            })
        };
        assert_eq!(not_listed(Some(300)), None);
        assert_eq!(not_listed(Some(301)), amber);
        assert_eq!(not_listed(None), None);
        // For seven days from when this device applied the change, and
        // no longer: a device in a drawer does not keep the line amber.
        let week = 7 * 24 * 60 * 60;
        assert_eq!(not_listed(Some(week)), amber);
        assert_eq!(not_listed(Some(week + 1)), None);
        assert_eq!(not_listed(Some(90 * 24 * 60 * 60)), None);
        // Names still to send are said then, where some wait.
        let both = with(&|f| {
            f.devices.names_not_listed = 1;
            f.devices.applied_secs = Some(week + 1);
            f.devices.names_to_go = 2;
            f.devices.to_go_secs = Some(400);
        });
        assert_eq!(both.summary, "memory: 2 names not yet sent");
        let to_go = |secs: Option<u64>| {
            level(&|f| {
                f.devices.names_to_go = 1;
                f.devices.to_go_secs = secs;
            })
        };
        assert_eq!(to_go(Some(2)), None);
        assert_eq!(to_go(Some(300)), None);
        assert_eq!(to_go(Some(301)), amber);
        assert_eq!(to_go(None), None);
        // What a carry holds with no folder, and has not yet sent: so
        // too, and on a machine that maps nothing, with sync off.
        let carried = |secs: Option<u64>| {
            level(&|f| {
                f.sync_enabled = false;
                f.mapped = 0;
                f.folders = 0;
                f.devices.names_to_go = 2;
                f.devices.carried_to_go = 2;
                f.devices.carried_to_go_secs = secs;
            })
        };
        assert_eq!(carried(Some(300)), None);
        assert_eq!(carried(Some(301)), amber);
        assert_eq!(carried(None), None);
        assert_eq!(level(&|f| f.devices.carried_to_go_secs = Some(900)), None);
        // Those names are said once: what is said of names still to send
        // is of the others.
        let both = with(&|f| {
            f.devices.names_to_go = 3;
            f.devices.to_go_secs = Some(400);
            f.devices.carried_to_go = 2;
            f.devices.carried_to_go_secs = Some(400);
        });
        let says: Vec<&str> = both.holds.iter().map(|h| h.says.as_str()).collect();
        assert_eq!(
            says,
            [
                "memory: 2 names copied over, not yet sent",
                "memory: 1 name not yet sent"
            ]
        );
        let only_carried = with(&|f| {
            f.devices.names_to_go = 2;
            f.devices.to_go_secs = Some(400);
            f.devices.carried_to_go = 2;
            f.devices.carried_to_go_secs = Some(400);
        });
        assert_eq!(whats(&only_carried), ["carried"]);
        // A time with nothing that waits is nothing.
        assert_eq!(level(&|f| f.devices.to_go_secs = Some(900)), None);
        assert_eq!(level(&|f| f.devices.applied_secs = Some(900)), None);

        let day = 24 * 60 * 60;
        let removal = |secs: u64| level(&|f| f.devices.removal_not_applied_secs = Some(secs));
        assert_eq!(removal(0), amber);
        assert_eq!(removal(7 * day), amber);
        assert_eq!(removal(7 * day + 1), None);

        // A head set aside by a device that goes on: amber for seven days
        // from when it was set aside (decision 2026-10-24 (removal), rule
        // 11), and said so.
        let set_aside = |secs: u64| level(&|f| f.devices.set_aside_secs = Some(secs));
        assert_eq!(set_aside(0), amber);
        assert_eq!(set_aside(7 * day), amber);
        assert_eq!(set_aside(7 * day + 1), None);
        let aside = with(&|f| f.devices.set_aside_secs = Some(60));
        assert_eq!(whats(&aside), ["set_aside"]);
        assert_eq!(
            aside.summary,
            "memory: this device put aside a change to your devices that another device made \
             separately"
        );
        // After a removal not yet applied by every device, and before a
        // device added since.
        let three = with(&|f| {
            f.devices.set_aside_secs = Some(60);
            f.devices.removal_not_applied_secs = Some(60);
            f.devices.added_not_cleared = 1;
        });
        assert_eq!(whats(&three), ["removal_not_applied", "set_aside", "added"]);

        let no_room = |ago: u64| level(&|f| f.devices.no_room_secs = vec![ago]);
        assert_eq!(no_room(0), amber);
        assert_eq!(no_room(NO_ROOM_STANDS_SECS), amber);
        assert_eq!(no_room(NO_ROOM_STANDS_SECS + 1), None);
        assert_eq!(level(&|f| f.devices.no_room_secs = vec![9_000, 20]), amber);
    }

    /// One clock says whether the cycle has stalled (decision 2026-10-04
    /// §10.1): for how long the node has stored no report, by its own
    /// clock, which does not run while the machine sleeps. A machine
    /// that wakes holds a report that is hours old by the wall clock,
    /// and is not stalled; and a cycle that has stored none for more
    /// than a minute of the node's own time has stalled, however fresh
    /// the wall clock makes its report. With no report at all, nothing
    /// has stalled: the cycle is starting.
    #[test]
    fn a_machine_that_wakes_is_not_stalled_for_the_time_it_slept() {
        let of = |age: Option<i64>, none_for: Option<u64>| {
            let shown = with(&|f| {
                f.report_age_secs = age;
                f.no_report_secs = none_for;
            });
            (shown.level, shown.state, shown.summary)
        };
        let synced = (None, State::Synced, "memory synced".to_string());
        let stalled = (
            Some(Level::Red),
            State::Attention,
            "memory sync stalled".to_string(),
        );
        // It slept for eight hours, and its last cycle was three
        // seconds of its own time ago.
        assert_eq!(of(Some(8 * 3_600), Some(3)), synced);
        assert_eq!(of(Some(8 * 3_600), Some(STALE_REPORT_SECS as u64)), synced);
        assert_eq!(
            of(Some(8 * 3_600), Some(STALE_REPORT_SECS as u64 + 1)),
            stalled
        );
        // The wall clock was set back: the report looks fresh, and no
        // cycle has stored one for two minutes.
        assert_eq!(of(Some(1), Some(120)), stalled);
        assert_eq!(of(Some(-500), Some(120)), stalled);
        // No report: starting, whatever the node says.
        assert_eq!(of(None, Some(900)).2, "memory sync starts");
        // A node that has just started beside a report of an earlier
        // run: it has stored none for as long as it has run.
        let just_started = with(&|f| {
            f.report_age_secs = Some(600);
            f.uptime_secs = Some(10);
            f.no_report_secs = Some(10);
        });
        assert_eq!(just_started.level, None);
        // A node that does not say is read as an earlier version read
        // it: by the report's age, and the node's start.
        assert_eq!(of(Some(8 * 3_600), None), stalled);
        assert_eq!(of(Some(3), None), synced);
    }

    /// Beside a node that does not say for how long it has stored no
    /// report, a cycle counts as stalled from the node's start (decision
    /// 2026-10-04 §10.1): a report that an earlier run stored does not
    /// make a node that has just started stalled, in the level or in the
    /// state.
    #[test]
    fn a_report_of_an_earlier_run_does_not_make_a_node_that_just_started_stalled() {
        let started = |up: Option<u64>| {
            with(&|f| {
                f.report_age_secs = Some(600);
                f.uptime_secs = up;
            })
        };
        let just = started(Some(10));
        assert_eq!((just.level, just.state), (None, State::Synced));
        assert_eq!(just.summary, "memory synced");
        let at_the_bound = started(Some(STALE_REPORT_SECS as u64));
        assert_eq!(at_the_bound.level, None);
        let later = started(Some(STALE_REPORT_SECS as u64 + 1));
        assert_eq!(
            (later.level, later.state),
            (Some(Level::Red), State::Attention)
        );
        assert_eq!(later.summary, "memory sync stalled");
        // A node that does not say for how long it has run: by the
        // report alone.
        assert_eq!(started(None).level, Some(Level::Red));
        // A report that is fresh is fresh.
        let fresh = with(&|f| f.uptime_secs = Some(10));
        assert_eq!(fresh.level, None);
    }

    /// The state is worked out as it was, whatever the level (decision
    /// 2026-10-04 §10.1), for a panel that draws from it alone: entries
    /// that relays refuse are `attention`, though the level is amber; and
    /// a node of another version does not change the state.
    #[test]
    fn the_state_is_as_it_was_whatever_the_level() {
        let of = |edit: &dyn Fn(&mut Facts)| {
            let shown = with(edit);
            (shown.state, shown.level)
        };
        assert_eq!(
            of(&|f| f.other_version = true),
            (State::Synced, Some(Level::Amber))
        );
        assert_eq!(
            of(&|f| {
                f.other_version = true;
                f.outbox_waiting = 2;
            }),
            (State::Syncing, Some(Level::Amber))
        );
        assert_eq!(
            of(&|f| {
                f.peers_hot = 0;
                f.no_relay_secs = Some(400);
            }),
            (State::Offline, Some(Level::Amber))
        );
        // Each thing of a person's devices leaves the state as it was.
        for (edit, what, _) in &AMBER[3..] {
            assert_eq!(of(edit), (State::Synced, Some(Level::Amber)), "{what}");
        }
        // And for every thing of the two lists, the state is what it is
        // with the level left out of account.
        for (edit, what, _) in RED.iter().chain(AMBER.iter()) {
            let mut f = synced();
            edit(&mut f);
            assert_eq!(shown(&f).state, derive(&f).0, "{what}");
        }
    }

    /// What a tooltip and the plain status say of a thing that holds,
    /// beside the line.
    #[test]
    fn what_holds_is_said_beside_the_line() {
        let detail = |level: Level, says: &str| Holds::new(level, "x", says, Acts::You).detail();
        assert_eq!(
            detail(Level::Red, "memory: 1 conflict"),
            "Needs you: 1 conflict"
        );
        assert_eq!(
            detail(Level::Red, "memory sync error"),
            "Needs you: sync error"
        );
        assert_eq!(
            detail(Level::Amber, "memory: no relay for 6 minutes"),
            "To know: no relay for 6 minutes"
        );
        assert_eq!(
            (Level::Red.as_str(), Level::Amber.as_str()),
            ("red", "amber")
        );
    }

    fn state(f: &Facts) -> (State, String) {
        derive(f)
    }

    #[test]
    fn a_connected_idle_device_is_synced() {
        assert_eq!(state(&synced()), (State::Synced, "memory synced".into()));
    }

    #[test]
    fn states_in_order_of_precedence() {
        let with = |edit: &dyn Fn(&mut Facts)| {
            let mut f = synced();
            edit(&mut f);
            state(&f)
        };
        assert_eq!(with(&|f| f.initialised = false).0, State::Uninitialised);
        assert_eq!(
            with(&|f| f.running = false),
            (State::Stopped, "memory: node stopped".into())
        );
        // A node that was not asked is not said to be stopped.
        let (not_asked, summary) = with(&|f| {
            f.running = false;
            f.not_asked = true;
        });
        assert_eq!(not_asked, State::Attention);
        assert!(summary.contains("not asked"), "{summary}");
        // Nor is one that did not answer in time, whether it was asked for
        // its status, or for its sync: that is not said to be off.
        let busy = (State::Busy, "memory: the node is busy".into());
        assert_eq!(
            with(&|f| {
                f.running = false;
                f.slow = true;
            }),
            busy
        );
        assert_eq!(
            with(&|f| {
                f.sync_enabled = false;
                f.stands = String::new();
                f.slow = true;
            }),
            busy
        );
        let not_set_up = with(&|f| {
            f.initialised = false;
            f.not_asked = true;
        });
        assert_eq!(not_set_up.0, State::Uninitialised);
        assert_eq!(
            with(&|f| f.sync_enabled = false),
            (State::Off, "memory sync off".into())
        );
        assert_eq!(
            with(&|f| f.errors = vec!["x".into()]),
            (State::Attention, "memory sync error".into())
        );
        assert_eq!(
            with(&|f| f.report_age_secs = None),
            (State::Syncing, "memory sync starts".into())
        );
        assert_eq!(
            with(&|f| f.report_age_secs = Some(STALE_REPORT_SECS + 1)),
            (State::Attention, "memory sync stalled".into())
        );
        // Sync is on, and nothing syncs: not an error, but not "synced".
        assert_eq!(
            with(&|f| f.folders = 0),
            (State::Off, "memory: nothing mapped".into())
        );
        assert_eq!(
            with(&|f| f.conflicts = vec!["a".into(), "b".into()]),
            (State::Attention, "memory: 2 conflicts".into())
        );
        // So does a file that has grown too large to sync.
        assert_eq!(
            with(&|f| f.too_large = vec!["a.md".into()]),
            (State::Attention, "memory: 1 file too large".into())
        );
        // A conflict needs the person even while offline.
        assert_eq!(
            with(&|f| {
                f.peers_hot = 0;
                f.conflicts = vec!["a".into()];
            }),
            (State::Attention, "memory: 1 conflict".into())
        );
        assert_eq!(
            with(&|f| f.peers_hot = 0),
            (State::Offline, "memory offline".into())
        );
        assert_eq!(
            with(&|f| {
                f.peers_hot = 0;
                f.outbox_waiting = 3;
            }),
            (State::Offline, "memory offline, 3 to send".into())
        );
        assert_eq!(
            with(&|f| f.outbox_waiting = 4),
            (State::Syncing, "memory: 4 to send".into())
        );
        assert_eq!(
            with(&|f| f.projects_waiting = 1),
            (State::Syncing, "memory: 1 folder to fetch".into())
        );
    }

    /// While folders are read for the first time, the line says how far that
    /// is, and says it before what is to send: with two relays, what one
    /// handed waits to go to the other (#489).
    #[test]
    fn a_first_read_says_how_far_it_is_and_comes_before_what_is_to_send() {
        let says = |folders: usize, files: u64, to_send: u64| {
            let mut f = synced();
            (f.projects_waiting, f.files_so_far) = (folders, files);
            f.outbox_waiting = to_send;
            let (state, says) = state(&f);
            assert_eq!(state, State::Syncing);
            says
        };
        let far = "memory: 3 folders to fetch, 412 files so far";
        assert_eq!(says(3, 412, 0), far);
        assert_eq!(says(3, 412, 3), far);
        assert_eq!(says(1, 1, 0), "memory: 1 folder to fetch, 1 file so far");
        // Nothing came yet, or the node does not say.
        assert_eq!(says(3, 0, 3), "memory: 3 folders to fetch");
        assert_eq!(says(0, 0, 3), "memory: 3 to send");
    }

    /// Only a device that has applied a statement publishes anything
    /// (decision 2026-10-04 §5.2). One that follows no phrase, or has
    /// stopped, is never said to be synced, whatever its last cycle
    /// listed and however many relays it reaches: the one is off, and the
    /// other needs the person.
    #[test]
    fn a_device_that_publishes_nothing_is_not_said_to_be_synced() {
        let stands = |stands: &str| {
            let mut f = synced();
            f.stands = stands.into();
            state(&f)
        };
        assert_eq!(stands("applied"), (State::Synced, "memory synced".into()));
        // A node that did not say where it stands is read as before.
        assert_eq!(stands(""), (State::Synced, "memory synced".into()));
        // With no phrase the state is `attention`, and it says that it
        // has no recovery phrase yet (decision 2026-10-04 §10.1).
        assert_eq!(
            stands("no_phrase"),
            (
                State::Attention,
                "memory stays here because this device has no recovery phrase yet".into()
            )
        );
        for (stopped, says) in [
            (
                "fork",
                "a device that you removed has the secret of each change that includes this device",
            ),
            ("removed", "this device was removed"),
            (
                "not_listed",
                "this device is not in the last change to your devices",
            ),
            (
                "not_opened",
                "this device could not open a change to your devices",
            ),
            (
                "closed",
                "a device that you removed still has the secret that this device uses",
            ),
        ] {
            assert_eq!(
                stands(stopped),
                (State::Attention, format!("memory sync stopped: {says}"))
            );
        }
        // The way on, by what the look says first (`short`), as `Devices:`
        // says it: none where this device itself was removed.
        use cordelia_api::look::{CLOSED_SHORT, REMOVED_AS_KNOWN_SHORT, short_why};
        let fork = short_why(cordelia_storage::person::State::Fork);
        for (stopped, short, says) in [
            (
                "closed",
                CLOSED_SHORT,
                "a device that you removed still has the secret that this device uses. Run \
                 cordelia renew.",
            ),
            ("closed", REMOVED_AS_KNOWN_SHORT, "this device was removed"),
            (
                "fork",
                CLOSED_SHORT,
                "a device that you removed still has the secret that this device uses. Run \
                 cordelia renew.",
            ),
            ("fork", REMOVED_AS_KNOWN_SHORT, "this device was removed"),
            (
                "fork",
                fork,
                "two changes to your devices were made separately. Run cordelia settle.",
            ),
        ] {
            let mut f = synced();
            f.stands = stopped.into();
            f.devices.short = short.into();
            assert_eq!(
                state(&f),
                (State::Attention, format!("memory sync stopped: {says}")),
                "{stopped} {short}"
            );
        }
        // With sync off, a device with no phrase is off, and still
        // says that it has none; one that has stopped needs the person
        // all the same.
        let mut f = synced();
        f.stands = "no_phrase".into();
        f.sync_enabled = false;
        assert_eq!(
            state(&f),
            (
                State::Off,
                "memory stays here because this device has no recovery phrase yet".into()
            )
        );
        f.stands = "removed".into();
        assert_eq!(
            state(&f),
            (
                State::Attention,
                "memory sync stopped: this device was removed".into()
            )
        );
    }

    /// A node that is held up is said to be so, ahead of everything that
    /// a running personal node says of its memory: it runs no cycle and
    /// no pass, with sync on or off (decision 2026-10-04 §10.1).
    #[test]
    fn a_node_that_is_held_up_needs_the_person_whatever_else_it_says() {
        let held = |by: &str, edit: &dyn Fn(&mut Facts)| {
            let mut f = synced();
            f.held = Some(by.into());
            edit(&mut f);
            state(&f)
        };
        let earlier = (
            State::Attention,
            "memory sync stopped: the database is from before 0.2.0-alpha.19".to_string(),
        );
        assert_eq!(held("earlier_database", &|_| {}), earlier);
        assert_eq!(
            held("earlier_database", &|f| f.sync_enabled = false),
            earlier
        );
        assert_eq!(
            held("earlier_database", &|f| f.stands = "no_phrase".into()),
            earlier
        );
        assert_eq!(
            held("earlier_database", &|f| f.errors = vec!["x".into()]),
            earlier
        );
        assert_eq!(
            held("later_database", &|f| f.sync_enabled = false),
            (
                State::Attention,
                "memory sync stopped: the database is from a later version".into()
            )
        );
        assert_eq!(
            held("something that a later node says", &|_| {}),
            (
                State::Attention,
                "memory sync stopped: the node cannot go on".into()
            )
        );
        // A node that is not running, or was not asked, says that first.
        assert_eq!(
            held("earlier_database", &|f| f.running = false).0,
            State::Stopped
        );
    }

    #[test]
    fn relays_report_their_peers() {
        let mut f = synced();
        f.role = "relay".into();
        f.sync_enabled = false;
        assert_eq!(state(&f), (State::Synced, "relay: 2 peers".into()));
        f.peers_hot = 0;
        assert_eq!(state(&f), (State::Offline, "relay: no peers".into()));
    }

    /// The line and the bar show a name in what they say as it is printed
    /// everywhere: only the colour acts on the terminal, and a line end in
    /// a name makes no line of the tooltip.
    #[test]
    fn the_line_and_the_bar_show_a_name_as_it_is_printed() {
        let says = "memory: a\u{1b}[8m\u{9b}\nb";
        assert_eq!(
            line(State::Synced, None, says, true),
            "\x1b[32m● memory: a\\u{1b}[8m\\u{9b}\\nb\x1b[0m"
        );
        let bar = bar(State::Synced, None, says, &[says.to_string()]);
        let bar: serde_json::Value = serde_json::from_str(&bar).unwrap();
        assert_eq!(
            bar["tooltip"],
            "Cordelia: memory: a\\u{1b}[8m\\u{9b}\\nb\nmemory: a\\u{1b}[8m\\u{9b}\\nb"
        );
    }

    /// The tooltip is markup, as Waybar takes one: a name that holds a
    /// `<` or a `&` is text in it, and none can make it one that is not
    /// valid, which Waybar does not show at all.
    #[test]
    fn a_name_is_text_in_the_tooltips_markup() {
        let bar = bar(
            State::Attention,
            Some(Level::Red),
            "memory: 1 conflict",
            &["Conflict: R&D.md".into(), "phone <work> &lt;".into()],
        );
        let bar: serde_json::Value = serde_json::from_str(&bar).unwrap();
        assert_eq!(
            bar["tooltip"],
            "Cordelia: memory: 1 conflict\nConflict: R&amp;D.md\nphone &lt;work&gt; &amp;lt;"
        );
    }

    #[test]
    fn lines_are_marked_and_optionally_coloured() {
        assert_eq!(
            line(State::Synced, None, "memory synced", false),
            "● memory synced"
        );
        assert_eq!(
            line(
                State::Attention,
                Some(Level::Red),
                "memory: 1 conflict",
                true
            ),
            "\x1b[31m▲ memory: 1 conflict\x1b[0m"
        );
        assert_eq!(line(State::Uninitialised, None, "x", true), "");
        assert_eq!(line(State::Uninitialised, Some(Level::Red), "x", true), "");
    }

    /// In the line's colours, amber has a mark of its own (decision
    /// 2026-10-04 §10.1): "sending" is drawn yellow, and amber must not
    /// look like it. Red has the mark that attention has. With no level
    /// the mark goes by the state, as it always did.
    #[test]
    fn amber_has_a_mark_of_its_own_in_the_line() {
        let amber = line(State::Attention, Some(Level::Amber), "x", false);
        let sending = line(State::Syncing, None, "x", false);
        let red = line(State::Attention, Some(Level::Red), "x", false);
        assert_eq!(amber, "◆ x");
        assert_eq!(sending, "◐ x");
        assert_eq!(red, "▲ x");
        // Whatever the state, the level's mark.
        for state in [
            State::Synced,
            State::Syncing,
            State::Offline,
            State::Attention,
            State::Off,
        ] {
            assert_eq!(line(state, Some(Level::Amber), "x", false), "◆ x");
            assert_eq!(
                line(state, Some(Level::Amber), "x", true),
                "\x1b[33m◆ x\x1b[0m"
            );
            assert_eq!(
                line(state, Some(Level::Red), "x", true),
                "\x1b[31m▲ x\x1b[0m"
            );
        }
        // With no level: by the state.
        let marks: Vec<String> = [
            State::Synced,
            State::Syncing,
            State::Offline,
            State::Attention,
            State::Off,
            State::Busy,
            State::Stopped,
        ]
        .into_iter()
        .map(|state| line(state, None, "x", false))
        .collect();
        assert_eq!(marks, ["● x", "◐ x", "○ x", "▲ x", "○ x", "◐ x", "○ x"]);
    }

    #[test]
    fn bars_get_an_icon_a_tooltip_and_the_state_as_class() {
        let v: serde_json::Value = serde_json::from_str(&bar(
            State::Synced,
            None,
            "memory synced",
            &["Relays: 2 connected".into()],
        ))
        .unwrap();
        assert_eq!(v["text"], "\u{f09d1}");
        assert_eq!(v["tooltip"], "Cordelia: memory synced\nRelays: 2 connected");
        assert_eq!(v["class"], "synced");

        assert_eq!(bar(State::Uninitialised, None, "x", &[]), "");
        assert_eq!(bar(State::Uninitialised, Some(Level::Red), "x", &[]), "");
    }

    /// The bar form carries a class for each level, after the state's
    /// (decision 2026-10-04 §10.1). `active`, which Omarchy's bar
    /// highlights, goes with red, and never with amber; and with no
    /// level it goes with the state `attention`, as it did before there
    /// was a level. Each level has an icon of its own.
    #[test]
    fn the_bar_has_a_class_for_each_level_and_active_with_red_or_attention() {
        let of = |state: State, level: Option<Level>| -> serde_json::Value {
            serde_json::from_str(&bar(state, level, "x", &[])).unwrap()
        };
        let red = of(State::Attention, Some(Level::Red));
        assert_eq!(
            red["class"],
            serde_json::json!(["attention", "red", "active"])
        );
        assert_eq!(red["text"], "\u{f0026}");
        let amber = of(State::Attention, Some(Level::Amber));
        assert_eq!(amber["class"], serde_json::json!(["attention", "amber"]));
        assert_eq!(amber["text"], "\u{f002a}");
        assert_ne!(amber["text"], red["text"]);
        // Whatever the state is, the level's classes follow it.
        assert_eq!(
            of(State::Offline, Some(Level::Amber))["class"],
            serde_json::json!(["offline", "amber"])
        );
        assert_eq!(
            of(State::Synced, Some(Level::Red))["class"],
            serde_json::json!(["synced", "red", "active"])
        );
        // With no level: the state alone, and `active` with `attention`
        // and no other state.
        for state in [
            State::Synced,
            State::Syncing,
            State::Offline,
            State::Off,
            State::Busy,
            State::Stopped,
        ] {
            assert_eq!(of(state, None)["class"], state.as_str());
        }
        assert_eq!(
            of(State::Attention, None)["class"],
            serde_json::json!(["attention", "active"])
        );
        assert_eq!(of(State::Attention, None)["text"], "\u{f0026}");
    }

    #[test]
    fn ages_read_naturally() {
        assert_eq!(ago(5), "just now");
        assert_eq!(ago(200), "3m ago");
        assert_eq!(ago(7300), "2h ago");
        assert_eq!(ago(200_000), "2d ago");
    }

    /// Messages never hold a level or change the line (decision 2026-10-09
    /// §8, C13, property 15): a node's status with a thousand unread, a
    /// thousand waiting and a relay that refuses the messages channel for
    /// room gives the same facts, `state`, `level`, `summary`, `holds`,
    /// line and bar as one with none, and as one that says nothing of
    /// messages. Both from a device that is synced and from one that waits.
    #[test]
    fn messages_never_hold_a_level_or_change_the_line() {
        let messages = |n: u64| {
            serde_json::json!({
                "unread_by_an_agent": n,
                "unread_by_a_person": n,
                "waiting": n,
                "refused_for_room": n,
                "filled_by": (n > 0).then(|| serde_json::json!({ "label": "laptop", "entries": n })),
                "held_back": n,
                "overwritten": n,
                "no_place": n > 0,
            })
        };
        for (waiting, peers) in [(0, 2), (3, 2), (0, 0)] {
            let live = |with: Option<serde_json::Value>| {
                let mut live = serde_json::json!({
                    "status": "running",
                    "version": env!("CARGO_PKG_VERSION"),
                    "uptime_secs": 3_600,
                    "peers_hot": peers,
                    "outbox_waiting": waiting,
                    "no_relay_secs": (peers == 0).then_some(4_000),
                });
                if let Some(with) = with {
                    live["messages"] = with;
                }
                live
            };
            let seen = |live: serde_json::Value| {
                let mut f = synced();
                running(&mut f, &live);
                let shown = shown(&f);
                let line = line(shown.state, shown.level, &shown.summary, false);
                let bar = bar(shown.state, shown.level, &shown.summary, &[]);
                (format!("{f:?}"), shown, line, bar)
            };
            let none = seen(live(None));
            assert_eq!(seen(live(Some(messages(0)))), none, "{waiting} {peers}");
            assert_eq!(seen(live(Some(messages(1000)))), none, "{waiting} {peers}");
        }
        // The control: what waits of the device's own is a fact.
        let mut f = synced();
        running(&mut f, &serde_json::json!({ "outbox_waiting": 1000 }));
        assert_eq!(f.outbox_waiting, 1000);
    }

    // ── Agents held for their person (decision 2026-10-25, rule 4) ───

    const ONE_PAIR_HELD: &str =
        "your agents wait for you to read their messages. Run cordelia msg log.";

    /// Pairs of agents held for their person are amber, named
    /// `messages_held`, in words with "you" as the subject, the same for
    /// one pair and for more: the count is the JSON's. Taken from `held_pairs` of
    /// the node's `messages`, and from nothing else of it; with sync on or
    /// off and with or without a folder mapped. The status line shows it
    /// as it shows any amber.
    #[test]
    fn agents_held_for_their_person_are_amber() {
        assert_eq!(MESSAGES_HOLD, "messages_held");
        let one = with(&|f| f.held_pairs = 1);
        assert_eq!(one.level, Some(Level::Amber));
        assert_eq!(whats(&one), [MESSAGES_HOLD]);
        assert_eq!(one.summary, ONE_PAIR_HELD);
        let two = with(&|f| f.held_pairs = 2);
        assert_eq!(two.summary, ONE_PAIR_HELD);
        assert_eq!(MESSAGES_HELD_SAYS, ONE_PAIR_HELD);
        assert_eq!(with(&|f| f.held_pairs = 0).level, None);
        for edit in [(&|f: &mut Facts| f.sync_enabled = false) as Edit, &|f| {
            f.mapped = 0
        }] {
            let shown = with(&|f| {
                edit(f);
                f.held_pairs = 1;
            });
            assert_eq!(shown.level, Some(Level::Amber), "{shown:?}");
            assert_eq!(shown.holds.last().unwrap().what, MESSAGES_HOLD);
        }
        // The status line: amber's mark and the words.
        assert_eq!(
            line(one.state, one.level, &one.summary, false),
            format!("◆ {ONE_PAIR_HELD}")
        );
        // From the node's status.
        let mut f = synced();
        let live = serde_json::json!({ "messages": { "held_pairs": 3, "unread_by_a_person": 40 } });
        running(&mut f, &live);
        assert_eq!(f.held_pairs, 3);
        running(&mut f, &serde_json::json!({}));
        assert_eq!(f.held_pairs, 0);
    }

    /// It ranks below every hold about the person's devices and memory,
    /// red and amber: beside each, the level and the line are what that
    /// one alone gives, and the hold of agents comes last among the holds,
    /// so that it hides none of them. But for a relay of another version, which
    /// hides nothing at all while another relay is connected.
    #[test]
    fn agents_held_rank_below_every_hold_of_devices_and_memory() {
        let past = channel_of(12 * 1024 * 1024, 0, WORD);
        let mut edits: Vec<Edit> = RED.iter().map(|(edit, _, _)| *edit).collect();
        edits.extend(AMBER[1..].iter().map(|(edit, _, _)| *edit));
        let shared: Edit = &|f| {
            f.devices.removed_holds_shared = vec![HeldShared::default()];
            f.devices.removed_holds_shared_secs = Some(60);
        };
        edits.push(shared);
        let mut checked = 0;
        for edit in edits {
            let alone = with(edit);
            let both = with(&|f| {
                edit(f);
                f.held_pairs = 1;
            });
            assert_eq!(both.level, alone.level, "{alone:?}");
            assert_eq!(both.summary, alone.summary, "{alone:?}");
            if alone.level.is_some() {
                let (last, before) = both.holds.split_last().unwrap();
                assert_eq!(last.what, MESSAGES_HOLD, "{both:?}");
                assert_eq!(before, &alone.holds[..], "{both:?}");
                checked += 1;
            }
        }
        assert!(checked >= RED.len() + AMBER.len() - 1, "{checked}");
        // The personal channel past its line, first among the amber.
        let both = with(&|f| {
            f.channel = Some(past.clone());
            f.held_pairs = 2;
        });
        assert_eq!(both.summary, NAMES_FILL);
        assert_eq!(whats(&both), ["channel_nearly_full", MESSAGES_HOLD]);
        // A red hold and a memory hold together: red decides, and the
        // hold of agents is still last, amber.
        let all = with(&|f| {
            f.conflicts = vec!["notes.md".into()];
            f.other_version = true;
            f.held_pairs = 1;
        });
        assert_eq!(all.level, Some(Level::Red));
        assert_eq!(all.summary, "memory: 1 conflict");
        assert_eq!(whats(&all), ["conflicts", "other_version", MESSAGES_HOLD]);
        assert_eq!(all.holds.last().unwrap().level, Some(Level::Amber));
    }

    // ── A relay out of reach (decision 2026-10-19, rule 11) ──────────

    /// Relays that have lacked the change for these seconds, with no
    /// answer said of them.
    fn lacking_for(secs: &[u64]) -> Vec<NotKnown> {
        secs.iter()
            .map(|secs| NotKnown {
                lacking_secs: *secs,
                said_secs: None,
                out_of_reach: false,
            })
            .collect()
    }

    const NOT_KNOWN: &str = "memory: a relay may not have the latest change to your devices";

    /// A relay that lacks the change for more than five minutes.
    fn lacking(f: &mut Facts) {
        f.devices.not_known_to_hold = lacking_for(&[301]);
        f.devices.known_since_secs = Some(400);
    }

    /// A relay not known to hold the latest change is amber connected or
    /// not, with sync on or off, with or without a folder mapped and a
    /// report: wherever the device follows a phrase, as the other amber of
    /// a person's devices (decision 2026-10-19, rule 11).
    #[test]
    fn a_relay_that_lacks_the_change_is_amber_connected_or_not_with_sync_on_or_off() {
        let places: [Edit; 6] = [
            &|_| {},
            &|f| f.sync_enabled = false,
            &|f| {
                f.mapped = 0;
                f.folders = 0;
            },
            &|f| f.report_age_secs = None,
            // No relay connected at all.
            &|f| {
                f.peers_hot = 0;
                f.no_relay_secs = Some(60);
            },
            &|f| {
                f.sync_enabled = false;
                f.mapped = 0;
                f.report_age_secs = None;
                f.peers_hot = 0;
            },
        ];
        for (n, place) in places.iter().enumerate() {
            let shown = with(&|f| {
                lacking(f);
                place(f);
            });
            assert_eq!(shown.level, Some(Level::Amber), "{n}");
            assert_eq!(shown.summary, NOT_KNOWN, "{n}");
            // Not where the device follows no phrase.
            let alone = with(&|f| {
                lacking(f);
                place(f);
                f.stands = "no_phrase".into();
            });
            assert!(!whats(&alone).contains(&"relay_without_latest"), "{n}");
        }
        // Not before five minutes.
        let soon = with(&|f| {
            lacking(f);
            f.devices.not_known_to_hold = lacking_for(&[300, 12]);
        });
        assert_eq!(soon.level, None);
        // Each that has lacked it for long enough is counted.
        let two = with(&|f| {
            lacking(f);
            f.devices.not_known_to_hold = lacking_for(&[400, 12, 900]);
        });
        assert_eq!(
            two.summary,
            "memory: some relays may not have the latest change to your devices"
        );
    }

    /// For seven days from the latest of when this device came to keep the
    /// change entry, when this version first started on it, and the
    /// relay's latest answer about the entry, and then not (decision
    /// 2026-10-19, rule 11): after that it is in `cordelia devices` only. A
    /// node that does not say since when is not cut short: the amber errs
    /// toward being said.
    #[test]
    fn for_seven_days_and_then_not() {
        let week = 7 * 24 * 60 * 60;
        let since = |secs: Option<u64>| {
            with(&|f| {
                lacking(f);
                f.devices.known_since_secs = secs;
            })
        };
        assert_eq!(since(Some(week)).summary, NOT_KNOWN);
        assert_eq!(since(Some(week + 1)).level, None);
        assert_eq!(since(Some(90 * 24 * 60 * 60)).level, None);
        assert_eq!(since(None).summary, NOT_KNOWN);
        // A relay that answers that it lacks the entry long after it came
        // to be kept is said for seven days from that answer.
        let said = |secs: Option<u64>| {
            with(&|f| {
                lacking(f);
                f.devices.known_since_secs = Some(30 * 24 * 60 * 60);
                f.devices.not_known_to_hold[0].said_secs = secs;
            })
        };
        assert_eq!(said(Some(60)).summary, NOT_KNOWN);
        assert_eq!(said(Some(week)).summary, NOT_KNOWN);
        assert_eq!(said(Some(week + 1)).level, None);
        assert_eq!(said(None).level, None);
        // Once it is no longer said, what came after it is.
        let after = with(&|f| {
            lacking(f);
            f.devices.known_since_secs = Some(week + 1);
            f.devices.no_room_secs = vec![30];
        });
        assert_eq!(after.summary, "memory: a relay has no room");
    }

    /// Its place (decision 2026-10-19, rule 11): after names carried, not
    /// yet sent, and so after every other amber of a person's devices, and
    /// before the amber of folders after it. A device added since, or one
    /// that left, is not hidden by it; "a relay has no room" is, and the
    /// tooltip says both.
    #[test]
    fn its_place_is_after_names_carried() {
        let all = with(&|f| {
            for (edit, _, _) in &AMBER[3..] {
                edit(f);
            }
        });
        let whats = whats(&all);
        let at = |what: &str| whats.iter().position(|w| *w == what).unwrap();
        assert_eq!(at("relay_without_latest"), at("carried") + 1, "{whats:?}");
        assert!(
            at("relay_without_latest") < at("relay_no_room"),
            "{whats:?}"
        );
        assert!(at("relay_without_latest") < at("names"), "{whats:?}");
        for (edit, what, says) in &AMBER[3..7] {
            let shown = with(&|f| {
                lacking(f);
                edit(f);
            });
            assert_eq!(shown.summary, *says, "{what}");
        }
        let no_room = with(&|f| {
            lacking(f);
            f.devices.no_room_secs = vec![30];
        });
        assert_eq!(no_room.summary, NOT_KNOWN);
        let details: Vec<String> = no_room.holds.iter().map(Holds::detail).collect();
        assert_eq!(
            details,
            [
                "To know: a relay may not have the latest change to your devices",
                "To know: a relay has no room",
            ]
        );
    }

    /// A relay that holds the change and is out of reach is amber only
    /// while another relay is reached, only with sync on, a folder mapped
    /// and a report, as "no relay" is, and last among the amber (decision
    /// 2026-10-19, rule 11). Where no relay is reached, it is not said.
    #[test]
    fn a_relay_out_of_reach_is_amber_last_only_with_folders_and_only_with_one_reached() {
        let out = |f: &mut Facts| {
            f.devices.out_of_reach_secs = vec![61];
            f.devices.one_reached = true;
        };
        let shown = with(&out);
        assert_eq!(shown.level, Some(Level::Amber));
        assert_eq!(shown.summary, "memory: a relay out of reach for 2 minutes");
        // Its minutes are rounded up: never none.
        for (secs, says) in [(0, "1 minute"), (60, "1 minute"), (420, "7 minutes")] {
            let shown = with(&|f| {
                out(f);
                f.devices.out_of_reach_secs = vec![secs];
            });
            let line = format!("memory: a relay out of reach for {says}");
            assert_eq!(shown.summary, line, "{secs}");
        }
        let two = with(&|f| {
            out(f);
            f.devices.out_of_reach_secs = vec![61, 4000];
        });
        assert_eq!(two.summary, "memory: 2 relays out of reach");
        let places: [Edit; 4] = [
            &|f| f.devices.one_reached = false,
            &|f| f.sync_enabled = false,
            &|f| {
                f.mapped = 0;
                f.folders = 0;
            },
            &|f| f.report_age_secs = None,
        ];
        for (n, place) in places.iter().enumerate() {
            let shown = with(&|f| {
                out(f);
                place(f);
            });
            assert!(!whats(&shown).contains(&"relay_out_of_reach"), "{n}");
        }
        // With no relay reached, "no relay" is said, and this is not.
        let none = with(&|f| {
            out(f);
            f.devices.one_reached = false;
            f.peers_hot = 0;
            f.no_relay_secs = Some(400);
        });
        assert_eq!(whats(&none), ["no_relay"]);
        // Last: after every other amber, which it hides nothing of.
        for (edit, what, says) in &AMBER[1..12] {
            let shown = with(&|f| {
                out(f);
                edit(f);
            });
            assert_eq!(shown.summary, *says, "{what}");
            assert_eq!(whats(&shown).last(), Some(&"relay_out_of_reach"), "{what}");
        }
    }

    /// **The line says that a relay is out of reach where every relay it
    /// counts is** (decision 2026-10-24, rule 7): two relays out of reach
    /// and lacking the change; one of each, by the count and how many are
    /// out of reach; one alone. The count, its place and its five minutes
    /// do not change, and a relay that holds the change and is out of
    /// reach still gives "a relay out of reach for <m> minutes", last.
    #[test]
    fn the_line_says_out_of_reach_where_every_relay_it_counts_is() {
        let out_of = |out: &[bool]| -> Vec<NotKnown> {
            out.iter()
                .map(|out| NotKnown {
                    lacking_secs: 400,
                    said_secs: None,
                    out_of_reach: *out,
                })
                .collect()
        };
        let with_relays = |out: &[bool]| {
            with(&|f| {
                lacking(f);
                f.devices.not_known_to_hold = out_of(out);
            })
        };
        assert_eq!(
            with_relays(&[true, true]).summary,
            "memory: some relays are out of reach and may not have the latest change to your \
             devices"
        );
        assert_eq!(
            with_relays(&[true, false]).summary,
            "memory: some relays may not have the latest change to your devices, and one of them \
             is out of reach"
        );
        assert_eq!(
            with_relays(&[true]).summary,
            "memory: a relay is out of reach and may not have the latest change to your devices"
        );
        assert_eq!(with_relays(&[false]).summary, NOT_KNOWN);
        assert_eq!(
            with_relays(&[false, false]).summary,
            "memory: some relays may not have the latest change to your devices"
        );
        // Not before five minutes, out of reach or not.
        let soon = with(&|f| {
            lacking(f);
            f.devices.not_known_to_hold = out_of(&[true]);
            f.devices.not_known_to_hold[0].lacking_secs = 300;
        });
        assert_eq!(soon.level, None);
        // Its place is as before, and the warning of a relay that holds the
        // change and is out of reach is still last.
        let both = with(&|f| {
            lacking(f);
            f.devices.not_known_to_hold = out_of(&[true]);
            f.devices.out_of_reach_secs = vec![61];
            f.devices.one_reached = true;
        });
        assert_eq!(
            both.summary,
            "memory: a relay is out of reach and may not have the latest change to your devices"
        );
        assert_eq!(whats(&both), ["relay_without_latest", "relay_out_of_reach"]);
        assert_eq!(
            both.holds.last().unwrap().says,
            "memory: a relay out of reach for 2 minutes"
        );
    }

    /// A relay that is reached and has let no read of everything end for
    /// fifteen minutes is amber, after everything else (decision 2026-10-19 §4, rule
    /// 15): with folders, as a relay out of reach is, and whether or not it
    /// is the only relay. More than one is counted.
    #[test]
    fn a_relay_that_never_lets_a_read_end_is_amber_last_and_only_with_folders() {
        let short = |f: &mut Facts| f.devices.reads_short = 2;
        let shown = with(&short);
        assert_eq!(shown.level, Some(Level::Amber));
        assert_eq!(
            shown.summary,
            "memory: 2 relays do not give this device everything"
        );
        let places: [Edit; 3] = [
            &|f| f.sync_enabled = false,
            &|f| {
                f.mapped = 0;
                f.folders = 0;
            },
            &|f| f.report_age_secs = None,
        ];
        for (n, place) in places.iter().enumerate() {
            let shown = with(&|f| {
                short(f);
                place(f);
            });
            assert!(!whats(&shown).contains(&"relay_reads_short"), "{n}");
        }
    }

    /// **With another relay connected, a relay of another version hides no other
    /// line** (decision 2026-12-24 (no clean break), rule 8): everything still
    /// syncs, and it can last for good, as where the relay is somebody else's.
    /// Beside each other amber, a device that was added among them, the line
    /// says that one, and lists this last. Alone, it is said.
    #[test]
    fn a_relay_of_another_version_hides_no_other_line_while_a_relay_is_connected() {
        let (its, _, alone) = AMBER[0];
        assert_eq!(with(its).summary, alone);
        for (edit, what, says) in &AMBER[1..] {
            let shown = with(&|f| {
                its(f);
                edit(f);
            });
            match *what {
                // None is connected: it says why.
                "no_relay" => assert_eq!(whats(&shown), ["relay_version", "no_relay"]),
                _ => {
                    assert_eq!(shown.summary, *says, "{what}");
                    assert_eq!(whats(&shown).last(), Some(&"relay_version"), "{what}");
                }
            }
        }
        // Nor what the person's agents, or a repository, wait for.
        let shown = with(&|f| {
            its(f);
            f.held_pairs = 1;
        });
        assert_eq!(shown.summary, MESSAGES_HELD_SAYS);
    }

    /// A relay that refuses this device's version is said at once, whatever is
    /// mapped (decision 2026-12-24 (no clean break), rule 8): with no relay
    /// connected, before the line which says only that there is none. It says to update this device, and the relay only where
    /// it is not one that comes with Cordelia. The node says which relay; a
    /// name in it that is not printable is made so.
    #[test]
    fn a_relay_of_another_version_is_amber_at_once_and_says_to_update() {
        let live = |own: bool| {
            serde_json::json!({
                "version": env!("CARGO_PKG_VERSION"), "peers_hot": 0, "no_relay_secs": 360,
                "relays_of_another_version": [{ "relay": "a\u{1b}[8m.example:9474", "own": own }],
            })
        };
        let places: [Edit; 3] = [&|_| {}, &|f| f.sync_enabled = false, &|f| {
            f.mapped = 0;
            f.folders = 0;
            f.stands = "no_phrase".into();
        }];
        for place in places {
            for own in [false, true] {
                let shown = with(&|f| {
                    running(f, &live(own));
                    place(f);
                });
                assert_eq!(whats(&shown)[0], "relay_version", "{:?}", whats(&shown));
                assert_eq!(shown.level, Some(Level::Amber));
                let or_there = if own { ", or on the relay" } else { "" };
                assert_eq!(
                    shown.holds[0].says,
                    format!(
                        "memory: a\\u{{1b}}[8m.example:9474 and this device run versions that do \
                         not work together. Update Cordelia on this device{or_there}."
                    )
                );
            }
        }
        // A node of a version before says nothing of it.
        let quiet = with(&|f| {
            running(
                f,
                &serde_json::json!({ "version": env!("CARGO_PKG_VERSION") }),
            )
        });
        assert!(!whats(&quiet).contains(&"relay_version"));
    }

    /// The two records of 2026-10-19 place their amber lines together: the
    /// personal channel past the line first among every amber line (names
    /// at the limit, §2, rule 3); a relay not known to hold the latest
    /// change right after names carried, not yet sent; and last a relay out
    /// of reach, and one that never lets a read end (a relay out of reach,
    /// rules 11 and 15). With everything amber at once, each is where its
    /// record puts it, and the line says the first.
    #[test]
    fn the_lines_of_both_records_keep_their_places_together() {
        let past = channel_of(12 * 1024 * 1024, 0, WORD);
        let all = with(&|f| {
            f.channel = Some(past.clone());
            for (edit, _, _) in AMBER {
                edit(f);
            }
        });
        let order = whats(&all);
        let at = |what: &str| order.iter().position(|w| *w == what).unwrap();
        assert_eq!(order[0], "channel_nearly_full", "{order:?}");
        assert_eq!(all.summary, NAMES_FILL);
        assert_eq!(at("relay_without_latest"), at("carried") + 1, "{order:?}");
        let last = ["relay_out_of_reach", "relay_reads_short"];
        assert_eq!(order[order.len() - 2..], last, "{order:?}");
        // Each of the relay's lines alone beside the warning: after it.
        for edit in [
            (&|f: &mut Facts| f.devices.not_known_to_hold = lacking_for(&[400])) as Edit,
            &|f| {
                f.devices.out_of_reach_secs = vec![420];
                f.devices.one_reached = true;
            },
        ] {
            let shown = with(&|f| {
                f.channel = Some(past.clone());
                edit(f);
            });
            assert_eq!(whats(&shown)[0], "channel_nearly_full");
            assert_eq!(shown.summary, NAMES_FILL);
        }
    }

    // ── A shared channel (decision 2026-10-10 §9) ────────────────────

    /// A moment `secs` seconds before `now`, in RFC 3339.
    fn before(now: i64, secs: i64) -> String {
        chrono::DateTime::from_timestamp(now - secs, 0)
            .unwrap()
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
    }

    /// The `shared` object of a status with every field at its worst, as a
    /// shared channel can make it, and `holds` as its removed devices.
    fn shared_at_its_worst(holds: serde_json::Value) -> serde_json::Value {
        let n = 1_000;
        let channel = serde_json::json!({
            "id": "00", "name": "review-with-alice", "words": "able bake cold dune",
            "keys": n, "labelled": n, "new_since_written": n, "not_moved_yet": n,
            "unread_by_an_agent": n, "unread_by_a_person": n, "held_back": n,
            "beyond_shown": n, "subscribed": ["github.com/owner/repo"], "waiting": n,
            "not_stored": n, "refused_for_room": n,
            "refused_keys": [{ "key": "cordelia_pk1x", "words": "a b c d e f",
                               "first_refused": "2026-10-01T00:00:00Z", "bytes": n }],
            "rows_let_go": n, "refused_at_a_relay": n, "reached": false,
            "relays": [{ "relay": "relay.example.org:9474", "words": "a b c d",
                         "connected": false, "not_reached": "not_own" }],
            "offers": [{ "fault": "held" }], "also_a_name": true,
        });
        // Each line a repository's view says that is not amber, as rule 6
        // has them (decision 2026-11-06 (joining)), and one whose `amber`
        // is not the value true.
        let plain = [
            "behind",
            "late",
            "not_a_list",
            "followed_elsewhere",
            "waiting",
            "not_listed",
            "no_channel",
            "made_anew",
            "not_own_relay",
            "too_many_channels",
            "name_taken",
            "dropped",
            "moved",
            "handing",
            "not_clean",
            "not_reached",
            "channel_full",
            "not_held",
            "twin_listed",
        ];
        let mut lines: Vec<serde_json::Value> = plain
            .iter()
            .map(|word| serde_json::json!({ "word": word, "says": "x", "amber": false }))
            .collect();
        lines.push(serde_json::json!({ "word": "joined", "says": "x", "amber": "true" }));
        let repository = serde_json::json!({
            "identity": "example.org/team/project", "name": "team/project", "held": true,
            "channel": "00", "words": "able bake cold dune",
            "read": { "at": "2026-10-01T00:00:00Z", "commit": "a", "from": "clone",
                      "fetched": null, "says": "x" },
            "members": [{ "label": "alice-laptop", "key": "cordelia_pk1x",
                          "words": "a b c d e f", "in": false }],
            "unread_by_an_agent": n, "unread_by_a_person": n, "lines": lines,
        });
        serde_json::json!({
            "channels": vec![channel; 16],
            "typed": [{ "key": "cordelia_pk1x", "channel": "x", "until": "", "became": "x" }],
            "removed_device_holds": holds,
            "acts_of_removed_devices": [{ "device": "laptop", "act": "label",
                                          "item": "x", "undo": "cordelia label x --none" }],
            "passed_over": [{ "key": "cordelia_pk1x", "acts": n }],
            "past_a_bound": ["x"],
            "repositories": vec![repository; 16],
        })
    }

    /// Nothing shared holds a level but two facts, and the line adds only
    /// what waits unread (decision 2026-10-10 §9, property 16, §13 item
    /// 16, as the person ruled on 6 November for the ambers of decision
    /// 2026-11-06 (joining), rule 6, and on 15 November for messages
    /// unread by a person): with every field of the `shared` object at its
    /// worst, no removed device, and no repository's line amber, the facts,
    /// `holds`, `derive`, the summary and the bar are as without it, and
    /// the line is as without it but for the count after it, for a device
    /// that is synced, one that waits, one with no relay, and one with
    /// sync off.
    #[test]
    fn nothing_shared_holds_a_level_and_the_line_adds_only_what_waits_unread() {
        let now = 2_000_000_000;
        let worst = shared_at_its_worst(serde_json::json!([]));
        for edit in [
            (&|_: &mut Facts| {}) as Edit,
            &|f| f.outbox_waiting = 3,
            &|f| {
                f.peers_hot = 0;
                f.no_relay_secs = Some(4_000);
            },
            &|f| f.sync_enabled = false,
        ] {
            let seen = |shared: Option<&serde_json::Value>| {
                let mut f = synced();
                edit(&mut f);
                if let Some(shared) = shared {
                    super::shared(&mut f.devices, shared, now);
                }
                let shown = shown(&f);
                // As `cordelia status --line` makes it.
                let unread = shared.and_then(unread_shared_says);
                let summary = with_unread(&shown.summary, unread.as_deref());
                let line = line(shown.state, shown.level, &summary, false);
                let bar = bar(shown.state, shown.level, &shown.summary, &[]);
                (format!("{f:?}"), derive(&f), holds(&f), shown, line, bar)
            };
            let (facts, state, holds, shown, line, bar) = seen(Some(&worst));
            let without = seen(None);
            assert_eq!(
                (&facts, &state, &holds, &shown, &bar),
                (&without.0, &without.1, &without.2, &without.3, &without.5)
            );
            assert_eq!(
                line,
                format!("{} · ✉ 16000 in 16 shared channels", without.4)
            );
            assert_eq!(seen(Some(&serde_json::Value::Null)), without);
        }
    }

    /// What waits for a person in shared channels is said after the
    /// summary, whatever the level (the person's ruling of 15 November):
    /// one channel by its name, more by a count; a channel with nothing
    /// unread, or without a name or a count, adds nothing.
    /// The own agents' messages are counted too (the owner's ruling of 24
    /// November 2026), as "from your agents" alone, or with shared ones as
    /// one count.
    #[test]
    fn the_line_counts_what_waits_for_a_person_of_the_own_agents_too() {
        let live = |own: u64, channels: serde_json::Value| {
            serde_json::json!({ "messages": { "unread_by_a_person": own },
                                "shared": { "channels": channels } })
        };
        let channel =
            |name: &str, n: u64| serde_json::json!({ "name": name, "unread_by_a_person": n });
        assert_eq!(unread_says(&serde_json::Value::Null), None);
        assert_eq!(unread_says(&live(0, serde_json::json!([]))), None);
        assert_eq!(
            unread_says(&live(3, serde_json::json!([]))).as_deref(),
            Some("✉ 3 from your agents")
        );
        assert_eq!(
            unread_says(&live(0, serde_json::json!([channel("owner/repo", 2)]))).as_deref(),
            Some("✉ 2 in owner/repo")
        );
        assert_eq!(
            unread_says(&live(3, serde_json::json!([channel("owner/repo", 2)]))).as_deref(),
            Some("✉ 5 to read")
        );
    }

    #[test]
    fn the_line_says_what_waits_unread_in_shared_channels() {
        let of = |channels: serde_json::Value| {
            unread_shared_says(&serde_json::json!({ "channels": channels }))
        };
        let channel =
            |name: &str, n: u64| serde_json::json!({ "name": name, "unread_by_a_person": n });
        assert_eq!(unread_shared_says(&serde_json::Value::Null), None);
        assert_eq!(of(serde_json::json!([])), None);
        assert_eq!(of(serde_json::json!([channel("owner/repo", 0)])), None);
        assert_eq!(
            of(serde_json::json!([{ "unread_by_a_person": 2 }, { "name": "x" }])),
            None
        );
        assert_eq!(
            of(serde_json::json!([
                channel("owner/repo", 2),
                channel("other", 0)
            ]))
            .as_deref(),
            Some("✉ 2 in owner/repo")
        );
        assert_eq!(
            of(serde_json::json!([
                channel("owner/repo", 1),
                channel("other", 3)
            ]))
            .as_deref(),
            Some("✉ 4 in 2 shared channels")
        );
        let says = with_unread("memory synced", Some("✉ 1 in owner/repo"));
        assert_eq!(says, "memory synced · ✉ 1 in owner/repo");
        assert_eq!(with_unread("memory synced", None), "memory synced");
        assert_eq!(
            line(State::Synced, Some(Level::Red), &says, false),
            "▲ memory synced · ✉ 1 in owner/repo"
        );
    }

    /// Each amber line of a repository this device follows is a hold of its
    /// own, amber, with its words after `shared: ` (decision 2026-11-06
    /// (joining), rule 6, by the person's ruling of 6 November): last, after
    /// a removed device that holds a shared channel and agents held for
    /// their person, so that it hides nothing of the person's own; with sync
    /// off too. Only a line whose `amber` is true is one; and one that only
    /// other people end, `left_out`, is a note (decision 2026-12-19 (one
    /// model), rule 2).
    #[test]
    fn a_repositorys_amber_lines_make_the_line_amber_and_come_last() {
        let now = 2_000_000_000;
        let joined = "bob-desktop joined team/project from the list at aaaa";
        let gate = "carol-laptop is on the list of team/project but was left out of it: delete \
                    its line in a pull request, or wait for that device to write in the channel";
        let not_said = "carol-laptop is on the list of team/project, and the channel line does \
                        not say it was left out";
        let with_lines = |holds: serde_json::Value| {
            let mut shared = shared_at_its_worst(holds);
            let lines = &mut shared["repositories"][3]["lines"];
            let lines = lines.as_array_mut().unwrap();
            lines.push(serde_json::json!({ "word": "joined", "says": joined, "amber": true }));
            lines.push(serde_json::json!({ "word": "left_out", "says": gate, "amber": true }));
            lines.push(serde_json::json!({ "word": "not_said", "says": not_said, "amber": true }));
            shared
        };
        let seen = |shared: &serde_json::Value, edit: Edit| {
            let mut f = synced();
            edit(&mut f);
            super::shared(&mut f.devices, shared, now);
            shown(&f)
        };
        let shown = seen(&with_lines(serde_json::json!([])), &|_| {});
        assert_eq!(shown.level, Some(Level::Amber));
        assert_eq!(whats(&shown), [REPOSITORY_HOLD, REPOSITORY_HOLD]);
        assert_eq!(shown.summary, format!("shared: {joined}"));
        assert_eq!(shown.holds[1].says, repository_says(not_said));
        assert_eq!(shown.notes.len(), 1);
        assert_eq!(shown.notes[0].says, repository_says(gate));
        // With sync off, and with nothing mapped: still amber.
        for edit in [(&|f: &mut Facts| f.sync_enabled = false) as Edit, &|f| {
            f.mapped = 0;
            f.folders = 0;
        }] {
            let shown = seen(&with_lines(serde_json::json!([])), edit);
            assert_eq!(whats(&shown), [REPOSITORY_HOLD, REPOSITORY_HOLD]);
        }
        // Last: after the hold of a removed device and agents held.
        let holding = serde_json::json!([
            { "device": "tablet", "channels": ["review"], "since": before(now, 60) },
        ]);
        let all = seen(&with_lines(holding), &|f| f.held_pairs = 1);
        assert_eq!(
            whats(&all),
            [SHARED_HOLD, MESSAGES_HOLD, REPOSITORY_HOLD, REPOSITORY_HOLD]
        );
        // Below red: a red line still says what is red.
        let red = seen(&with_lines(serde_json::json!([])), &|f| {
            f.errors = vec!["x".into()];
        });
        assert_eq!(red.level, Some(Level::Red));
    }

    /// A removed device that holds a shared channel makes the line amber for
    /// seven days (decision 2026-10-10 §9, property 16, §13 item 16): of six
    /// days it is amber, of eight it is not; a channel made anew and moved
    /// from, or dropped, is listed by the node no more, and ends it; an act
    /// of the removed key still in force, with no channel held, is not amber.
    /// It holds with sync off and with nothing mapped, as every fact of the
    /// person's devices does, and not on a device that follows no phrase.
    /// Each channel is a line of its own, which names the channel and each
    /// removed device by the name you gave it, or by its words where you
    /// gave none, and gives the one command (decision 2026-11-11 (plain
    /// words), rules 2 and 3).
    #[test]
    fn a_removed_device_that_holds_a_shared_channel_makes_the_line_amber_for_seven_days() {
        let now = 2_000_000_000;
        let day = 24 * 60 * 60;
        let tablet = serde_json::json!({ "key": "k1", "label": "tablet", "words": "a b c d" });
        let phone = serde_json::json!({ "key": "k2", "label": "phone", "words": "e f g h" });
        let holding = |days: i64, channels: &[&str]| {
            shared_at_its_worst(serde_json::json!([
                {
                    "device": "\"tablet\" (a b c d)", "devices": [tablet],
                    "channels": channels, "since": before(now, days * day),
                },
            ]))
        };
        let with_shared = |shared: &serde_json::Value, edit: Edit| {
            let mut f = synced();
            edit(&mut f);
            super::shared(&mut f.devices, shared, now);
            shown(&f)
        };
        // It says that the device was removed, by its words and name: a
        // device of yours may have its name (decision 2026-11-11 (plain
        // words), rule 4).
        let review = "shared: \"review\": (a b c d) \"tablet\", which you removed, can still read \
                      new messages there. This device sends nothing there until you reset it. To \
                      stop that, run cordelia shared reset review. \
                      If you reset it on another of your devices, that reset is enough for this device. \
                      If a device there is not \
                      updated, type out for it at the reset. Or wait until it is updated before \
                      you reset.";
        let six = with_shared(&holding(6, &["review", "design"]), &|_| {});
        assert_eq!(six.level, Some(Level::Amber));
        assert_eq!(whats(&six), [SHARED_HOLD, SHARED_HOLD]);
        assert_eq!(six.holds[0].says, review);
        // The line where it is the summary says it short: the first
        // device and how many more, and the command.
        let short = "shared: \"review\": (a b c d) \"tablet\", which you removed, can still read \
                     new messages there. To stop that, run cordelia shared reset review.";
        assert_eq!(six.summary, short);
        assert!(six.summary.chars().count() < 160, "{}", six.summary);
        assert_eq!(six.holds[1].says, review.replace("review", "design"));
        let one = with_shared(&holding(6, &["review"]), &|_| {});
        assert_eq!(one.summary, short);
        assert_eq!(one.holds[0].says, review);
        assert_eq!(whats(&one), [SHARED_HOLD]);
        // A channel named by two removals is one line, which names each
        // device.
        let twice = with_shared(
            &shared_at_its_worst(serde_json::json!([
                { "devices": [tablet], "channels": ["review"], "since": before(now, 2 * day) },
                { "devices": [phone], "channels": ["review"], "since": before(now, day) },
            ])),
            &|_| {},
        );
        assert_eq!(whats(&twice), [SHARED_HOLD]);
        assert_eq!(
            twice.summary,
            short.replace("\"tablet\"", "\"tablet\" and 1 more")
        );
        assert_eq!(
            twice.holds[0].says,
            review.replace(
                "(a b c d) \"tablet\"",
                "(a b c d) \"tablet\" and (e f g h) \"phone\""
            )
        );
        // A device with no name from you is named by its words; a channel
        // first held after the removal names none, and this device writes
        // nothing there until it is reset; a name the shell would read is
        // quoted in the command.
        let unnamed = serde_json::json!({ "key": "k3", "label": "", "words": "i j k l" });
        let others = with_shared(
            &shared_at_its_worst(serde_json::json!([
                { "devices": [unnamed], "channels": ["design review"], "since": before(now, day) },
                { "devices": [], "channels": ["later"], "since": before(now, day / 2) },
            ])),
            &|_| {},
        );
        assert_eq!(
            others
                .holds
                .iter()
                .map(|holds| holds.says.as_str())
                .collect::<Vec<_>>(),
            [
                "shared: \"design review\": the device (i j k l), which you removed, can still \
                 read new messages there. This device sends nothing there until you reset it. To \
                 stop that, run cordelia shared reset 'design review'. \
                 If you reset it on another of your devices, that reset is enough for this device. \
                 If a device there is not \
                 updated, type out for it at the reset. Or wait until it is updated before you \
                 reset.",
                "shared: \"later\" was not reset on this device after you removed a device. This \
                 device sends nothing there until you reset it. To reset it, run cordelia shared \
                 reset later. \
                 If you reset it on another of your devices, that reset is enough for this device. \
                 If a device there is not updated, type out for it at the reset. Or \
                 wait until it is updated before you reset.",
            ]
        );
        // Of eight days, it is in `cordelia devices` only.
        let eight = with_shared(&holding(8, &["review"]), &|_| {});
        assert_eq!((eight.level, eight.holds.len()), (None, 0));
        assert_eq!(eight.summary, "memory synced");
        // The hold keeps its seven days by itself too, whatever fills the
        // facts.
        for (days, amber) in [(6, true), (8, false)] {
            let shown = with(&|f| {
                f.devices.removed_holds_shared = vec![HeldShared {
                    channel: "review".into(),
                    devices: vec![device_named("tablet", "a b c d")],
                    sync_off: false,
                }];
                f.devices.removed_holds_shared_secs = Some(days * day as u64);
            });
            assert_eq!(whats(&shown).contains(&SHARED_HOLD), amber, "{days} days");
        }
        // Made anew and moved from, or dropped: the node lists it no more.
        let done = with_shared(&holding(6, &[]), &|_| {});
        assert_eq!((done.level, done.holds.len()), (None, 0));
        let none = with_shared(&shared_at_its_worst(serde_json::json!([])), &|_| {});
        assert_eq!((none.level, none.holds.len()), (None, 0));
        // Of two removals, the channels of the one within the seven days.
        let two = shared_at_its_worst(serde_json::json!([
            { "devices": [phone], "channels": ["old"], "since": before(now, 9 * day) },
            { "devices": [tablet], "channels": ["review"], "since": before(now, day) },
        ]));
        let two = with_shared(&two, &|_| {});
        assert_eq!(two.summary, short);
        assert_eq!(whats(&two), [SHARED_HOLD]);
        // With sync off, and with nothing mapped: still amber.
        for edit in [(&|f: &mut Facts| f.sync_enabled = false) as Edit, &|f| {
            f.mapped = 0;
            f.folders = 0;
        }] {
            let shown = with_shared(&holding(6, &["review"]), edit);
            assert_eq!(whats(&shown), [SHARED_HOLD]);
        }
        // A device that follows no phrase knows of no removal.
        let no_phrase = with_shared(&holding(6, &["review"]), &|f| {
            f.stands = "no_phrase".into();
            f.sync_enabled = false;
        });
        assert!(!whats(&no_phrase).contains(&SHARED_HOLD));
        // Its place: after a removal not yet applied, before what follows.
        let both = with_shared(&holding(6, &["review"]), &|f| {
            f.devices.removal_not_applied_secs = Some(3_600);
            f.devices.added_not_cleared = 1;
        });
        assert_eq!(whats(&both), ["removal_not_applied", SHARED_HOLD, "added"]);
        // The plain status says it on a line of its own, without its word.
        assert_eq!(
            without_shared(&six.holds[0].says),
            review.strip_prefix("shared: ").unwrap()
        );
        assert!(is_shared(&six.holds[0]));
    }
}
