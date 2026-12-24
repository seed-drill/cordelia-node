//! Following a repository (decision 2026-11-06 (joining), rule 2):
//! `cordelia subscribe` in a clone, with no name, and `--new`.
//!
//! - **The clone is read outside the node's lock** ([`read_of`]), within
//!   one deadline: the top of the work tree the folder is in, the remote
//!   whose repository it is (`--remote` chooses among several), the list
//!   at that remote's default branch, and, where this device follows the
//!   repository already, whether the clone's commit comes after the last
//!   one read. Each is by [`crate::git_list`]. Where any of it fails,
//!   nothing is done, and it says why.
//! - **Under the lock, the plan** ([`plan`], rule 2.3), on the list's
//!   channel line whatever rule 1's gate says: a person who holds that
//!   channel follows the repository, and the folder's agent is subscribed
//!   to it; one who does not, and whose key is on the list, follows and
//!   waits, its agent subscribed once it takes the channel; one whose key
//!   is not on the list, or who
//!   dropped or moved from that channel, is refused. What it shows is rule
//!   2.2's: the repository, the commit, the channel the list names, and
//!   whether this device's key is on the list; and the clone and its
//!   remote, and where this device read last. So its yes names the commit
//!   and the clone (rule 2.5), and a yes typed against another is refused,
//!   as any yes to a text that changed is.
//! - **On the yes, in one transaction** ([`make`]): the subscription, and
//!   the follow, with its first read; or, following again, never-back
//!   started over. With `--new` (rule 2.4), the channel is made first, and
//!   the lines to add to the list are said. The channel the yes named is
//!   the follow's own from then on, and goes on with the person's moves
//!   (rule 2.8): the only one that this device hands over or takes for that
//!   list ([`not_its_channel`]).
//! - **Every follow goes** where the device leaves its person
//!   (`leaving::forget`, rule 2.5).

use std::path::{Path, PathBuf};
use std::time::Instant;

use rusqlite::Connection;

use cordelia_core::protocol::{
    MEMBERS_LABEL_MAX_CHARS, MEMBERS_LABELS_SHOWN, SHARED_MAX_CHANNELS, SHARED_MAX_KEYS,
};
use cordelia_crypto::acts::{Filing, Subscription};
use cordelia_crypto::bech32::encode_public_key;
use cordelia_crypto::identity::NodeIdentity;
use cordelia_storage::follows::{self, Follow, LastRead};
use cordelia_storage::shared as kept;

use crate::git_list::{ClonedList, Git, Identity, ListFailed, RemoteRefused, short};
use crate::lists::Do;
use crate::members::{self, ChannelLine, Members, same_key};
use crate::messages::cleaned;
use crate::person::{Held, PersonError, in_one};
use crate::shared_anew::{Gone, OfferIs};
use crate::sharing::{self, Failed, New, Out, OwnRelay, Plan, Refusal, channel_words};

// ── The clone, read outside the lock ─────────────────────────────────

/// What `subscribe` read of a clone: the repository, the remote whose
/// address names it, the top of the clone's work tree, the list, and,
/// where this device follows the repository already, how the clone's
/// commit stands against the last one read.
#[derive(Debug, Clone)]
pub struct ClonedRead {
    pub identity: Identity,
    pub remote: String,
    pub top: PathBuf,
    pub list: ClonedList,
    pub after_last: Option<AfterLast>,
}

/// The last commit this device read of a repository it follows, and
/// whether the clone's commit is it or comes after it (rule 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AfterLast {
    pub last: String,
    pub comes_after: bool,
}

/// The last commit read of each repository this device follows, by its
/// identity: taken in a short hold of the lock before the clone is read.
pub fn last_reads(conn: &Connection) -> Result<Vec<(String, String)>, PersonError> {
    Ok(follows::follows(conn)?
        .into_iter()
        .filter_map(|follow| follow.last.map(|last| (follow.identity, last.commit)))
        .collect())
}

/// What `subscribe` with no name says where git did not answer within the
/// `secs` its whole read is given.
pub fn late_line(secs: u64) -> String {
    format!("Git did not answer in {secs} seconds, so nothing was done.")
}

/// What `subscribe` with no name says in a folder of no repository.
pub const NOT_IN_A_CLONE: &str = "This folder is not in a git repository, so it has no list. \
                                  Nothing was done. To subscribe its agent to a shared channel \
                                  of yours, run cordelia subscribe <name>.";

/// What `subscribe` says where the list names a channel the person moved
/// from (rule 6).
pub const MOVED_FROM: &str = "The list names the channel that you moved from. The device that \
                              reset it shows its new channel line. Put that line in \
                              .cordelia/members.";

/// Read the clone that `folder` is in, with the node's git under
/// `data_dir` (rules 2.1 and 3), with every step of git given until
/// `deadline`, which is `secs` from when the route began. It runs outside
/// the node's lock: git may take seconds. `chosen` is the remote
/// `--remote` named; `lasts` are [`last_reads`].
pub fn read_of(
    data_dir: &Path,
    folder: &Path,
    chosen: Option<&str>,
    lasts: &[(String, String)],
    deadline: Instant,
    secs: u64,
) -> Out<ClonedRead> {
    let git =
        Git::under(data_dir).map_err(|e| PersonError::Held(format!("the node's git: {e}")))?;
    read_with(&git, folder, chosen, lasts, deadline, secs)
}

/// [`read_of`], with the node's git given, and the deadline, which is
/// `secs` from when it began. No step of git begins after it.
pub fn read_with(
    git: &Git,
    folder: &Path,
    chosen: Option<&str>,
    lasts: &[(String, String)],
    deadline: Instant,
    secs: u64,
) -> Out<ClonedRead> {
    let late = || sharing::refused("late", late_line(secs));
    if Instant::now() >= deadline {
        return late();
    }
    let top = match git.top_of(folder, deadline) {
        Ok(top) => top,
        Err(ListFailed::NotARepository) => {
            return sharing::refused("not_a_repository", NOT_IN_A_CLONE.into());
        }
        Err(failed) => return not_read(None, &failed),
    };
    if Instant::now() >= deadline {
        return late();
    }
    let (remote, identity) = match git.identity_of_clone_by(&top, chosen, deadline) {
        Ok(chosen) => chosen,
        Err(RemoteRefused::Git(failed)) => return not_read(None, &failed),
        Err(why) => {
            return sharing::refused(why.code(), format!("{} Nothing was done.", why.says()));
        }
    };
    if Instant::now() >= deadline {
        return late();
    }
    let list = match git.read_clone_by(&top, &remote, &identity, deadline) {
        Ok(list) => list,
        Err(failed) => return not_read(Some(&identity), &failed),
    };
    // Where this device follows the repository already: whether this
    // clone's commit goes back from the last one read (rule 3), for the
    // yes to say so (rule 2.5).
    let followed = identity.to_string();
    let after_last = match lasts.iter().find(|(of, _)| *of == followed) {
        Some((_, last)) => {
            if Instant::now() >= deadline {
                return late();
            }
            match git.comes_after_by(&top, last, &list.at.commit, deadline) {
                Ok(comes_after) => Some(AfterLast {
                    last: last.clone(),
                    comes_after,
                }),
                Err(failed) => return not_read(Some(&identity), &failed),
            }
        }
        None => None,
    };
    Ok(ClonedRead {
        identity,
        remote,
        top,
        list,
        after_last,
    })
}

/// The refusal of a read of the clone that failed: its word, and why.
fn not_read<T>(identity: Option<&Identity>, failed: &ListFailed) -> Out<T> {
    let what = match identity {
        Some(identity) => {
            format!("This device did not read the list of {identity} from your clone")
        }
        None => "This device did not read your clone".to_string(),
    };
    sharing::refused(
        failed.code(),
        format!(
            "{what}. {} Nothing was done.",
            crate::repository_status::as_sentence(&failed.says())
        ),
    )
}

// ── The plan, under the lock (rule 2.3) ──────────────────────────────

/// What `subscribe` in a clone does once its yes is given.
#[derive(Debug, Clone)]
pub struct Following {
    /// The repository, as `host/owner/name`.
    pub identity: String,
    pub remote: String,
    /// The top of the clone's work tree.
    pub clone: String,
    pub commit: String,
    /// The list's bytes, as the clone has them: none where it has no list.
    pub list: Vec<u8>,
    /// When the person's git had last fetched it, where the clone says.
    pub fetched_at: Option<i64>,
    /// The other repository this device follows whose list names the same
    /// channel, where one does: this follow takes its place (rule 2.5).
    pub replaces: Option<String>,
    /// The channel that the list names, and so the yes: the follow's own
    /// from then on (rule 2.8), whether or not the person holds it yet.
    /// None where the follow's own stays as it is: the list names none, or
    /// one that a channel of the person's was made anew as, to which they
    /// have yet to move.
    pub names: Option<[u8; 32]>,
    /// The agent of the folder it was run in.
    pub agent: String,
    pub then: Then,
}

/// What else it does, beside the follow.
#[derive(Debug, Clone)]
pub enum Then {
    /// Subscribe the folder's agent to the channel the person holds, filed
    /// as this name.
    Subscribe {
        subscription: Subscription,
        name: String,
    },
    /// Nothing: the agent subscribes already, or the person waits to be
    /// handed the channel.
    Nothing,
    /// Make the repository's channel, and subscribe the folder's agent to
    /// it (`--new`, rule 2.4).
    Make(New),
}

/// The line of rule 6 for a list that names no channel.
pub(crate) fn no_channel_line(repository: &str) -> String {
    format!("The list of {repository} names no channel yet.")
}

/// What `cordelia subscribe` with no name would do, given what was read
/// of the clone (rule 2.3), and its yes; or, with `new`, what `--new`
/// would make (rule 2.4). `own_relays` are the device's relays known by
/// their keys.
pub fn plan(
    conn: &Connection,
    identity: &NodeIdentity,
    own_relays: &[OwnRelay],
    read: &ClonedRead,
    new: bool,
) -> Out<Plan<Following>> {
    let held = match new {
        true => sharing::standing_to_file(conn)?,
        false => sharing::standing(conn)?,
    };
    // The agent is the one mapped at the clone's top, the folder the
    // follow keeps: so the agent the yes names is the one the node
    // subscribes when it takes the channel (decision 2026-11-06 (joining),
    // rule 4.4). The command sends the folder whose memory the session
    // keeps, which is that top.
    let clone = read.top.display().to_string();
    let agent = crate::shared_routes::agent_here(conn, &clone)?;
    let repository = read.identity.to_string();
    let commit = &read.list.at.commit;
    // A clone with no list is a list with no members and no channel.
    let file = read.list.at.file.clone().unwrap_or_default();
    let members = match members::read(&file) {
        Ok(members) => members,
        Err(not) => {
            return sharing::refused(
                "not_a_list",
                format!(
                    "This device cannot read the list of {repository} at commit {commit}. {} Fix \
                     it in a pull request. Nothing was done.",
                    crate::repository_status::as_sentence(&not.to_string())
                ),
            );
        }
    };
    // A channel follows one repository (rule 2.5): a follow of another
    // whose own channel this list names is replaced by this one.
    let replaces = match &members.channel {
        Some(line) => followed_elsewhere(conn, &repository, &line.channel)?,
        None => None,
    };
    // A device follows as many repositories as it holds shared channels at
    // most: each follow's list names one, and the status works out each
    // follow under the lock.
    let followed = follows::follows(conn)?;
    let adds_one =
        replaces.is_none() && !followed.iter().any(|follow| follow.identity == repository);
    if adds_one && followed.len() >= SHARED_MAX_CHANNELS {
        return sharing::refused("too_many_follows", too_many_follows_line());
    }
    let own = identity.public_key();
    // Only this device's key as `cordelia id` prints it counts: a member's
    // share to its twin is in another share pair channel, which this
    // device never reads (rule 4.4).
    let label = members.line_of(&own).map(|device| device.label.clone());
    let not_listed = || match members.lists(&own) {
        true => sharing::refused("twin_listed", twin_line(&repository, &own)?),
        false => sharing::refused(
            "not_listed",
            format!(
                "This device is not on the list of {repository} at {commit}. Add it with a pull \
                 request. Then run this command again."
            ),
        ),
    };
    // The yes says what is made or followed, what the list names, and who
    // reads it (made terser on 11 November 2026, issue #338, and plainer on
    // 23 December, each sentence with one thing). The first names
    // this clone, its remote and the commit, by its first twelve
    // characters as the status shows one, so that it is a yes to no other
    // clone or remote of the repository; the route binds the whole commit
    // too (`shared_routes::follow_read`), so it is a yes to no other
    // commit. And rule 2.2's three facts: the repository and the commit,
    // the channel the list names, and whether this device's key is on the
    // list.
    let from_clone = format!(
        "from your clone at {} ({}, commit {})",
        cleaned(&clone),
        cleaned(&read.remote),
        short(commit)
    );
    let list_names = |names: &str| match &label {
        Some(label) => format!("Its list names {names}, and this device as {label}."),
        None => format!("Its list names {names}, and not this device."),
    };
    // Following again starts never-back over (rule 2.5): the yes says where
    // this device read last, and whether this clone would go back from it.
    let mut surprising = Vec::new();
    let (mut own_channel, mut moved_by) = (None, Vec::new());
    // Whether this device follows from this clone already, and last read
    // this very commit: the yes then says that, and not what it subscribes.
    let mut as_before = false;
    if let Some(row) = follows::follow_of(conn, &repository)? {
        own_channel = row.channel;
        if tie_ended(&row) {
            surprising.push(YES_ENDED.into());
        }
        moved_by = row.moved_by;
        let last = row.last.map(|last| last.commit);
        if last != read.after_last.as_ref().map(|after| after.last.clone()) {
            // The follow was read again while the clone was read.
            return sharing::refused("changed", crate::sharing_routes::CHANGED.into());
        }
        let from = cleaned(&row.clone);
        as_before = row.clone == clone && last.as_ref() == Some(commit);
        match &last {
            _ if as_before => {}
            Some(last) => surprising.push(format!(
                "This device is subscribed to {repository} already, from {from} at {}.",
                short(last)
            )),
            None => surprising.push(format!(
                "This device is subscribed to {repository} already, from {from}."
            )),
        }
        if read
            .after_last
            .as_ref()
            .is_some_and(|after| !after.comes_after)
        {
            surprising.push(format!(
                "Your clone is at {}, which does not come after that commit. With a yes, this \
                 device reads an older list, or another list.",
                short(commit)
            ));
        }
    }
    let planned = |asks: Vec<String>, then: Then| -> Out<Plan<Following>> {
        Ok(Plan {
            asks: asks.join("\n"),
            what: Following {
                identity: repository.clone(),
                remote: read.remote.clone(),
                clone: clone.clone(),
                commit: commit.clone(),
                list: file.clone(),
                fetched_at: read.list.fetched_at(),
                replaces: replaces.clone(),
                names: members.channel.as_ref().map(|line| line.channel),
                agent: agent.clone(),
                then,
            },
        })
    };
    let shown_agent = cleaned(&agent);
    if new {
        // Rule 2.4: only for a list that has no channel line.
        if members.channel.is_some() {
            return sharing::refused(
                "names_a_channel",
                format!(
                    "The list of {repository} at commit {commit} names a channel already, so \
                     --new makes no channel. Run cordelia subscribe without --new."
                ),
            );
        }
        let name = name_of(&read.identity);
        name_free(conn, &name)?;
        // The lines it says to add must leave a list of at most 48 (rule 1;
        // decision 2026-12-16 (post-quantum seals), rule 15).
        let would = members.devices.len() + to_add(conn, &members)?.len();
        if would > SHARED_MAX_KEYS {
            return sharing::refused(
                "channel_full",
                format!(
                    "With your devices added, the list of {repository} names {would} devices. A \
                     list names {SHARED_MAX_KEYS} at most. First delete some lines in a pull \
                     request. Nothing was made."
                ),
            );
        }
        let made = sharing::new_plan(conn, own_relays, &name, &[])?;
        // What `shared new` says of it, and what subscribing does.
        let mut asks = vec![
            format!(
                "This makes the shared channel \"{}\" at {}. It carries messages between your \
                 agents and the agents of other people. It never carries memory.",
                cleaned(&name),
                sharing::relays_said(own_relays, &made.what.relays),
            ),
            format!("Your agent {shown_agent} can read and write in it, {MAPPED}."),
            format!(
                "It also subscribes this device to {repository}, {from_clone}. {}",
                list_names("no channel yet")
            ),
        ];
        asks.extend(surprising);
        asks.push(WHO_READS_NEW.into());
        return planned(asks, Then::Make(made.what));
    }
    let subscribes = match as_before {
        true => format!("This device is subscribed to {repository} already, {from_clone}."),
        false => format!("This subscribes this device to {repository}, {from_clone}."),
    };
    let Some(line) = &members.channel else {
        if label.is_none() {
            return not_listed();
        }
        // No yes names a channel here, so none is taken after it (rule
        // 2.8): the yes says when to run this again. Who reads a channel is
        // said then.
        let mut asks = vec![
            subscribes,
            format!(
                "{} When the list names a channel, run cordelia subscribe here again. Your yes \
                 then names that channel, and a member's device can share it with you.",
                list_names("no channel yet")
            ),
        ];
        asks.extend(surprising);
        return planned(asks, Then::Nothing);
    };
    let words = channel_words(&line.channel);
    // Rule 2.3's cases are taken on the channel line, whatever rule 1's gate
    // says; the gate then says what waits for it.
    let in_channel = keys_in_channel(conn, &own, &members)?;
    let gated: Vec<String> = members
        .gated(|key| in_channel.iter().any(|kept| same_key(kept, key)))
        .into_iter()
        .map(|device| device.label.clone())
        .collect();
    let gate_lines = |name: &str| -> Vec<String> {
        gated
            .iter()
            .map(|label| {
                format!(
                    "{label} is on the list of {name}, but it was left out of the channel. Until \
                     its line is deleted, or it writes in the channel, this device shares the \
                     channel with no one."
                )
            })
            .collect()
    };
    let filings = sharing::filed(conn)?;
    // The person holds the channel the named one was made anew from: they
    // move to it, and nobody hands it to them (rule 6). `shared move` asks
    // its own yes, which says who reads it. This yes names no channel, and
    // ends no other follow: the follow's own goes on with the move, and a
    // list whose own it is not asks again after it, as that yes says who
    // gets the channel (rule 2.8).
    let not_held = list_names(&format!("channel {words}, which you do not have"));
    if let Some(from) = made_anew_from(conn, identity, &filings, &line.channel)? {
        let mut asks = vec![subscribes, not_held];
        asks.extend(surprising);
        asks.push(match own_channel == Some(from.channel) {
            true => format!(
                "The list names the channel after its reset. Run cordelia shared move {}.",
                crate::shared_routes::shell_word(&from.name)
            ),
            false => {
                let other = followed_elsewhere(conn, &repository, &from.channel)?;
                let gets = crate::members_read::not_in_yet(conn, identity, &held, &members)?;
                reset_of_anothers_line(&words, &from.name, other.as_deref(), &members, &gets)
            }
        });
        let mut plan = planned(asks, Then::Nothing)?;
        plan.what.names = None;
        plan.what.replaces = None;
        return Ok(plan);
    }
    // The yes says where it takes the list from one channel to another
    // (rule 2.8).
    if let Some(own) = &own_channel
        && *own != line.channel
    {
        let (old, new) = (
            channel_named(conn, own)?,
            channel_named(conn, &line.channel)?,
        );
        surprising.push(own_changes_line(&old, &new));
    }
    // A yes to the channel that devices of the person's moved them to since
    // their last yes makes it the list's whatever becomes of those devices
    // (rule 2.8): so it says which they are, and whom the list keeps there.
    let moved_there = own_channel == Some(line.channel) && !moved_by.is_empty();
    let mut moved = None;
    if moved_there {
        let mut movers = Vec::new();
        for key in &moved_by {
            movers.push(sharing::sender_form(conn, &held, &own, key)?);
        }
        let stay = crate::members_read::others_listed(conn, identity, &held, &members)?;
        let gets = crate::members_read::not_in_yet(conn, identity, &held, &members)?;
        let name = channel_named(conn, &line.channel)?;
        moved = Some(moved_there_line(
            &name, &words, &movers, &members, &gets, &stay,
        ));
    }
    // A channel follows one repository, so that no two lists hand it over,
    // or delete its shares (rule 2.5): the yes says which follow stops.
    if let Some(other) = &replaces {
        surprising.push(stops_following_line(
            other,
            &channel_named(conn, &line.channel)?,
        ));
    }
    if let Some(filing) = filings.iter().find(|filing| filing.channel == line.channel) {
        let name = cleaned(&filing.name);
        // The gate holds back hand-overs and takes alone: a subscription is
        // neither, so the agent of a holder is subscribed now, whatever it
        // says. Where the agent subscribes already, it still follows.
        let subscribing = crate::shared_routes::subscribe_plan(
            conn,
            identity,
            &clone,
            &filing.name,
            Some(&words),
        )?;
        let mut asks = vec![subscribes];
        // Where nothing is new here since this device last read it, the
        // list says nothing that the person does not know. A channel that no
        // yes of theirs tied to this list is new: the status asks for the
        // yes, and it says what it is for.
        let tied = own_channel == Some(line.channel);
        if !as_before || !tied || label.is_none() {
            asks.push(list_names(&format!("\"{name}\", which you have")));
        }
        // An agent that subscribes already goes on, and nothing is said.
        let then = match subscribing {
            Err(_) => Then::Nothing,
            Ok(subscribing) => {
                asks.push(format!(
                    "Your agent {shown_agent} can then read and write in it, {MAPPED}."
                ));
                Then::Subscribe {
                    subscription: subscribing.what,
                    name: filing.name.clone(),
                }
            }
        };
        // This device shares nothing of the channel for this list before
        // the yes, and does after it (rule 2.8): so the yes says which
        // channel it is, and who gets it. So it does where a move, and no
        // yes, tied the channel to the list.
        if let Some(moved) = moved {
            asks.push(moved);
        } else if own_channel != Some(line.channel) {
            let gets = crate::members_read::not_in_yet(conn, identity, &held, &members)?;
            let holds_back = !gated.is_empty();
            asks.push(shares_too_line(&name, &words, &members, &gets, holds_back));
        }
        asks.extend(surprising);
        asks.extend(gate_lines(&name));
        asks.push(WHO_READS.into());
        return planned(asks, then);
    }
    // A channel dropped or moved from is not taken again, as `accept
    // --channel` refuses it (§3.4 there). A move is kept as a drop: each
    // is said as rules 2.3 and 6 say it. The drop keeps no name, so the
    // channel is said by its words.
    match crate::shared_anew::dropped_or_moved(conn, &line.channel)? {
        Some(Gone::Moved) => return sharing::refused("moved", MOVED_FROM.into()),
        Some(Gone::Dropped) => {
            return sharing::refused(
                "dropped",
                format!(
                    "You dropped channel {words}. This device does not receive a dropped channel \
                     again."
                ),
            );
        }
        None => {}
    }
    if label.is_none() {
        return not_listed();
    }
    // The folder's agent of a device that takes the channel is subscribed
    // to it as it takes it (rule 4.4), from the follow's clone. No yes is
    // asked then, so this one says who reads it.
    let mut asks = vec![subscribes];
    match gated.is_empty() {
        true => {
            asks.push(format!(
                "{not_held} A member's device shares it with you when it reads the list."
            ));
            asks.push(format!(
                "Your agent {shown_agent} can then read and write in it, {MAPPED}."
            ));
        }
        false => {
            asks.push(not_held);
            asks.push(format!(
                "When this device receives it, your agent {shown_agent} can read and write in it, \
                 {MAPPED}."
            ));
        }
    }
    asks.extend(surprising);
    asks.extend(gate_lines(&format!("channel {words}")));
    asks.push(WHO_READS.into());
    planned(asks, Then::Nothing)
}

/// Where a subscription shows the channel to the agent, as `subscribe
/// <name>` says it (decision 2026-10-10 §5.2).
const MAPPED: &str = "on each of your devices where it is mapped";

/// The last line of the yes of `subscribe` in a clone, where the list
/// names a channel or will (rule 2.3; made terser on 11 November 2026,
/// issue #338): who reads it. Every device of a person holds the person's
/// shared channels (decision 2026-10-10, property 19). No yes is asked when a
/// joiner takes the channel, so this is where the person is told.
pub(crate) const WHO_READS: &str = "Who reads it: each device of each person on the list. Anyone \
                                    in it can share it on. A device that only reads does not show \
                                    anywhere.";

/// The last line of the yes of `subscribe --new` (rule 2.4): who reads the
/// channel it makes, and, as `shared new` says, what takes anyone out.
pub(crate) const WHO_READS_NEW: &str = "Who reads it: your devices now. When your pull request is \
                                        merged, each device of each person on the list reads it \
                                        too. Anyone in it can share it on. A device that only \
                                        reads does not show anywhere. Only a reset takes anyone \
                                        out.";

/// What `subscribe` in a clone says where this device follows as many
/// repositories as there can be.
pub(crate) fn too_many_follows_line() -> String {
    format!(
        "This device is subscribed to {SHARED_MAX_CHANNELS} repositories, which is the most. To \
         subscribe to another, first run cordelia unsubscribe in a clone of one of them. Nothing \
         was done."
    )
}

/// What is said where the list of `repository` names a twin of this
/// device's key `own`, and not the key as `cordelia id` prints it (rule
/// 4.4).
pub(crate) fn twin_line(repository: &str, own: &[u8; 32]) -> Result<String, PersonError> {
    Ok(format!(
        "The list of {repository} names this device in another form. Give its device ID as \
         cordelia id prints it: {}.",
        encode_public_key(own)?
    ))
}

/// The name a repository's channel is filed under, made or taken: the
/// repository's `owner/name` (§14, answer 2).
pub(crate) fn name_of(identity: &Identity) -> String {
    format!("{}/{}", identity.owner(), identity.name())
}

/// `name`, a repository's `owner/name`, is free to file its channel under
/// (rule 6): no other channel is filed as it, and no folder is synced as
/// it. Refused, as `name_taken`, with what frees it.
pub(crate) fn name_free(conn: &Connection, name: &str) -> Out<()> {
    name_free_in(conn, &sharing::filed(conn)?, name)
}

/// [`name_free`], given the person's filings.
pub(crate) fn name_free_in(conn: &Connection, filings: &[Filing], name: &str) -> Out<()> {
    if filings.iter().any(|filing| filing.name == name) {
        return sharing::refused(
            "name_taken",
            format!(
                "Another channel of yours has the name {name}. Rename it with cordelia shared \
                 rename."
            ),
        );
    }
    let mappings = crate::sync::mappings(conn).map_err(|e| PersonError::Held(e.to_string()))?;
    if let Some(mapped) = mappings.iter().find(|mapping| mapping.name == name) {
        return sharing::refused(
            "name_taken",
            format!(
                "You sync a folder as {name}. To free the name, unmap it with cordelia sync unmap \
                 {}. Then map it under another name.",
                crate::shared_routes::shell_word(&mapped.folder)
            ),
        );
    }
    Ok(())
}

/// The filing of the channel the person holds that `channel` was made
/// anew from, among `filings`, where one is: they move to it, and nobody
/// hands it to them (rule 6). Only an offer that this device opened says so
/// ([`made_anew_as`]).
pub(crate) fn made_anew_from<'a>(
    conn: &Connection,
    identity: &NodeIdentity,
    filings: &'a [Filing],
    channel: &[u8; 32],
) -> Result<Option<&'a Filing>, PersonError> {
    for filing in filings {
        if made_anew_as(conn, identity, filing)?.contains(channel) {
            return Ok(Some(filing));
        }
    }
    Ok(None)
}

/// Each channel that an offer read in the channel of `filing` made it anew
/// as, where this device opened the offer: its seal here holds the seed
/// that the channel's ID is worked out from, so its maker had that channel
/// to give (rule 2.8).
///
/// No other offer counts. Any key that writes in a channel can write one
/// that names any other channel, for another device of the person's, and
/// this device cannot tell whether that one opens it. An offer "without
/// you" leaves the person nothing to move to. (Either way a device that
/// read it hands that channel over no more, rule 4.1.)
pub(crate) fn made_anew_as(
    conn: &Connection,
    identity: &NodeIdentity,
    filing: &Filing,
) -> Result<Vec<[u8; 32]>, PersonError> {
    let Some(row) = kept::channel(conn, &filing.channel)? else {
        return Ok(Vec::new());
    };
    Ok(crate::shared_anew::judged(conn, identity, &row, None)?
        .into_iter()
        .filter(|one| matches!(one.is, OfferIs::ForThisDevice(_)))
        .map(|one| one.offer.new_channel)
        .collect())
}

// ── The follow's own channel (rule 2.8) ──────────────────────────────

/// The word of a list that names a channel which no yes of the person's
/// there named: it counts for nothing (rule 2.8).
pub(crate) const YES_NEEDED: &str = "yes_needed";
/// The word of one that names a channel the person moved from, and not on
/// the way to the follow's own.
const NAMES_MOVED: &str = "names_moved";
/// The word of one that names a channel the person dropped, and not the
/// follow's own.
const NAMES_DROPPED: &str = "names_dropped";

/// Whether `word` is of a list that names a channel which no yes ties to
/// it: amber, as it is the person who sets the list or the yes right (rule
/// 2.8).
pub(crate) fn names_with_no_yes(word: &str) -> bool {
    [YES_NEEDED, NAMES_MOVED, NAMES_DROPPED].contains(&word)
}

/// Why a read of the list of `follow` that names `channel` counts for
/// nothing (rules 2.5 and 2.8), where it does: a word, and its line.
/// `filings` are the person's, and `made_anew_from` says which of them the
/// channel was made anew from ([`made_anew_from`]).
///
/// **A list hands over and takes only the follow's own channel:** the one
/// that the person's yes to that repository named, and then the one they
/// moved to from it, as their own lists say ([`follows::moved`]), while
/// each device whose move that was counts ([`end_ties`]). Whoever
/// can merge to a repository can name any channel in its list, so the line
/// alone decides nothing. It is a fact of this device's own follow, so it
/// holds whether or not this device follows the channel's own repository.
///
/// So a list that names any other channel counts for nothing, but in two
/// cases, in neither of which it hands over or takes any: the channel that
/// the follow's own was made anew as, by an offer that this device opened
/// ([`made_anew_as`]), to which the person has yet to move; and one that
/// the person moved from on the way to the follow's own, whose new line is
/// not merged yet (rule 6 says to do each).
pub(crate) fn not_its_channel(
    conn: &Connection,
    follow: &Follow,
    channel: &[u8; 32],
    filings: &[Filing],
    made_anew_from: impl Fn(&[u8; 32]) -> Result<Option<Filing>, PersonError>,
) -> Result<Option<Refusal>, PersonError> {
    if follow.channel == Some(*channel) {
        return Ok(None);
    }
    let not = |word: &'static str, line: String| Ok(Some(Refusal { word, line }));
    // The own channel to come: a yes to another list that named it first
    // does not hold this one back, as the move decides.
    let held = filings.iter().any(|filing| filing.channel == *channel);
    let from = match held {
        true => None,
        false => made_anew_from(channel)?,
    };
    if let Some(from) = &from
        && Some(from.channel) == follow.channel
    {
        return Ok(None);
    }
    if let Some(other) = followed_elsewhere(conn, &follow.identity, channel)? {
        let named = channel_named(conn, channel)?;
        let why = followed_from_line(&follow.identity, &named, &other);
        return not("followed_elsewhere", why);
    }
    match crate::shared_anew::dropped_or_moved(conn, channel)? {
        Some(Gone::Moved) => {
            if let Some(own) = &follow.channel
                && back_along_moves(conn, own)?.contains(channel)
            {
                return Ok(None);
            }
            let mut to = None;
            for filing in filings {
                if back_along_moves(conn, &filing.channel)?.contains(channel) {
                    to = Some(filing.name.as_str());
                    break;
                }
            }
            return not(NAMES_MOVED, names_moved_line(follow, channel, to));
        }
        Some(Gone::Dropped) => return not(NAMES_DROPPED, names_dropped_line(follow, channel)),
        None => {}
    }
    let is = match from {
        Some(from) => Named::ResetOf(from.name),
        None if held => Named::Held,
        None => Named::NotHeld,
    };
    let name = channel_named(conn, channel)?;
    not(YES_NEEDED, yes_needed_line(follow, &name, &is))
}

/// What the channel that a list names is to the person, where no yes of
/// theirs there named it ([`yes_needed_line`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Named {
    /// They hold it.
    Held,
    /// They do not hold it.
    NotHeld,
    /// They do not hold it, and it is what the channel that they file under
    /// this name was made anew as, by an offer that this device opened.
    /// That one is not the follow's own.
    ResetOf(String),
}

/// Why the person's earlier yes to a follow counts no longer, where a device
/// that moved them on from the channel it named counts no more ([`end_ties`]).
const YES_ENDED: &str = "Your yes here ended, because a device that is no longer yours had moved \
                         your devices to another channel since.";

/// Whether the follow has no channel of its own because its tie ended
/// ([`end_ties`]).
fn tie_ended(follow: &Follow) -> bool {
    follow.channel.is_none() && !follow.moved_by.is_empty()
}

/// What is said of the list of `follow` where it names the channel said as
/// `name`, which is `is` to the person, and no yes of theirs there names it
/// (rule 2.8). The yes is given in the clone, and names the channel. A
/// channel that another was made anew as is moved to first: so that yes
/// says who gets it.
pub(crate) fn yes_needed_line(follow: &Follow, name: &str, is: &Named) -> String {
    let clone = cleaned(&follow.clone);
    let why = match tie_ended(follow) {
        true => YES_ENDED,
        false => "No yes of yours ties that channel to this list.",
    };
    let (which, so) = match is {
        Named::Held => (
            "which you have".to_string(),
            format!("So this device shares {name} with no one from that list."),
        ),
        Named::NotHeld => (
            "which you do not have".into(),
            "So this device does not receive that channel.".into(),
        ),
        Named::ResetOf(from) => (
            format!("which is \"{}\" after its reset", cleaned(from)),
            "So this device shares that channel with no one from that list.".into(),
        ),
    };
    let first = match is {
        Named::ResetOf(from) => format!(
            "First run cordelia shared move {}. Then, if the list is correct",
            crate::shared_routes::shell_word(from)
        ),
        _ => "If the list is correct".into(),
    };
    format!(
        "The list of {} names {name}, {which}. {why} {so} {first}, run cordelia subscribe in \
         your clone at {clone}. If it is not, ask who changed it, or run cordelia unsubscribe \
         there.",
        follow.identity
    )
}

/// What is said of the list of `follow` where it names `channel`, which the
/// person moved from, and not on the way to the follow's own channel (rule
/// 2.8): `to` is their name for the channel they moved to from it, where
/// they hold that. Where the follow's tie ended, the new line belongs in
/// this list, and a yes there follows it. Where no yes tied the channel to
/// the list, it belongs in another list, or in none.
pub(crate) fn names_moved_line(follow: &Follow, channel: &[u8; 32], to: Option<&str>) -> String {
    let to = match to {
        Some(to) => format!("to \"{}\"", cleaned(to)),
        None => "when it was reset".into(),
    };
    let names = format!(
        "The list of {} names channel {}, which you moved from {to}.",
        follow.identity,
        channel_words(channel)
    );
    let clone = cleaned(&follow.clone);
    match tie_ended(follow) {
        true => format!(
            "{names} {YES_ENDED} When the list names the new channel, run cordelia subscribe in \
             your clone at {clone}."
        ),
        false => format!(
            "{names} No yes of yours ties that channel to this list. If the list is not correct, \
             ask who changed it, or run cordelia unsubscribe in your clone at {clone}."
        ),
    }
}

/// What is said of the list of `follow` where it names `channel`, which the
/// person dropped, and which is not the follow's own (rule 2.5).
pub(crate) fn names_dropped_line(follow: &Follow, channel: &[u8; 32]) -> String {
    format!(
        "The list of {} names channel {}, which you dropped. This device does not receive a \
         dropped channel again. To stop reading that list, run cordelia unsubscribe in your \
         clone at {}.",
        follow.identity,
        channel_words(channel),
        cleaned(&follow.clone)
    )
}

/// No list keeps a channel that a device which no longer counts moved the
/// person to (rule 2.8): each follow that such a move took on has no channel
/// of its own from now on, until the person's next yes. Who stays at a
/// removal comes only from what the removed device could not write (decision
/// 2026-10-24 (removal), rule 24), and it could file any channel as the one
/// moved to. So could a key that it added, whether the removal removes that
/// key or passes over it: neither counts any more. So a removal fails safe:
/// an honest device that is replaced costs a yes. Run as this device applies
/// a removal, before its resets, and wherever its table of shared channels
/// follows the lists and who counts.
pub(crate) fn end_ties(conn: &Connection) -> Result<(), PersonError> {
    let counting = match crate::person::who_counts(conn) {
        Ok(counting) => counting,
        // It has no lists, and follows no repository.
        Err(PersonError::FollowsNoPhrase) => return Ok(()),
        Err(e) => return Err(e),
    };
    for follow in follows::follows(conn)? {
        if follow.channel.is_some() && follow.moved_by.iter().any(|key| !counting.counts(key)) {
            follows::untie(conn, &follow.identity)?;
        }
    }
    Ok(())
}

/// The person's devices whose moves took a follow to `channel`, its own:
/// once one of them counts no more, its list decides no longer who stays
/// there ([`end_ties`]). None where the channel is no follow's own, or the
/// person's yes named it.
pub(crate) fn moved_to_by(
    conn: &Connection,
    channel: &[u8; 32],
) -> Result<Vec<[u8; 32]>, PersonError> {
    let mut follows = follows::follows(conn)?.into_iter();
    let follow = follows.find(|follow| follow.channel == Some(*channel));
    Ok(follow.map_or_else(Vec::new, |follow| follow.moved_by))
}

/// What a removal says before its yes, for each of the person's devices
/// that moved them to a follow's own channel: the device, and what its
/// removal ends ([`end_ties`]). The command says those of the devices it
/// removes.
pub(crate) fn ties_a_removal_ends(
    conn: &Connection,
) -> Result<Vec<([u8; 32], String)>, PersonError> {
    let mut ends = Vec::new();
    for follow in follows::follows(conn)? {
        if let Some(channel) = &follow.channel {
            let named = follow.list.as_deref();
            let named = named.and_then(|list| members::read(list).ok()?.channel);
            let names_it = named.is_some_and(|line| line.channel == *channel);
            let line = tie_ends_line(&follow, &channel_named(conn, channel)?, names_it);
            ends.extend(follow.moved_by.iter().map(|by| (*by, line.clone())));
        }
    }
    Ok(ends)
}

/// The line of [`ties_a_removal_ends`], of the channel said as `name`. A yes
/// given before the removal, where `list_names_it` now, keeps the devices of
/// the list, and says who they are ([`moved_there_line`]). Where the list
/// names an earlier one still, no yes can name this one yet.
pub(crate) fn tie_ends_line(follow: &Follow, name: &str, list_names_it: bool) -> String {
    let clone = cleaned(&follow.clone);
    let then = match list_names_it {
        true => format!(
            "To keep the devices of that list, stop. Run cordelia subscribe in your clone at \
             {clone}, then run this again."
        ),
        false => format!(
            "To share it with that list again, first put the new channel line in the list. Then \
             run cordelia subscribe in your clone at {clone}."
        ),
    };
    format!(
        "The removed device had moved you to {name}. So the list of {} does not decide who stays \
         there. {then}",
        follow.identity
    )
}

/// What the yes of `subscribe` in a clone says of a channel that the person
/// holds as `name`, whose words are `words`, and that this device did not
/// share for the list `members` before (rule 2.8): which channel it is,
/// and the devices of the list, `gets`, that get it. Where each has it
/// already, that this device shares it with the devices of that list from
/// this yes on, so that a person knows what they say yes to; but where
/// something `holds_back` the sharing, which is said apart.
fn shares_too_line(
    name: &str,
    words: &str,
    members: &Members,
    gets: &[[u8; 32]],
    holds_back: bool,
) -> String {
    let is = format!("\"{name}\" is channel {words}.");
    match labels_of(members, gets) {
        Some(labels) => {
            format!("{is} With this yes, this device also shares it with: {labels}.")
        }
        None if holds_back => is,
        None => format!("{is} With this yes, this device shares it with each device of that list."),
    }
}

/// The labels that `members` gives the keys `gets`, as a line names them:
/// a few, and how many more. None where there are none.
fn labels_of(members: &Members, gets: &[[u8; 32]]) -> Option<String> {
    let labels: Vec<&str> = gets
        .iter()
        .filter_map(|key| members.label_of(key))
        .collect();
    (!labels.is_empty()).then(|| crate::repository_status::few(&labels, MEMBERS_LABELS_SHOWN))
}

/// What the yes of `subscribe` in a clone says where the list names, by its
/// words `words`, the channel that `from` was made anew as, and `from` is
/// not the follow's own channel (rule 2.8): whose channel that is, `other`
/// where another repository's; that this yes ties nothing; and the devices
/// of the list, `gets`, that would get the channel by a later yes.
fn reset_of_anothers_line(
    words: &str,
    from: &str,
    other: Option<&str>,
    members: &Members,
    gets: &[[u8; 32]],
) -> String {
    let from = cleaned(from);
    let whose = match other {
        Some(other) => format!("\"{from}\" is the channel of {other}, and not of this list."),
        None => format!("No yes of yours ties \"{from}\" to this list."),
    };
    let then = match labels_of(members, gets) {
        None => String::new(),
        Some(labels) => format!(
            " If you move to it and then run cordelia subscribe here again, that yes shares it \
             with: {labels}."
        ),
    };
    format!(
        "Channel {words} is \"{from}\" after its reset. {whose} This yes shares it with no \
         one.{then}"
    )
}

/// What the yes of `subscribe` in a clone says where the list names the
/// follow's own channel, said as `name`, whose words are `words`, and the
/// person's devices said as `movers` moved them there since their last yes
/// (rule 2.8): which they are, the devices of the list that get the channel
/// with this yes, `gets`, and those that it keeps there once the yes is
/// given, also where one of the movers is removed, `stay`.
fn moved_there_line(
    name: &str,
    words: &str,
    movers: &[String],
    members: &Members,
    gets: &[[u8; 32]],
    stay: &[[u8; 32]],
) -> String {
    let (moved, removed) = match movers {
        [one] => (
            format!("{one} moved you to {name} (channel {words})."),
            "you remove that device",
        ),
        _ => {
            let movers: Vec<&str> = movers.iter().map(String::as_str).collect();
            let movers = crate::repository_status::few(&movers, movers.len());
            (
                format!("these devices of yours moved you to {name} (channel {words}): {movers}."),
                "you remove one of them",
            )
        }
    };
    let shares = match labels_of(members, gets) {
        None => String::new(),
        Some(labels) => {
            format!(" With this yes, this device also shares that channel with {labels}.")
        }
    };
    let same = gets.len() == stay.len() && gets.iter().all(|key| stay.contains(key));
    let keeps = match labels_of(members, stay) {
        Some(_) if same => format!(" They also stay in it when {removed}."),
        who => format!(
            " When {removed}, this list decides who stays there{}.",
            who.map_or(String::new(), |labels| format!(": {labels}"))
        ),
    };
    format!("Since your last yes here, {moved}{shares}{keeps}")
}

/// What the yes of `subscribe` in a clone says where the follow has the
/// channel said as `old` as its own, and the yes names the one said as
/// `new` (rule 2.8).
fn own_changes_line(old: &str, new: &str) -> String {
    format!("Until now this list is for {old}. With this yes it is for {new}, and not for {old}.")
}

/// The other repository this device follows whose own channel `channel` is,
/// where one is (rules 2.5 and 2.8). A channel follows one repository: two
/// lists that each handed it over would write over the other's shares, and
/// delete a share to a key one of them no longer names while the other
/// names it still. A list that only names the channel keeps it from no
/// other.
pub(crate) fn followed_elsewhere(
    conn: &Connection,
    repository: &str,
    channel: &[u8; 32],
) -> Result<Option<String>, PersonError> {
    Ok(follows::follows(conn)?
        .into_iter()
        .find(|follow| follow.identity != repository && follow.channel == Some(*channel))
        .map(|follow| follow.identity))
}

/// The list of the channel `channel` (rule 2.8): the one kept of the
/// repository whose follow has it as its own, where that list has a channel
/// line. The line may name an earlier channel still, or the next. A list
/// whose yes did not name the channel is never it, so it keeps no key at a
/// removal (decision 2026-10-24 (removal), rule 24). Rule 1's gate is not
/// asked.
pub(crate) fn list_of(
    conn: &Connection,
    channel: &[u8; 32],
) -> Result<Option<Members>, PersonError> {
    Ok(follows::follows(conn)?
        .into_iter()
        .find(|follow| follow.channel == Some(*channel))
        .and_then(|follow| members::read(follow.list.as_deref()?).ok())
        .filter(|list| list.channel.is_some()))
}

/// Whether a list that is kept names `channel`, or one it was made anew from,
/// and no yes ties the channel to a list (rule 2.8). The reset that this
/// device makes on its own after the switch waits for that yes (decision
/// 2026-12-16 (post-quantum seals), rule 13): without it, the reset would
/// leave out the keys that the list names.
pub(crate) fn waits_for_a_yes(conn: &Connection, channel: &[u8; 32]) -> Result<bool, PersonError> {
    let follows = follows::follows(conn)?;
    if follows
        .iter()
        .any(|follow| follow.channel == Some(*channel))
    {
        return Ok(false);
    }
    let back = back_along_moves(conn, channel)?;
    Ok(follows.iter().any(|follow| {
        let list = follow.list.as_deref();
        list.and_then(|list| members::read(list).ok())
            .and_then(|list| list.channel)
            .is_some_and(|line| back.contains(&line.channel))
    }))
}

/// Each repository this device follows whose list names `key`, or its twin,
/// with the name that the list gives it.
pub(crate) fn lists_that_name(
    conn: &Connection,
    key: &[u8; 32],
) -> Result<Vec<(String, String)>, PersonError> {
    let mut found = Vec::new();
    for follow in follows::follows(conn)? {
        let list = follow
            .list
            .as_deref()
            .and_then(|list| members::read(list).ok());
        if let Some(label) = list.as_ref().and_then(|list| list.label_of(key)) {
            found.push((follow.identity, label.to_string()));
        }
    }
    Ok(found)
}

/// What the yes of `subscribe` in a clone says where it replaces the
/// follow of `other`, whose own channel `name` is (rule 2.5).
pub(crate) fn stops_following_line(other: &str, name: &str) -> String {
    format!(
        "This ends the subscription of this device to {other}, which has {name} now. A channel \
         belongs to one repository only."
    )
}

/// What is said of a read of the list of `repository` that names `name`,
/// which this device follows from `other`: the read counts for nothing
/// (rules 2.5 and 6).
pub(crate) fn followed_from_line(repository: &str, name: &str, other: &str) -> String {
    format!(
        "The list of {repository} names {name}, but this device has it through {other}. Run \
         cordelia subscribe in a clone of the correct repository."
    )
}

/// The channel `channel` as a line says it: by the person's name for it,
/// where they hold it, or else by its words.
pub(crate) fn channel_named(conn: &Connection, channel: &[u8; 32]) -> Result<String, PersonError> {
    Ok(
        match sharing::filed(conn)?
            .into_iter()
            .find(|filing| filing.channel == *channel)
        {
            Some(filing) => format!("\"{}\"", cleaned(&filing.name)),
            None => format!("channel {}", channel_words(channel)),
        },
    )
}

/// The keys of the person's devices that count and that `members` does not
/// name, a twin counting as its key: those `--new` says to add (rule 2.4).
fn to_add(conn: &Connection, members: &Members) -> Result<Vec<[u8; 32]>, PersonError> {
    Ok(crate::person::who_counts(conn)?
        .keys()
        .into_iter()
        .filter(|key| !members.lists(key))
        .collect())
}

/// The keys in the channel that the list's channel line names, as this
/// device holds it ("in the channel", the record's words): in its table of
/// the channel's keys, or not moved yet (#291). None where the list has no
/// channel line, or the device holds no row of the channel.
pub(crate) fn keys_in_channel(
    conn: &Connection,
    own: &[u8; 32],
    members: &Members,
) -> Result<Vec<[u8; 32]>, PersonError> {
    match &members.channel {
        Some(line) => keys_in(conn, own, &line.channel),
        None => Ok(Vec::new()),
    }
}

/// [`keys_in_channel`], of the channel `channel`.
pub(crate) fn keys_in(
    conn: &Connection,
    own: &[u8; 32],
    channel: &[u8; 32],
) -> Result<Vec<[u8; 32]>, PersonError> {
    let mut keys: Vec<[u8; 32]> = match kept::channel(conn, channel)? {
        Some(row) => kept::keys(conn, row.id)?
            .into_iter()
            .map(|key| key.key)
            .collect(),
        None => Vec::new(),
    };
    keys.extend(crate::shared_anew::not_moved_yet(conn, own, channel)?);
    Ok(keys)
}

/// The channel `channel`, then each channel it was made anew from, back
/// along the moves this device keeps (a row's `came`), nearest first: at
/// most one more than the 64 drops a list keeps. A channel made anew past
/// a bound is filed by no device, so its chain is itself alone.
pub(crate) fn back_along_moves(
    conn: &Connection,
    channel: &[u8; 32],
) -> Result<Vec<[u8; 32]>, PersonError> {
    let mut chain = vec![*channel];
    let mut at = *channel;
    for _ in 0..cordelia_core::protocol::SHARED_MAX_DROPPED {
        match kept::channel(conn, &at)?.map(|row| row.came) {
            Some(kept::Came::Moved(from)) if !chain.contains(&from) => {
                chain.push(from);
                at = from;
            }
            _ => break,
        }
    }
    Ok(chain)
}

// ── Following no more: `unsubscribe` in a clone ─────────────────────

/// What `unsubscribe` with no name read of the clone a folder is in: the
/// top of its work tree, and the repository its remote names, where one
/// remote names one.
#[derive(Debug, Clone)]
pub struct CloneOf {
    pub top: PathBuf,
    pub identity: Option<String>,
}

/// What `unsubscribe` with no name says in a folder of no repository.
pub const NOT_IN_A_CLONE_TO_STOP: &str = "This folder is not in a git repository, so this device \
                                          is not subscribed to a repository from it. Nothing was \
                                          done. To unsubscribe its agent from a shared channel, \
                                          run cordelia unsubscribe <name>.";

/// Read the clone that `folder` is in, with the node's git under
/// `data_dir`, until `deadline`, outside the node's lock: its top, and the
/// repository its remote names (decision 2026-11-06 (joining), rule 2.5).
pub fn clone_of(data_dir: &Path, folder: &Path, deadline: Instant) -> Out<CloneOf> {
    let git =
        Git::under(data_dir).map_err(|e| PersonError::Held(format!("the node's git: {e}")))?;
    let top = match git.top_of(folder, deadline) {
        Ok(top) => top,
        Err(ListFailed::NotARepository) => {
            return sharing::refused("not_a_repository", NOT_IN_A_CLONE_TO_STOP.into());
        }
        Err(failed) => return not_read(None, &failed),
    };
    let identity = git
        .identity_of_clone_by(&top, None, deadline)
        .ok()
        .map(|(_, identity)| identity.to_string());
    Ok(CloneOf { top, identity })
}

/// `cordelia unsubscribe` with no name, in a clone (rule 2.5), in one
/// write: this device follows no more the repository it follows from that
/// clone, or whose identity the clone's remote names. No yes, as
/// `unsubscribe` asks none: it drops no channel and unsubscribes no agent,
/// and `subscribe` there follows again. Returns what it says.
pub fn unfollow(conn: &Connection, read: &CloneOf) -> Out<Vec<String>> {
    let top = read.top.display().to_string();
    let stopped = in_one(conn, || {
        let mut stopped = Vec::new();
        for follow in follows::follows(conn)? {
            if follow.clone == top || read.identity.as_deref() == Some(follow.identity.as_str()) {
                follows::unfollow(conn, &follow.identity)?;
                stopped.push(follow.identity);
            }
        }
        Ok(stopped)
    })?;
    if stopped.is_empty() {
        return sharing::refused(
            "not_followed",
            format!(
                "This device is not subscribed to a repository from your clone at {}.",
                cleaned(&top)
            ),
        );
    }
    Ok(stopped
        .iter()
        .map(|identity| format!("This device is no longer subscribed to {identity}."))
        .collect())
}

// ── On the yes ───────────────────────────────────────────────────────

/// Do what `following` was planned to (rule 2.3), at `now`, in one
/// transaction: the subscription, or with `--new` the channel made and
/// subscribed to; then the follow, with its first read, or, where this
/// device follows the repository already, never-back started over; and the
/// channel the yes named, the follow's own from now on (rule 2.8). A yes
/// that names none leaves the own channel as it was. Returns the lines
/// said.
pub fn make(
    conn: &Connection,
    identity: &NodeIdentity,
    following: &Following,
    now: i64,
) -> Out<Vec<String>> {
    let held = sharing::standing(conn)?;
    in_one_or_none(conn, || {
        let mut said = Vec::new();
        let mut lines = Vec::new();
        let mut names = following.names;
        let agent = cleaned(&following.agent);
        match &following.then {
            Then::Subscribe { subscription, name } => {
                let what = Do::Subscribe(subscription.clone());
                sharing::act(conn, identity, &held, what, now)?;
                said.push(format!(
                    "Subscribed {agent} to \"{}\" from now on. Older messages there are only in \
                     cordelia msg log.",
                    cleaned(name)
                ));
            }
            Then::Nothing => {}
            Then::Make(new) => {
                let made = make_channel(conn, identity, &held, following, new, now)?;
                names = Some(made.channel);
                said.push(made.says);
                lines = made.lines;
            }
        }
        // Subscribing again starts never-back over (decision 2026-11-06
        // (joining), rule 2.5), for a history that was rewritten: the yes
        // said whether this clone goes back from the last commit read, and
        // the commit it named is where never-back starts now. The list
        // last read is kept, and not this one: the node's next read, woken
        // now, compares the list it reads with it (rules 4.5 and 4.6). A
        // first follow keeps this read whole, and its list names each key
        // on it as new (rule 4.5, as the person ruled on 10 November).
        // The follow this one replaces stops first, in the same write: a
        // channel follows one repository (rule 2.5).
        if let Some(other) = &following.replaces {
            follows::unfollow(conn, other)?;
        }
        let earlier = follows::follow_of(conn, &following.identity)?;
        follows::follow(
            conn,
            &following.identity,
            &following.remote,
            &following.clone,
            now,
        )?;
        if let Some(channel) = &names {
            follows::set_channel(conn, &following.identity, channel)?;
        }
        let mut read = LastRead {
            commit: following.commit.clone(),
            at: now,
            from_clone: true,
        };
        match earlier {
            Some(earlier) => {
                read.at = earlier.last.map_or(now, |last| last.at);
                follows::set_last_read(conn, &following.identity, &read)?;
            }
            None => {
                follows::read_done(
                    conn,
                    &following.identity,
                    &read,
                    &following.list,
                    following.fetched_at,
                )?;
                if let Ok(list) = members::read(&following.list) {
                    let commit = &following.commit;
                    let of = &following.identity;
                    crate::members_read::joined(conn, identity, of, None, &list, commit, now)?;
                }
            }
        };
        said.extend(lines);
        said.push("Subscribed. Run cordelia status to see how it goes.".into());
        Ok(said)
    })
}

/// What [`make_channel`] made: the channel, the line that says so, and the
/// lines to add to the list.
struct MadeChannel {
    channel: [u8; 32],
    says: String,
    lines: Vec<String>,
}

/// `--new` (rule 2.4): make the channel of `new`, as `shared new` does,
/// and subscribe the folder's agent to it. The lines to add to the list
/// are the channel line, and one for each device of the person's that
/// counts and that the list does not name.
fn make_channel(
    conn: &Connection,
    identity: &NodeIdentity,
    held: &Held,
    following: &Following,
    new: &New,
    now: i64,
) -> Out<MadeChannel> {
    sharing::make_new(conn, identity, new, now)?;
    let filing = sharing::filed(conn)?
        .into_iter()
        .find(|filing| filing.name == new.name)
        .ok_or_else(|| PersonError::Held("the channel just made is not filed".into()))?;
    let subscription = Subscription {
        channel: filing.channel,
        agent: following.agent.clone(),
        subscribed: true,
    };
    sharing::act(conn, identity, held, Do::Subscribe(subscription), now)?;
    let line = ChannelLine {
        channel: filing.channel,
        relays: filing.card.relays().keys().to_vec(),
        without: Vec::new(),
    }
    .to_line()
    .map_err(|why| PersonError::Held(format!("the channel line: {why}")))?;
    let mut lines = vec![
        "Add these lines to .cordelia/members in a pull request:".to_string(),
        line,
    ];
    // A key the list names already is not added again: a key twice does
    // not parse (rule 1).
    let listed = members::read(&following.list).unwrap_or(Members {
        channel: None,
        devices: Vec::new(),
    });
    let keys = to_add(conn, &listed)?;
    let mut labels = Vec::new();
    for key in &keys {
        labels.push(crate::reader::label_of(
            conn,
            &held.statement.statement,
            key,
        )?);
    }
    let taken: Vec<String> = listed
        .devices
        .into_iter()
        .map(|device| device.label)
        .collect();
    for (key, label) in keys.iter().zip(list_labels(&labels, &taken)) {
        lines.push(format!("{}   {label}", encode_public_key(key)?));
    }
    let says = format!(
        "Made \"{}\". It is channel {}.",
        cleaned(&new.name),
        channel_words(&filing.channel)
    );
    Ok(MadeChannel {
        channel: filing.channel,
        says,
        lines,
    })
}

/// `work` in one transaction: where it is refused part of the way, what it
/// wrote is undone, as it is where it fails.
fn in_one_or_none<T>(conn: &Connection, work: impl FnOnce() -> Out<T>) -> Out<T> {
    let mut refused: Option<Refusal> = None;
    let done = in_one(conn, || match work() {
        Ok(done) => Ok(done),
        Err(Failed::Refused(refusal)) => {
            refused = Some(refusal);
            // Stands for the refusal, so that the work is undone.
            Err(PersonError::ChangedSincePrompt)
        }
        Err(Failed::Error(e)) => Err(e),
    });
    match (done, refused) {
        (Ok(done), _) => Ok(done),
        (Err(PersonError::ChangedSincePrompt), Some(refusal)) => Err(Failed::Refused(refusal)),
        (Err(e), _) => Err(Failed::Error(e)),
    }
}

// ── Labels for the list (rule 2.4) ───────────────────────────────────

/// A label for the list (rule 1) made from a device's own label: in lower
/// case, each character other than `a-z`, `0-9`, `.`, `_` and `-` a `-`,
/// each run of `-` one, none at either end, and cut to 32. It may be
/// empty.
fn label_from(label: &str) -> String {
    let mut made = String::new();
    for c in label.to_lowercase().chars() {
        let c = match c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_') {
            true => c,
            false => '-',
        };
        if c == '-' && (made.is_empty() || made.ends_with('-')) {
            continue;
        }
        made.push(c);
    }
    // Only ASCII is left, so a byte is a character.
    made.truncate(MEMBERS_LABEL_MAX_CHARS);
    while made.ends_with('-') {
        made.pop();
    }
    made
}

/// Labels for the list made from `labels`, each a device's own, in order
/// ([`label_from`]): one that ends up empty, or the same as one in
/// `taken` or made before it, has `-2` added, or `-3`, and so on, cut so
/// that it stays within 32. Each is a label that the list takes.
pub fn list_labels(labels: &[String], taken: &[String]) -> Vec<String> {
    let mut made: Vec<String> = Vec::new();
    for label in labels {
        let base = label_from(label);
        let mut label = base.clone();
        let mut n = 2u32;
        while label.is_empty() || taken.contains(&label) || made.contains(&label) {
            let after = format!("-{n}");
            let mut cut = base.clone();
            cut.truncate(MEMBERS_LABEL_MAX_CHARS - after.len());
            while cut.ends_with('-') {
                cut.pop();
            }
            label = format!("{cut}{after}");
            n += 1;
        }
        made.push(label);
    }
    made
}

#[cfg(test)]
pub(crate) mod tests;
