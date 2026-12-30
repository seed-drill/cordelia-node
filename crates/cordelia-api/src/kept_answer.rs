//! The three answers that a status line asks a personal node for, each kept
//! for a moment (`docs/specs/parameter-rationale.md` §16,
//! STATUS_ANSWER_KEPT_SECS): `GET /api/v1/status`, `POST
//! /api/v1/sync/status` and `POST /api/v1/devices/list`.
//!
//! A menu asks every few seconds, and so does the status line of each
//! session. At rest each is told the same, worked out each time.
//!
//! **A kept answer differs from a new one in what the clock says, and in
//! nothing else.** An answer is made of three things: the database's rows,
//! what the node holds in memory, and the time. It is given again only
//! while no row of the database was written since, by the node or by another
//! connection, and everything in memory that it is made of is as it was
//! ([`MadeOf`]). So a removal, a reset and a hold are in the next answer at
//! once, each being a row that was written; and so is a relay that was lost,
//! and a node that is held up. An age or an uptime is
//! STATUS_ANSWER_KEPT_SECS old at the most.
//!
//! - **What it is made of is read before it is worked out.** What changes
//!   meanwhile may be in the answer or not: the next asker finds it changed,
//!   and gets a new one.
//! - **An error is never kept,** and nor is an answer that lacks a part
//!   which could not be read ([`Worked`]).
//! - **Two askers at once are given one answer:** the second waits for the
//!   first, and then asks whether the answer stands.
//! - **By two clocks.** The node's own does not run while the machine
//!   sleeps, so the time of day is asked too: a machine that wakes is not
//!   told what stood before it slept.
//! - Whether the node answers at all is settled before this, at each asking
//!   (`crate::held`, `crate::commands`).
//!
//! **And three parts of a status stand for longer** ([`KeptParts`]; decision
//! 2026-12-26 (what was found stands), rule 4): what waits at the relays, the
//! messages and the shared channels, for STATUS_PARTS_STAND_SECS at the most.
//! They cost the most, and what they cost goes by the messages held. No age is
//! in them, and the few things in them that the clock changes are named there.

use std::sync::Mutex;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use actix_web::HttpResponse;
use actix_web::web::Bytes;
use cordelia_core::protocol::{STATUS_ANSWER_KEPT_SECS, STATUS_PARTS_STAND_SECS};
use cordelia_crypto::identity::NodeIdentity;
use cordelia_storage::db::written_by_others;
use rusqlite::Connection;
use serde_json::Value;

use crate::error::ApiError;
use crate::person::PersonError;
use crate::sharing::OwnRelay;
use crate::state::{AppState, Held, PeerSnapshot, RelaySnapshot, SaidNow, SharedSaid};

/// The answers of one node that are kept, one of each route.
#[derive(Default)]
pub(crate) struct KeptAnswers {
    pub(crate) status: KeptAnswer,
    pub(crate) sync: KeptAnswer,
    pub(crate) devices: KeptAnswer,
    pub(crate) parts: KeptParts,
}

/// An answer as it was worked out.
pub(crate) struct Worked<T> {
    pub(crate) says: T,
    /// Whether every part of it could be read. A status is answered without
    /// its messages, or its shared channels, where those could not be: that is
    /// given, and is not kept, since a hold may be in what it lacks.
    pub(crate) whole: bool,
}

/// The last answer of one route, while it stands.
#[derive(Default)]
pub(crate) struct KeptAnswer(Mutex<Option<Kept>>);

struct Kept {
    of: MadeOf,
    /// When it was begun, by the node's own clock and by the time of day.
    begun: Instant,
    begun_at: i64,
    json: Bytes,
}

/// Everything that the three answers are made of but the clock: the count of
/// the rows that SQLite changed on the node's connection, with what tells
/// whether another connection wrote; and what the node holds in memory.
/// **What one of the answers comes to read of memory is named here too,** or
/// it is late by as long as an answer is kept.
///
/// So that this is not forgotten, a peer and a relay are compared whole but
/// for their times, and [`Self::now`], [`OwnChannels::said_now`] and
/// [`SyncControl::last_cycle`] name each field of what they read: one that is
/// added does not compile until it is said here whether an answer reads it.
///
/// [`OwnChannels::said_now`]: crate::state::OwnChannels::said_now
/// [`SyncControl::last_cycle`]: crate::state::SyncControl::last_cycle
#[derive(Debug, PartialEq)]
struct MadeOf {
    rows: (u64, i64),
    held: Option<Held>,
    said: SaidNow,
    /// The settings, and what the last cycle's report says, its times aside.
    cycle: (u64, Option<[u8; 32]>),
    /// The peers connected, less for how long.
    peers: Vec<PeerSnapshot>,
    peers_hot: u64,
    peers_warm: u64,
    sync_errors: u64,
    /// The relays set up, less for how long each has stood as it does.
    relays: Vec<RelaySnapshot>,
    /// Whether secrets are on, and what the leak check says of itself that no
    /// row does (decision 2026-12-22 (secrets), rule 7).
    secrets: (bool, (bool, Option<String>)),
}

impl MadeOf {
    /// As it is now. `None` where the database could not be asked: nothing
    /// that is kept stands then, and nothing is kept.
    ///
    /// **Neither the peers nor the relays are held here as the database is
    /// waited for: a removal would wait for good.** It has the database, and
    /// asks which relays are its own (`crate::commands`, as it reads what it
    /// removes and as it resets the shared channels). The node's loop writes
    /// where the relays stand each second. Whoever held them and waited for
    /// the database would have the loop wait for them, the removal behind the
    /// loop, and wait for the removal. So the database is asked first and let
    /// go, and then each of the others alone. Whoever takes two of them takes
    /// the database first.
    fn now(state: &AppState) -> Option<Self> {
        let AppState {
            db,
            peers_hot,
            peers_warm,
            sync_errors,
            peers,
            relays,
            sync_control,
            own_channels,
            held,
            secrets,
            // Fixed while the node runs, but for the counters of the load
            // and the history, whose texts are in files: no answer reads
            // either.
            load: _,
            identity: _,
            home_dir: _,
            started_at: _,
            networked: _,
            history: _,
        } = state;
        let rows = rows_now(&db.lock().unwrap_or_else(|e| e.into_inner()))?;
        let peers = {
            let peers = peers.read().unwrap_or_else(|e| e.into_inner());
            let of = |peer: &PeerSnapshot| PeerSnapshot {
                connected_secs: 0,
                idle_secs: 0,
                ..peer.clone()
            };
            peers.iter().map(of).collect()
        };
        let relays = {
            let relays = relays.read().unwrap_or_else(|e| e.into_inner());
            let of = |relay: &RelaySnapshot| RelaySnapshot {
                unreachable_secs: None,
                last_tried_secs: None,
                ..relay.clone()
            };
            relays.iter().map(of).collect()
        };
        Some(Self {
            rows,
            held: held.why(),
            said: own_channels.said_now(),
            cycle: sync_control.last_cycle(),
            peers,
            peers_hot: peers_hot.load(Ordering::Relaxed),
            peers_warm: peers_warm.load(Ordering::Relaxed),
            sync_errors: sync_errors.load(Ordering::Relaxed),
            relays,
            secrets: (secrets.on(), secrets.leaks.said_now()),
        })
    }
}

/// The count of the rows that SQLite changed on `conn`, and what tells whether
/// another connection wrote. `None` where it could not be asked.
fn rows_now(conn: &Connection) -> Option<(u64, i64)> {
    Some((conn.total_changes(), written_by_others(conn).ok()?))
}

/// Whether what was begun at `begun` and `begun_at` is less old than `secs` at
/// `now` and `at`: by the node's own clock, and by the time of day.
fn is_within(secs: u64, (begun, begun_at): (Instant, i64), now: Instant, at: i64) -> bool {
    now.saturating_duration_since(begun) < Duration::from_secs(secs)
        && (0..=secs as i64).contains(&(at - begun_at))
}

impl Kept {
    /// Whether it is less old than an answer may be, at `now` and `at`.
    fn is_fresh(&self, now: Instant, at: i64) -> bool {
        is_within(
            STATUS_ANSWER_KEPT_SECS,
            (self.begun, self.begun_at),
            now,
            at,
        )
    }
}

impl KeptAnswer {
    /// The answer that is kept, where it stands; or the one that `work_out`
    /// gives now, which is kept. Says too whether it was the kept one.
    pub(crate) fn answer<T: serde::Serialize>(
        &self,
        state: &AppState,
        work_out: impl FnOnce() -> Result<Worked<T>, ApiError>,
    ) -> Result<(HttpResponse, bool), ApiError> {
        // Held while the answer is worked out: whoever asks meanwhile waits
        // here, and is then given it.
        let mut kept = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let (begun, begun_at) = (Instant::now(), state.sync_control.now());
        let of = MadeOf::now(state);
        if let Some(kept) = kept.as_ref()
            && kept.is_fresh(begun, begun_at)
            && Some(&kept.of) == of.as_ref()
        {
            return Ok((answered(kept.json.clone()), true));
        }
        // Nothing stands while it is worked out, nor where that fails.
        *kept = None;
        let worked = work_out()?;
        let json = serde_json::to_vec(&worked.says);
        let json = Bytes::from(json.map_err(|e| ApiError::Internal(e.to_string()))?);
        *kept = of.filter(|_| worked.whole).map(|of| Kept {
            of,
            begun,
            begun_at,
            json: json.clone(),
        });
        Ok((answered(json), false))
    }
}

// ── The parts that stand ─────────────────────────────────────────────

/// The three parts of a status that stand while nothing that they are made of
/// changed (decision 2026-12-26 (what was found stands), rule 4).
#[derive(Debug, Clone)]
pub(crate) struct Parts {
    /// What waits in the channels of the device's own, at the relay where most
    /// does ([`crate::commands::channels_waiting`]).
    pub(crate) waiting: u64,
    /// The `messages` object, and the `shared` object without its
    /// `repositories` ([`crate::shared_status::add_repositories`]).
    pub(crate) messages: Option<Value>,
    pub(crate) shared: Option<Value>,
    /// Whether each could be read: they are kept only then.
    pub(crate) whole: bool,
    /// When the first bound that a person set on a pair, of those in force,
    /// ends: the pairs held can change then, with no row written.
    ends: Option<i64>,
}

/// Everything that the parts read of what the node holds in memory. **The work
/// is given this, and no state** ([`Parts::worked_out`]), so what it comes to
/// read is compared as well.
#[derive(Debug, PartialEq)]
struct Memory {
    held: bool,
    reached: Vec<(String, [u8; 32])>,
    own_relays: Vec<OwnRelay>,
    connected: Vec<[u8; 32]>,
    said: SharedSaid,
    no_place: bool,
    no_room: Option<[u8; 32]>,
}

impl Memory {
    /// As it is now. Each lock is taken alone, and none while the database is
    /// waited for or held ([`MadeOf::now`]).
    fn now(state: &AppState) -> Self {
        Self {
            held: state.held.why().is_some(),
            reached: crate::commands::relays_reached(state),
            own_relays: crate::sharing::own_relays(state),
            connected: crate::sharing::connected_relays(state),
            said: state.own_channels.shared_said(),
            no_place: state.own_channels.no_place(),
            no_room: state.own_channels.no_room(),
        }
    }
}

impl Parts {
    /// The parts at `now`, each as a new answer says it. `placed` says that the
    /// messages were given their places, or why they were not: nothing is said
    /// of messages then.
    fn worked_out(
        conn: &Connection,
        identity: &NodeIdentity,
        of: &Memory,
        placed: Result<(), PersonError>,
        now: i64,
    ) -> Self {
        // What waits in a channel of the device's own, from its secret
        // (decision 2026-10-04 §8).
        let (waiting, whole) = crate::commands::channels_waiting_at(conn, identity, &of.reached);
        let mut parts = Self {
            waiting,
            messages: None,
            shared: None,
            whole,
            ends: None,
        };
        // A node that is held up reads nothing more of its database.
        if of.held {
            return parts;
        }
        // What a personal node that stands applied says of messages between
        // its person's agents (decision 2026-10-09 §8): an object of its own.
        // Of it, the command's level reads only `held_pairs`, the pairs held
        // for their person, an amber hold (decision 2026-10-25, rule 4).
        let said = |()| crate::messages::status_of(conn, identity, of.no_place, of.no_room, now);
        match placed.and_then(said) {
            Ok(counts) => {
                let bounds = counts.iter().flat_map(|counts| &counts.bounds);
                parts.ends = bounds.map(|bound| bound.until).min();
                parts.messages = counts.map(|counts| counts.answered());
            }
            Err(e) => {
                // So that a field which comes and goes can be explained.
                tracing::warn!(error = %e, "the status says nothing of messages");
                parts.whole = false;
            }
        }
        // What it says of its shared channels (decision 2026-10-10 §9): an
        // object of its own, apart from `messages`, absent where the device
        // does not stand applied. Only one fact of it sets a level, and that
        // in the command.
        let beside = crate::shared_status::Beside {
            own_relays: &of.own_relays,
            connected: &of.connected,
            said: &of.said,
        };
        match crate::shared_status::status_of(conn, identity, &beside, now) {
            Ok(shared) => parts.shared = shared,
            Err(e) => {
                tracing::debug!(error = %e, "the status says nothing of shared channels");
                parts.whole = false;
            }
        }
        parts
    }
}

/// The parts of the last status, while they stand.
///
/// **They differ from new ones in what the clock says, and in nothing else.**
/// They stand while no row of the database was written, by the node or by
/// another connection, and what they read of memory ([`Memory`]) is as it was.
/// The rows are counted before the work and outside any transaction, so what is
/// written meanwhile ends them. What the clock changes in them is late by
/// STATUS_PARTS_STAND_SECS at the most, and STATUS_ANSWER_KEPT_SECS more:
///
/// - a message whose 30 days are up goes from the counts, and from the pairs
///   held;
/// - a message in a shared channel that waited for the hour gets its place;
/// - the note of a reset past the bound on channels goes after its days.
///
/// Two things that the clock changes are not late. **Places are given to the
/// person's own messages at each asking,** since a send counts those with a
/// place, and gives none. Where they could not be given, nothing stands. **And no
/// part stands past the end of a bound** that a person set. So the amber of a pair
/// held comes at once, and can only go late.
#[derive(Default)]
pub(crate) struct KeptParts(Mutex<Option<Standing>>);

struct Standing {
    rows: (u64, i64),
    memory: Memory,
    begun: Instant,
    begun_at: i64,
    parts: Parts,
}

impl KeptParts {
    /// The parts of a status now: those kept, where they stand, or new ones,
    /// which are kept where each could be read.
    pub(crate) fn now(&self, state: &AppState) -> Parts {
        self.standing_or(state, Parts::worked_out)
    }

    fn standing_or(
        &self,
        state: &AppState,
        work_out: impl FnOnce(
            &Connection,
            &NodeIdentity,
            &Memory,
            Result<(), PersonError>,
            i64,
        ) -> Parts,
    ) -> Parts {
        let mut kept = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let (begun, begun_at) = (Instant::now(), state.sync_control.now());
        let memory = Memory::now(state);
        let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
        // A node that is held up writes nothing in its database.
        let placed = match memory.held {
            true => Ok(()),
            false => crate::messages::gives_places(&db, &state.identity, begun_at),
        };
        let rows = rows_now(&db);
        if placed.is_ok()
            && let Some(kept) = kept.as_ref()
            && Some(kept.rows) == rows
            && kept.memory == memory
            && is_within(
                STATUS_PARTS_STAND_SECS,
                (kept.begun, kept.begun_at),
                begun,
                begun_at,
            )
            && kept.parts.ends.is_none_or(|ends| begun_at < ends)
        {
            return kept.parts.clone();
        }
        // Nothing stands while they are worked out.
        *kept = None;
        let parts = work_out(&db, &state.identity, &memory, placed, begun_at);
        *kept = rows.filter(|_| parts.whole).map(|rows| Standing {
            rows,
            memory,
            begun,
            begun_at,
            parts: parts.clone(),
        });
        parts
    }
}

fn answered(json: Bytes) -> HttpResponse {
    HttpResponse::Ok()
        .content_type("application/json")
        .body(json)
}

#[cfg(test)]
mod tests;
