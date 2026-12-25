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

use std::sync::Mutex;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use actix_web::HttpResponse;
use actix_web::web::Bytes;
use cordelia_core::protocol::STATUS_ANSWER_KEPT_SECS;
use cordelia_storage::db::written_by_others;

use crate::error::ApiError;
use crate::state::{AppState, Held, PeerSnapshot, RelaySnapshot, SaidNow};

/// The answers of one node that are kept, one of each route.
#[derive(Default)]
pub(crate) struct KeptAnswers {
    pub(crate) status: KeptAnswer,
    pub(crate) sync: KeptAnswer,
    pub(crate) devices: KeptAnswer,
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
        let rows = {
            let db = db.lock().unwrap_or_else(|e| e.into_inner());
            (db.total_changes(), written_by_others(&db).ok()?)
        };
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
        })
    }
}

impl Kept {
    /// Whether it is less old than an answer may be, at `now` and `at`.
    fn is_fresh(&self, now: Instant, at: i64) -> bool {
        now.saturating_duration_since(self.begun) < Duration::from_secs(STATUS_ANSWER_KEPT_SECS)
            && (0..=STATUS_ANSWER_KEPT_SECS as i64).contains(&(at - self.begun_at))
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

fn answered(json: Bytes) -> HttpResponse {
    HttpResponse::Ok()
        .content_type("application/json")
        .body(json)
}

#[cfg(test)]
mod tests;
