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
use crate::state::{AppState, Held, PeerSnapshot, RelaySnapshot, SaidNow, Tried};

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
#[derive(Debug, PartialEq)]
struct MadeOf {
    rows: (u64, i64),
    held: Option<Held>,
    said: SaidNow,
    /// The settings, and what the last cycle's report says, its times aside.
    cycle: (u64, Option<[u8; 32]>),
    /// The peers connected: each by its key, role and address, less for how
    /// long.
    peers: Vec<(String, String, String)>,
    hot_and_warm: (u64, u64),
    /// The relays set up, each with how it stands, less for how long.
    relays: Vec<RelayStands>,
}

/// A relay's name, the key given it, its state, how it is tried, and the key
/// of the connection to it.
type RelayStands = (String, Option<String>, String, Tried, Option<[u8; 32]>);

impl MadeOf {
    /// As it is now. `None` where the database could not be asked: nothing
    /// that is kept stands then, and nothing is kept. No lock is held here
    /// as another is taken.
    fn now(state: &AppState) -> Option<Self> {
        let rows = {
            let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
            (db.total_changes(), written_by_others(&db).ok()?)
        };
        let peers = {
            let peers = state.peers.read().unwrap_or_else(|e| e.into_inner());
            let of = |peer: &PeerSnapshot| {
                let (key, role) = (peer.key.clone(), peer.role.clone());
                (key, role, peer.address.clone())
            };
            peers.iter().map(of).collect()
        };
        let relays = {
            let relays = state.relays.read().unwrap_or_else(|e| e.into_inner());
            let of = |relay: &RelaySnapshot| {
                (
                    relay.host.clone(),
                    relay.key.clone(),
                    relay.state.clone(),
                    relay.tried,
                    relay.connection,
                )
            };
            relays.iter().map(of).collect()
        };
        Some(Self {
            rows,
            held: state.held.why(),
            said: state.own_channels.said_now(),
            cycle: state.sync_control.last_cycle(),
            peers,
            hot_and_warm: (
                state.peers_hot.load(Ordering::Relaxed),
                state.peers_warm.load(Ordering::Relaxed),
            ),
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
