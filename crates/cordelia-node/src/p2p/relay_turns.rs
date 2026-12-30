//! A relay's turns of the P2P loop: the body of each branch of
//! [`super::p2p_loop`] that runs only on a relay, for the entries of
//! channels from their secrets.
//!
//! The loop keeps each branch, in its order and with its guard; only the
//! body is here, as it was written there. What a body read of the loop's
//! locals it now takes as a parameter, by the same name.

use actix_web::web;

/// What a relay holds for the entries of channels from their secrets: the
/// loop's `relay_entries`, which a relay has and no other node.
type Entries = Option<std::sync::Arc<crate::relay_entries::RelayEntries>>;

/// What nobody uses goes after 90 days, by the time that another node
/// agreed to (decision 2026-12-23 (forgetting), rule 1).
pub(super) fn sweep(relay_entries: &Entries, state: &web::Data<cordelia_api::state::AppState>) {
    if let Some(entries) = relay_entries.clone() {
        let sweep_state = state.clone();
        tokio::task::spawn_blocking(move || {
            entries.sweep(&sweep_state.db, sweep_state.sync_control.by_age())
        });
    }
}

/// The uses of channels it kept are written, in one transaction, and what
/// it holds is counted (#105).
pub(super) fn uses(relay_entries: &Entries, state: &web::Data<cordelia_api::state::AppState>) {
    if let Some(entries) = relay_entries.clone() {
        let uses_state = state.clone();
        tokio::task::spawn_blocking(move || entries.write_uses(&uses_state.db));
    }
}

/// The store's log is written back once it is long enough.
pub(super) fn checkpoint(
    relay_entries: &Entries,
    state: &web::Data<cordelia_api::state::AppState>,
) {
    if let Some(entries) = relay_entries.clone() {
        let checkpoint_state = state.clone();
        tokio::task::spawn_blocking(move || entries.checkpoint(&checkpoint_state.db));
    }
}

/// What this relay took is passed on to the relays it works with that are
/// connected.
pub(super) fn offer(
    relay_entries: &Entries,
    conn_mgr: &cordelia_network::connection::ConnectionManager,
    state: &web::Data<cordelia_api::state::AppState>,
) {
    if let Some(entries) = relay_entries {
        let relays = crate::relay_entries::listed_and_connected(entries, conn_mgr);
        entries.pass_on(&state.db, relays);
    }
}

/// It asks each of the relays it works with what it holds, and pulls what
/// it lacks.
pub(super) fn pull(
    relay_entries: &Entries,
    conn_mgr: &cordelia_network::connection::ConnectionManager,
    state: &web::Data<cordelia_api::state::AppState>,
) {
    if let Some(entries) = relay_entries {
        let relays = crate::relay_entries::listed_links(entries, conn_mgr);
        crate::relay_entries::pull_from_each(entries, state, relays);
    }
}
