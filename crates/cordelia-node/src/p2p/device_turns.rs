//! A device's turns of the P2P loop: the body of each branch of
//! [`super::p2p_loop`] that runs only on a personal node.
//!
//! The loop keeps each branch, in its order and with its guard; only the
//! body is here, as it was written there. What a body read of the loop's
//! locals it now takes as a parameter, by the same name.

use actix_web::web;

use super::{RelayAddrs, RelayTry, TriedRelay};
use super::{device_pass, forget_tries, relays_with_links, to_make_again};

/// What a device's turns read of the loop's locals. None of them is
/// changed while the loop runs, so the loop makes this once, before it
/// begins. What other branches change (the connections, the tries at each
/// relay) each turn takes apart.
pub(super) struct Locals<'a> {
    pub(super) device_entries:
        &'a Option<std::sync::Arc<cordelia_node::device_entries::DeviceEntries>>,
    pub(super) relays_set_up: &'a [cordelia_network::bootstrap::Relay],
    pub(super) relay_addrs: &'a RelayAddrs,
    pub(super) state: &'a web::Data<cordelia_api::state::AppState>,
    pub(super) members_read: std::time::Duration,
}

/// The outbox's timer: what waits in a channel of the device's own is
/// sent. Where nothing can wait, the pass ends before its turns.
pub(super) fn outbox(locals: &Locals, conn_mgr: &cordelia_network::connection::ConnectionManager) {
    let Locals {
        device_entries,
        relays_set_up,
        relay_addrs,
        state,
        ..
    } = *locals;
    device_pass(
        device_entries,
        relays_set_up,
        relay_addrs,
        conn_mgr,
        &state.own_channels,
        cordelia_node::device_entries::Pass::Timer,
    );
}

/// Something was written in a channel of the device's own: it is sent.
pub(super) fn written(locals: &Locals, conn_mgr: &cordelia_network::connection::ConnectionManager) {
    let Locals {
        device_entries,
        relays_set_up,
        relay_addrs,
        state,
        ..
    } = *locals;
    device_pass(
        device_entries,
        relays_set_up,
        relay_addrs,
        conn_mgr,
        &state.own_channels,
        cordelia_node::device_entries::Pass::Send,
    );
}

/// A command asked for a whole pass.
pub(super) fn asked(locals: &Locals, conn_mgr: &cordelia_network::connection::ConnectionManager) {
    let Locals {
        device_entries,
        relays_set_up,
        relay_addrs,
        state,
        ..
    } = *locals;
    device_pass(
        device_entries,
        relays_set_up,
        relay_addrs,
        conn_mgr,
        &state.own_channels,
        cordelia_node::device_entries::Pass::Whole,
    );
}

/// A command's work asked something through the door for a carry.
pub(super) fn door(
    locals: &Locals,
    conn_mgr: &mut cordelia_network::connection::ConnectionManager,
    relay_tries: &mut std::collections::HashMap<TriedRelay, RelayTry>,
    ask: cordelia_api::state::DoorAsk,
) {
    let Locals {
        device_entries,
        relays_set_up,
        relay_addrs,
        state,
        ..
    } = *locals;
    let relays = relays_with_links(relays_set_up, relay_addrs, conn_mgr, &state.own_channels);
    match (ask, device_entries.clone()) {
        // The connection to a relay is made again (decision
        // 2026-10-04 §16): a read of a generation that was
        // left has no room there for another proof, and a
        // relay remembers the proofs of a connection for
        // that connection alone. It is closed here, and the
        // relay is dialled anew as any relay that is not
        // connected is: nothing is kept of the tries before.
        (
            cordelia_api::state::DoorAsk::Remake {
                relay,
                peer,
                answer,
            },
            _,
        ) => {
            let peer = to_make_again(peer, &relay, &relays, &|peer| conn_mgr.is_connected(peer));
            if let Some(peer) = &peer {
                tracing::info!(%relay, "the connection to a relay is made again: it has no room left for a proof");
                let addr = conn_mgr
                    .get_connection(peer)
                    .map(|conn| conn.remote_address());
                conn_mgr.disconnect(peer);
                let resolved = relay_addrs.read().map(|r| r.clone()).unwrap_or_default();
                forget_tries(relay_tries, &resolved, peer, addr);
            }
            let _ = answer.send(peer.is_some());
        }
        (ask, Some(device)) => {
            tokio::spawn(async move { device.door(&relays, ask).await });
        }
        (_, None) => {}
    }
}

/// A command's work asked for a read of a channel of the device's own with
/// places of its own.
pub(super) fn own(
    locals: &Locals,
    conn_mgr: &cordelia_network::connection::ConnectionManager,
    ask: cordelia_api::state::OwnAsk,
) {
    let Locals {
        device_entries,
        relays_set_up,
        relay_addrs,
        state,
        ..
    } = *locals;
    let relays = relays_with_links(relays_set_up, relay_addrs, conn_mgr, &state.own_channels);
    if let Some(device) = device_entries.clone() {
        tokio::spawn(async move { device.own(&relays, ask).await });
    }
}

/// The hourly task of messages between the person's own agents.
pub(super) fn messages(locals: &Locals) {
    let Locals { device_entries, .. } = *locals;
    if let Some(device) = device_entries.clone() {
        tokio::task::spawn_blocking(move || device.messages_hourly());
    }
}

/// The timer of the lists of the repositories the device follows.
pub(super) fn members(locals: &Locals) {
    let Locals {
        device_entries,
        state,
        members_read,
        ..
    } = *locals;
    // When the next tick reads them, for the status: a status
    // that shows a wait says when (#323).
    state
        .own_channels
        .members_read_next(std::time::Instant::now() + members_read);
    if let Some(device) = device_entries.clone() {
        tokio::task::spawn_blocking(move || device.read_members());
    }
}

/// A person followed a repository: its list is read now.
pub(super) fn members_read(locals: &Locals) {
    let Locals { device_entries, .. } = *locals;
    if let Some(device) = device_entries.clone() {
        tokio::task::spawn_blocking(move || device.read_members());
    }
}
