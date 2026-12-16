//! A bootnode's turn of the P2P loop: the body of the branch of
//! [`super::p2p_loop`] that shares peers, which runs on neither a personal
//! node nor a relay.
//!
//! The loop keeps the branch, in its order and with its guard; only the
//! body is here, as it was written there. What the body read or changed of
//! the loop's locals it now takes in a [`PeerShare`], by the same names.

use cordelia_core::NodeId;

use super::{CONNECTS_PER_CYCLE, ConnectMsg, DialEnd, MAX_IN_FLIGHT, open_bi};

/// What the peer-share turn reads and changes of the loop's locals: too
/// many to take one by one. The loop makes it for each turn, since other
/// branches change the connections, the governor, the dials in flight and
/// the cache of addresses.
pub(super) struct PeerShare<'a> {
    pub(super) conn_mgr: &'a cordelia_network::connection::ConnectionManager,
    pub(super) governor: &'a cordelia_network::governor::Governor,
    pub(super) gov_config: &'a cordelia_core::config::GovernorConfig,
    pub(super) our_node_id: &'a NodeId,
    pub(super) allow_private_addresses: bool,
    pub(super) discovery_tx:
        &'a tokio::sync::mpsc::UnboundedSender<Vec<cordelia_network::messages::PeerAddress>>,
    pub(super) connect_ctx: &'a cordelia_network::connection::ConnectContext,
    pub(super) connect_tx: &'a tokio::sync::mpsc::UnboundedSender<ConnectMsg>,
    pub(super) in_flight: &'a mut std::collections::HashSet<std::net::SocketAddr>,
    pub(super) peer_share_rotation: &'a mut usize,
    pub(super) peer_share_target_idx: &'a mut usize,
    pub(super) peer_share_last_request:
        &'a mut std::collections::HashMap<NodeId, std::time::Instant>,
    pub(super) peer_share_cooldown: std::time::Duration,
    pub(super) peer_share_cache: &'a [cordelia_network::messages::PeerAddress],
}

/// How the turn ended. Where the body was written in the loop, it ended
/// with the loop's `continue` when no peer was connected; a function
/// cannot continue its caller's loop, so it says so, and the branch
/// continues.
#[must_use]
pub(super) enum Ended {
    /// The body's `continue`: no peer was connected.
    Continue,
    /// The body ran to its end.
    Done,
}

/// Peer-sharing: (a) addresses are asked of a peer whose cooldown has
/// expired, and (b) up to CONNECTS_PER_CYCLE candidates from the cache are
/// dialled.
pub(super) fn peer_share(turn: PeerShare) -> Ended {
    let PeerShare {
        conn_mgr,
        governor,
        gov_config,
        our_node_id,
        allow_private_addresses,
        discovery_tx,
        connect_ctx,
        connect_tx,
        in_flight,
        peer_share_rotation,
        peer_share_target_idx,
        peer_share_last_request,
        peer_share_cooldown,
        peer_share_cache,
    } = turn;
    let peers = conn_mgr.connected_peers();
    if peers.is_empty() {
        return Ended::Continue;
    }

    // (a) Discovery: find a peer whose cooldown has expired
    let now = std::time::Instant::now();
    let mut target = None;
    for offset in 0..peers.len() {
        let idx = (*peer_share_target_idx + offset) % peers.len();
        let candidate = &peers[idx];
        let elapsed = peer_share_last_request
            .get(candidate)
            .map(|t| now.duration_since(*t))
            .unwrap_or(peer_share_cooldown);
        if elapsed >= peer_share_cooldown {
            target = Some(candidate.clone());
            *peer_share_target_idx = idx + 1;
            break;
        }
    }
    if let Some(target) = target {
        peer_share_last_request.insert(target.clone(), now);
        if let Some(conn) = conn_mgr.get_connection(&target) {
            let conn = conn.clone();
            let own_addr = conn_mgr.local_addr().ok();
            let dtx = discovery_tx.clone();
            let allow_private = allow_private_addresses;
            tokio::spawn(async move {
                if let Ok((mut send, mut recv)) = open_bi(&conn).await {
                    let mut stream = tokio::io::join(&mut recv, &mut send);
                    if let Ok(discovered) = cordelia_network::peer_sharing::request_peers(
                        &mut stream,
                        cordelia_core::protocol::DEFAULT_MAX_PEERS_SHARE,
                    )
                    .await
                    {
                        let valid = if allow_private {
                            discovered
                        } else {
                            cordelia_network::peer_sharing::filter_valid_addresses(
                                &discovered,
                                own_addr.as_ref(),
                            )
                        };
                        let _ = dtx.send(valid);
                    }
                }
            });
        }
    }

    // (b) Connect: spawn candidates from cache (non-blocking).
    // During bootstrap (hot < hot_min), peers come from trusted
    // bootnodes -- connect as fast as MAX_IN_FLIGHT allows.
    // Post-bootstrap, rate-limit to CONNECTS_PER_CYCLE per tick.
    let (hot, _, _, _) = governor.counts();
    let bootstrap_urgent = hot < gov_config.hot_min as usize;
    let max_connects = if bootstrap_urgent {
        MAX_IN_FLIGHT
    } else {
        CONNECTS_PER_CYCLE
    };
    let candidates: Vec<_> = peer_share_cache
        .iter()
        .filter(|pa| {
            let nid = NodeId(pa.node_id.as_slice().try_into().unwrap_or([0u8; 32]));
            nid != *our_node_id && !conn_mgr.is_connected(&nid)
        })
        .collect();
    if !candidates.is_empty() {
        let mut spawned = 0usize;
        for offset in 0..candidates.len() {
            if spawned >= max_connects || in_flight.len() >= MAX_IN_FLIGHT {
                break;
            }
            let idx = (*peer_share_rotation + offset) % candidates.len();
            let peer_addr = candidates[idx];
            if let Some(addr_str) = peer_addr.addrs.first()
                && let Ok(addr) = addr_str.parse::<std::net::SocketAddr>()
            {
                if in_flight.contains(&addr) {
                    continue;
                }
                in_flight.insert(addr);
                let ctx = connect_ctx.clone();
                let tx = connect_tx.clone();
                tokio::spawn(async move {
                    match cordelia_network::connection::outbound_connect(&ctx, addr).await {
                        Ok(outcome) => {
                            let _ = tx.send(Ok(outcome));
                        }
                        Err(e) => {
                            tracing::debug!(addr = %addr, error = %e, "peer-share connect failed");
                            let _ = tx.send(Err((addr, e.to_string(), DialEnd::of(&e))));
                        }
                    }
                });
                spawned += 1;
            }
        }
        *peer_share_rotation = peer_share_rotation.wrapping_add(spawned);
    }
    Ended::Done
}
