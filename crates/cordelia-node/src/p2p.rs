//! P2P networking loop and per-peer stream handling.
//!
//! Extracted from main.rs per connection-lifecycle.md.
//! Owns the ConnectionManager, Governor, and all protocol dispatch.
//!
//! Spec: seed-drill/specs/connection-lifecycle.md, network-protocol.md §2-§5

use actix_web::web;
use cordelia_core::NodeId;
use cordelia_network::connection::Direction;

mod bootnode_turns;
mod device_turns;
mod relay_addresses;
mod relay_turns;

pub use relay_addresses::RelayAddrs;
use relay_addresses::{
    ANOTHER_KEY_THERE, CLOSED_THERE, Dial, Dialling, Ended, TIMED_OUT_THERE, each_address_says,
    ended_by, is_beside, note_connections, to_dial,
};

/// Governor events sent from spawned tasks back to the p2p_loop.
pub enum GovEvent {
    /// The peer kept going over its rate limits, from this address. Its
    /// connection has been closed.
    OverLimit(NodeId, std::net::IpAddr),
}

/// What each connection, and each address, has sent lately (§9.2).
///
/// A connection has its own allowance. All the connections from one address
/// share MAX_CONNECTIONS_PER_IP times that, which is what makes the limits
/// hold against a peer that reconnects or comes back under another key.
#[derive(Default)]
pub struct Rates {
    by_peer: std::collections::HashMap<NodeId, cordelia_network::rate_limit::PeerRateLimiter>,
    by_address:
        std::collections::HashMap<std::net::IpAddr, cordelia_network::rate_limit::PeerRateLimiter>,
}

/// A request that is over a limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OverLimit {
    /// This is one breach too many: the peer is to be cut off.
    pub cut_off: bool,
}

impl Rates {
    fn both(
        &mut self,
        peer: &NodeId,
        address: std::net::IpAddr,
    ) -> [&mut cordelia_network::rate_limit::PeerRateLimiter; 2] {
        use cordelia_network::rate_limit::PeerRateLimiter;
        let per_address = cordelia_core::protocol::MAX_CONNECTIONS_PER_IP as u32;
        [
            self.by_peer.entry(peer.clone()).or_default(),
            self.by_address
                .entry(address)
                .or_insert_with(|| PeerRateLimiter::for_connections(per_address)),
        ]
    }

    fn over(limiters: [&mut cordelia_network::rate_limit::PeerRateLimiter; 2]) -> OverLimit {
        let mut cut_off = false;
        for limiter in limiters {
            cut_off |= limiter.record_breach();
        }
        OverLimit { cut_off }
    }

    /// Count one stream of `protocol` opened by `peer` from `address`. A
    /// request that is refused counts against neither allowance.
    ///
    /// The streams of entries of channels from their secrets are counted
    /// together, whichever of them a request is on (decision 2026-10-04
    /// §16): a show, a proof, a pull, a push, and what is asked on the
    /// stream between relays. So is a stream of any protocol that has no
    /// count of its own (decision 2026-10-22 (memory), rule 9): a node
    /// serves nothing on it, and it costs a turn as a request does.
    pub fn request(
        &mut self,
        peer: &NodeId,
        address: std::net::IpAddr,
        protocol: cordelia_network::messages::Protocol,
    ) -> Result<(), OverLimit> {
        use cordelia_network::messages::Protocol;
        use cordelia_network::rate_limit::{PeerRateLimiter, RateCounter};
        fn counter(limiter: &mut PeerRateLimiter, protocol: Protocol) -> &mut RateCounter {
            match protocol {
                Protocol::ItemPush => &mut limiter.writes,
                Protocol::ItemSync => &mut limiter.syncs,
                Protocol::PeerSharing => &mut limiter.peer_shares,
                _ => &mut limiter.entry_requests,
            }
        }
        let mut limiters = self.both(peer, address);
        let over = limiters
            .iter_mut()
            .any(|limiter| counter(limiter, protocol).would_exceed());
        if over {
            return Err(Self::over(limiters));
        }
        for limiter in &mut limiters {
            counter(limiter, protocol).check_and_record();
        }
        Ok(())
    }

    /// Count `bytes` of entries pushed by `peer` from `address`. A push
    /// that is refused counts against neither allowance.
    pub fn pushed(
        &mut self,
        peer: &NodeId,
        address: std::net::IpAddr,
        bytes: u64,
    ) -> Result<(), OverLimit> {
        self.may_push(peer, address, bytes)?;
        self.count_pushed(peer, address, bytes);
        Ok(())
    }

    /// Whether `peer` at `address` may push `bytes` of entries now: a
    /// breach where either allowance has no room for them. Counts nothing
    /// else. What is then taken is counted once it is written
    /// ([`Self::count_pushed`]).
    pub fn may_push(
        &mut self,
        peer: &NodeId,
        address: std::net::IpAddr,
        bytes: u64,
    ) -> Result<(), OverLimit> {
        let mut limiters = self.both(peer, address);
        if limiters
            .iter_mut()
            .any(|limiter| limiter.write_bytes.room() < bytes)
        {
            return Err(Self::over(limiters));
        }
        Ok(())
    }

    /// Count `bytes` of entries that `peer` at `address` pushed, and that
    /// [`Self::may_push`] allowed, against both allowances: whatever has
    /// been counted against them since.
    pub fn count_pushed(&mut self, peer: &NodeId, address: std::net::IpAddr, bytes: u64) {
        for limiter in self.both(peer, address) {
            limiter.write_bytes.record(bytes);
        }
    }

    /// Whether anything is kept for `peer`: a count of what it sent.
    #[cfg(test)]
    pub fn is_counting(&self, peer: &NodeId) -> bool {
        self.by_peer.contains_key(peer)
    }

    /// What is counted for `peer`, where anything is: its breaches among
    /// it.
    #[cfg(test)]
    pub fn breaches_of_peer(
        &self,
        peer: &NodeId,
    ) -> Option<&cordelia_network::rate_limit::PeerRateLimiter> {
        self.by_peer.get(peer)
    }

    /// What is counted for `address`, where anything is.
    #[cfg(test)]
    pub fn breaches_of_address(
        &self,
        address: std::net::IpAddr,
    ) -> Option<&cordelia_network::rate_limit::PeerRateLimiter> {
        self.by_address.get(&address)
    }

    /// The bytes that `peer` was handed, or that a relay fetched from it,
    /// within the minute: also where they are more than it may be.
    #[cfg(test)]
    pub fn fetched_of_peer(&mut self, peer: &NodeId) -> u64 {
        self.by_peer
            .get_mut(peer)
            .map_or(0, |limiter| limiter.fetch_bytes.total())
    }

    /// How many bytes of entries `peer` at `address` may still push in this
    /// window, for the connection and for its address.
    #[cfg(test)]
    pub fn push_room(&mut self, peer: &NodeId, address: std::net::IpAddr) -> u64 {
        self.both(peer, address)
            .iter_mut()
            .map(|limiter| limiter.write_bytes.room())
            .min()
            .unwrap_or(0)
    }

    /// How many bytes of entries a relay may still fetch from `peer` at
    /// `address` in this window: as many as the peer may push in one, for
    /// the connection and for its address.
    pub fn fetch_room(&mut self, peer: &NodeId, address: std::net::IpAddr) -> u64 {
        self.both(peer, address)
            .iter_mut()
            .map(|limiter| limiter.fetch_bytes.room())
            .min()
            .unwrap_or(0)
    }

    /// How many bytes of a page of a channel from its secret `peer` at
    /// `address` may still be handed in this window (decision 2026-10-04
    /// §16): what [`Self::fetch_room`] says, less the room that is left
    /// in both allowances for the answer to a show
    /// (SHOW_ANSWER_ROOM_BYTES). A pull never uses that room: only the
    /// entry that answers a show does.
    pub fn pull_room(&mut self, peer: &NodeId, address: std::net::IpAddr) -> u64 {
        self.fetch_room(peer, address)
            .saturating_sub(cordelia_core::protocol::SHOW_ANSWER_ROOM_BYTES)
    }

    /// Count `bytes` of a page of a channel from its secret that `peer` at
    /// `address` asked for and is to be handed (decision 2026-10-04 §2.4
    /// item 3). They count against the bytes that may be fetched in a
    /// minute, for the connection and for its address: the allowance that
    /// what a relay fetches from the peer is counted against, so that the
    /// two kinds of channel are bounded by it together.
    ///
    /// Returns whether the page may be handed. Where either allowance has
    /// no room for it beside the room that is left for the answer to a
    /// show ([`Self::pull_room`]), nothing is counted, and the caller
    /// hands nothing. That is no breach (§16): the relay sized the page,
    /// and the asker cannot know its room. Nothing is kept of a request
    /// that hands nothing.
    pub fn handed(&mut self, peer: &NodeId, address: std::net::IpAddr, bytes: u64) -> bool {
        if bytes == 0 {
            return true;
        }
        if self.pull_room(peer, address) < bytes {
            return false;
        }
        for limiter in self.both(peer, address) {
            limiter.fetch_bytes.record(bytes);
        }
        true
    }

    /// Count `bytes` of the entry that `peer` at `address` is answered
    /// with when it showed one (decision 2026-10-04 §2.4 item 5), against
    /// the bytes that may be fetched in a minute, as a page is counted.
    ///
    /// The answer to a show is handed while the asker is not over either
    /// allowance already, and is always counted, though it take the asker
    /// over by that one entry (§16): a device that is near its bytes for
    /// the minute must still hear of a removal. Whoever calls this has
    /// asked [`Self::fetch_room`] first. What the asker is over by, it
    /// waits out before it is handed an entry again.
    pub fn answered(&mut self, peer: &NodeId, address: std::net::IpAddr, bytes: u64) {
        for limiter in self.both(peer, address) {
            limiter.fetch_bytes.record(bytes);
        }
    }

    /// Forget peers that are no longer connected, and addresses that have
    /// no connection and no recent breach.
    pub fn prune(&mut self, connected: &[NodeId], open: &[std::net::IpAddr]) {
        self.by_peer.retain(|peer, _| connected.contains(peer));
        // An address is forgotten only once it has nothing left in any
        // window. Forgetting it as soon as its connections close would hand
        // it a fresh allowance for the price of connecting again.
        self.by_address.retain(|address, limiter| {
            open.contains(address) || limiter.has_recent_breach() || !limiter.is_idle()
        });
    }
}

/// The budget, across all a node's connections, for reading a frame from
/// an unlisted peer that is longer than a small message (decision
/// 2026-10-22 (memory), rule 2). At most `LARGE_MESSAGES_AT_ONCE` are held
/// at once, and at most one for each /24 (IPv4) or /48 (IPv6) of the
/// peers' addresses: a peer needs that many subnets to hold them all.
///
/// A device of this version never needs one: every frame it sends fits a
/// small message (rules 3 and 5). So no number of slow peers of the
/// version before holds up an honest device of this version by holding
/// permits.
pub struct LargePermits {
    inner: std::sync::Mutex<Permits>,
    /// Woken when a permit is let go, a subnet's hold is let go, or a
    /// waiter leaves the queue: every waiter then re-checks.
    freed: tokio::sync::Notify,
}

struct Permits {
    /// How many of `LARGE_MESSAGES_AT_ONCE` are free.
    free: usize,
    /// The subnets that hold a permit: at most one each.
    held: std::collections::HashSet<String>,
    /// The waiters, each a ticket and the subnet it waits for, in the
    /// order they asked. The first to ask is the first served (decision
    /// 2026-10-22 (memory), rule 2): a waiter is granted a free permit
    /// only when no earlier waiter's subnet is free, so a holder that
    /// lets go and asks again (a new ticket at the back) cannot jump an
    /// older waiter.
    waiting: std::collections::VecDeque<(u64, String)>,
    /// The next ticket to hand out.
    next_ticket: u64,
}

impl Permits {
    /// Whether the waiter `ticket` for `subnet` may take a permit now: one
    /// is free, its subnet holds none, and no waiter that asked earlier
    /// has a free subnet (so the earlier one goes first).
    fn may_grant(&self, ticket: u64, subnet: &str) -> bool {
        self.free > 0
            && !self.held.contains(subnet)
            && !self
                .waiting
                .iter()
                .any(|(t, s)| *t < ticket && !self.held.contains(s))
    }

    fn drop_waiter(&mut self, ticket: u64) {
        self.waiting.retain(|(t, _)| *t != ticket);
    }
}

/// A held large permit. Dropping it gives the permit back and lets go of
/// its subnet's hold, whether the stream was answered or failed (decision
/// 2026-10-22 (memory), rule 2).
pub struct LargePermit<'a> {
    permits: &'a LargePermits,
    subnet: String,
}

impl Drop for LargePermit<'_> {
    fn drop(&mut self) {
        {
            let mut p = self.permits.inner.lock().unwrap_or_else(|e| e.into_inner());
            p.free += 1;
            p.held.remove(&self.subnet);
        }
        // Every waiter re-checks: the earliest eligible one takes it.
        self.permits.freed.notify_waiters();
    }
}

impl LargePermits {
    pub fn new(budget: usize) -> Self {
        Self {
            inner: std::sync::Mutex::new(Permits {
                free: budget,
                held: std::collections::HashSet::new(),
                waiting: std::collections::VecDeque::new(),
                next_ticket: 0,
            }),
            freed: tokio::sync::Notify::new(),
        }
    }

    /// Take a permit for the subnet of `address`, waiting at most
    /// `STREAM_TIMEOUT` for one. `None` where none came in time: the
    /// caller refuses the stream with `ERR_LARGE_MESSAGE_LATER`, and
    /// counts no breach. A permit is given for a subnet that holds none,
    /// while one of `LARGE_MESSAGES_AT_ONCE` is free and no earlier waiter
    /// is eligible; a waiter whose subnet already holds a permit waits for
    /// that one.
    pub(crate) async fn take(&self, address: std::net::IpAddr) -> Option<LargePermit<'_>> {
        let subnet = cordelia_network::rate_limit::subnet_key(address);
        // Join the queue, in the order of asking.
        let ticket = {
            let mut p = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let ticket = p.next_ticket;
            p.next_ticket += 1;
            p.waiting.push_back((ticket, subnet.clone()));
            ticket
        };
        // Leave the queue if this future is dropped before the ticket is
        // granted (decision 2026-10-22 (memory), rule 2). A `take` can be
        // cancelled by an outer `timeout`, a `select!`, a task abort or a
        // runtime shutdown; without this, the ticket would stay, and
        // `may_grant` would hold every later waiter back for good even with
        // permits free. The guard also serves the plain timeout below, in
        // place of the cleanup that path once did on its own.
        struct Leave<'a> {
            permits: &'a LargePermits,
            ticket: u64,
            granted: bool,
        }
        impl Drop for Leave<'_> {
            fn drop(&mut self) {
                if self.granted {
                    return;
                }
                {
                    let mut p = self.permits.inner.lock().unwrap_or_else(|e| e.into_inner());
                    p.drop_waiter(self.ticket);
                }
                // Let a waiter this one was holding back re-check.
                self.permits.freed.notify_waiters();
            }
        }
        let mut leave = Leave {
            permits: self,
            ticket,
            granted: false,
        };
        let wait = tokio::time::timeout(cordelia_network::codec::STREAM_TIMEOUT, async {
            loop {
                // Register for a wake before the state is read, so a
                // permit let go between the read and the wait is not
                // missed.
                let woken = self.freed.notified();
                tokio::pin!(woken);
                woken.as_mut().enable();
                {
                    let mut p = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                    if p.may_grant(ticket, &subnet) {
                        p.free -= 1;
                        p.held.insert(subnet.clone());
                        p.drop_waiter(ticket);
                        // Another permit may now be free for a later
                        // waiter; let them re-check.
                        drop(p);
                        self.freed.notify_waiters();
                        return;
                    }
                }
                woken.await;
            }
        })
        .await;
        match wait {
            Ok(()) => {
                // Granted: the grant already took the ticket out of the
                // queue, so the guard must leave it alone.
                leave.granted = true;
                Some(LargePermit {
                    permits: self,
                    subnet,
                })
            }
            // Timed out: the guard leaves the queue and wakes a waiter this
            // one was holding back.
            Err(_) => None,
        }
    }
}

/// Whether a node answers a request for peers with the peers it knows. A
/// personal node answers with an empty list, whatever it is connected to:
/// a person's relays are theirs, and a device is never the way that one
/// relay learns of another (decision 2026-10-14). It still answers, as
/// Peer-Sharing runs on every warm and hot peer.
fn shares_peers(node_role: Role) -> bool {
    node_role != Role::Personal
}

/// Canonical post-connection sequence (connection-lifecycle.md §1.2).
/// ALL connection paths MUST call this after successful connection.
#[allow(clippy::too_many_arguments)]
pub fn post_connect(
    node_id: &NodeId,
    conn_mgr: &cordelia_network::connection::ConnectionManager,
    governor: &mut cordelia_network::governor::Governor,
    shared_peers: &std::sync::Arc<std::sync::RwLock<Vec<cordelia_network::messages::PeerAddress>>>,
    state: &web::Data<cordelia_api::state::AppState>,
    node_role: Role,
    peer_rates: &std::sync::Arc<std::sync::Mutex<Rates>>,
    peer_states: &std::sync::Arc<std::sync::RwLock<std::collections::HashMap<NodeId, u8>>>,
    peer_relays: &std::sync::Arc<std::sync::RwLock<std::collections::HashSet<NodeId>>>,
    gov_tx: &tokio::sync::mpsc::UnboundedSender<GovEvent>,
    relay_addrs: &RelayAddrs,
    relay_entries: &Option<std::sync::Arc<crate::relay_entries::RelayEntries>>,
    large_permits: &std::sync::Arc<LargePermits>,
) {
    // Step 0: The handshake was made, and in it each end checked the
    // other's clock: what goes by age may go by the time it did (decision
    // 2026-12-23 (forgetting), rule 1).
    if let Some((at, then)) = conn_mgr
        .get_peer(node_id)
        .map(|peer| peer.handshake.checked_at)
    {
        let at = i64::try_from(at).unwrap_or(i64::MAX);
        state.sync_control.agreed_at(at, then);
    }

    // Step 1: Extract peer roles from handshake
    let (says_relay, is_bootnode) = conn_mgr
        .get_peer(node_id)
        .map(|pc| {
            let roles = &pc.handshake.peer_roles;
            tracing::info!(peer = %node_id, roles = ?roles, "post_connect: checking peer roles");
            (
                roles.contains(&"relay".to_string()),
                roles.contains(&"bootnode".to_string()),
            )
        })
        .unwrap_or_else(|| {
            tracing::warn!(peer = %node_id, "post_connect: get_peer returned None");
            (false, false)
        });

    // A node's relays are the ones it was configured with: being a relay
    // is a property of a configured key (or, for a relay configured without
    // one, of its address), never of what a peer says about itself in the
    // handshake. A stranger that says "relay" is an ordinary peer.
    let is_relay = is_configured_relay(relay_addrs, conn_mgr, node_id, says_relay);
    if says_relay && !is_relay {
        tracing::info!(peer = %node_id, "peer says it is a relay but is not one of ours; treating it as an ordinary peer");
    }

    // Step 2: Add to governor
    governor.add_peer(node_id.clone(), vec![]);

    // Step 3: Mark relay role
    if is_relay {
        governor.set_peer_relay(node_id, true);
        tracing::info!(peer = %node_id, "peer identified as relay");
    }
    // Mark bootnode role (prevents Hot promotion, §8.3)
    if is_bootnode {
        governor.set_peer_bootnode(node_id, true);
        tracing::info!(peer = %node_id, "peer identified as bootnode");
    }

    // Step 4: Mark connected (triggers Hot/Warm promotion -- bootnodes stay Warm)
    governor.mark_connected(node_id);

    // Step 5: Update shared peer list
    if let Ok(mut peers) = shared_peers.write() {
        *peers = conn_mgr.known_peer_addresses();
    }

    // Step 6: Update counters
    let (hot, warm, _, _) = governor.counts();
    state
        .peers_hot
        .store(hot as u64, std::sync::atomic::Ordering::Relaxed);
    state
        .peers_warm
        .store(warm as u64, std::sync::atomic::Ordering::Relaxed);

    // Step 6a: the connected peers, as the local API says them. They
    // are said at each tick of the governor: said here too, a command
    // that asks what is still to send to a relay straight after the
    // relay was reached is not answered from a list that was made before
    // the connection, in which no relay is connected and so nothing
    // waits anywhere (decision 2026-10-04 §8, §9).
    let connected: Vec<&cordelia_network::governor::PeerInfo> = governor
        .all_peers()
        .filter(|p| {
            matches!(
                p.state,
                cordelia_network::governor::PeerState::Hot
                    | cordelia_network::governor::PeerState::Warm
            )
        })
        .collect();
    publish_peers(state, &connected, conn_mgr);

    // Step 6b: Sync peer states for protocol gating (§2.1)
    // Without this, a stream handler rejects requests from peers promoted
    // during bootstrap/accept (before first governor tick syncs peer_states).
    if let Ok(mut states) = peer_states.write() {
        for peer in governor.all_peers() {
            let state_byte = match peer.state {
                cordelia_network::governor::PeerState::Cold => 0u8,
                cordelia_network::governor::PeerState::Warm => 1,
                cordelia_network::governor::PeerState::Hot => 2,
                cordelia_network::governor::PeerState::Banned { .. } => 0,
            };
            states.insert(peer.node_id.clone(), state_byte);
        }
    }

    // Step 6c: Sync relay peer set, which keeps a node from cutting off a
    // relay of its own on any stream
    if let Ok(mut relays) = peer_relays.write() {
        for peer in governor.all_peers() {
            if peer.is_relay {
                relays.insert(peer.node_id.clone());
            }
        }
    }

    // Step 8: Spawn stream handler
    // The peer's requests are counted, for as long as the connection lasts,
    // under the address that it was made from (decision 2026-10-04 §16;
    // decision 2026-10-22 (memory), rule 16).
    let made_from = conn_mgr.address_of(node_id);
    if let (Some(conn), Some(made_from)) = (conn_mgr.get_connection(node_id), made_from) {
        let conn = conn.clone();
        let peer_id = node_id.clone();
        let db_state = state.clone();
        let peers_ref = shared_peers.clone();
        let role = node_role;
        let rates = peer_rates.clone();
        let states = peer_states.clone();
        let relays = peer_relays.clone();
        let gtx = gov_tx.clone();
        let entries = relay_entries.clone();
        let permits = large_permits.clone();
        // As many streams in a row may hold nothing as this end lets the
        // peer have open at once (decision 2026-10-22 (memory), rules 9
        // and 12).
        let most_empty = match conn_mgr.carries_listed_settings(node_id) {
            true => cordelia_core::protocol::MAX_EMPTY_STREAMS_IN_A_ROW_LISTED,
            false => cordelia_core::protocol::MAX_EMPTY_STREAMS_IN_A_ROW,
        };
        tokio::spawn(async move {
            handle_peer_streams(
                conn, peer_id, made_from, db_state, peers_ref, role, rates, states, relays, gtx,
                entries, permits, most_empty,
            )
            .await;
        });
    }
}

/// What a node is on the network (`[network] role`). The configuration
/// refuses any other role when it is loaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// A person's device: it dials out, and shares no peers.
    Personal,
    /// A relay: it keeps the entries of the channels it carries.
    Relay,
    /// A bootnode: it shares peers, and keeps nothing.
    Bootnode,
}

impl Role {
    /// The role named `role` in the configuration. Where it is none of the
    /// three, which the configuration refuses, a personal node's, which
    /// dials out and shares nothing.
    pub fn of(role: &str) -> Self {
        match role {
            "relay" => Self::Relay,
            "bootnode" => Self::Bootnode,
            _ => Self::Personal,
        }
    }

    /// The role's name, as the configuration says it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Personal => "personal",
            Self::Relay => "relay",
            Self::Bootnode => "bootnode",
        }
    }
}

impl std::fmt::Display for Role {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What [`p2p_loop`] runs with, from the configuration and the node's
/// start.
pub struct LoopConfig {
    pub allow_private_addresses: bool,
    pub role: Role,
    pub gov_config: cordelia_core::config::GovernorConfig,
    pub relays_set_up: Vec<cordelia_network::bootstrap::Relay>,
    pub relay_addrs: RelayAddrs,
    pub max_storage_bytes: u64,
    pub relay_ask_again: std::time::Duration,
    pub most_proved: usize,
    pub reach: Option<std::sync::Arc<cordelia_node::device_entries::Reach>>,
    pub members_read: std::time::Duration,
}

// A dial that failed: each address that it tried, its error, and how it
// ended there (decision 2026-10-24 (removal), section 8). One dial of a
// relay tries two at most (decision 2026-12-31, rule 2).
type ConnectMsg = Result<cordelia_network::connection::ConnectOutcome, Vec<Ended>>;
const MAX_IN_FLIGHT: usize = 10;
const CONNECTS_PER_CYCLE: usize = 3;

/// Background task that accepts incoming QUIC connections, runs a
/// device's and a relay's passes, and manages peer lifecycle. It ends where
/// it is told to, and where the QUIC endpoint has ended.
pub async fn p2p_loop(
    mut conn_mgr: cordelia_network::connection::ConnectionManager,
    state: web::Data<cordelia_api::state::AppState>,
    shutdown: &mut tokio::sync::watch::Receiver<bool>,
    config: LoopConfig,
) {
    let LoopConfig {
        allow_private_addresses,
        role: node_role,
        gov_config,
        relays_set_up,
        relay_addrs,
        max_storage_bytes,
        relay_ask_again,
        most_proved,
        reach,
        members_read,
    } = config;
    tracing::info!(role = %node_role, "P2P loop started (accept + passes + peer-sharing)");

    // Shared peer list
    let shared_peers: std::sync::Arc<
        std::sync::RwLock<Vec<cordelia_network::messages::PeerAddress>>,
    > = std::sync::Arc::new(std::sync::RwLock::new(conn_mgr.known_peer_addresses()));

    let our_node_id = NodeId(state.identity.public_key());

    // The node's counters (decision 2026-10-22 §7.3): its connections, the
    // closures of the link to each relay it is set up with, and its
    // governor count in them.
    conn_mgr.count_into(state.load.connections.clone());
    for key in relays_set_up.iter().filter_map(|relay| relay.key) {
        state.load.connections.counts_relay(&key);
    }
    let mut governor = governor_for(node_role, &gov_config).counting(state.load.governor.clone());

    // Connection tracker (§3.1): per-IP, per-subnet, global limits

    // Per-peer rate limiters, shared with handle_peer_streams tasks
    let peer_rates: std::sync::Arc<std::sync::Mutex<Rates>> =
        std::sync::Arc::new(std::sync::Mutex::new(Rates::default()));
    // Addresses refused for a time, after a peer there kept going over its
    // limits. An address, since a key costs nothing to replace.
    let mut refused_addresses: std::collections::HashMap<std::net::IpAddr, std::time::Instant> =
        std::collections::HashMap::new();
    // Inbound connections that have arrived, from an address that answered,
    // and not finished their handshake. They count towards the limits for
    // an address at once.
    let arriving: std::sync::Arc<std::sync::Mutex<Vec<std::net::SocketAddr>>> =
        std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));

    // Shared peer state map for protocol gating (connection-lifecycle.md §2.2 Option A).
    // Governor tick updates this; handle_peer_streams reads it to gate protocols by state.
    // 0=Cold, 1=Warm, 2=Hot
    let peer_states: std::sync::Arc<std::sync::RwLock<std::collections::HashMap<NodeId, u8>>> =
        std::sync::Arc::new(std::sync::RwLock::new(std::collections::HashMap::new()));

    // Shared set of relay peer IDs. Used for relay detection after handshake (§7.2).
    let peer_relays: std::sync::Arc<std::sync::RwLock<std::collections::HashSet<NodeId>>> =
        std::sync::Arc::new(std::sync::RwLock::new(std::collections::HashSet::new()));

    // Governor event channel (created before bootstrap so post_connect can pass it)
    let (gov_tx, mut gov_rx) = tokio::sync::mpsc::unbounded_channel::<GovEvent>();

    // What a relay holds for the entries of channels from their secrets
    // (decision 2026-10-04 §2.4, §2.5): its room for them, with a cap of
    // the size of the older kind's, and the relays it works with. A node
    // of any other role has none, and answers none of their streams.
    let relay_entries: Option<std::sync::Arc<crate::relay_entries::RelayEntries>> =
        crate::relay_entries::kept_by(node_role).then(|| {
            std::sync::Arc::new(
                crate::relay_entries::RelayEntries::new(
                    max_storage_bytes,
                    &relays_set_up,
                    relay_ask_again,
                )
                .remembering_at_most(most_proved)
                .counting(state.load.streams.clone())
                .counting_its_store(state.load.store.clone()),
            )
        });
    // The large permits, across all this node's connections (decision
    // 2026-10-22 (memory), rule 2): under them a frame longer than a small
    // message from an unlisted peer is read. Every node keeps them; a
    // device of this version never needs one.
    let large_permits = std::sync::Arc::new(LargePermits::new(
        cordelia_core::protocol::LARGE_MESSAGES_AT_ONCE,
    ));
    // The cap is read here, when the node starts, and at no other time:
    // a relay whose cap came down drops its newest channels now.
    if let Some(entries) = &relay_entries {
        entries.make_room(&state.db);
    }
    // How many relays the node is set up with is said here, from the list
    // that every pass is made of: the two cannot come to differ.
    // Each relay once: a name given the same key as one before it is that
    // relay (decision 2026-10-17 §1). Each pass says it again, from the
    // connections there are then.
    {
        let none: Vec<Option<NodeId>> = vec![None; relays_set_up.len()];
        let one = one_relay_each(&relays_set_up, &none, &[], &|_| None);
        let counted = one
            .iter()
            .filter(|one| !matches!(one, OneRelay::SameAs(_)))
            .count();
        state.own_channels.set_up_with(counted);
    }
    // A device's side of its relays, for the channels of its own
    // (decision 2026-10-04 §4.6): the show, the leave it gives, and the
    // passes that prove, pull and push. Only a personal node has one, and
    // it does nothing on a device that follows no phrase.
    let device_entries = (node_role == Role::Personal).then(|| {
        let clock = cordelia_node::device_entries::Clock::system();
        let reach = reach
            .clone()
            .unwrap_or_else(|| cordelia_node::device_entries::Reach::new(clock.clone()));
        cordelia_node::device_entries::DeviceEntries::reaching(
            state.clone().into_inner(),
            clock,
            most_proved,
            reach,
        )
    });
    // Whether each relay can be reached (decision 2026-10-19 §1): the
    // dial loop says when it dials, and a relay that lacks the change is
    // dialled at the pace of a node that is cut off (rule 3).
    let reach = device_entries.as_ref().map(|device| device.reach().clone());

    // Register bootstrap peers using canonical sequence
    for peer_id in conn_mgr.connected_peers() {
        post_connect(
            &peer_id,
            &conn_mgr,
            &mut governor,
            &shared_peers,
            &state,
            node_role,
            &peer_rates,
            &peer_states,
            &peer_relays,
            &gov_tx,
            &relay_addrs,
            &relay_entries,
            &large_permits,
        );
    }
    governor.tick();

    // P2P loop timers. Peer-share and sync run at their protocol intervals
    // (from protocol.rs). Governor tick uses the config value.
    const P2P_PEER_SHARE_CHECK_SECS: u64 = 5; // How often to check for connect candidates
    let p2p_sync_check_secs = cordelia_core::protocol::REALTIME_SYNC_INTERVAL_SECS;

    let p2p_gov_tick_secs = gov_config.tick_interval_secs as u64;

    let mut peer_share_interval =
        tokio::time::interval(std::time::Duration::from_secs(P2P_PEER_SHARE_CHECK_SECS));
    peer_share_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    peer_share_interval.tick().await;

    let mut sync_interval =
        tokio::time::interval(std::time::Duration::from_secs(p2p_sync_check_secs));
    sync_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    sync_interval.tick().await;

    let mut gov_interval = tokio::time::interval(std::time::Duration::from_secs(p2p_gov_tick_secs));
    gov_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    gov_interval.tick().await;

    // The send pass of a device, every OUTBOX_FLUSH_INTERVAL_SECS.
    let mut outbox_interval = tokio::time::interval(std::time::Duration::from_secs(
        cordelia_core::protocol::OUTBOX_FLUSH_INTERVAL_SECS,
    ));
    outbox_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    outbox_interval.tick().await;

    // Expired keyed tombstones (decision 2026-09-30 §4.4), on every node.
    let mut gc_interval = tokio::time::interval(std::time::Duration::from_secs(
        cordelia_core::protocol::TOMBSTONE_GC_INTERVAL_SECS,
    ));
    gc_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    // The channels of entries that nobody uses (decision 2026-10-04 §2.5),
    // on a relay: when it starts, and each hour after.
    let mut entry_sweep_interval = tokio::time::interval(std::time::Duration::from_secs(
        cordelia_core::protocol::ENTRY_CHANNEL_SWEEP_INTERVAL_SECS,
    ));
    entry_sweep_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // The uses of channels that a relay keeps in memory (issue #214): a
    // proof and a show are reads, and the uses are written once a minute.
    let mut relay_uses_interval = tokio::time::interval(std::time::Duration::from_secs(
        cordelia_core::protocol::RELAY_USES_WRITE_INTERVAL_SECS,
    ));
    relay_uses_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // The checkpoint of a relay's store (issue #224), in a take of the
    // lock of its own: its connection has SQLite's automatic checkpoint
    // off. A tick each second from when it starts, which checkpoints once
    // the log holds RELAY_CHECKPOINT_LOG_PAGES.
    let mut relay_checkpoint_interval = tokio::time::interval(std::time::Duration::from_secs(
        cordelia_core::protocol::RELAY_CHECKPOINT_INTERVAL_SECS,
    ));
    relay_checkpoint_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // The hourly task of messages (decision 2026-10-09 §7.1), on a
    // personal node: when it starts, and each hour after.
    let mut messages_interval = tokio::time::interval(std::time::Duration::from_secs(
        cordelia_core::protocol::AGENT_MESSAGE_CLEAR_INTERVAL_SECS,
    ));
    messages_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // The read of each repository's list the device follows (decision
    // 2026-11-06 (joining), rules 3 and 4), on a personal node: when it
    // starts, and every MEMBERS_READ_INTERVAL_SECS after: a test sets it
    // lower (`[members] read_interval_secs`).
    let mut members_interval = tokio::time::interval(members_read);
    members_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Entries between relays that work together (§2.4 item 6): what a
    // relay took is passed on, and what it lacks is pulled.
    let mut entry_offer_interval = tokio::time::interval(std::time::Duration::from_secs(
        cordelia_core::protocol::ENTRY_OFFER_INTERVAL_SECS,
    ));
    entry_offer_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    entry_offer_interval.tick().await;
    let mut entry_pull_interval = tokio::time::interval(std::time::Duration::from_secs(
        cordelia_core::protocol::RELAY_ENTRY_PULL_INTERVAL_SECS,
    ));
    entry_pull_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    entry_pull_interval.tick().await;

    // P2P telemetry counters
    let mut select_iterations: u64 = 0;
    let mut heartbeat_interval = tokio::time::interval(std::time::Duration::from_secs(30));
    heartbeat_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    heartbeat_interval.tick().await;

    // The loop begins after a wait of up to REPUSH_INTERVAL_SECS, set by the
    // node's key, as it did while it re-pushed the older kind (decision
    // 2026-11-10 (older kind), rule 3), so nodes do not all begin at once.
    // The reads of the lists a device follows do not need it: a read during
    // a pass's ask has its keys asked for again at the next pass (#336).
    let start_after = {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        our_node_id.0.hash(&mut h);
        h.finish() % (cordelia_core::protocol::REPUSH_INTERVAL_SECS * 1000)
    };
    tokio::time::sleep(std::time::Duration::from_millis(start_after)).await;

    // The configured relays: each one that is not connected is dialled
    // again, at a slowing pace (see `relay_backoff`).
    let mut relay_interval = tokio::time::interval(std::time::Duration::from_secs(1));
    relay_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut relay_tries: std::collections::HashMap<TriedRelay, RelayTry> =
        std::collections::HashMap::new();
    // The relays that each dial in flight was begun for.
    let mut dialling: Dialling = Default::default();
    // The relays that a wake has yet to have dialled.
    let mut wake_dials = WakeDials::default();

    // Peer-share has two independent concerns:
    // (a) Request addresses from peers (subject to per-peer cooldown for rate limits)
    // (b) Connect to discovered candidates (every cycle from cached addresses)
    //
    // Address cache persists between cycles so connects continue even when
    // all peers are on cooldown (critical during early mesh formation with few peers).
    let mut peer_share_rotation: usize = 0;
    let mut peer_share_target_idx: usize = 0;
    let mut peer_share_last_request: std::collections::HashMap<NodeId, std::time::Instant> =
        std::collections::HashMap::new();
    let peer_share_cooldown = std::time::Duration::from_secs(
        cordelia_core::protocol::RATE_WINDOW_SECS
            / cordelia_core::protocol::PEER_SHARES_PER_PEER_PER_MINUTE as u64,
    );
    let mut peer_share_cache: Vec<cordelia_network::messages::PeerAddress> = Vec::new();

    // Non-blocking connect infrastructure (cordelia-node#8).
    // Spawned tasks send results back via channels; the select loop
    // registers connections and updates governor state inline.
    let listener = conn_mgr.listener();
    let connect_ctx = conn_mgr.connect_context();
    let (connect_tx, mut connect_rx) = tokio::sync::mpsc::unbounded_channel::<ConnectMsg>();
    let (discovery_tx, mut discovery_rx) =
        tokio::sync::mpsc::unbounded_channel::<Vec<cordelia_network::messages::PeerAddress>>();
    let mut sightings = Sightings::default();
    let mut in_flight: std::collections::HashSet<std::net::SocketAddr> =
        std::collections::HashSet::new();
    let mut gov_pending: std::collections::HashMap<std::net::SocketAddr, NodeId> =
        std::collections::HashMap::new();
    // What a device's turns read of the locals above, which no branch
    // changes.
    let device_locals = device_turns::Locals {
        device_entries: &device_entries,
        relays_set_up: &relays_set_up,
        relay_addrs: &relay_addrs,
        state: &state,
        members_read,
    };

    loop {
        select_iterations += 1;
        tokio::select! {
            // ── P2P heartbeat (30s telemetry) ────────────────────────
            // At debug, as the tick's line is: a periodic line is no
            // event, and at info the two were most of a relay's log
            // (#105). The metrics listener counts the peers by state,
            // banned among them, and the governor's ticks, which go on
            // while this loop turns.
            _ = heartbeat_interval.tick() => {
                let (hot, warm, _cold, _banned) = governor.counts();
                tracing::debug!(
                    iterations = select_iterations,
                    hot_peers = hot,
                    warm_peers = warm,
                    "p2p heartbeat"
                );
            }

            // ── Accept incoming connection (non-blocking) ─────────────
            result = accept_at(listener.as_ref()) => {
                match result {
                    Some(incoming) => {
                        // Nothing is counted, kept or logged for a first
                        // packet until its address has answered (decision
                        // 2026-10-22 (memory), rule 13).
                        let Some(incoming) =
                            cordelia_network::connection::whose_address_answered(incoming)
                        else {
                            continue;
                        };
                        // Counted as it arrives, before the cost of a
                        // handshake: an address that is refused for a time,
                        // or already has its share of connections (open or
                        // still arriving), is turned away here.
                        let address = incoming.remote_address();
                        let refused = refused_addresses
                            .get(&cordelia_network::rate_limit::counted_under(address.ip()))
                            .is_some_and(|until| *until > std::time::Instant::now());
                        let turned_away = {
                            let relays = relay_addrs.read().unwrap_or_else(|e| e.into_inner());
                            let arriving = arriving.lock().unwrap_or_else(|e| e.into_inner());
                            turns_away(
                                (address, refused),
                                &relays,
                                conn_mgr.inbound_ips(&NodeId([0u8; 32])),
                                &arriving,
                            )
                        };
                        if let Some(why) = turned_away {
                            // Counted by why (decision 2026-10-22 §1.2).
                            state.load.connections.turned_away(why);
                            tracing::debug!(address = %address.ip(), refused, "turning an inbound connection away before the handshake");
                            incoming.refuse();
                            continue;
                        }
                        arriving.lock().unwrap_or_else(|e| e.into_inner()).push(address);
                        let ctx = connect_ctx.clone();
                        let tx = connect_tx.clone();
                        let arriving = arriving.clone();
                        let relays = relay_addrs.clone();
                        tokio::spawn(async move {
                            let accepted = accept_incoming(&ctx, incoming, &relays).await;
                            {
                                let mut arriving = arriving.lock().unwrap_or_else(|e| e.into_inner());
                                if let Some(at) = arriving.iter().position(|a| *a == address) {
                                    arriving.swap_remove(at);
                                }
                            }
                            match accepted {
                                Ok(outcome) => { let _ = tx.send(Ok(outcome)); }
                                Err(e) => {
                                    tracing::debug!(error = %e, "inbound accept failed");
                                }
                            }
                        });
                    }
                    // The endpoint has ended, as after an error of its
                    // socket: it takes and makes no connection again. The
                    // node stops, and what runs it starts it again.
                    None => {
                        tracing::error!("the QUIC endpoint ended; the P2P loop stops");
                        break;
                    }
                }
            }

            // ── Connect/accept results ───────────────────────────────
            Some(result) = connect_rx.recv() => {
                match result {
                    Ok(outcome) => {
                        let addr = outcome.addr;
                        let direction = outcome.direction;

                        if direction == Direction::Outbound {
                            for at in dialling.tried_with(addr) {
                                in_flight.remove(&at);
                            }
                            // A configured relay must answer with its key:
                            // each one at this address is judged by the key
                            // that answered (decision 2026-10-17 §1).
                            let dialled = relay_addrs
                                .read()
                                .map(|relays| relays.to_vec())
                                .unwrap_or_default();
                            let any_connected = any_relay_connected(&relays_set_up, &relay_addrs, &conn_mgr);
                            let waking = is_waking(&device_entries);
                            let (answers, refused) = dial_answered(
                                &mut relay_tries,
                                &mut dialling,
                                (&relays_set_up, &dialled),
                                (addr, &outcome.node_id.0),
                                (p2p_gov_tick_secs, any_connected),
                                reach.as_deref(),
                            );
                            if let Some(device) = &device_entries {
                                device.dial_failed(waking);
                            }
                            if answers.is_empty() && !refused.is_empty() {
                                outcome.conn.close(0u32.into(), b"not the relay");
                                continue;
                            }
                        }

                        // Connection tracker check FIRST (inbound only, §3.1).
                        // The limits count the inbound connections open now.
                        // A relay listed by key, at its address and with its
                        // key, is not held to them (decision 2026-10-22
                        // (memory), rule 13).
                        let listed = relay_addrs
                            .read()
                            .map(|relays| keys_listed_at(&relays, outcome.addr))
                            .is_ok_and(|keys| keys.contains(&outcome.node_id.0));
                        if direction == Direction::Inbound && !listed {
                            let ip = cordelia_network::rate_limit::counted_under(outcome.addr.ip());
                            let open = cordelia_network::rate_limit::ConnectionTracker::from_ips(
                                conn_mgr.inbound_ips(&outcome.node_id),
                            );
                            if let Some(why) = open.turns_away(ip) {
                                state.load.connections.turned_away(why);
                                tracing::warn!(peer = %outcome.node_id, ip = %ip, "rejecting: connection limit exceeded");
                                outcome.conn.close(0u32.into(), b"limit");
                                continue;
                            }
                        }

                        // Personal nodes are outbound-only (§8.2).
                        if direction == Direction::Inbound && node_role == Role::Personal {
                            tracing::debug!(peer = %outcome.node_id, "rejecting inbound: personal nodes are outbound-only");
                            outcome.conn.close(0u32.into(), b"outbound-only");
                            continue;
                        }

                        if direction == Direction::Outbound {
                            gov_pending.remove(&addr);
                        }
                        // A peer that was cut off for going over its limits
                        // is not taken back until its time is up, whichever
                        // address it comes from.
                        if direction == Direction::Inbound
                            && governor
                                .peer_info(&outcome.node_id)
                                .is_some_and(|peer| peer.state.is_banned())
                        {
                            tracing::debug!(peer = %outcome.node_id, "refusing a peer that was cut off");
                            outcome.conn.close(
                                quinn::VarInt::from_u32(cordelia_core::protocol::ERR_RATE_LIMIT),
                                b"refused for a time",
                            );
                            continue;
                        }

                        match conn_mgr.register(outcome) {
                            Ok(node_id) => {
                                let count = conn_mgr.connection_count() as u64;
                                state.peers_hot.store(count, std::sync::atomic::Ordering::Relaxed);
                                let dir_label = if direction == Direction::Inbound {
                                    "accepted inbound connection"
                                } else {
                                    "connected via peer-sharing"
                                };
                                tracing::info!(peer = %node_id, peers = count, "{}", dir_label);
                                // The address it was made at is the relay's
                                // first from here on (decision 2026-12-31,
                                // rule 1).
                                if node_role == Role::Personal {
                                    note_connections(&relay_addrs, &relays_set_up, &conn_mgr);
                                }
                                // Which relay the connection is, before the
                                // peers list it (decision 2026-10-24, rule 2).
                                publish_relays_now(&state, &relays_set_up, &relay_addrs, (&relay_tries, &dialling), &conn_mgr);
                                post_connect(
                                    &node_id, &conn_mgr, &mut governor, &shared_peers,
                                    &state, node_role, &peer_rates, &peer_states, &peer_relays, &gov_tx,
                                    &relay_addrs, &relay_entries, &large_permits,
                                );
                            }
                            Err(e) => {
                                tracing::debug!(addr = %addr, error = %e, "register failed");
                            }
                        }
                    }
                    Err(ended) => {
                        for (addr, error, _) in &ended {
                            in_flight.remove(addr);
                            if let Some(nid) = gov_pending.remove(addr) {
                                governor.mark_dial_failed(&nid);
                            }
                            tracing::debug!(addr = %addr, error = %error, "outbound connect failed");
                        }
                        let dialled = relay_addrs
                            .read()
                            .map(|relays| relays.to_vec())
                            .unwrap_or_default();
                        let any_connected = any_relay_connected(&relays_set_up, &relay_addrs, &conn_mgr);
                        let waking = is_waking(&device_entries);
                        dial_errored(
                            &mut relay_tries,
                            &mut dialling,
                            (&relays_set_up, &dialled),
                            ended,
                            (p2p_gov_tick_secs, any_connected),
                            reach.as_deref(),
                        );
                        // On another network the names can have other
                        // addresses (decision 2026-12-31, rule 4).
                        if let (false, Some(reach)) = (any_connected, &reach) {
                            look_up_again(&relay_addrs, reach, std::time::Instant::now());
                        }
                        // A wake waits no more for a relay whose dial
                        // failed since it began (decision 2026-10-24
                        // (removal), section 8): where this ends it, a
                        // whole pass is made at once.
                        if let Some(device) = &device_entries {
                            device.dial_failed(waking);
                        }
                    }
                }
            }

            // ── Discovery results ────────────────────────────────────
            Some(discovered) = discovery_rx.recv() => {
                let most = gov_config.cold_max as usize;
                bootnode_turns::keep_told(&mut peer_share_cache, discovered, &our_node_id, most);
            }

            // ── Configured relays ─────────────────────────────────────
            // Dial each configured relay that is not connected and is due
            // another attempt, and publish where each one stands.
            _ = relay_interval.tick() => {
                if node_role == Role::Personal {
                    note_connections(&relay_addrs, &relays_set_up, &conn_mgr);
                }
                let relays = relay_addrs.read().map(|r| r.to_vec()).unwrap_or_default();
                let now = std::time::Instant::now();
                // A relay that came to lack the change is dialled within
                // BACKOFF_BASE_SECS, whatever wait was set (rule 3).
                if let Some(reach) = &reach {
                    cut_waits(&mut relay_tries, &reach.came_to_lack(), now);
                    // A device that woke dials each relay that it does
                    // not reach at once: one that is down is then known
                    // to be by a dial that timed out since the wake
                    // began, and one that came back is asked within the
                    // wake (decision 2026-10-24 (removal), section 8).
                    // It reads the lists it follows at once too.
                    if woke(reach, &state.own_channels) {
                        wake_dials.woke(&relays, now);
                    }
                }
                let turns = with_tick(&relays_set_up, &relays, &conn_mgr, |at| {
                    relay_turns(
                        &mut relay_tries,
                        (&mut dialling, &mut in_flight),
                        &mut wake_dials,
                        at,
                        (now, p2p_gov_tick_secs),
                        reach.as_deref(),
                    )
                });
                for (relay, dial) in turns.dials {
                    let ctx = connect_ctx.clone();
                    let tx = connect_tx.clone();
                    tracing::debug!(relay = %relay.host, at = ?dial.tried, "dialling relay");
                    tokio::spawn(async move {
                        let _ = tx.send(dial_configured(&ctx, &relay, &dial).await);
                    });
                }
                if !turns.did_not_last.is_empty() {
                    let mut addresses = relay_addrs.write().unwrap_or_else(|e| e.into_inner());
                    for relay in &turns.did_not_last {
                        addresses.did_not_last(relay);
                    }
                }
                publish_relays(&state, &relays_set_up, &relays, (&relay_tries, &dialling), &conn_mgr);
            }

            // ── Peer-sharing (spawn discovery + connects) ─────────────
            // (a) Request addresses from a peer whose cooldown has expired (spawned).
            // (b) Spawn up to CONNECTS_PER_CYCLE candidates from the cache.
            //
            // Not for a personal node or a relay: their network is the
            // relays they were configured with, and they dial no address a
            // peer hands them.
            _ = peer_share_interval.tick(), if node_role != Role::Personal && node_role != Role::Relay => {
                let turn = bootnode_turns::PeerShare {
                    conn_mgr: &conn_mgr,
                    governor: &governor,
                    gov_config: &gov_config,
                    our_node_id: &our_node_id,
                    allow_private_addresses,
                    discovery_tx: &discovery_tx,
                    connect_ctx: &connect_ctx,
                    connect_tx: &connect_tx,
                    in_flight: &mut in_flight,
                    peer_share_rotation: &mut peer_share_rotation,
                    peer_share_target_idx: &mut peer_share_target_idx,
                    peer_share_last_request: &mut peer_share_last_request,
                    peer_share_cooldown,
                    peer_share_cache: &peer_share_cache,
                };
                // The body ended with the loop's `continue` when no peer was
                // connected. In a function of its own it says so, and the
                // loop continues here, as it did.
                if let bootnode_turns::Ended::Continue = bootnode_turns::peer_share(turn) {
                    continue;
                }
            }

            // What waits in a channel of the device's own is sent on this
            // timer, through the leave that a show gives.
            _ = outbox_interval.tick(), if device_entries.is_some() => {
                device_turns::outbox(&device_locals, &conn_mgr);
            }

            // Something was written in a channel of the device's own: it
            // is sent without waiting for the timer, through that leave.
            _ = state.own_channels.wait_written(), if device_entries.is_some() => {
                device_turns::written(&device_locals, &conn_mgr);
            }

            // A command asked for a whole pass: the show to each relay,
            // and the fetch, before it prepares a change; the first show
            // of a new phrase; the asking for what a typed key's device
            // hands over (decision 2026-10-04 §5.1, §5.2, §7.1).
            _ = state.own_channels.wait_asked(), if device_entries.is_some() => {
                device_turns::asked(&device_locals, &conn_mgr);
            }

            // A command's work asked something through the door for a
            // carry: a channel of a generation that the device has left
            // or never followed, read at each relay (decision 2026-10-04
            // §7.3, §9). Off the select loop: it waits on the relays.
            ask = state.own_channels.wait_door(), if device_entries.is_some() => {
                device_turns::door(&device_locals, &mut conn_mgr, &mut relay_tries, ask);
            }

            // A command's work asked for a read of a channel of the
            // device's own with places of its own: the read before a
            // carried name is let go (decision 2026-10-17 §4.2). Off the
            // select loop: it waits on the relays.
            ask = state.own_channels.wait_own(), if device_entries.is_some() => {
                device_turns::own(&device_locals, &conn_mgr, ask);
            }

            // ── Messages between the person's own agents, on a device ─
            // What has expired goes from the index, written over first,
            // and the log is truncated (decision 2026-10-09 §7.1). Off
            // the select loop: it writes under the db lock.
            _ = messages_interval.tick(), if device_entries.is_some() => {
                device_turns::messages(&device_locals);
            }

            // ── The lists of the repositories the device follows ─────
            // Each clone is read with git, and what each list says is done
            // (decision 2026-11-06 (joining), rules 3 and 4). Off the
            // select loop: git may take seconds, and each read writes
            // under the db lock.
            _ = members_interval.tick(), if device_entries.is_some() => {
                device_turns::members(&device_locals);
            }

            // A person followed a repository: its list is read now, not at
            // the next tick.
            _ = state.own_channels.wait_members_read(), if device_entries.is_some() => {
                device_turns::members_read(&device_locals);
            }

            // Another node agreed what time it is, the first since this
            // node started: what goes by age may go now, and not only at
            // the next hour (decision 2026-12-23 (forgetting), rule 1). A
            // machine that is on for minutes at a time forgets too.
            _ = state.sync_control.wait_first_agreed() => {
                messages_interval.reset_immediately();
                gc_interval.reset_immediately();
                entry_sweep_interval.reset_immediately();
            }

            // ── Entries of channels from their secrets, on a relay ────
            // What nobody uses goes after 90 days (decision 2026-10-04
            // §2.5). Off the select loop: it writes under the db lock.
            _ = entry_sweep_interval.tick(), if relay_entries.is_some() => {
                relay_turns::sweep(&relay_entries, &state);
            }

            // The uses of channels it kept are written, in one
            // transaction (issue #214), and what it holds is counted
            // (#105), first as it starts. Off the select loop: it writes
            // under the db lock.
            _ = relay_uses_interval.tick(), if relay_entries.is_some() => {
                relay_turns::uses(&relay_entries, &state);
            }

            // The store's log is written back once it is long enough
            // (issue #224). Off the select loop: it writes under the db
            // lock. A tick that finds the last still running does nothing.
            _ = relay_checkpoint_interval.tick(), if relay_entries.is_some() => {
                relay_turns::checkpoint(&relay_entries, &state);
            }

            // What this relay took is passed on to the relays it works
            // with that are connected (§2.4 item 6).
            _ = entry_offer_interval.tick(), if relay_entries.is_some() => {
                relay_turns::offer(&relay_entries, &conn_mgr, &state);
            }

            // And it asks each of them what it holds, and pulls what it
            // lacks.
            _ = entry_pull_interval.tick(), if relay_entries.is_some() => {
                relay_turns::pull(&relay_entries, &conn_mgr, &state);
            }

            // ── Old deletes (§4.4; decision 2026-10-04 §2.3, §7.3) ────
            // One timer, and one length of time, for a relay and a
            // device, each by the time that another node agreed to. Off
            // the select loop: each writes under the db lock.
            _ = gc_interval.tick() => {
                // Of the entries of channels from their secrets: a relay
                // sweeps what it holds, and a device its own store.
                if let Some(entries) = relay_entries.clone() {
                    let sweep_state = state.clone();
                    tokio::task::spawn_blocking(move || {
                        entries.sweep_deletes(&sweep_state.db, sweep_state.sync_control.by_age())
                    });
                }
                if let Some(device) = device_entries.clone() {
                    tokio::task::spawn_blocking(move || device.sweep_deletes());
                }
            }

            // ── A device's whole pass ───────────────────────────────
            // Its own channels, at each relay it is set up with: it shows
            // its change entry, and then proves, pulls and pushes where the
            // answer gives it leave. That is all a node fetches (decision
            // 2026-11-10 (older kind), rule 7).
            _ = sync_interval.tick() => {
                if node_role == Role::Bootnode { continue; }
                device_pass(&device_entries, &relays_set_up, &relay_addrs, &conn_mgr, &state.own_channels, cordelia_node::device_entries::Pass::Whole);
            }

            // ── Events from the stream handlers ───────────────────────
            // Taken as they arrive: a peer that is cut off must find its
            // address refused at once, not at the next tick.
            Some(event) = gov_rx.recv() => {
                apply_gov_event(event, &mut governor, &mut conn_mgr, &mut refused_addresses);
            }

            // ── Governor tick ─────────────────────────────────────────
            _ = gov_interval.tick() => {
                // On a node of any role, the copy of its database from before an
                // upgrade goes after 7 days, or when the disk fills (decision
                // 2026-12-24 (a copy before a step), rule 2). One that is held
                // up touches nothing.
                let copy_state = state.clone();
                tokio::task::spawn_blocking(move || {
                    if copy_state.held.why().is_none() {
                        let db = copy_state.home_dir.join("cordelia.db");
                        cordelia_storage::before_step::look(&db, copy_state.sync_control.by_age());
                    }
                });
                while let Ok(event) = gov_rx.try_recv() {
                    apply_gov_event(event, &mut governor, &mut conn_mgr, &mut refused_addresses);
                }
                // Forget addresses whose time is up, and the allowances of
                // peers and addresses that have gone.
                let now = std::time::Instant::now();
                refused_addresses.retain(|_, until| *until > now);
                {
                    let connected = conn_mgr.connected_peers();
                    let open = conn_mgr.inbound_ips(&NodeId([0u8; 32]));
                    peer_rates
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .prune(&connected, &open);
                }
                // A connection is counted where it was made, so one whose
                // peer has moved to another address is made again from
                // there (decision 2026-10-22 (memory), rule 16).
                for peer_id in conn_mgr.close_moved() {
                    tracing::info!(peer = %peer_id, "closing a connection whose peer moved to another address");
                }
                // Sync with connection manager. Closed connections go first,
                // so a peer that has gone is seen as gone and redialled.
                for peer_id in conn_mgr.reap_closed() {
                    tracing::info!(peer = %peer_id, "connection closed; peer removed");
                }
                let connected = conn_mgr.connected_peers();
                for peer_id in &connected {
                    governor.record_activity(peer_id, None);
                }
                let gov_active: Vec<_> = governor
                    .all_peers()
                    .filter(|p| p.state.is_active())
                    .map(|p| p.node_id.clone())
                    .collect();
                for peer_id in &gov_active {
                    if !connected.contains(peer_id) {
                        governor.mark_disconnected(peer_id);
                    }
                }
                let (hot, warm, _cold, _banned) = governor.counts();
                state.peers_hot.store(hot as u64, std::sync::atomic::Ordering::Relaxed);
                state.peers_warm.store(warm as u64, std::sync::atomic::Ordering::Relaxed);

                let actions = governor.tick();
                if !actions.transitions.is_empty() {
                    for (node_id, from, to) in &actions.transitions {
                        tracing::info!(peer = %node_id, from, to, "gov: state transition");
                    }
                }
                for node_id in &actions.disconnect {
                    conn_mgr.disconnect(node_id);
                }
                for node_id in &actions.connect {
                    if let Some(peer) = governor.peer_info(node_id)
                        && let Some(addr_str) = peer.addrs.first()
                        && let Ok(addr) = addr_str.parse::<std::net::SocketAddr>()
                    {
                        if in_flight.len() >= MAX_IN_FLIGHT || in_flight.contains(&addr) {
                            continue;
                        }
                        in_flight.insert(addr);
                        gov_pending.insert(addr, node_id.clone());
                        let ctx = connect_ctx.clone();
                        let tx = connect_tx.clone();
                        tokio::spawn(async move {
                            match cordelia_network::connection::outbound_connect(&ctx, addr).await {
                                Ok(outcome) => { let _ = tx.send(Ok(outcome)); }
                                Err(e) => {
                                    tracing::debug!(addr = %addr, error = %e, "gov: connect failed");
                                    let _ = tx.send(Err(vec![ended_by(addr, &e)]));
                                }
                            }
                        });
                    }
                }
                let (hot, warm, cold, banned) = governor.counts();
                state.peers_hot.store(hot as u64, std::sync::atomic::Ordering::Relaxed);

                // Sync peer states for protocol gating (§2.2)
                if let Ok(mut states) = peer_states.write() {
                    states.clear();
                    for peer in governor.all_peers() {
                        let state_byte = match peer.state {
                            cordelia_network::governor::PeerState::Cold => 0u8,
                            cordelia_network::governor::PeerState::Warm => 1,
                            cordelia_network::governor::PeerState::Hot => 2,
                            cordelia_network::governor::PeerState::Banned { .. } => 0,
                        };
                        states.insert(peer.node_id.clone(), state_byte);
                    }
                }

                // Sync relay peer set, which keeps a node from cutting off
                // a relay of its own on any stream
                if let Ok(mut relays) = peer_relays.write() {
                    relays.clear();
                    for peer in governor.all_peers() {
                        if peer.is_relay {
                            relays.insert(peer.node_id.clone());
                        }
                    }
                }

                // Connected peers, for `cordelia peers` and the usage counts.
                let connected: Vec<&cordelia_network::governor::PeerInfo> = governor
                    .all_peers()
                    .filter(|p| {
                        matches!(
                            p.state,
                            cordelia_network::governor::PeerState::Hot
                                | cordelia_network::governor::PeerState::Warm
                        )
                    })
                    .collect();
                // Which relay each connection is, before the peers list it
                // or drop it (decision 2026-10-24, rule 2).
                publish_relays_now(&state, &relays_set_up, &relay_addrs, (&relay_tries, &dialling), &conn_mgr);
                conn_mgr.note_received();
                publish_peers(&state, &connected, &conn_mgr);
                sightings.note(&state, &connected);

                tracing::debug!(hot, warm, cold, banned, "gov: tick complete");
            }

            // ── Shutdown ──────────────────────────────────────────────
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    tracing::info!("P2P loop shutting down");
                    // Peers are told, and given one stream timeout to hear
                    // it. One that does not is left to time out.
                    if tokio::time::timeout(
                        std::time::Duration::from_secs(cordelia_core::protocol::STREAM_TIMEOUT_SECS),
                        conn_mgr.shutdown_and_wait(),
                    ).await.is_err() {
                        tracing::warn!("closing the connections took longer than a stream timeout; not waiting for it");
                    }
                    // A relay writes the uses of channels it kept since
                    // its last sweep (issue #214), once no stream asks,
                    // and then checkpoints its store (issue #224).
                    if let Some(entries) = relay_entries.clone() {
                        let stop_state = state.clone();
                        let _ = tokio::task::spawn_blocking(move || {
                            entries.write_uses(&stop_state.db);
                            if entries.checkpoint_at_stop(&stop_state.db) {
                                tracing::info!("the store's log was written back and truncated");
                            }
                        })
                        .await;
                    }
                    break;
                }
            }
        }
    }
}

/// The roles a node says in its handshake: the role it is configured
/// with, and, for a relay, the role RELAY_ROLE_HEADS (decision 2026-10-24
/// (removal), rule 18): it keeps every head in a slot and hands each, so a
/// device shows it every head it keeps. A node of the version before reads
/// only "relay" and "bootnode" there, and passes the other over.
pub(crate) fn handshake_roles(role: &str) -> Vec<String> {
    let mut roles = vec![role.to_string()];
    if role == "relay" {
        roles.push(cordelia_core::protocol::RELAY_ROLE_HEADS.to_string());
    }
    roles
}

/// Publish the connected peers to the shared state, for `cordelia peers`.
fn publish_peers(
    state: &cordelia_api::state::AppState,
    connected: &[&cordelia_network::governor::PeerInfo],
    conn_mgr: &cordelia_network::connection::ConnectionManager,
) {
    use cordelia_network::governor::PeerState;
    let mut list: Vec<cordelia_api::state::PeerSnapshot> = connected
        .iter()
        .map(|p| cordelia_api::state::PeerSnapshot {
            key: cordelia_crypto::bech32::encode_public_key(&p.node_id.0).unwrap_or_default(),
            role: if p.is_relay {
                "relay"
            } else if p.is_bootnode {
                "bootnode"
            } else {
                "node"
            }
            .into(),
            state: if p.state == PeerState::Hot {
                "hot"
            } else {
                "warm"
            }
            .into(),
            address: conn_mgr
                .made_at(&p.node_id)
                .map(|at| at.to_string())
                .or_else(|| p.addrs.first().cloned())
                .unwrap_or_default(),
            connected_secs: p.connected_since.map_or(0, |t| t.elapsed().as_secs()),
            // Since a packet last came in on the connection, as of the
            // tick's look, and not since the tick refreshed the governor's
            // own time (#41).
            idle_secs: conn_mgr.idle(&p.node_id).map_or(0, |idle| idle.as_secs()),
        })
        .collect();
    list.sort_by(|a, b| a.key.cmp(&b.key));
    if let Ok(mut peers) = state.peers.write() {
        *peers = list;
    }
}

/// Notes which peers are connected, for the aggregate usage counts
/// (`cordelia_storage::usage`): each as a hash made with a secret that
/// stays on this node, refreshed every `SIGHTING_REFRESH_SECS` and
/// forgotten `SIGHTING_RETENTION_DAYS` after the peer was last seen.
#[derive(Default)]
struct Sightings {
    secret: Option<[u8; 32]>,
    noted: std::collections::HashMap<NodeId, std::time::Instant>,
    pruned: Option<std::time::Instant>,
}

impl Sightings {
    fn note(
        &mut self,
        state: &cordelia_api::state::AppState,
        connected: &[&cordelia_network::governor::PeerInfo],
    ) {
        use cordelia_core::protocol::{SIGHTING_REFRESH_SECS, SIGHTING_RETENTION_DAYS};
        use cordelia_storage::{meta, usage};

        let refresh = std::time::Duration::from_secs(SIGHTING_REFRESH_SECS);
        let due: Vec<_> = connected
            .iter()
            .filter(|p| {
                self.noted
                    .get(&p.node_id)
                    .is_none_or(|t| t.elapsed() >= refresh)
            })
            .collect();
        let prune_due = self
            .pruned
            .is_none_or(|t| t.elapsed() >= std::time::Duration::from_secs(3600));
        if due.is_empty() && !prune_due {
            return;
        }
        let Ok(db) = state.db.lock() else { return };

        if self.secret.is_none() {
            let stored = meta::get(&db, meta::USAGE_SIGHTING_SECRET)
                .ok()
                .flatten()
                .and_then(|h| hex::decode(h).ok())
                .and_then(|b| <[u8; 32]>::try_from(b).ok());
            self.secret = stored.or_else(|| {
                let fresh = cordelia_crypto::generate_psk().ok()?;
                meta::set(&db, meta::USAGE_SIGHTING_SECRET, &hex::encode(fresh)).ok()?;
                Some(fresh)
            });
        }
        let Some(secret) = self.secret else { return };

        let now = chrono::Utc::now().timestamp();
        let seen: Vec<([u8; 32], bool)> = due
            .iter()
            .map(|p| {
                let mut keyed = secret.to_vec();
                keyed.extend_from_slice(&p.node_id.0);
                (cordelia_crypto::sha256(&keyed), p.is_relay)
            })
            .collect();
        let prune_before = prune_due.then(|| now - SIGHTING_RETENTION_DAYS * 86_400);
        // One write for every peer due, and the prune (issue #221).
        let written = usage::record_sightings(&db, &seen, now, prune_before).is_ok();
        drop(db);
        if written {
            for p in due {
                self.noted
                    .insert(p.node_id.clone(), std::time::Instant::now());
            }
        }
        if prune_due {
            self.noted.retain(|_, t| t.elapsed() < refresh);
            self.pruned = Some(std::time::Instant::now());
        }
    }
}

/// Look up the relays' names now, then again every
/// `BOOTNODE_RESOLVE_INTERVAL_SECS` (every `BOOTNODE_RESOLVE_RETRY_SECS`
/// while none resolves), and publish the addresses to `addrs`. Names, not
/// addresses, are the configuration: a node that started offline, or whose
/// relay changed address, still reaches it. The last good list is kept
/// while lookups fail.
///
/// **On a device, each name that does not resolve is a failed attempt at
/// its relay** (decision 2026-10-19 §1), and while a relay that lacks the
/// change has a name that does not resolve, the names are looked up every
/// `BOOTNODE_RESOLVE_RETRY_SECS`. A relay that comes to lack the change
/// has them looked up at once (rule 3), and so does a dial that failed while
/// no relay is connected ([`look_up_again`]).
///
/// `both`: a device whose socket takes IPv4 and IPv6 keeps an address of each
/// for a relay (decision 2026-12-31, rules 1 and 6).
pub async fn keep_relays_resolved(
    relays: Vec<cordelia_network::bootstrap::Relay>,
    addrs: RelayAddrs,
    both: bool,
    reach: Option<std::sync::Arc<cordelia_node::device_entries::Reach>>,
) {
    loop {
        if let Ok(mut addrs) = addrs.write() {
            addrs.looks_up(std::time::Instant::now());
        }
        let resolved = cordelia_network::bootstrap::resolve_relays(&relays, both).await;
        let have_any = if resolved.is_empty() {
            addrs.read().map(|a| !a.is_empty()).unwrap_or(false)
        } else {
            if let Some(warnings) = addresses_found(&addrs, &resolved) {
                let list: Vec<String> = resolved
                    .iter()
                    .flat_map(|r| r.addresses().map(move |at| format!("{}={at}", r.host)))
                    .collect();
                tracing::info!(addrs = ?list, "relay addresses updated");
                for warning in warnings {
                    tracing::warn!("{warning}");
                }
            }
            true
        };
        let wait = after_lookup(&relays, &resolved, have_any, reach.as_deref());
        match &reach {
            Some(reach) => tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = reach.lookups().notified() => {}
            },
            None => tokio::time::sleep(wait).await,
        }
    }
}

/// Have the names looked up again at `now`, since a dial failed and no relay
/// is connected (decision 2026-12-31, rule 4): once in
/// BOOTNODE_RESOLVE_RETRY_SECS at most. A laptop that came to another network
/// has the addresses of the one before, and what is wrong there is found by a
/// dial. A network with NAT64 gives an IPv6 address to a name that has none
/// elsewhere.
fn look_up_again(
    addrs: &RelayAddrs,
    reach: &cordelia_node::device_entries::Reach,
    now: std::time::Instant,
) {
    if addrs.write().is_ok_and(|mut addrs| addrs.may_look_up(now)) {
        tracing::debug!("no relay is connected, and a dial failed: the names are looked up again");
        reach.lookups().notify_one();
    }
}

/// Publish `resolved` to `addrs`, where a relay that is connected keeps its
/// address (decision 2026-12-31, rule 8). Returns what the node warns of in
/// its log then ([`address_warnings`]), or `None` where nothing changed.
fn addresses_found(
    addrs: &RelayAddrs,
    resolved: &[cordelia_network::bootstrap::RelayAddr],
) -> Option<Vec<String>> {
    let mut addrs = addrs.write().ok()?;
    let changed = addrs.found(resolved.to_vec());
    changed.then(|| address_warnings(resolved))
}

/// What the node warns of in its log of the relays that share an address,
/// as their names resolve (decision 2026-10-17 §1): each is kept and
/// dialled, and one key answers at an address.
///
/// - Two relays given keys: only one key can answer there, and a relay
///   given another is shown with the wrong key.
/// - A relay given no key at the address of one given a key: it is never
///   taken for that relay, and what to do.
/// - Two relays given no key: they can be two relays on one connection,
///   never counted as one, and what to do.
fn address_warnings(resolved: &[cordelia_network::bootstrap::RelayAddr]) -> Vec<String> {
    use cordelia_network::bootstrap::{keyless_at_keyed, sharing_an_address};
    let keyless = |host: &str| {
        resolved
            .iter()
            .any(|relay| relay.host == host && relay.key.is_none())
    };
    let mut said = Vec::new();
    for (relay, first) in sharing_an_address(resolved) {
        match (keyless(relay), keyless(first)) {
            (false, false) => said.push(format!(
                "{relay} and {first} resolve to one address: only one key can answer there, and \
                 a relay given another key is shown with the wrong key"
            )),
            (true, true) => said.push(format!(
                "{relay} and {first} are given no key, and resolve to one address: they can be \
                 two relays on one connection, never counted as one, and then this device never \
                 says that it has sent what it carried. Give the one name only"
            )),
            _ => {}
        }
    }
    for (relay, keyed) in keyless_at_keyed(resolved) {
        said.push(format!(
            "{relay} is given no key, and resolves to the address of {keyed}: it is never taken \
             for that relay, and is not reached. Give it that relay's key, or remove it from your \
             configuration"
        ));
    }
    said
}

/// What a lookup of the names of `relays` that found `resolved` says, and
/// how long to wait before the next (decision 2026-10-19 §1, rule 3):
/// each relay whose name did not resolve is a failed attempt at it, in
/// `reach`. The wait is `BOOTNODE_RESOLVE_INTERVAL_SECS` while some name
/// resolves (`have_any`), and `BOOTNODE_RESOLVE_RETRY_SECS` while none
/// does, or while a relay that lacks the change has a name that does not.
fn after_lookup(
    relays: &[cordelia_network::bootstrap::Relay],
    resolved: &[cordelia_network::bootstrap::RelayAddr],
    have_any: bool,
    reach: Option<&cordelia_node::device_entries::Reach>,
) -> std::time::Duration {
    use cordelia_core::protocol::{BOOTNODE_RESOLVE_INTERVAL_SECS, BOOTNODE_RESOLVE_RETRY_SECS};
    let mut lacking = false;
    for relay in relays {
        let found = resolved
            .iter()
            .any(|resolved| resolved.host == relay.host && resolved.key == relay.key);
        if let (false, Some(reach)) = (found, reach) {
            let relay = reach_id(&(relay.host.clone(), relay.key));
            reach.failed(&relay);
            lacking |= reach.lacks(&relay);
        }
    }
    let wait = if have_any && !lacking {
        BOOTNODE_RESOLVE_INTERVAL_SECS
    } else {
        BOOTNODE_RESOLVE_RETRY_SECS
    };
    std::time::Duration::from_secs(wait)
}

/// Where a node stands with one configured relay that is not connected.
#[derive(Debug, Default)]
struct RelayTry {
    /// Failures in a row.
    failures: u32,
    /// Not before this.
    next_try: Option<std::time::Instant>,
    last_tried: Option<std::time::Instant>,
    /// When the failures in a row began.
    since: Option<std::time::Instant>,
    error: Option<String>,
    /// The last failure was another key answering at the relay's address.
    wrong_key: bool,
    /// When the latest connection was made, until it has lasted a tick.
    connected_at: Option<std::time::Instant>,
}

impl RelayTry {
    fn failed(&mut self, error: String, wrong_key: bool, tick_secs: u64, another_connected: bool) {
        let now = std::time::Instant::now();
        self.failures = self.failures.saturating_add(1);
        self.since.get_or_insert(now);
        self.error = Some(error);
        self.wrong_key = wrong_key;
        self.next_try = Some(now + relay_backoff(self.failures, tick_secs, another_connected));
    }
}

// The pace below needs the cut-off cap to be the shorter one.
const _: () =
    assert!(cordelia_core::protocol::BACKOFF_BASE_SECS < cordelia_core::protocol::BACKOFF_MAX_SECS);

/// How long to wait before dialling a configured relay again after
/// `failures` failures in a row: one governor tick, doubling each time.
///
/// While another relay is connected nothing is waiting on this one, so the
/// wait grows to BACKOFF_MAX_SECS. While none is, the node is cut off and
/// keeps trying at least every BACKOFF_BASE_SECS.
fn relay_backoff(failures: u32, tick_secs: u64, another_connected: bool) -> std::time::Duration {
    use cordelia_core::protocol::{BACKOFF_BASE_SECS, BACKOFF_MAX_SECS};
    let cap = if another_connected {
        BACKOFF_MAX_SECS
    } else {
        BACKOFF_BASE_SECS
    };
    let doubled = tick_secs
        .max(1)
        .saturating_mul(1u64 << failures.saturating_sub(1).min(16));
    std::time::Duration::from_secs(doubled.min(cap).max(1))
}

/// A relay that the node is set up with, as what is known of its reach is
/// kept: by its name and key together, as its tries are.
fn reach_id(tried: &TriedRelay) -> cordelia_api::at_relays::known::RelayId {
    cordelia_api::at_relays::known::RelayId {
        name: tried.0.clone(),
        key: tried.1,
    }
}

/// Whether the dials of `relay` are paced as those of a node that has
/// another relay connected: only where another is, and the relay does
/// not lack the change the device keeps (decision 2026-10-19, rule 3).
/// A relay that lacks it is dialled at the pace of a node that is cut
/// off, whether or not another is connected.
fn paced_with_another(
    any_connected: bool,
    reach: Option<&cordelia_node::device_entries::Reach>,
    relay: &TriedRelay,
) -> bool {
    any_connected && !reach.is_some_and(|reach| reach.lacks(&reach_id(relay)))
}

/// Whether the dial loop passes `relay`, which is not connected in its own
/// right ([`connected_as_itself`]), over at this tick: a connection is
/// open at each address of its own, where only one key answers, and it is
/// not this relay's (decision 2026-10-17 §1; [`to_dial`]). It stands as its
/// last dial left it, and is not dialled: a second connection to that relay
/// would only replace the first. **Each tick that passes it over is an attempt at
/// it in `reach`, begun and failed at once** (decision 2026-10-19 §1): so
/// it can be out of reach though it is never dialled.
fn passed_over(
    relays: &[cordelia_network::bootstrap::RelayAddr],
    relay: &cordelia_network::bootstrap::RelayAddr,
    connected: &dyn Fn(&cordelia_network::bootstrap::RelayAddr) -> bool,
    reach: Option<&cordelia_node::device_entries::Reach>,
) -> bool {
    let over = to_dial(relays, relay, connected).is_empty();
    if let (true, Some(reach)) = (over, reach) {
        reach.failed(&reach_id(&tried_relay(relay)));
    }
    over
}

/// A dial of `relay` failed with `error`: by another key answering at its
/// address (`wrong_key`), by a timeout (`timed_out`), or otherwise. Its
/// next dial waits as [`relay_backoff`] says for `tick_secs`, paced as a
/// node that has another relay connected only where
/// [`paced_with_another`] says (decision 2026-10-19, rule 3), and the
/// dial is an attempt at it that failed, in `reach`. **Only a timeout is
/// one that a wake reads** (decision 2026-10-24 (removal), section 8).
fn dial_failed(
    tries: &mut std::collections::HashMap<TriedRelay, RelayTry>,
    (relay, timed_out): (TriedRelay, bool),
    error: String,
    (wrong_key, tick_secs, any_connected): (bool, u64, bool),
    reach: Option<&cordelia_node::device_entries::Reach>,
) {
    let another = paced_with_another(any_connected, reach, &relay);
    if let Some(reach) = reach {
        match timed_out {
            true => reach.dial_timed_out(&reach_id(&relay)),
            false => reach.dial_ends(&reach_id(&relay), false),
        }
    }
    let tried = tries.entry(relay).or_default();
    tried.failed(error, wrong_key, tick_secs, another);
}

/// What a tick of the dial loop goes by.
#[derive(Debug, Clone, Copy)]
struct Tick {
    now: std::time::Instant,
    /// How long a connection lasts before its failures are forgotten.
    settled: std::time::Duration,
    /// The governor's tick, in seconds, which the waits start from.
    secs: u64,
    /// Whether any relay is connected.
    any_connected: bool,
    /// Whether no dial of the relay can be begun now: one is in flight at
    /// an address of its own, or as many as may be anywhere.
    busy: bool,
}

/// Whether no dial of `relay` can be begun now: there is one dial at an
/// address at a time, so it is busy where either of its addresses has one
/// `in_flight`, and where as many dials are in flight as may be. A dial that
/// has two addresses is one of them.
fn is_busy(
    relay: &cordelia_network::bootstrap::RelayAddr,
    in_flight: &std::collections::HashSet<std::net::SocketAddr>,
    dialling: &Dialling,
) -> bool {
    let dials = in_flight.len().saturating_sub(dialling.second_addresses());
    dials >= MAX_IN_FLIGHT || relay.addresses().any(|at| in_flight.contains(&at))
}

/// What came of a relay's turn at a tick of the dial loop.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Turn {
    /// It is not dialled now.
    Waits,
    /// Its connection was gone again at once: a failure, and its other
    /// address goes first (decision 2026-12-31, rule 1).
    DidNotLast,
    /// It is dialled now.
    Dials(Dial),
}

/// What a tick of the dial loop sees of the relays: `set_up`, the relays
/// of the configuration; `relays`, those whose names resolve, as they
/// resolve now; whether a connection reaches a relay (`connected`: by its
/// key, or for one given none at its address); and the key that answers
/// on the connection open at an address, where one is (`key_at`).
#[derive(Clone, Copy)]
struct AtTick<'a> {
    set_up: &'a [cordelia_network::bootstrap::Relay],
    relays: &'a [cordelia_network::bootstrap::RelayAddr],
    connected: &'a dyn Fn(&cordelia_network::bootstrap::RelayAddr) -> bool,
    key_at: &'a dyn Fn(std::net::SocketAddr) -> Option<[u8; 32]>,
}

/// What came of the turns of a node's relays at a tick of the dial loop.
#[derive(Debug, Default)]
struct Turns {
    /// The relays that are dialled now, each with its dial.
    dials: Vec<(cordelia_network::bootstrap::RelayAddr, Dial)>,
    /// Those whose connection did not last ([`Turn::DidNotLast`]).
    did_not_last: Vec<TriedRelay>,
}

/// The turn of each relay of `at` at a tick of the dial loop, at `now`, with
/// the governor's tick of `secs` seconds ([`relay_turn`]). A dial that begins
/// is in `dialling`, its addresses are in `in_flight`, and the wake owes the
/// relay nothing more.
///
/// **The relay that was tried the longest ago has its turn first,** and one
/// that was never tried before all (decision 2026-12-31, rule 3). Two relays
/// that share one address of their two wait for each other, since there is one
/// dial at an address at a time. In the order of the configuration, the first
/// of them would hold that address at each turn, and hold the other back,
/// through a wake too. (Those that share both have one dial: [`Dial`].)
fn relay_turns(
    tries: &mut std::collections::HashMap<TriedRelay, RelayTry>,
    (dialling, in_flight): (
        &mut Dialling,
        &mut std::collections::HashSet<std::net::SocketAddr>,
    ),
    wake: &mut WakeDials,
    at: &AtTick,
    (now, secs): (std::time::Instant, u64),
    reach: Option<&cordelia_node::device_entries::Reach>,
) -> Turns {
    let any_connected = any_connected_as_itself(at);
    let mut in_turn: Vec<_> = at.relays.iter().collect();
    in_turn.sort_by_key(|relay| tries.get(&tried_relay(relay)).and_then(|t| t.last_tried));
    let mut turns = Turns::default();
    for relay in in_turn {
        wake.cut(tries, relay, now);
        let tick = Tick {
            now,
            settled: std::time::Duration::from_secs(secs.max(1)),
            secs,
            any_connected,
            busy: is_busy(relay, in_flight, dialling),
        };
        match relay_turn(tries, dialling, (at, relay), tick, reach) {
            Turn::Dials(dial) => {
                wake.dialled(relay);
                in_flight.extend(&dial.tried);
                turns.dials.push((relay.clone(), dial));
            }
            Turn::DidNotLast => turns.did_not_last.push(tried_relay(relay)),
            Turn::Waits => {}
        }
    }
    turns
}

/// The turn of `relay` at a tick of the dial loop. A relay connected in its
/// own right ([`connected_as_itself`]) is not dialled, and its earlier
/// failures are forgotten once its connection has lasted. Any other is not connected,
/// and has its tick ([`relay_tick`]): so a relay given no key at a keyed
/// relay's place is passed over while a connection is open at its
/// address, each tick a failed attempt at it (decision 2026-10-17 §1,
/// decision 2026-10-19 §1).
fn relay_turn(
    tries: &mut std::collections::HashMap<TriedRelay, RelayTry>,
    dialling: &mut Dialling,
    (at, relay): (&AtTick, &cordelia_network::bootstrap::RelayAddr),
    tick: Tick,
    reach: Option<&cordelia_node::device_entries::Reach>,
) -> Turn {
    if connected_as_itself(at, relay) {
        let id = tried_relay(relay);
        if tries
            .get(&id)
            .is_some_and(|t| t.connected_at.is_none_or(|at| at.elapsed() >= tick.settled))
        {
            tries.remove(&id);
        }
        return Turn::Waits;
    }
    relay_tick(
        tries,
        dialling,
        (at.relays, relay),
        at.connected,
        tick,
        reach,
    )
}

/// One tick of the dial loop for `relay`, which is not connected, among
/// `relays`, the relays as their names resolve now. Where it is dialled now,
/// the dial has begun, and is kept in `dialling` for every relay that it is
/// made for ([`Dial`]). A dial of a relay with two addresses is one dial
/// (decision 2026-12-31, rule 2).
///
/// - A relay that another relay answers for at its address is passed
///   over, which is an attempt at it ([`passed_over`]).
/// - With no connection, a dial that connected and waited for a show has
///   failed (decision 2026-10-19 §1).
/// - A connection that was gone again at once is a failure, paced as
///   [`paced_with_another`] says (rule 3).
fn relay_tick(
    tries: &mut std::collections::HashMap<TriedRelay, RelayTry>,
    dialling: &mut Dialling,
    (relays, relay): (
        &[cordelia_network::bootstrap::RelayAddr],
        &cordelia_network::bootstrap::RelayAddr,
    ),
    connected: &dyn Fn(&cordelia_network::bootstrap::RelayAddr) -> bool,
    tick: Tick,
    reach: Option<&cordelia_node::device_entries::Reach>,
) -> Turn {
    // It has no connection of its own: where it was reached on one, it is
    // reached no more, also where it is passed over.
    let id = tried_relay(relay);
    if let Some(reach) = reach {
        reach.connection(&reach_id(&id), None);
    }
    if passed_over(relays, relay, connected, reach) || tick.busy {
        return Turn::Waits;
    }
    let another = paced_with_another(tick.any_connected, reach, &id);
    let tried = tries.entry(id.clone()).or_default();
    if let Some(at) = tried.connected_at.take()
        && tick.now.saturating_duration_since(at) < tick.settled
    {
        // It connected and was gone again at once: a failure like any
        // other, so the pace keeps slowing.
        let closed = "the relay closed the connection at once".into();
        tried.failed(closed, false, tick.secs, another);
        dialling.ended(&id, vec![(relay.addr, CLOSED_THERE.into())]);
        return Turn::DidNotLast;
    }
    if tried.next_try.is_some_and(|at| tick.now < at) {
        return Turn::Waits;
    }
    tried.last_tried = Some(tick.now);
    if let Some(reach) = reach {
        reach.dial_begins(&reach_id(&id));
    }
    let dial = Dial::of(relays, relay, connected);
    dialling.dials.push(dial.clone());
    Turn::Dials(dial)
}

/// A dial at `addr` was answered by the key `answered`: each configured
/// relay at that address, among `relays` as their names resolve now, is
/// judged by it (decision 2026-10-17 §1). Returns the relays that it
/// reaches, and those that another key answered for.
///
/// Each relay that the dial was begun for ([`Dial`]) and that is no
/// longer at that address is a dial that failed: its address moved, or
/// its name stopped resolving, while the dial was in flight. Only a relay
/// that the dial was made for fails by it ([`Dial::ends_for`]): one with two
/// addresses has a dial of its own.
fn dial_answered(
    tries: &mut std::collections::HashMap<TriedRelay, RelayTry>,
    dialling: &mut Dialling,
    (set_up, relays): (
        &[cordelia_network::bootstrap::Relay],
        &[cordelia_network::bootstrap::RelayAddr],
    ),
    (addr, answered): (std::net::SocketAddr, &[u8; 32]),
    (tick_secs, any_connected): (u64, bool),
    reach: Option<&cordelia_node::device_entries::Reach>,
) -> (
    Vec<cordelia_network::bootstrap::RelayAddr>,
    Vec<cordelia_network::bootstrap::RelayAddr>,
) {
    let dial = dialling.ends(addr).unwrap_or_else(|| Dial::at(addr));
    let (answers, mut refused, mut passed) = answered_at(set_up, relays, addr, answered);
    refused.retain(|relay| dial.ends_for(relay));
    passed.retain(|(relay, _)| dial.ends_for(relay));
    // A relay given no key at a keyed relay's place: the connection is
    // not its own, and the dial ended with none (decision 2026-10-17 §1).
    for (relay, other) in &passed {
        dialling.ended(&tried_relay(relay), Vec::new());
        dial_failed(
            tries,
            (tried_relay(relay), false),
            no_key_at(other),
            (false, tick_secs, any_connected),
            reach,
        );
    }
    for relay in &refused {
        tracing::warn!(
            relay = %relay.host,
            "another key answered at a relay's address; refusing it for that relay"
        );
        // It did not fail yet: the key of another relay of the dial answered at
        // the first address, and the second was not tried. Its try stands as it
        // was. So where this was its own dial, it is due still, and is dialled
        // at the other address at the next tick, through a wake too (decision
        // 2026-12-31, rule 2).
        if dial.ended_early_at(addr) {
            if let Some(reach) = reach {
                reach.dial_ends(&reach_id(&tried_relay(relay)), false);
            }
            continue;
        }
        let wrong_key = (true, tick_secs, any_connected);
        dialling.ended(&tried_relay(relay), vec![(addr, ANOTHER_KEY_THERE.into())]);
        dial_failed(
            tries,
            (tried_relay(relay), false),
            ANOTHER_KEY_ANSWERED.into(),
            wrong_key,
            reach,
        );
    }
    // Keep the count of failures until the connection has lasted (see the
    // relay tick), so a relay that accepts and drops at once is not
    // redialled every second.
    for relay in &answers {
        tries.entry(tried_relay(relay)).or_default().connected_at = Some(std::time::Instant::now());
        if let Some(reach) = reach {
            reach.dial_ends(&reach_id(&tried_relay(relay)), true);
        }
    }
    let judged: Vec<TriedRelay> = answers
        .iter()
        .chain(&refused)
        .chain(passed.iter().map(|(relay, _)| relay))
        .map(tried_relay)
        .collect();
    let begun = dial.relays.into_iter();
    for moved in begun.filter(|tried| !judged.contains(tried)) {
        let moved_away = ITS_ADDRESS_CHANGED.into();
        dialling.ended(&moved, Vec::new());
        dial_failed(
            tries,
            (moved, false),
            moved_away,
            (false, tick_secs, any_connected),
            reach,
        );
    }
    (answers, refused)
}

/// A dial failed at each address that it tried, as `ended` says: it failed for
/// each configured relay that it was made for ([`Dial::ends_for`]), among
/// `relays` as their names resolve now, and for each that it was begun for,
/// wherever its name resolves now. **It is one dial that failed, and it timed
/// out only where it timed out at each address** (decision 2026-12-31, rule
/// 2). **One that the dial was begun for and that has another address now is
/// credited no timeout** (decision 2026-10-24 (removal), section 8): its
/// address changed while it was dialled, which a spoofed lookup can cause, as
/// [`dial_answered`] has it.
///
/// Where another key answered, each relay is judged by that key
/// ([`answered_at`]), as [`dial_answered`] judges it: only one given
/// another key is shown with the wrong key. One that the key answers
/// for came to the address while the dial was in flight, and the dial was
/// closed by the keys from before; it fails as one whose address changed.
fn dial_errored(
    tries: &mut std::collections::HashMap<TriedRelay, RelayTry>,
    dialling: &mut Dialling,
    (set_up, relays): (
        &[cordelia_network::bootstrap::Relay],
        &[cordelia_network::bootstrap::RelayAddr],
    ),
    ended: Vec<Ended>,
    (tick_secs, any_connected): (u64, bool),
    reach: Option<&cordelia_node::device_entries::Reach>,
) {
    let Some((addr, ..)) = ended.first() else {
        return;
    };
    let dial = dialling.ends(*addr).unwrap_or_else(|| Dial::at(*addr));
    let here: Vec<_> = relays.iter().filter(|relay| dial.ends_for(relay)).collect();
    let mut failed: Vec<TriedRelay> = here.iter().map(|relay| tried_relay(relay)).collect();
    for begun in &dial.relays {
        if !failed.contains(begun) {
            failed.push(begun.clone());
        }
    }
    let timed_out = ended.iter().all(|(.., end)| *end == DialEnd::TimedOut);
    for tried in failed {
        let relay = here.iter().find(|relay| tried_relay(relay) == tried);
        let (how, timed_out) = match relay {
            Some(relay) => (
                failure_of((set_up, relays), relay, &dial, &ended),
                timed_out,
            ),
            None => (Failure::of_none(ITS_ADDRESS_CHANGED.into()), false),
        };
        dialling.ended(&tried, how.ends);
        dial_failed(
            tries,
            (tried, timed_out),
            how.error,
            (how.wrong_key, tick_secs, any_connected),
            reach,
        );
    }
}

/// How a dial failed for one relay.
struct Failure {
    /// Why, as its try keeps it: the gravest of its ends.
    error: String,
    /// Another key answered at one of its addresses.
    wrong_key: bool,
    /// How each address ended, for its status. Empty where why it failed is
    /// no end of an address: `error` alone says it then.
    ends: Vec<(std::net::SocketAddr, String)>,
}

impl Failure {
    /// Why, where it is no end of an address.
    fn of_none(error: String) -> Self {
        Self {
            error,
            wrong_key: false,
            ends: Vec::new(),
        }
    }
}

/// How `dial` failed for `relay`, one that it was made for, where each address
/// that it tried `ended` so. **The gravest end is why** (decision 2026-12-31,
/// rule 9): another version first, then another key, then the rest. So what a
/// person must act on is not hidden by an address that only timed out.
///
/// An address that was left out ([`to_dial`]) has a connection of another
/// relay open: another key than the one that `relay` was given answers there.
fn failure_of(
    (set_up, relays): (
        &[cordelia_network::bootstrap::Relay],
        &[cordelia_network::bootstrap::RelayAddr],
    ),
    relay: &cordelia_network::bootstrap::RelayAddr,
    dial: &Dial,
    ended: &[Ended],
) -> Failure {
    let id = tried_relay(relay);
    let mut failure = Failure::of_none(String::new());
    let mut another_version = false;
    for at in &dial.addresses {
        let end = ended.iter().find(|(tried, ..)| tried == at);
        let says = match end {
            Some((_, _, DialEnd::AnotherKey(answered))) => {
                let (answers, _, passed) = answered_at(set_up, relays, *at, answered);
                if let Some((_, other)) = passed.iter().find(|(relay, _)| tried_relay(relay) == id)
                {
                    return Failure::of_none(no_key_at(other));
                }
                if answers.iter().any(|relay| tried_relay(relay) == id) {
                    return Failure::of_none(ITS_ADDRESS_CHANGED.into());
                }
                failure.wrong_key = true;
                ANOTHER_KEY_THERE.to_string()
            }
            Some((_, error, end)) => {
                another_version |= *end == DialEnd::AnotherVersion;
                failure.error.clone_from(error);
                match end {
                    DialEnd::TimedOut => TIMED_OUT_THERE.to_string(),
                    _ => error.clone(),
                }
            }
            None if relay.key.is_none() => continue,
            None => {
                failure.wrong_key = true;
                ANOTHER_KEY_THERE.to_string()
            }
        };
        failure.ends.push((*at, says));
    }
    if another_version {
        failure.error = ANOTHER_VERSION.to_string();
        failure.wrong_key = false;
    } else if failure.wrong_key {
        failure.error = ANOTHER_KEY_ANSWERED.to_string();
    }
    failure
}

/// Whether the device woke since the dial loop last asked
/// ([`Reach::dials_at_wake`](cordelia_node::device_entries::Reach::dials_at_wake)).
/// Where it did, the lists of the repositories it follows are read at once
/// (decision 2026-11-06 (joining), rule 3): the timer that reads them
/// stops while the machine sleeps, and a status would show each list as
/// long unread until its next read (rule 7, issue #338).
fn woke(
    reach: &cordelia_node::device_entries::Reach,
    own: &cordelia_api::state::OwnChannels,
) -> bool {
    let woke = reach.dials_at_wake();
    if woke {
        own.ask_members_read();
    }
    woke
}

/// Cut the wait already set to dial each of `came`, the relays that came
/// to lack the change, to no later than BACKOFF_BASE_SECS from `now`
/// (decision 2026-10-19, rule 3). The failures they counted stand.
fn cut_waits(
    tries: &mut std::collections::HashMap<TriedRelay, RelayTry>,
    came: &[cordelia_api::at_relays::known::RelayId],
    now: std::time::Instant,
) {
    let latest = now + std::time::Duration::from_secs(cordelia_core::protocol::BACKOFF_BASE_SECS);
    for relay in came {
        let tried = tries.get_mut(&(relay.name.clone(), relay.key));
        if let Some(next) = tried.and_then(|tried| tried.next_try.as_mut()) {
            *next = (*next).min(latest);
        }
    }
}

/// The relays that a wake has yet to have dialled (decision 2026-10-24
/// (removal), section 8): each relay the node is set up with whose name
/// resolves, from the moment the device wakes. **A relay is owed its dial
/// until a dial of it begins,** within WAKE_WAIT_SECS of the wake: one
/// that is busy at the wake, its dial in flight from before, is dialled
/// at the first tick after that dial ends, whatever wait its failures
/// set. A dial begun before the wake is not one that the wake reads, so
/// without this a relay that was being dialled as the device woke would
/// be waited for to the end of the wait. A relay connected or passed over
/// is owed nothing more than that it is not dialled.
#[derive(Debug, Default)]
struct WakeDials {
    owed: std::collections::HashSet<TriedRelay>,
    /// Until when the dials are owed: the wake's wait.
    until: Option<std::time::Instant>,
}

impl WakeDials {
    /// The device woke at `now`: each of `relays` is owed a dial.
    fn woke(&mut self, relays: &[cordelia_network::bootstrap::RelayAddr], now: std::time::Instant) {
        self.owed = relays.iter().map(tried_relay).collect();
        self.until =
            Some(now + std::time::Duration::from_secs(cordelia_core::protocol::WAKE_WAIT_SECS));
    }

    /// Where `relay` is owed its dial at `now`, cut the wait already set
    /// to dial it to `now`. The failures it counted stand, and so the pace
    /// after this dial. Past the wait, nothing is owed.
    fn cut(
        &mut self,
        tries: &mut std::collections::HashMap<TriedRelay, RelayTry>,
        relay: &cordelia_network::bootstrap::RelayAddr,
        now: std::time::Instant,
    ) {
        if self.until.is_some_and(|until| now >= until) {
            self.owed.clear();
            self.until = None;
        }
        let id = tried_relay(relay);
        if !self.owed.contains(&id) {
            return;
        }
        if let Some(next) = tries.get_mut(&id).and_then(|tried| tried.next_try.as_mut()) {
            *next = (*next).min(now);
        }
    }

    /// A dial of `relay` began: it is owed nothing more.
    fn dialled(&mut self, relay: &cordelia_network::bootstrap::RelayAddr) {
        self.owed.remove(&tried_relay(relay));
    }
}

/// Whether the device's side of its relays, where the node has one, is
/// waking: taken before a dial's end is judged, so that one that ends the
/// wake has a whole pass made at once.
fn is_waking(
    device: &Option<std::sync::Arc<cordelia_node::device_entries::DeviceEntries>>,
) -> bool {
    device
        .as_ref()
        .is_some_and(|device| device.leave().is_waking())
}

/// The connection that an asking to make one again names (decision
/// 2026-10-17 §4): by the relay's key where it gives one, which holds
/// whatever name the relay is listed under now; otherwise by the name it
/// gives, among `relays`, the relays a pass is given. `None` where there
/// is no such connection: the asking is then answered that none was
/// closed.
fn to_make_again(
    peer: Option<[u8; 32]>,
    relay: &str,
    relays: &[cordelia_node::device_entries::Relay],
    connected: &dyn Fn(&NodeId) -> bool,
) -> Option<NodeId> {
    match peer {
        Some(key) => Some(NodeId(key)).filter(|peer| connected(peer)),
        None => relays
            .iter()
            .find(|set_up| set_up.name == relay)
            .and_then(|set_up| set_up.link.as_ref())
            .map(|link| link.relay().clone()),
    }
}

/// Forget the tries of each configured relay that the connection to
/// `peer`, at `addr`, reached, when it is made again (decision 2026-10-17
/// §4): by the key that found the connection, or for a relay given no
/// key, by its address. The tries of any other relay are kept, whatever
/// it is called.
fn forget_tries(
    tries: &mut std::collections::HashMap<TriedRelay, RelayTry>,
    resolved: &[cordelia_network::bootstrap::RelayAddr],
    peer: &NodeId,
    addr: Option<std::net::SocketAddr>,
) {
    let reached: Vec<TriedRelay> = resolved
        .iter()
        .filter(|relay| relay.key.is_none() && Some(relay.addr) == addr)
        .map(tried_relay)
        .collect();
    tries.retain(|tried, _| tried.1 != Some(peer.0) && !reached.contains(tried));
}

/// The governor of a node of `role`, with its targets and timeouts from
/// `gov_config`: the one place where a node's role decides it.
///
/// - Its dial policy (§8.2.2): a personal node dials only relays, and a
///   relay or a bootnode any peer.
/// - **A personal node keeps its relays** (decision 2026-10-17 §2):
///   every relay it is set up with is one the person chose, and churn
///   closes none of them.
/// - **A relay closes nothing by warm churn** (decision 2026-10-22 §7.6,
///   change A; issue #68): it holds no address for a device that dialled
///   it, so churn would only close the device's connection.
/// - A bootnode churns as before: it dials the addresses it learns.
fn governor_for(
    role: Role,
    gov_config: &cordelia_core::config::GovernorConfig,
) -> cordelia_network::governor::Governor {
    use cordelia_network::governor::{DialPolicy, Governor, GovernorTargets, GovernorTimeouts};
    let personal = role == Role::Personal;
    let dial_policy = if personal {
        DialPolicy::RelaysOnly
    } else {
        DialPolicy::All
    };
    let targets = GovernorTargets::from_config(gov_config);
    let governor = Governor::with_dial_policy(targets, dial_policy)
        .with_timeouts(GovernorTimeouts::from_config(gov_config));
    match role {
        Role::Personal => governor.keeping_its_relays(),
        Role::Relay => governor.closing_nothing_by_warm_churn(),
        Role::Bootnode => governor,
    }
}

/// What the key that answered a dial at `addr` says of each configured
/// relay there (decision 2026-10-17 §1). Of the relays of `relays` at that
/// address:
///
/// - those whose key answered are reached by the connection, and so are
///   those given none, but for one at a keyed relay's place;
/// - each that was given another key failed its own handshake, and is
///   shown with the wrong key;
/// - each given no key at a keyed relay's place ([`keyed_relay_beside`]) is
///   not reached by it, and is given with the name of that relay: the
///   connection is not its own.
///
/// Two relays may share an address, and only one key answers at one.
#[allow(clippy::type_complexity)]
fn answered_at(
    set_up: &[cordelia_network::bootstrap::Relay],
    relays: &[cordelia_network::bootstrap::RelayAddr],
    addr: std::net::SocketAddr,
    answered: &[u8; 32],
) -> (
    Vec<cordelia_network::bootstrap::RelayAddr>,
    Vec<cordelia_network::bootstrap::RelayAddr>,
    Vec<(cordelia_network::bootstrap::RelayAddr, String)>,
) {
    let (mut answers, mut refused, mut passed) = (Vec::new(), Vec::new(), Vec::new());
    for relay in relays.iter().filter(|relay| relay.is_at(addr)) {
        match relay.key {
            Some(key) if key == *answered => answers.push(relay.clone()),
            Some(_) => refused.push(relay.clone()),
            None => match keyed_relay_beside(set_up, relays, relay, Some(*answered)) {
                Some(other) => passed.push((relay.clone(), set_up[other].host.clone())),
                None => answers.push(relay.clone()),
            },
        }
    }
    (answers, refused, passed)
}

/// The relay of `set_up` given a key at whose place `relay`, given no key,
/// is (decision 2026-10-17 §1): the first whose name resolves to **any**
/// address of `relay`'s, among `resolved` ([`is_beside`]), or whose key is
/// `answered`, the key that answers on a connection at an address of
/// `relay`'s. A relay given no key is never
/// taken for such a relay. Only a relay given a key is one: two names
/// given no key at one address are two relays on the one connection.
fn keyed_relay_beside(
    set_up: &[cordelia_network::bootstrap::Relay],
    resolved: &[cordelia_network::bootstrap::RelayAddr],
    relay: &cordelia_network::bootstrap::RelayAddr,
    answered: Option<[u8; 32]>,
) -> Option<usize> {
    if relay.key.is_some() {
        return None;
    }
    set_up.iter().position(|keyed| {
        keyed.key.is_some_and(|key| {
            answered == Some(key)
                || resolved.iter().any(|other| {
                    other.host == keyed.host && other.key == keyed.key && is_beside(relay, other)
                })
        })
    })
}

/// The key that answers on the connection open at `addr`, where one is.
fn key_at(
    conn_mgr: &cordelia_network::connection::ConnectionManager,
    addr: std::net::SocketAddr,
) -> Option<[u8; 32]> {
    conn_mgr.peer_at(addr).map(|peer| peer.0)
}

/// The keys of the relays configured by key at `from` (decision
/// 2026-10-22 (memory), rule 12): a connection that arrives from there is
/// accepted with the transport settings between relays listed by key, and
/// closed after TLS unless it proves one of these keys. Empty for any
/// other address. Matched by address and port, as a relay dials from the
/// port it listens on; an IPv4 address that a dual-stack socket shows
/// mapped into IPv6 is the same address.
fn keys_listed_at(
    relays: &[cordelia_network::bootstrap::RelayAddr],
    from: std::net::SocketAddr,
) -> Vec<[u8; 32]> {
    let canonical = |addr: std::net::SocketAddr| {
        std::net::SocketAddr::new(addr.ip().to_canonical(), addr.port())
    };
    let mut keys: Vec<[u8; 32]> = relays
        .iter()
        .filter(|relay| relay.addresses().any(|at| canonical(at) == canonical(from)))
        .filter_map(|relay| relay.key)
        .collect();
    keys.sort();
    keys.dedup();
    keys
}

/// Why a connection that arrives `from` an address that answered is
/// turned away before its handshake, or `None`: the address is `refused`
/// for a time, or it, its subnet or the node has its share of
/// connections, those `open` and those still `arriving` together.
///
/// **A relay listed by key is not turned away for a count** (decision
/// 2026-10-22 (memory), rule 13): what the relays pass on, removals among
/// it, would otherwise wait on whoever holds the places. It is known here
/// by its address alone, so one at a time: while a connection from there
/// is still arriving, another is counted as anyone's. Its key is asked
/// once TLS gives it (rule 12).
fn turns_away(
    (from, refused): (std::net::SocketAddr, bool),
    relays: &[cordelia_network::bootstrap::RelayAddr],
    open: Vec<std::net::IpAddr>,
    arriving: &[std::net::SocketAddr],
) -> Option<cordelia_core::load::TurnedAway> {
    use cordelia_network::rate_limit::counted_under;
    if refused {
        return Some(cordelia_core::load::TurnedAway::RefusedForATime);
    }
    if !keys_listed_at(relays, from).is_empty() && !arriving.contains(&from) {
        return None;
    }
    let arriving = arriving.iter().map(|address| counted_under(address.ip()));
    cordelia_network::rate_limit::ConnectionTracker::from_ips(open.into_iter().chain(arriving))
        .turns_away(counted_under(from.ip()))
}

/// Accept `incoming` (decision 2026-10-22 (memory), rule 12): from the
/// address of a relay configured by key, with the transport settings
/// between relays listed by key, and closed after TLS where the key is
/// not that relay's; from any other, with every peer's.
async fn accept_incoming(
    ctx: &cordelia_network::connection::ConnectContext,
    incoming: quinn::Incoming,
    relays: &RelayAddrs,
) -> Result<
    cordelia_network::connection::ConnectOutcome,
    cordelia_network::connection::ConnectionError,
> {
    let keys = relays
        .read()
        .map(|relays| keys_listed_at(&relays, incoming.remote_address()))
        .unwrap_or_default();
    if keys.is_empty() {
        cordelia_network::connection::inbound_accept(ctx, incoming).await
    } else {
        cordelia_network::connection::inbound_accept_from_listed(ctx, incoming, &keys).await
    }
}

/// How a dial ended with no connection (decision 2026-10-24 (removal),
/// section 8). Only a timeout ends a wake's wait for a relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DialEnd {
    /// QUIC's handshake, or Cordelia's after it, timed out.
    TimedOut,
    /// Another key answered at the address of relays configured by key,
    /// as TLS gave it (the key that answered): the dial was closed there.
    AnotherKey([u8; 32]),
    /// The relay speaks no version of the protocol that this node does: it
    /// refused the dial for that, or this node refused its answer (decision
    /// 2026-12-24 (no clean break), rule 8).
    AnotherVersion,
    /// Refused, closed, or answered wrongly in any other way.
    Failed,
}

impl DialEnd {
    fn of(error: &cordelia_network::connection::ConnectionError) -> Self {
        match error {
            cordelia_network::connection::ConnectionError::NotTheRelay(answered) => {
                Self::AnotherKey(answered.0)
            }
            cordelia_network::connection::ConnectionError::Handshake(
                cordelia_network::handshake::HandshakeError::IncompatibleVersion,
            ) => Self::AnotherVersion,
            error if error.timed_out() => Self::TimedOut,
            _ => Self::Failed,
        }
    }
}

/// Make the dial `dial` of a configured relay: at the first address that it
/// tries, and where that does not connect, at the second, at once (decision
/// 2026-12-31, rule 2). The key of any relay that it is made for may answer. It
/// says how it ended: what the dial loop is sent. Each address has the
/// timeouts of a dial of its own ([`dial_relay`]).
async fn dial_configured(
    ctx: &cordelia_network::connection::ConnectContext,
    relay: &cordelia_network::bootstrap::RelayAddr,
    dial: &Dial,
) -> ConnectMsg {
    let keys = dial.keys_to_answer();
    let mut ended = Vec::new();
    for at in &dial.tried {
        match dial_relay(ctx, relay, *at, keys.as_deref()).await {
            Ok(outcome) => return Ok(outcome),
            Err(e) => ended.push(ended_by(*at, &e)),
        }
    }
    Err(ended)
}

/// The next connection that arrives at `listener`. A node that only dials
/// has none, and waits here for ever.
async fn accept_at(listener: Option<&quinn::Endpoint>) -> Option<quinn::Incoming> {
    match listener {
        Some(listener) => listener.accept().await,
        None => std::future::pending().await,
    }
}

/// Dial a configured relay at `at` (decision 2026-10-22 (memory), rule 12): one
/// configured by key with the transport settings between relays listed by
/// key, one configured by address alone with every peer's. A key that
/// answers and is not among `keys` ends the dial inside TLS.
async fn dial_relay(
    ctx: &cordelia_network::connection::ConnectContext,
    relay: &cordelia_network::bootstrap::RelayAddr,
    at: std::net::SocketAddr,
    keys: Option<&[[u8; 32]]>,
) -> Result<
    cordelia_network::connection::ConnectOutcome,
    cordelia_network::connection::ConnectionError,
> {
    if relay.key.is_some() {
        cordelia_network::connection::outbound_connect_to_listed(ctx, at, keys).await
    } else {
        cordelia_network::connection::outbound_connect(ctx, at).await
    }
}

/// Whether a configured relay is connected: by its key if one is
/// configured, otherwise by the address it was dialled at, which is its
/// first while it is connected ([`note_connections`]).
fn relay_connected(
    conn_mgr: &cordelia_network::connection::ConnectionManager,
    relay: &cordelia_network::bootstrap::RelayAddr,
) -> bool {
    match relay.key {
        Some(key) => conn_mgr.is_connected(&NodeId(key)),
        None => conn_mgr.peer_at(relay.addr).is_some(),
    }
}

/// The relays this node is set up with, each with its connection where
/// there is one: by its key if one is configured, otherwise by the address
/// that its name resolves to.
///
/// **Every relay of the configuration is here, by its name, whether or not
/// the name resolves** (decision 2026-10-04 §4.6): `set_up` is what the
/// node was configured with, and `relay_addrs` the addresses that those
/// names resolve to now. A relay whose name has not resolved has no
/// connection, like one that is down, and is a relay that the device is
/// set up with all the same. It is waited for when the device wakes, it is
/// named as not heard from, and it is one of the relays that a command
/// says does not hold a change.
///
/// **One relay is here once** (decision 2026-10-17 §1): a relay that is
/// the same relay as one before it ([`one_relay_each`]) is left out. So
/// one relay is counted once, paced once and passed once, and the node
/// says how many relays the device is set up with from this list
/// (`own`). A relay that another key answers for at its address is here,
/// with no connection, as a relay that is out of reach is: so the device
/// never takes every relay for connected while it fails. So is a relay
/// given no key whose name resolves to the address of another: it is
/// never taken for that relay, and the connection there is not its own.
fn relays_with_links(
    set_up: &[cordelia_network::bootstrap::Relay],
    relay_addrs: &RelayAddrs,
    conn_mgr: &cordelia_network::connection::ConnectionManager,
    own: &cordelia_api::state::OwnChannels,
) -> Vec<cordelia_node::device_entries::Relay> {
    use cordelia_node::device_entries::{Link, Relay};
    // Where the addresses cannot be read, a relay is still known by its
    // key, and by its name.
    let resolved = relay_addrs
        .read()
        .map(|resolved| resolved.to_vec())
        .unwrap_or_default();
    let (peers, one) = one_relay_each_now(set_up, &resolved, conn_mgr);
    let relays: Vec<Relay> = set_up
        .iter()
        .zip(peers)
        .zip(one)
        .filter(|(_, one)| !matches!(one, OneRelay::SameAs(_)))
        .map(|((relay, peer), _)| {
            // Whether the relay keeps every head is what it said in its
            // handshake (decision 2026-10-24 (removal), rule 18).
            let link = peer.and_then(|peer| {
                let at = conn_mgr.get_peer(&peer)?;
                let roles = at.handshake.peer_roles.clone();
                let link = Link::new(relay.host.clone(), peer.clone(), at.conn.clone());
                Some(link.naming(&roles))
            });
            Relay {
                name: relay.host.clone(),
                key: relay.key,
                link,
            }
        })
        .collect();
    own.set_up_with(relays.len());
    own.set_up_as(relays.iter().map(Relay::id).collect());
    relays
}

/// What one relay that a node is set up with is among the others
/// (decision 2026-10-17 §1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OneRelay {
    /// A relay of its own: listed, counted, paced and passed.
    Itself,
    /// The same relay as the one at this place in the configuration: the
    /// configuration gave it the same key, or the same name with the same
    /// key, or none. It is listed as that, and nothing else.
    SameAs(usize),
    /// A relay given no key at the place of the relay given a key at this
    /// place, by any address of its own: its name resolves to an address of
    /// that relay's, or that relay's key answers on the connection at its
    /// own. No
    /// connection answers for it by its own name. It is listed as
    /// unreachable, never as connected, and counted as a relay out of reach
    /// is, with no connection.
    KeylessAt(usize),
    /// Another key answers at each address of its own, at the first on the
    /// connection of the relay at this place: it is listed with the wrong
    /// key, and counted as a relay that is out of reach, with no connection.
    WrongKeyAt(usize),
}

/// Which of the relays in `set_up` are one relay (decision 2026-10-17
/// §1). `peers` is, for each, the peer whose connection reaches it, where
/// one does: by its key, or for a relay given none by its address.
/// `resolved` is the relays whose names resolve, and `at` the address of a
/// peer's connection.
///
/// - A relay given the same key as one before it, or the same name and no
///   key twice, is the same relay as that one: the first in the
///   configuration is the one counted. Only the configuration makes two
///   relays one: a connection that answers for both does not.
/// - A relay given no key, whose name resolves to any address of a relay
///   of `set_up` given a key, or whose connection that relay's key
///   answers, is a relay of its own that no connection reaches
///   ([`OneRelay::KeylessAt`], [`keyed_relay_beside`]): one connection
///   there cannot tell which
///   name it answers for. Two names given no key at one address are two
///   relays on the one connection, whichever key answers there, but for a
///   key given to a relay.
/// - A relay that no connection reaches, with another relay's connection
///   open at each address of its own, is one that another key answers for
///   there: only one key answers at an address. One with an address where
///   none is open is dialled there (decision 2026-12-31, rule 3), and is no
///   such relay.
/// - Every other relay is a relay of its own, reached or not.
fn one_relay_each(
    set_up: &[cordelia_network::bootstrap::Relay],
    peers: &[Option<NodeId>],
    resolved: &[cordelia_network::bootstrap::RelayAddr],
    at: &dyn Fn(&NodeId) -> Option<std::net::SocketAddr>,
) -> Vec<OneRelay> {
    let listed = |i: usize| listed_as(resolved, &set_up[i]);
    let mut one = vec![OneRelay::Itself; set_up.len()];
    let named_alike = |i: usize, j: usize| set_up[i].host == set_up[j].host;
    for i in 0..set_up.len() {
        let same = (0..i).find(|&j| {
            let key = set_up[i].key;
            one[j] == OneRelay::Itself
                && key == set_up[j].key
                && (key.is_some() || named_alike(i, j))
        });
        if let Some(j) = same {
            one[i] = OneRelay::SameAs(j);
        }
    }
    for i in 0..set_up.len() {
        if one[i] != OneRelay::Itself || set_up[i].key.is_some() {
            continue;
        }
        let answered = peers[i].as_ref().map(|peer| peer.0);
        let beside = |relay| keyed_relay_beside(set_up, resolved, relay, answered);
        if let Some(j) = listed(i).and_then(beside) {
            one[i] = OneRelay::KeylessAt(j);
        }
    }
    for i in 0..set_up.len() {
        if one[i] != OneRelay::Itself || peers[i].is_some() {
            continue;
        }
        let answered = |addr: std::net::SocketAddr| {
            (0..set_up.len()).find(|&j| {
                j != i && one[j] == OneRelay::Itself && peers[j].as_ref().and_then(at) == Some(addr)
            })
        };
        let addresses = listed(i).into_iter().flat_map(|relay| relay.addresses());
        let answered: Option<Vec<usize>> = addresses.map(answered).collect();
        if let Some(j) = answered.and_then(|answered| answered.first().copied()) {
            one[i] = OneRelay::WrongKeyAt(j);
        }
    }
    one
}

/// `relay` of the configuration among `resolved`, the relays whose names
/// resolve: it is found by its name and its key.
fn listed_as<'a>(
    resolved: &'a [cordelia_network::bootstrap::RelayAddr],
    relay: &cordelia_network::bootstrap::Relay,
) -> Option<&'a cordelia_network::bootstrap::RelayAddr> {
    resolved
        .iter()
        .find(|resolved| resolved.host == relay.host && resolved.key == relay.key)
}

/// [`one_relay_each`] now: for each relay in `set_up`, the peer whose
/// connection reaches it, and what it is among the others.
fn one_relay_each_now(
    set_up: &[cordelia_network::bootstrap::Relay],
    resolved: &[cordelia_network::bootstrap::RelayAddr],
    conn_mgr: &cordelia_network::connection::ConnectionManager,
) -> (Vec<Option<NodeId>>, Vec<OneRelay>) {
    // A relay given no key is connected at its first address
    // ([`note_connections`]).
    let peers: Vec<Option<NodeId>> = set_up
        .iter()
        .map(|relay| match relay.key {
            Some(key) => conn_mgr.get_connection(&NodeId(key)).map(|_| NodeId(key)),
            None => listed_as(resolved, relay).and_then(|relay| conn_mgr.peer_at(relay.addr)),
        })
        .collect();
    let at = |peer: &NodeId| conn_mgr.made_at(peer);
    let one = one_relay_each(set_up, &peers, resolved, &at);
    // A relay given no key at another's address is reached by no
    // connection there.
    let peers = peers
        .into_iter()
        .zip(&one)
        .map(|(peer, one)| peer.filter(|_| !matches!(one, OneRelay::KeylessAt(_))))
        .collect();
    (peers, one)
}

/// Start a pass of a device's side of its relays, where this node has
/// one: off the select loop, since it waits on the relays. Each relay has
/// its turn in a pass by itself: at a relay where an earlier pass is
/// still at its turn, this one does nothing, and it goes on at every
/// other relay; except a whole pass behind a pass that sends, which
/// waits for that turn where no other whole pass waits. Only while the device wakes does one pass ask every
/// relay, and a second that finds it doing so does nothing.
fn device_pass(
    device: &Option<std::sync::Arc<cordelia_node::device_entries::DeviceEntries>>,
    set_up: &[cordelia_network::bootstrap::Relay],
    relay_addrs: &RelayAddrs,
    conn_mgr: &cordelia_network::connection::ConnectionManager,
    own: &cordelia_api::state::OwnChannels,
    kind: cordelia_node::device_entries::Pass,
) {
    let Some(device) = device.clone() else {
        return;
    };
    let relays = relays_with_links(set_up, relay_addrs, conn_mgr, own);
    tokio::spawn(async move { device.pass(&relays, kind).await });
}

/// Whether the requests that a peer makes on a stream of `protocol` are
/// counted against what a connection, and its address, may ask in a
/// minute.
///
/// `own_relay` is whether this node is a relay and the peer is one that
/// the governor calls a relay of this node's: by its key where one is
/// configured, and otherwise by its address, or by its address and its
/// own word. `listed_by_key` is whether the operator lists the peer by
/// key ([`crate::relay_entries::RelayEntries::lists`]).
///
/// For the older kind of channel, the requests of this node's own relays
/// are not counted. For the streams of entries of channels from their
/// secrets, and any stream that is counted with them, only those of a
/// relay that is listed by key are not: the address a connection comes
/// from is no key.
fn requests_are_counted(
    protocol: cordelia_network::messages::Protocol,
    own_relay: bool,
    listed_by_key: bool,
) -> bool {
    use cordelia_network::messages::Protocol;
    match protocol {
        Protocol::ItemPush | Protocol::ItemSync | Protocol::PeerSharing => !own_relay,
        _ => !listed_by_key,
    }
}

fn any_relay_connected(
    set_up: &[cordelia_network::bootstrap::Relay],
    relay_addrs: &RelayAddrs,
    conn_mgr: &cordelia_network::connection::ConnectionManager,
) -> bool {
    relay_addrs
        .read()
        .map(|relays| with_tick(set_up, &relays, conn_mgr, any_connected_as_itself))
        .unwrap_or(false)
}

/// Do `work` with what a tick of the dial loop sees of the relays now
/// ([`AtTick`]): `set_up`, `relays` as their names resolve, and the
/// connections of `conn_mgr`, by a relay's key or at its address, with the
/// key that answers on each.
fn with_tick<R>(
    set_up: &[cordelia_network::bootstrap::Relay],
    relays: &[cordelia_network::bootstrap::RelayAddr],
    conn_mgr: &cordelia_network::connection::ConnectionManager,
    work: impl FnOnce(&AtTick) -> R,
) -> R {
    let connected =
        |relay: &cordelia_network::bootstrap::RelayAddr| relay_connected(conn_mgr, relay);
    let key_at = |addr| key_at(conn_mgr, addr);
    work(&AtTick {
        set_up,
        relays,
        connected: &connected,
        key_at: &key_at,
    })
}

/// Whether any relay of `at` is connected in its own right
/// ([`connected_as_itself`]): what the dial loop paces by.
fn any_connected_as_itself(at: &AtTick) -> bool {
    at.relays.iter().any(|relay| connected_as_itself(at, relay))
}

/// Whether `relay`, one of `at.relays`, is connected in its own right:
/// a connection reaches it ([`relay_connected`]), and, for a relay given
/// no key, it is not at a keyed relay's place ([`keyed_relay_beside`]: that
/// relay's name resolves to an address of its own, or that relay's key
/// answers on a connection there). Such a relay is not (decision 2026-10-17 §1):
/// the connection is not known to answer for it by its own name. The
/// dial loop passes it over while that connection is open
/// ([`passed_over`]), each tick a failed attempt at it, so it comes to be
/// out of reach (decision 2026-10-19 §1). Two names given no key at one
/// address are each connected on the one connection.
fn connected_as_itself(at: &AtTick, relay: &cordelia_network::bootstrap::RelayAddr) -> bool {
    let beside = |answered| keyed_relay_beside(at.set_up, at.relays, relay, answered);
    let at_a_keyed = relay
        .addresses()
        .any(|addr| beside((at.key_at)(addr)).is_some());
    !at_a_keyed && (at.connected)(relay)
}

/// Whether `node_id` is one of the relays this node was configured with.
///
/// With a key configured, the relay is the node with that key. Without one
/// it can only be told by address: the node at the relay's address, or one
/// that connected from the relay's IP and says it is a relay (a relay
/// behind address translation does not keep its port). That weaker rule is
/// why a relay configured without a key is warned about at start.
fn is_configured_relay(
    relay_addrs: &RelayAddrs,
    conn_mgr: &cordelia_network::connection::ConnectionManager,
    node_id: &NodeId,
    says_relay: bool,
) -> bool {
    let Ok(relays) = relay_addrs.read() else {
        return false;
    };
    let remote = conn_mgr.made_at(node_id);
    relays.iter().any(|r| match r.key {
        Some(key) => key == node_id.0,
        None => remote.is_some_and(|remote| {
            r.addresses()
                .any(|at| at == remote || (says_relay && at.ip() == remote.ip()))
        }),
    })
}

/// What is said of a relay whose name does not resolve, where its
/// standing is listed.
const NAME_DOES_NOT_RESOLVE: &str = "its name does not resolve";

/// The state of a relay that is the same relay as one before it in the
/// configuration (decision 2026-10-17 §1): never "connected", so that one
/// relay is counted once wherever relays are counted.
const SAME_RELAY: &str = "same relay";

/// Why a dial failed for a relay that is no longer at the address dialled.
const ITS_ADDRESS_CHANGED: &str = "its address changed while it was dialled";

/// Why the last dial of a relay failed where another key answered for it.
const ANOTHER_KEY_ANSWERED: &str = "another key answered at this address";

/// Why a relay's last dial failed where it and this node speak no version of
/// the protocol that both know: what is said of it to a person is
/// [`cordelia_api::look::versions_apart`]'s, which names the way on.
const ANOTHER_VERSION: &str = "it runs a version that does not work with this one";

/// What is said of a relay given no key at the place of `other`, a relay
/// given a key (decision 2026-10-17 §1): why it is not reached, and what
/// the person can do.
fn no_key_at(other: &str) -> String {
    format!(
        "given no key, at the address of {other}: give it that relay's key, or remove it from \
         your configuration"
    )
}

/// A relay that the node is set up with, as its tries are kept: by its
/// name and its key, since one name may be given twice, with two keys.
type TriedRelay = (String, Option<[u8; 32]>);

/// How the tries of `relay` are kept.
fn tried_relay(relay: &cordelia_network::bootstrap::RelayAddr) -> TriedRelay {
    (relay.host.clone(), relay.key)
}

/// Where each relay that the node is set up with stands, for `cordelia
/// peers` and `cordelia status`.
///
/// **Every relay of the configuration is here, by its name, whether or
/// not the name resolves** (decision 2026-10-04 §16): `set_up` is what
/// the node was configured with, `resolved` the addresses that those
/// names resolve to now, and `connected` whether a relay at one of those
/// is connected. A relay whose name has not resolved cannot be dialled:
/// it is unreachable, and its line says why.
///
/// A relay is found among `resolved` and `tries` by its name and its key:
/// one name may be given twice, with two keys. `one` says what each is
/// among the others ([`one_relay_each`], decision 2026-10-17 §1): one
/// that is the same relay as another says so, and is not connected in
/// its own right; one that another key answers for at its address has
/// the wrong key.
///
/// **Why a relay is not reached names each address and its end** (decision
/// 2026-12-31, rule 9), from what `dialling` has of its last dial. They are
/// put in here, and not in the relay's try, whose error tells one kind of
/// failure from another.
fn relay_snapshots(
    set_up: &[cordelia_network::bootstrap::Relay],
    resolved: &[cordelia_network::bootstrap::RelayAddr],
    (tries, dialling): (&std::collections::HashMap<TriedRelay, RelayTry>, &Dialling),
    one: &[OneRelay],
    connected: &dyn Fn(&cordelia_network::bootstrap::RelayAddr) -> bool,
) -> Vec<cordelia_api::state::RelaySnapshot> {
    let key_of = |key: Option<[u8; 32]>| {
        key.and_then(|k| cordelia_crypto::bech32::encode_public_key(&k).ok())
    };
    set_up
        .iter()
        .enumerate()
        .map(|(at, named)| {
            let one = one.get(at).copied().unwrap_or(OneRelay::Itself);
            if let OneRelay::SameAs(first) = one {
                return cordelia_api::state::RelaySnapshot {
                    host: named.host.clone(),
                    key: key_of(named.key),
                    state: SAME_RELAY.into(),
                    unreachable_secs: None,
                    last_tried_secs: None,
                    error: Some(format!("the same relay as {}", set_up[first].host)),
                    another_version: false,
                    tried: Default::default(),
                    connection: None,
                };
            }
            let Some(relay) = listed_as(resolved, named) else {
                return cordelia_api::state::RelaySnapshot {
                    host: named.host.clone(),
                    key: key_of(named.key),
                    state: "unreachable".into(),
                    unreachable_secs: None,
                    last_tried_secs: None,
                    error: Some(NAME_DOES_NOT_RESOLVE.into()),
                    another_version: false,
                    tried: cordelia_api::state::Tried::LookedUp,
                    connection: None,
                };
            };
            let tried = tries.get(&tried_relay(relay));
            let wrong_key_at = matches!(one, OneRelay::WrongKeyAt(_));
            // A relay given no key at another's address is never connected
            // in its own right: where a connection is open there, it is
            // passed over, and not dialled.
            let keyless_at = match one {
                OneRelay::KeylessAt(other) => Some(&set_up[other].host),
                _ => None,
            };
            let passed_over =
                keyless_at.is_some() && to_dial(resolved, relay, connected).is_empty();
            let connected = !wrong_key_at && keyless_at.is_none() && connected(relay);
            let failing = tried.filter(|t| t.failures > 0 && !connected);
            let state = if connected {
                "connected"
            } else if wrong_key_at {
                "wrong key"
            } else if passed_over {
                "unreachable"
            } else {
                match failing {
                    Some(t) if t.wrong_key => "wrong key",
                    Some(_) => "unreachable",
                    None => "connecting",
                }
            };
            let another_version = !passed_over
                && failing.is_some_and(|t| t.error.as_deref() == Some(ANOTHER_VERSION));
            cordelia_api::state::RelaySnapshot {
                host: relay.host.clone(),
                key: key_of(relay.key),
                state: state.into(),
                unreachable_secs: failing.and_then(|t| t.since).map(|t| t.elapsed().as_secs()),
                last_tried_secs: tried
                    .filter(|_| !connected)
                    .and_then(|t| t.last_tried)
                    .map(|t| t.elapsed().as_secs()),
                error: match keyless_at {
                    Some(other) if passed_over => Some(no_key_at(other)),
                    _ if another_version => {
                        let key = key_of(relay.key);
                        let own = cordelia_api::look::is_an_own_relay(&relay.host, key.as_deref());
                        Some(cordelia_api::look::versions_apart("This relay", own))
                    }
                    // It is not dialled: a connection is open at each address.
                    _ if wrong_key_at => {
                        let there = |at| (at, ANOTHER_KEY_THERE.to_string());
                        let ends: Vec<_> = relay.addresses().map(there).collect();
                        Some(each_address_says(&ends))
                    }
                    _ => failing.and_then(|t| {
                        let ends = dialling.says_of(&tried_relay(relay));
                        ends.or_else(|| t.error.clone())
                    }),
                },
                another_version,
                // A relay with the wrong key, where another answers at its
                // address, is not dialled (decision 2026-10-19 §5, S9); one
                // given no key at a keyed relay's place is never reached.
                tried: match (wrong_key_at, keyless_at.is_some()) {
                    (true, _) => cordelia_api::state::Tried::NotDialled,
                    (false, true) => cordelia_api::state::Tried::NoKey,
                    (false, false) => cordelia_api::state::Tried::Dialled,
                },
                connection: None,
            }
        })
        .collect()
}

/// Where each relay that the node is set up with stands now
/// ([`relay_snapshots`]), with the connection that the dial loop made to
/// it and that is its own, where one is (decision 2026-10-24, rule 2): the
/// one that a pass is given for it ([`one_relay_each_now`]). So each
/// connection says the configured relay it was made to, a relay given no
/// key among them, and what waits there is said by that relay's name. A
/// relay that is the same relay as one before it has none: the first is
/// the one named.
fn relays_now(
    set_up: &[cordelia_network::bootstrap::Relay],
    resolved: &[cordelia_network::bootstrap::RelayAddr],
    tries: (&std::collections::HashMap<TriedRelay, RelayTry>, &Dialling),
    conn_mgr: &cordelia_network::connection::ConnectionManager,
) -> Vec<cordelia_api::state::RelaySnapshot> {
    let (peers, one) = one_relay_each_now(set_up, resolved, conn_mgr);
    let mut list = relay_snapshots(set_up, resolved, tries, &one, &|relay| {
        relay_connected(conn_mgr, relay)
    });
    for ((relay, peer), one) in list.iter_mut().zip(peers).zip(&one) {
        if !matches!(one, OneRelay::SameAs(_)) {
            relay.connection = peer.map(|peer| peer.0);
        }
    }
    list
}

/// [`publish_relays`], with the relays as their names resolve now: at a
/// connection, and at the governor's tick, so that the connection that
/// each relay has as its own is known before the peers that list it are
/// (decision 2026-10-24, rule 2).
fn publish_relays_now(
    state: &cordelia_api::state::AppState,
    set_up: &[cordelia_network::bootstrap::Relay],
    relay_addrs: &RelayAddrs,
    tries: (&std::collections::HashMap<TriedRelay, RelayTry>, &Dialling),
    conn_mgr: &cordelia_network::connection::ConnectionManager,
) {
    let resolved = relay_addrs
        .read()
        .map(|resolved| resolved.to_vec())
        .unwrap_or_default();
    publish_relays(state, set_up, &resolved, tries, conn_mgr);
}

/// Publish where each relay that the node is set up with stands
/// ([`relays_now`]).
fn publish_relays(
    state: &cordelia_api::state::AppState,
    set_up: &[cordelia_network::bootstrap::Relay],
    resolved: &[cordelia_network::bootstrap::RelayAddr],
    tries: (&std::collections::HashMap<TriedRelay, RelayTry>, &Dialling),
    conn_mgr: &cordelia_network::connection::ConnectionManager,
) {
    let list = relays_now(set_up, resolved, tries, conn_mgr);
    // Which of them are connected now: the node keeps since when each
    // has been, and since when none has, by its own clock.
    let connected: Vec<&str> = list
        .iter()
        .filter(|relay| relay.state == "connected")
        .map(|relay| relay.host.as_str())
        .collect();
    state
        .own_channels
        .relays_connected(&connected, std::time::Instant::now());
    if let Ok(mut current) = state.relays.write()
        && *current != list
    {
        *current = list;
    }
}

/// Act on an event from a stream handler.
fn apply_gov_event(
    event: GovEvent,
    governor: &mut cordelia_network::governor::Governor,
    conn_mgr: &mut cordelia_network::connection::ConnectionManager,
    refused_addresses: &mut std::collections::HashMap<std::net::IpAddr, std::time::Instant>,
) {
    match event {
        GovEvent::OverLimit(peer_id, address) => {
            governor.ban_peer(
                &peer_id,
                "over the rate limit".into(),
                cordelia_network::governor::BanTier::Transient,
            );
            conn_mgr.disconnect(&peer_id);
            refused_addresses.insert(
                address,
                std::time::Instant::now()
                    + std::time::Duration::from_secs(cordelia_core::protocol::BAN_TRANSIENT_SECS),
            );
        }
    }
}

/// Refuse a stream that is over a limit: both halves are ended with
/// ERR_RATE_LIMIT, so the peer fails at once.
fn refuse_stream(send: &mut quinn::SendStream, recv: &mut quinn::RecvStream) {
    let code = quinn::VarInt::from_u32(cordelia_core::protocol::ERR_RATE_LIMIT);
    let _ = send.reset(code);
    let _ = recv.stop(code);
}

/// Close the connection of a peer that kept going over its limits, and
/// tell the loop, which refuses its address for a time.
fn cut_off(
    conn: &quinn::Connection,
    peer_id: &NodeId,
    address: std::net::IpAddr,
    gov_tx: &tokio::sync::mpsc::UnboundedSender<GovEvent>,
) {
    tracing::warn!(peer = %peer_id, %address, "over its rate limits again and again; closing the connection and refusing the address for a time");
    conn.close(
        quinn::VarInt::from_u32(cordelia_core::protocol::ERR_RATE_LIMIT),
        b"over the rate limit",
    );
    let _ = gov_tx.send(GovEvent::OverLimit(peer_id.clone(), address));
}

/// Handle inbound protocol streams from a connected peer.
/// Runs until the connection closes.
///
/// `made_from` is the address that the connection was made from, as it is
/// counted ([`cordelia_network::rate_limit::counted_under`]). Every limit by
/// address counts the peer under it, also in the seconds before a connection
/// that moved is closed: one that was read at each stream would hand a peer
/// that moves a new address's allowance.
///
/// `most_empty` is how many streams in a row may give no first byte before
/// the connection is closed.
#[allow(clippy::too_many_arguments)]
pub async fn handle_peer_streams(
    conn: quinn::Connection,
    peer_id: NodeId,
    made_from: std::net::IpAddr,
    state: web::Data<cordelia_api::state::AppState>,
    shared_peers: std::sync::Arc<std::sync::RwLock<Vec<cordelia_network::messages::PeerAddress>>>,
    node_role: Role,
    peer_rates: std::sync::Arc<std::sync::Mutex<Rates>>,
    peer_states: std::sync::Arc<std::sync::RwLock<std::collections::HashMap<NodeId, u8>>>,
    peer_relays: std::sync::Arc<std::sync::RwLock<std::collections::HashSet<NodeId>>>,
    gov_tx: tokio::sync::mpsc::UnboundedSender<GovEvent>,
    relay_entries: Option<std::sync::Arc<crate::relay_entries::RelayEntries>>,
    large_permits: std::sync::Arc<LargePermits>,
    most_empty: u32,
) {
    let mut stream_count: u64 = 0;
    // The streams in a row that gave no first byte.
    let mut empty: u32 = 0;
    // The channels of entries whose keys were proved on this connection
    // (decision 2026-10-04 §2.4 item 3). It is this connection's, and is
    // gone when the connection closes.
    let mut proved = crate::relay_entries::Proved::default();
    // And what this connection showed whole, by author's slot (§2.4 item
    // 5): gone with it, as what it proved is.
    let mut shown_whole = crate::relay_entries::ShownWhole::default();
    loop {
        let (mut send, mut recv) = match conn.accept_bi().await {
            Ok(streams) => streams,
            Err(e) => {
                let reason = match &e {
                    quinn::ConnectionError::TimedOut => "idle_timeout",
                    quinn::ConnectionError::Reset => "reset",
                    quinn::ConnectionError::ApplicationClosed(_) => "shutdown",
                    quinn::ConnectionError::LocallyClosed => "local_close",
                    _ => "error",
                };
                tracing::info!(peer = %peer_id, reason, streams = stream_count, error = %cordelia_network::connection::what_ended(&e), "peer connection closed");
                break;
            }
        };

        stream_count += 1;

        // A stream is counted before its first byte is read, and the count
        // starts again at each byte that comes: a peer whose streams hold
        // nothing, as many in a row as it may have open at once, is closed
        // (decision 2026-10-22 (memory), rule 9). A byte that this node
        // does not know is a byte: a later version may open streams that
        // this one lacks.
        empty += 1;
        let first = cordelia_network::codec::read_protocol_byte(&mut recv).await;
        if matches!(
            first,
            Ok(_) | Err(cordelia_network::codec::CodecError::UnknownProtocol(_))
        ) {
            empty = 0;
        }
        let protocol = match first {
            Ok(p) => Some(p),
            Err(e) => {
                tracing::debug!(peer = %peer_id, error = %e, "failed to read protocol byte");
                if empty >= most_empty {
                    tracing::warn!(peer = %peer_id, streams = stream_count, "closing a connection whose streams hold nothing");
                    conn.close(
                        quinn::VarInt::from_u32(cordelia_core::protocol::ERR_UNKNOWN_PROTOCOL),
                        b"empty streams",
                    );
                    break;
                }
                None
            }
        };

        let proto_name = protocol.map_or("none", |protocol| match protocol {
            cordelia_network::messages::Protocol::ItemPush => "item_push",
            cordelia_network::messages::Protocol::ItemSync => "item_sync",
            cordelia_network::messages::Protocol::PeerSharing => "peer_share",
            cordelia_network::messages::Protocol::ChannelAnnounce => "channel_announce",
            cordelia_network::messages::Protocol::EntryShow => "entry_show",
            cordelia_network::messages::Protocol::ChannelProve => "channel_prove",
            cordelia_network::messages::Protocol::EntryPull => "entry_pull",
            cordelia_network::messages::Protocol::EntryPush => "entry_push",
            cordelia_network::messages::Protocol::RelayEntries => "relay_entries",
            _ => "other",
        });
        tracing::debug!(peer = %peer_id, protocol = proto_name, stream = stream_count, "stream opened (inbound)");
        let stream_start = std::time::Instant::now();

        // Rate limits (§9.2): this connection's allowance, and its
        // address's. A request over either is refused at once, so the peer
        // does not wait for an answer that is not coming. A peer that keeps
        // going over is cut off, and its address refused for a time.
        //
        // A relay this node was configured with is never cut off. Between
        // two relays that list each other there is no limit at all: they
        // are one operator's, and each passes on everything its devices
        // send. A device still counts what its relay asks of it.
        //
        // On the streams of entries of channels from their secrets, the
        // only peer whose requests are not counted is a relay that the
        // operator lists by key (decision 2026-10-04 §2.4 item 6). A
        // relay that is configured by address alone is known by where it
        // connected from, or by that and its own word: whoever came from
        // that address would otherwise ask without a count.
        let address = made_from;
        let own_relay = peer_relays
            .read()
            .ok()
            .is_some_and(|relays| relays.contains(&peer_id));
        let unlimited = own_relay && node_role == Role::Relay;
        // Whether the peer is a relay this node lists by key, which is
        // outside rule 2 (rule 7). Only a relay keeps `relay_entries`, so
        // on a bootnode or a personal node this is always false and
        // nothing is exempt from the permits. That does not matter: a
        // bootnode answers only peer-sharing (small).
        let listed_by_key = relay_entries
            .as_ref()
            .is_some_and(|entries| entries.lists(&peer_id));
        // A stream that names no protocol this node knows is counted as a
        // request on the streams of entries, and of the same peers
        // (decision 2026-10-22 (memory), rule 9): it holds no request, and
        // costs a turn of this loop as one does.
        let counted_as = protocol.unwrap_or(cordelia_network::messages::Protocol::EntryShow);
        let over = if !requests_are_counted(counted_as, unlimited, listed_by_key) {
            None
        } else {
            peer_rates
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .request(&peer_id, address, counted_as)
                .err()
        };
        if let Some(over) = over {
            tracing::warn!(peer = %peer_id, protocol = proto_name, cut_off = over.cut_off, "rate limit exceeded");
            refuse_stream(&mut send, &mut recv);
            if over.cut_off && !own_relay {
                cut_off(&conn, &peer_id, address, &gov_tx);
                break;
            }
            continue;
        }
        let Some(protocol) = protocol else {
            continue;
        };

        // Protocol gating by peer state (§5.4.2, §7.2): a relay serves the
        // streams of entries to peers that are warm or hot.
        let peer_state = peer_states
            .read()
            .ok()
            .and_then(|s| s.get(&peer_id).copied())
            .unwrap_or(1); // default Warm if not yet synced
        let is_warm_or_hot = peer_state >= 1;

        match protocol {
            // No node carries a channel of the older kind (decision
            // 2026-11-10 (older kind), rule 7). What a peer asks of that
            // kind is answered with nothing, as a device that holds no
            // such channel would (decision 2026-10-04 §10.1): an alpha.19
            // relay asks each of its devices, and each relay it lists,
            // which channels it holds, and one that is answered asks again
            // at its usual pace, where one that is refused takes that for a
            // failure and asks again within the minute.
            cordelia_network::messages::Protocol::ItemSync => {
                answer_sync_with_nothing(&mut send, &mut recv, &peer_id).await;
                continue;
            }
            // It takes no push of that kind, and hears no announcement of
            // one. Each is refused at once, so that the peer does not
            // wait for an answer that is not coming.
            cordelia_network::messages::Protocol::ItemPush
            | cordelia_network::messages::Protocol::ChannelAnnounce => {
                tracing::debug!(peer = %peer_id, protocol = proto_name, "refused: no node carries a channel of the older kind");
                refuse_stream(&mut send, &mut recv);
                continue;
            }
            cordelia_network::messages::Protocol::PeerSharing => {
                // Allowed on Warm + Hot (§2.1)
                handle_inbound_peer_share(&mut send, &mut recv, &peer_id, &shared_peers, node_role)
                    .await;
            }
            // The streams of entries of channels from their secrets
            // (decision 2026-10-04 §2.4), which a relay serves. A node of
            // any other role holds nothing to serve them with, and they
            // fall through to what it does with a stream it does not
            // serve. A relay serves them to peers that are warm or hot.
            cordelia_network::messages::Protocol::EntryShow
            | cordelia_network::messages::Protocol::ChannelProve
            | cordelia_network::messages::Protocol::EntryPull
            | cordelia_network::messages::Protocol::EntryPush
            | cordelia_network::messages::Protocol::RelayEntries
                if relay_entries.is_some() =>
            {
                if !is_warm_or_hot {
                    tracing::debug!(peer = %peer_id, protocol = ?protocol, state = peer_state, "rejected: data protocol below required state");
                    continue;
                }
                let Some(entries) = &relay_entries else {
                    continue;
                };
                let serving = crate::relay_entries::Serving {
                    conn: Some(&conn),
                    peer: &peer_id,
                    address,
                    db: &state.db,
                    rates: &peer_rates,
                    permits: Some(&large_permits),
                };
                let over = entries
                    .serve(
                        protocol,
                        &mut send,
                        &mut recv,
                        &serving,
                        &mut proved,
                        &mut shown_whole,
                    )
                    .await;
                if over.is_some_and(|over| over.cut_off) && !own_relay {
                    cut_off(&conn, &peer_id, address, &gov_tx);
                    break;
                }
            }
            other => {
                tracing::debug!(peer = %peer_id, protocol = ?other, "ignoring unhandled protocol");
            }
        }
        tracing::debug!(
            peer = %peer_id, protocol = proto_name, stream = stream_count,
            duration_ms = stream_start.elapsed().as_millis() as u64,
            "stream closed"
        );
    }
}

// ── Protocol handlers (extracted from handle_peer_streams) ───────

/// Refuse a stream whose frame is longer than a small message, when no
/// large permit came for it within STREAM_TIMEOUT_SECS (decision
/// 2026-10-22 (memory), rule 2). The receive side is stopped and the send
/// side reset with ERR_LARGE_MESSAGE_LATER, so a peer of the version
/// before, blocked in its write, learns to send the same frame again
/// later. No breach is counted: the peer did nothing over a limit.
pub(crate) fn refuse_large_later(
    send: &mut impl crate::relay_entries::Refuse,
    recv: &mut impl crate::relay_entries::Refuse,
) {
    let code = quinn::VarInt::from_u32(cordelia_core::protocol::ERR_LARGE_MESSAGE_LATER);
    send.refuse(code);
    recv.refuse(code);
}

/// One outcome of reading a frame on a stream from a peer (decision
/// 2026-10-22 (memory), rules 2 and 7).
pub(crate) enum Framed<'p> {
    /// The frame's bytes, with the large permit held for it (None where it
    /// is within a small message, where the peer is a listed relay, or
    /// where the node keeps no budget). The caller drops the permit once
    /// it has written the answer, before it reads the next frame.
    Frame(Vec<u8>, Option<LargePermit<'p>>),
    /// No permit came within STREAM_TIMEOUT: the caller refuses the stream
    /// with ERR_LARGE_MESSAGE_LATER and counts no breach.
    LargeLater,
    /// The stream ended, or its read failed.
    Ended,
}

/// Read one frame from `recv`, taking a large permit where the frame is
/// longer than a small message and the peer is not a listed relay
/// (decision 2026-10-22 (memory), rules 2 and 7). The permit is taken
/// before the payload is read or allocated (CLAUDE.md: a node never
/// allocates by a length a peer chose without a bound). `listed` is
/// whether the peer is a relay listed by key, whose frames are read at
/// once whatever their size; `permits` is `None` for a node that keeps no
/// budget, or a test that does not exercise one.
pub(crate) async fn read_under_permit<'p, R>(
    recv: &mut R,
    permits: Option<&'p LargePermits>,
    address: std::net::IpAddr,
    listed: bool,
) -> Framed<'p>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let len = match cordelia_network::codec::read_frame_len(recv).await {
        Ok(len) => len,
        Err(_) => return Framed::Ended,
    };
    let permit = if len > cordelia_core::protocol::SMALL_MESSAGE_BYTES && !listed {
        match permits {
            Some(permits) => match permits.take(address).await {
                Some(permit) => Some(permit),
                None => return Framed::LargeLater,
            },
            None => None,
        }
    } else {
        None
    };
    match cordelia_network::codec::read_frame_body(recv, len).await {
        Ok(body) => Framed::Frame(body, permit),
        Err(_) => Framed::Ended,
    }
}

/// The most requests of one stream that [`answer_sync_with_nothing`]
/// answers: a peer that goes on asking on one stream is left there.
const NOTHING_ANSWERED_AT_MOST: usize = 64;

/// What a node that holds no channel of the older kind answers to one
/// message of a sync of that kind (decision 2026-10-04 §10.1): to the
/// question which channels it holds, that it holds none; to a request for
/// a channel's items, that the channel holds nothing. `None` for a
/// message that asks neither: nothing is answered, and the stream ends.
fn nothing_for(
    asked: &cordelia_network::messages::WireMessage,
) -> Option<cordelia_network::messages::WireMessage> {
    use cordelia_network::messages::{SyncChannelListResponse, SyncResponse, WireMessage};
    match asked {
        WireMessage::SyncChannelListRequest(_) => Some(WireMessage::SyncChannelListResponse(
            SyncChannelListResponse {
                channel_ids: Vec::new(),
            },
        )),
        WireMessage::SyncRequest(_) => Some(WireMessage::SyncResponse(SyncResponse {
            items: Vec::new(),
            has_more: false,
            last_seq: None,
        })),
        _ => None,
    }
}

/// Answer a sync of the older kind as a node that holds no channel of
/// that kind does ([`nothing_for`]): each request on the stream, until
/// the peer has no more. The node's database is not read: a personal
/// node carries no channel of that kind, whatever its database once
/// held.
async fn answer_sync_with_nothing<W, R>(send: &mut W, recv: &mut R, peer_id: &NodeId)
where
    W: tokio::io::AsyncWrite + Unpin + cordelia_network::codec::GiveUp,
    R: tokio::io::AsyncRead + Unpin,
{
    for _ in 0..NOTHING_ANSWERED_AT_MOST {
        // No honest older-kind request to a node that carries none is over
        // a small message (rule 2): a longer frame is refused at its
        // length, before its body is read.
        let Ok(asked) = cordelia_network::codec::read_small_frame(
            recv,
            cordelia_network::messages::Protocol::ItemSync,
        )
        .await
        else {
            break;
        };
        let nothing = nothing_for(&asked);
        // What was asked is dropped before the answer is written: the
        // request (a channel's ID of up to a message, as the peer wrote
        // it) is not held through `write_frame`, which may wait up to
        // STREAM_TIMEOUT for a peer that does not read. It is untested: a
        // test would need a counting allocator and a stream whose write
        // waits.
        drop(asked);
        let Some(nothing) = nothing else {
            break;
        };
        if cordelia_network::codec::write_frame(send, &nothing)
            .await
            .is_err()
        {
            break;
        }
    }
    tracing::debug!(peer = %peer_id, "answered a sync of the older kind with nothing: no node carries a channel of that kind");
    send.finish_up();
}

async fn handle_inbound_peer_share<W, R>(
    send: &mut W,
    recv: &mut R,
    peer_id: &NodeId,
    shared_peers: &std::sync::Arc<std::sync::RwLock<Vec<cordelia_network::messages::PeerAddress>>>,
    node_role: Role,
) where
    W: tokio::io::AsyncWrite + Unpin + cordelia_network::codec::GiveUp,
    R: tokio::io::AsyncRead + Unpin,
{
    // A peer-share request is tiny (a count of peers), so no honest frame
    // is over a small message (rule 2): a longer one is refused at its
    // length.
    let msg = match cordelia_network::codec::read_small_frame(
        recv,
        cordelia_network::messages::Protocol::PeerSharing,
    )
    .await
    {
        Ok(m) => m,
        Err(e) => {
            tracing::debug!(peer = %peer_id, error = %e, "peer-share read failed");
            return;
        }
    };

    if let cordelia_network::messages::WireMessage::PeerShareRequest(req) = msg {
        let max = req.max_peers as usize;
        let current_peers = shared_peers
            .read()
            .ok()
            .filter(|_| shares_peers(node_role))
            .map(|p| {
                // Shuffle before returning (§4.3): each requester gets a random
                // subset in a random order, distributing load across the relay mesh.
                let mut peers: Vec<_> = p.clone();
                // Mix nanos + peer_id for per-request entropy
                let seed = {
                    use std::hash::{Hash, Hasher};
                    let mut h = std::collections::hash_map::DefaultHasher::new();
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_nanos()
                        .hash(&mut h);
                    peer_id.0.hash(&mut h);
                    h.finish() as usize
                };
                for i in (1..peers.len()).rev() {
                    let j = (seed.wrapping_mul(i + 1).wrapping_add(7)) % (i + 1);
                    peers.swap(i, j);
                }
                peers.into_iter().take(max).collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let count = current_peers.len();
        let resp = cordelia_network::messages::WireMessage::PeerShareResponse(
            cordelia_network::messages::PeerShareResponse {
                peers: current_peers,
            },
        );
        // Encoded, and the message dropped, before the write (rule 4).
        let written = cordelia_network::codec::encode_message(&resp);
        drop(resp);
        if let Ok(written) = written {
            let _ = cordelia_network::codec::write_raw_frame(send, &written).await;
        }
        tracing::debug!(peer = %peer_id, count, "served peer-share request");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A test over real QUIC, bounded as a whole: one that waits for what
    /// never comes fails here on this assertion, with its name, and does
    /// not hold the run of the suite until CI gives up on it. Each test
    /// wrapped in it bounds its own waits as well; this is the bound over
    /// all of them.
    async fn within<T>(test: &str, secs: u64, run: impl std::future::Future<Output = T>) -> T {
        match tokio::time::timeout(std::time::Duration::from_secs(secs), run).await {
            Ok(done) => done,
            Err(_) => panic!("{test} did not end within {secs} s"),
        }
    }

    /// Every relay that a node is set up with is listed for `cordelia
    /// peers` and `cordelia status`, by its name, whether or not the name
    /// resolves (decision 2026-10-04 §16): one that does not is
    /// unreachable, and its line says why.
    #[test]
    fn a_relay_whose_name_does_not_resolve_is_listed_with_the_others() {
        use cordelia_network::bootstrap::{Relay, RelayAddr};
        let named = |host: &str, key: Option<[u8; 32]>| Relay {
            host: host.into(),
            key,
        };
        let set_up = [
            named("relay1.example:9474", Some([7; 32])),
            named("no-such-name.example:9474", Some([8; 32])),
            named("relay3.example:9474", None),
        ];
        let at = |host: &str, last: u8, key: Option<[u8; 32]>| RelayAddr {
            host: host.into(),
            addr: std::net::SocketAddr::from(([127, 0, 0, last], 9474)),
            other: None,
            key,
        };
        let resolved = [
            at("relay1.example:9474", 1, Some([7; 32])),
            at("relay3.example:9474", 3, None),
        ];
        let tries = std::collections::HashMap::new();
        let listed = relay_snapshots(
            &set_up,
            &resolved,
            (&tries, &Dialling::default()),
            &[],
            &|relay| relay.host == "relay1.example:9474",
        );
        let stands: Vec<(&str, &str, Option<&str>)> = listed
            .iter()
            .map(|relay| {
                (
                    relay.host.as_str(),
                    relay.state.as_str(),
                    relay.error.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            stands,
            [
                ("relay1.example:9474", "connected", None),
                (
                    "no-such-name.example:9474",
                    "unreachable",
                    Some("its name does not resolve")
                ),
                ("relay3.example:9474", "connecting", None),
            ]
        );
        // Its key is said as any relay's is.
        let key = cordelia_crypto::bech32::encode_public_key(&[8; 32]).unwrap();
        assert_eq!(listed[1].key.as_deref(), Some(key.as_str()));
        // The one whose name does not resolve is looked up; the others are
        // dialled (decision 2026-10-19 §5, S9).
        use cordelia_api::state::Tried;
        let tried: Vec<Tried> = listed.iter().map(|relay| relay.tried).collect();
        assert_eq!(tried, [Tried::Dialled, Tried::LookedUp, Tried::Dialled]);
        // With no name resolved, every relay is still listed.
        let none = relay_snapshots(&set_up, &[], (&tries, &Dialling::default()), &[], &|_| true);
        assert_eq!(none.len(), 3);
        assert!(none.iter().all(|relay| relay.state == "unreachable"));
    }

    /// Two relays that a node is set up with resolve to one address, each
    /// given a key of its own, beside a third there that was given none
    /// (decision 2026-10-17 §1). The key that answers a dial there
    /// reaches the relay that was given it, and answers at the address of
    /// the one given none; the other fails its own handshake. Each is listed by its name: the one
    /// whose key did not answer with the wrong key, the one given that
    /// key as connected, and the one given none as unreachable, at the
    /// address of another: it is never taken for another relay. None of
    /// them is dropped, and one relay is connected once.
    #[test]
    fn two_relays_at_one_address_are_each_listed_and_a_wrong_key_is_their_own() {
        use cordelia_network::bootstrap::{Relay, RelayAddr};
        let shared = std::net::SocketAddr::from(([127, 0, 0, 1], 9474));
        let at = |host: &str, addr, key| RelayAddr {
            host: host.into(),
            addr,
            other: None,
            key,
        };
        let other = std::net::SocketAddr::from(([127, 0, 0, 2], 9474));
        let resolved = [
            at("one.example:9474", shared, Some([7; 32])),
            at("two.example:9474", shared, Some([8; 32])),
            at("three.example:9474", shared, None),
            at("other.example:9474", other, Some([9; 32])),
        ];
        let hosts = |relays: &[RelayAddr]| -> Vec<String> {
            relays.iter().map(|relay| relay.host.clone()).collect()
        };
        let set_up: Vec<Relay> = resolved
            .iter()
            .map(|relay| Relay {
                host: relay.host.clone(),
                key: relay.key,
            })
            .collect();
        let passed_of = |passed: &[(RelayAddr, String)]| -> Vec<(String, String)> {
            let hosts = passed
                .iter()
                .map(|(relay, other)| (relay.host.clone(), other.clone()));
            hosts.collect()
        };
        let three_at_one = vec![(
            "three.example:9474".to_string(),
            "one.example:9474".to_string(),
        )];
        let (answers, refused, passed) = answered_at(&set_up, &resolved, shared, &[8; 32]);
        assert_eq!(hosts(&answers), ["two.example:9474"]);
        assert_eq!(hosts(&refused), ["one.example:9474"]);
        // The relay given none is at a keyed relay's place: the connection
        // is not its own.
        assert_eq!(passed_of(&passed), three_at_one);
        // A key that none was given reaches none of them: the relay given
        // none is still at the place of the relays given keys.
        let (stranger, both, passed) = answered_at(&set_up, &resolved, shared, &[5; 32]);
        assert!(stranger.is_empty());
        assert_eq!(hosts(&both), ["one.example:9474", "two.example:9474"]);
        assert_eq!(passed_of(&passed), three_at_one);
        let elsewhere = "127.0.0.3:9474".parse().unwrap();
        let (none, nothing, passed) = answered_at(&set_up, &resolved, elsewhere, &[8; 32]);
        assert!(none.is_empty() && nothing.is_empty() && passed.is_empty());

        // As the loop does with that answer: the relay whose key did not
        // answer failed, with the wrong key.
        let mut tries: std::collections::HashMap<TriedRelay, RelayTry> = Default::default();
        for relay in &refused {
            let tried = tries.entry(tried_relay(relay)).or_default();
            tried.failed(
                "another key answered at this address".into(),
                true,
                10,
                true,
            );
        }
        let connected =
            |relay: &RelayAddr| relay.addr == shared && relay.key.is_none_or(|key| key == [8; 32]);
        // The connection is the second relay's, by its key; the third is
        // reached by it at its address.
        let peers = [None, Some(NodeId([8; 32])), Some(NodeId([8; 32])), None];
        let at = |peer: &NodeId| (peer.0 == [8; 32]).then_some(shared);
        let one = one_relay_each(&set_up, &peers, &resolved, &at);
        let listed = relay_snapshots(
            &set_up,
            &resolved,
            (&tries, &Dialling::default()),
            &one,
            &connected,
        );
        assert_eq!(
            stands_of(&listed),
            [
                (
                    "one.example:9474",
                    "wrong key",
                    Some("127.0.0.1:9474 another key answered")
                ),
                ("two.example:9474", "connected", None),
                (
                    "three.example:9474",
                    "unreachable",
                    Some(
                        "given no key, at the address of one.example:9474: give it that \
                         relay's key, or remove it from your configuration"
                    )
                ),
                ("other.example:9474", "connecting", None),
            ]
        );
        // The one given none is never reached, a connection open there or
        // not: what the wait after a change says of it (decision
        // 2026-10-19 §5, S9). With none open, it is not connected either.
        use cordelia_api::state::Tried;
        assert_eq!(listed[2].tried, Tried::NoKey);
        let listed = relay_snapshots(
            &set_up,
            &resolved,
            (&tries, &Dialling::default()),
            &one,
            &|_| false,
        );
        assert_eq!(
            (listed[2].state.as_str(), listed[2].tried),
            ("connecting", Tried::NoKey)
        );
    }

    /// Each relay's name, state and what is said of it.
    fn stands_of(listed: &[cordelia_api::state::RelaySnapshot]) -> Vec<(&str, &str, Option<&str>)> {
        listed
            .iter()
            .map(|relay| {
                let error = relay.error.as_deref();
                (relay.host.as_str(), relay.state.as_str(), error)
            })
            .collect()
    }

    /// The connection that an asking to make one again names is found by
    /// the relay's key where the asking gives one (decision 2026-10-17
    /// §4): whatever name the relay is listed under now, or none. Where
    /// that key is not connected, there is none to close. An asking with
    /// no key, a carry's, is found by its name among the relays a pass is
    /// given.
    #[test]
    fn a_connection_to_make_again_is_found_by_its_key() {
        use cordelia_node::device_entries::Relay;
        let key = [7; 32];
        let connected = |peer: &NodeId| peer.0 == key;
        // Listed under another name now, or under none.
        let listed = [Relay {
            name: "keyless.example:9474".into(),
            key: None,
            link: None,
        }];
        for relays in [&listed[..], &[]] {
            let found = to_make_again(Some(key), "keyed.example:9474", relays, &connected);
            assert_eq!(found, Some(NodeId(key)));
        }
        assert_eq!(
            to_make_again(Some([8; 32]), "keyed.example:9474", &listed, &connected),
            None
        );
        assert_eq!(
            to_make_again(None, "keyed.example:9474", &listed, &connected),
            None
        );
        assert_eq!(
            to_make_again(None, "keyless.example:9474", &listed, &connected),
            None,
            "listed with no connection"
        );
    }

    /// When a connection is made again, the tries forgotten are those of
    /// each relay it reached (decision 2026-10-17 §4): by the key that
    /// found it, and for a relay given no key, by its address. A relay of
    /// the same name with another key, and a relay elsewhere, keep theirs.
    #[test]
    fn the_tries_forgotten_are_those_of_the_relays_the_connection_reached() {
        use cordelia_network::bootstrap::RelayAddr;
        let here = std::net::SocketAddr::from(([127, 0, 0, 1], 9474));
        let elsewhere = std::net::SocketAddr::from(([127, 0, 0, 2], 9474));
        let at = |host: &str, addr, key| RelayAddr {
            host: host.into(),
            addr,
            other: None,
            key,
        };
        let resolved = [
            at("keyed.example:9474", here, Some([7; 32])),
            at("keyless.example:9474", here, None),
            at("keyed.example:9474", here, Some([8; 32])),
            at("other.example:9474", elsewhere, Some([9; 32])),
            at("far.example:9474", elsewhere, None),
        ];
        let mut tries: std::collections::HashMap<TriedRelay, RelayTry> = resolved
            .iter()
            .map(|relay| (tried_relay(relay), RelayTry::default()))
            .collect();
        forget_tries(&mut tries, &resolved, &NodeId([7; 32]), Some(here));
        let mut kept: Vec<TriedRelay> = tries.into_keys().collect();
        kept.sort();
        assert_eq!(
            kept,
            [
                ("far.example:9474".to_string(), None),
                ("keyed.example:9474".to_string(), Some([8; 32])),
                ("other.example:9474".to_string(), Some([9; 32])),
            ]
        );
    }

    /// A node's governor churns by its role: built as the node builds it,
    /// with three peers connected and a fourth gone and cold. A personal
    /// node's keeps its three relays through several churn intervals
    /// (decision 2026-10-17 §2), and so does a relay's (decision
    /// 2026-10-22 §7.6, change A). A bootnode's closes a warm one at the
    /// first.
    #[test]
    fn a_nodes_governor_churns_by_its_role() {
        let config = cordelia_core::config::GovernorConfig {
            hot_min: 1,
            hot_max: 2,
            hot_min_relays: 1,
            warm_min: 1,
            churn_interval_secs: 0,
            churn_jitter_secs: 0,
            churn_fraction: 0.2,
            ..Default::default()
        };
        let three: Vec<NodeId> = (1..=3u8).map(|n| NodeId([n; 32])).collect();
        // What a governor closes over `intervals` churn intervals, with
        // three relays connected and a fourth gone.
        let closes = |role: &str, intervals: usize| -> Vec<NodeId> {
            let mut governor = governor_for(Role::of(role), &config);
            for n in 1..=4u8 {
                let id = NodeId([n; 32]);
                governor.add_peer(id.clone(), vec![]);
                governor.set_peer_relay(&id, true);
                governor.mark_connected(&id);
            }
            governor.mark_disconnected(&NodeId([4; 32]));
            assert_eq!(governor.counts(), (1, 2, 1, 0), "{role}");
            (0..intervals)
                .flat_map(|_| governor.tick().disconnect)
                .collect()
        };
        assert!(closes("personal", 5).is_empty());
        assert!(closes("relay", 5).is_empty());
        let closed = closes("bootnode", 1);
        assert_eq!(closed.len(), 1, "{closed:?}");
        assert!(three.contains(&closed[0]));
    }

    /// One relay is one relay, under however many names the configuration
    /// gives the same key (decision 2026-10-17 §1): the first is counted,
    /// and each other is the same relay as it, whether or not the relay is
    /// reached. So is one name given twice with no key. A name given no
    /// key is never the same relay as another: at the address of a relay
    /// given a key it is one of its own that no connection reaches,
    /// whether the connection there reaches it or not, and whether it
    /// comes first or not; beside another name given none it is a relay
    /// of its own. A relay that no connection reaches at the address of one that
    /// another key answers is one with the wrong key; one at an address of
    /// its own is a relay of its own, reached or not.
    #[test]
    fn one_relay_under_two_names_is_one_relay() {
        use cordelia_network::bootstrap::Relay;
        let named = |host: &str, key: Option<[u8; 32]>| Relay {
            host: host.into(),
            key,
        };
        let shared = std::net::SocketAddr::from(([127, 0, 0, 1], 9474));
        let elsewhere = std::net::SocketAddr::from(([127, 0, 0, 2], 9474));
        let set_up = [
            named("keyed.example:9474", Some([7; 32])),
            named("keyless.example:9474", None),
            named("again.example:9474", Some([7; 32])),
            named("wrong.example:9474", Some([8; 32])),
            named("own.example:9474", Some([9; 32])),
        ];
        let addrs = [shared, shared, elsewhere, shared, elsewhere];
        let listed = resolved_at(&set_up, &addrs);
        let at = |peer: &NodeId| (peer.0 == [7; 32]).then_some(shared);
        let reached = Some(NodeId([7; 32]));
        let peers = [reached.clone(), reached.clone(), reached, None, None];
        let one = one_relay_each(&set_up, &peers, &listed, &at);
        assert_eq!(
            one,
            [
                OneRelay::Itself,
                OneRelay::KeylessAt(0),
                OneRelay::SameAs(0),
                OneRelay::WrongKeyAt(0),
                OneRelay::Itself,
            ]
        );
        // Unreached: the names given one key are still one relay, and
        // the others are relays of their own.
        let none = [None, None, None, None, None];
        let one = one_relay_each(&set_up, &none, &listed, &|_| None);
        assert_eq!(
            one,
            [
                OneRelay::Itself,
                OneRelay::KeylessAt(0),
                OneRelay::SameAs(0),
                OneRelay::Itself,
                OneRelay::Itself,
            ]
        );
        // The name given no key, first: the one given the key is a relay
        // of its own, and the one given none is still at its address.
        let first = [set_up[1].clone(), set_up[0].clone()];
        let peers = [Some(NodeId([7; 32])), Some(NodeId([7; 32]))];
        let listed = resolved_at(&first, &[shared; 2]);
        let one = one_relay_each(&first, &peers, &listed, &at);
        assert_eq!(one, [OneRelay::KeylessAt(1), OneRelay::Itself]);
        // Two names given no key at one address are two relays of their
        // own; one name given twice with none is one relay.
        let two = [
            named("keyless.example:9474", None),
            named("other.example:9474", None),
            named("keyless.example:9474", None),
        ];
        let listed = resolved_at(&two, &[shared; 3]);
        let one = one_relay_each(&two, &[None, None, None], &listed, &|_| None);
        assert_eq!(
            one,
            [OneRelay::Itself, OneRelay::Itself, OneRelay::SameAs(0)]
        );
    }

    /// One name given twice, with two keys (decision 2026-10-17 §1): each
    /// entry is found by its name and its key, where it resolved and in
    /// its tries. The key of the first answers: the first is connected,
    /// with its own key, and the second has the wrong key, with its own.
    #[test]
    fn one_name_given_twice_with_two_keys_is_listed_by_its_key() {
        use cordelia_network::bootstrap::{Relay, RelayAddr};
        let shared = std::net::SocketAddr::from(([127, 0, 0, 1], 9474));
        let resolved: Vec<RelayAddr> = [[7; 32], [8; 32]]
            .into_iter()
            .map(|key| RelayAddr {
                host: "h.example:9474".into(),
                addr: shared,
                other: None,
                key: Some(key),
            })
            .collect();
        let set_up: Vec<Relay> = resolved
            .iter()
            .map(|relay| Relay {
                host: relay.host.clone(),
                key: relay.key,
            })
            .collect();
        let (answers, refused, passed) = answered_at(&set_up, &resolved, shared, &[7; 32]);
        assert_eq!((answers.len(), refused.len(), passed.len()), (1, 1, 0));
        let mut tries: std::collections::HashMap<TriedRelay, RelayTry> = Default::default();
        for relay in &answers {
            tries.entry(tried_relay(relay)).or_default().connected_at =
                Some(std::time::Instant::now());
        }
        for relay in &refused {
            let tried = tries.entry(tried_relay(relay)).or_default();
            tried.failed(ANOTHER_KEY_ANSWERED.into(), true, 10, true);
        }
        assert_eq!(tries.len(), 2, "one try for each name and key");
        let peers = [Some(NodeId([7; 32])), None];
        let at = |peer: &NodeId| (peer.0 == [7; 32]).then_some(shared);
        let one = one_relay_each(&set_up, &peers, &resolved, &at);
        // As the node tells: by the key that is connected.
        let connected = |relay: &RelayAddr| relay.key == Some([7; 32]);
        let listed = relay_snapshots(
            &set_up,
            &resolved,
            (&tries, &Dialling::default()),
            &one,
            &connected,
        );
        assert_eq!(
            stands_of(&listed),
            [
                ("h.example:9474", "connected", None),
                (
                    "h.example:9474",
                    "wrong key",
                    Some("127.0.0.1:9474 another key answered")
                ),
            ]
        );
        let key = |k: [u8; 32]| cordelia_crypto::bech32::encode_public_key(&k).ok();
        assert_eq!(listed[0].key, key([7; 32]));
        assert_eq!(listed[1].key, key([8; 32]));
        // The one with the wrong key, where another answers at its
        // address, is not dialled (decision 2026-10-19 §5, S9).
        use cordelia_api::state::Tried;
        assert_eq!(listed[0].tried, Tried::Dialled);
        assert_eq!(listed[1].tried, Tried::NotDialled);
        // And without what the connections say, by its tries alone: it
        // was dialled, and another key answered.
        let itself = [OneRelay::Itself; 2];
        let listed = relay_snapshots(
            &set_up,
            &resolved,
            (&tries, &Dialling::default()),
            &itself,
            &connected,
        );
        assert_eq!(listed[1].state, "wrong key");
        assert_eq!(listed[1].tried, Tried::Dialled);
    }

    /// A device answers a request of the older kind with nothing, as a
    /// device that holds no such channel would (decision 2026-10-04
    /// §10.1): it holds no channel, and a channel that it is asked for
    /// holds nothing. Anything else on such a stream is not answered.
    #[test]
    fn a_request_of_the_older_kind_is_answered_with_nothing() {
        use cordelia_network::messages::{SyncChannelListRequest, SyncRequest, WireMessage};
        let which = WireMessage::SyncChannelListRequest(SyncChannelListRequest {});
        match nothing_for(&which) {
            Some(WireMessage::SyncChannelListResponse(held)) => {
                assert!(held.channel_ids.is_empty())
            }
            other => panic!("{other:?}"),
        }
        let items = WireMessage::SyncRequest(SyncRequest {
            channel_id: "grp_lab".into(),
            since: None,
            limit: 100,
            after_seq: None,
        });
        match nothing_for(&items) {
            Some(WireMessage::SyncResponse(held)) => {
                assert!(held.items.is_empty() && !held.has_more && held.last_seq.is_none())
            }
            other => panic!("{other:?}"),
        }
        let answer = nothing_for(&which).unwrap();
        assert!(nothing_for(&answer).is_none());
    }

    /// What this thread holds (`crate::counting`).
    /// A node's state over a database in memory, with no network.
    fn a_state() -> web::Data<cordelia_api::state::AppState> {
        web::Data::new(cordelia_api::state::AppState {
            load: Default::default(),
            db: cordelia_core::lock::TimedLock::new(
                cordelia_storage::db::open_in_memory().unwrap(),
            ),
            identity: cordelia_crypto::identity::NodeIdentity::generate().unwrap(),
            home_dir: std::env::temp_dir().join("cordelia-p2p-test-no-such-directory"),
            started_at: std::time::Instant::now(),
            sync_errors: Default::default(),
            peers_hot: Default::default(),
            peers_warm: Default::default(),
            networked: false,
            peers: Default::default(),
            relays: Default::default(),
            sync_control: Default::default(),
            own_channels: Default::default(),
            secrets: Default::default(),
            held: Default::default(),
            history: Default::default(),
        })
    }

    /// A node whose QUIC endpoint has ended takes and makes no connection
    /// again. Its loop ends then, though nothing told it to: the node stops,
    /// and what runs it starts it again.
    #[tokio::test]
    async fn the_loop_ends_where_the_quic_endpoint_has_ended() {
        use cordelia_network::{connection, transport};
        let key = std::sync::Arc::new(cordelia_crypto::identity::NodeIdentity::generate().unwrap());
        let end = transport::create_endpoint(&key, "127.0.0.1:0".parse().unwrap()).unwrap();
        let port = end.local_addr().unwrap().port();
        let manager = connection::ConnectionManager::new(key, end.clone(), vec![], port);
        let (_told, mut shutdown) = tokio::sync::watch::channel(false);
        let config = LoopConfig {
            allow_private_addresses: true,
            role: Role::Relay,
            gov_config: Default::default(),
            relays_set_up: Vec::new(),
            relay_addrs: Default::default(),
            max_storage_bytes: u64::MAX,
            relay_ask_again: std::time::Duration::from_secs(600),
            most_proved: 1,
            reach: None,
            members_read: std::time::Duration::from_secs(600),
        };
        let runs = p2p_loop(manager, a_state(), &mut shutdown, config);
        tokio::pin!(runs);
        let a_while = std::time::Duration::from_secs(1);
        let still = tokio::time::timeout(a_while, &mut runs).await;
        assert!(still.is_err(), "the loop ended while its endpoint was well");
        end.close(0u32.into(), b"");
        let ended = tokio::time::timeout(10 * a_while, &mut runs).await;
        assert!(ended.is_ok(), "the loop goes on with no endpoint");
    }

    // ── The large permits (decision 2026-10-22 (memory), rule 2) ──────

    /// A large permit is one for each /24 (or /48), not one for each
    /// connection: a second address in a subnet that already holds one
    /// waits, although permits are free, and takes it once the first is
    /// let go.
    #[tokio::test(start_paused = true)]
    async fn a_large_permit_is_one_for_each_subnet() {
        use std::net::IpAddr;
        let permits = LargePermits::new(cordelia_core::protocol::LARGE_MESSAGES_AT_ONCE);
        // One connection of a /24 takes a permit; three are still free.
        let first = permits
            .take(IpAddr::from([203, 0, 113, 1]))
            .await
            .expect("the first of a subnet takes a permit");
        // A second address in the same /24 gets none, though permits are
        // free: the subnet holds one already.
        assert!(
            permits.take(IpAddr::from([203, 0, 113, 9])).await.is_none(),
            "two connections of one /24 held two permits"
        );
        // Once the first is let go, the subnet may take one again.
        drop(first);
        assert!(
            permits.take(IpAddr::from([203, 0, 113, 9])).await.is_some(),
            "the /24's permit was not free again once let go"
        );
    }

    /// At most `LARGE_MESSAGES_AT_ONCE` are held across all connections,
    /// and each is given back when it is dropped, whether the stream was
    /// answered or failed.
    #[tokio::test(start_paused = true)]
    async fn large_permits_are_bounded_and_given_back() {
        use std::net::IpAddr;
        let budget = cordelia_core::protocol::LARGE_MESSAGES_AT_ONCE;
        let permits = LargePermits::new(budget);
        // One subnet for each permit fills the budget.
        let mut held: Vec<_> = (0..budget)
            .map(|n| {
                futures_lite_block(permits.take(IpAddr::from([10, n as u8, 0, 1])))
                    .expect("within budget")
            })
            .collect();
        // One subnet more gets none: the budget is spent.
        assert!(
            permits.take(IpAddr::from([10, 250, 0, 1])).await.is_none(),
            "a permit was given past the budget of {budget}"
        );
        // Dropping one (as a failed stream does) gives it back.
        held.pop();
        assert!(
            permits.take(IpAddr::from([10, 250, 0, 1])).await.is_some(),
            "a permit was not given back when it was dropped"
        );
    }

    /// Take a permit now, on this paused clock, without awaiting a timer:
    /// used where the take must succeed at once.
    fn futures_lite_block<F: std::future::Future>(fut: F) -> F::Output {
        // The future resolves without yielding to a timer when a permit is
        // free; a tiny executor turns it once.
        let mut fut = Box::pin(fut);
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        loop {
            if let std::task::Poll::Ready(out) = fut.as_mut().poll(&mut cx) {
                return out;
            }
        }
    }

    /// The first to ask is the first served (decision 2026-10-22 (memory),
    /// rule 2): when a permit frees, the waiter that asked earliest, whose
    /// subnet holds none, takes it, not a later asker.
    /// Take a permit in a task, report through `tx` whether one came, and
    /// hold it (so a permit a task wins is not let go while the test reads
    /// who won).
    fn asks_and_holds(
        permits: std::sync::Arc<LargePermits>,
        address: &str,
        tx: tokio::sync::oneshot::Sender<bool>,
    ) -> tokio::task::JoinHandle<()> {
        let address: std::net::IpAddr = address.parse().unwrap();
        tokio::spawn(async move {
            let got = permits.take(address).await;
            let _ = tx.send(got.is_some());
            if got.is_some() {
                // Hold the permit until the task is dropped at test end.
                std::future::pending::<()>().await;
            }
        })
    }

    /// The first to ask is the first served (decision 2026-10-22 (memory),
    /// rule 2): when a permit frees, the waiter that asked earliest, whose
    /// subnet holds none, takes it, not a later asker.
    #[tokio::test(start_paused = true)]
    async fn a_waiter_that_asked_first_is_served_first() {
        use std::net::IpAddr;
        let permits = std::sync::Arc::new(LargePermits::new(1));
        let held = permits
            .take("10.0.0.1".parse::<IpAddr>().unwrap())
            .await
            .expect("the one permit");
        // B asks first, then C; each from a subnet of its own.
        let (btx, brx) = tokio::sync::oneshot::channel();
        let _b = asks_and_holds(permits.clone(), "198.51.100.1", btx);
        for _ in 0..5 {
            tokio::task::yield_now().await;
        }
        let (ctx, crx) = tokio::sync::oneshot::channel();
        let _c = asks_and_holds(permits.clone(), "203.0.113.1", ctx);
        for _ in 0..5 {
            tokio::task::yield_now().await;
        }
        // One permit frees: B, which asked first, takes it; C, with none
        // left, waits and times out.
        drop(held);
        assert!(brx.await.unwrap(), "the earliest waiter was not served");
        assert!(!crx.await.unwrap(), "a later asker took the permit");
    }

    /// A holder that lets go and at once asks again does not starve a
    /// waiter that asked earlier (decision 2026-10-22 (memory), rule 2):
    /// its new ask joins the back of the queue. The holder retakes in a
    /// tight loop that never yields to the waiter of its own accord, so
    /// without the queue it would take a free permit on the spot every
    /// time, before the woken waiter runs, and starve it. With the queue
    /// its first re-take must wait behind the waiter, which then runs and
    /// is served.
    #[tokio::test(start_paused = true)]
    async fn a_holder_that_retakes_does_not_starve_a_waiter() {
        use std::net::IpAddr;
        let permits = std::sync::Arc::new(LargePermits::new(1));
        let mut held = Some(
            permits
                .take("10.0.0.1".parse::<IpAddr>().unwrap())
                .await
                .expect("the one permit"),
        );
        // The waiter asks from a subnet of its own and signals when served.
        let (served_tx, mut served_rx) = tokio::sync::oneshot::channel();
        let pw = permits.clone();
        let waiter = tokio::spawn(async move {
            let got = pw.take("198.51.100.1".parse().unwrap()).await;
            let _ = served_tx.send(got.is_some());
        });
        for _ in 0..5 {
            tokio::task::yield_now().await;
        }
        // The holder retakes in a tight loop, never yielding to the waiter
        // on its own.
        for _ in 0..10 {
            drop(held.take());
            held = permits.take("10.0.0.1".parse().unwrap()).await;
            if held.is_none() {
                break;
            }
        }
        drop(held.take());
        assert_eq!(
            served_rx.try_recv(),
            Ok(true),
            "a retaking holder starved the waiter that asked first"
        );
        let _ = waiter.await;
    }

    /// A frame longer than a small message from an unlisted peer is not
    /// read until a permit is free (decision 2026-10-22 (memory), rule 2):
    /// the permit is taken before the payload is read or allocated, so
    /// while none is free the node reads none of the body, and the peer,
    /// which cannot push it all through the stream's window, waits. Once a
    /// permit is free, the body is read.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_large_frame_from_an_unlisted_peer_is_not_read_without_a_permit() {
        use std::sync::atomic::{AtomicBool, Ordering};
        // The only permit, held from another subnet.
        let permits = std::sync::Arc::new(LargePermits::new(1));
        let held = permits
            .take("203.0.113.1".parse().unwrap())
            .await
            .expect("the one permit");

        // A pipe too small to hold the whole frame, so the peer's write
        // cannot finish until the node reads the body.
        let (mut peer_w, node_r) = tokio::io::duplex(64 * 1024);

        let np = permits.clone();
        let node = tokio::spawn(async move {
            let mut node_r = node_r;
            // An unlisted peer (listed = false), with the budget full.
            matches!(
                read_under_permit(
                    &mut node_r,
                    Some(&np),
                    "198.51.100.1".parse().unwrap(),
                    false,
                )
                .await,
                Framed::Frame(..)
            )
        });

        // The peer writes a frame of 200,000 bytes: longer than a small
        // message, no message of the stream.
        let done = std::sync::Arc::new(AtomicBool::new(false));
        let wrote = done.clone();
        let writer = tokio::spawn(async move {
            use cordelia_network::codec::write_raw_frame;
            let _ = write_raw_frame(&mut peer_w, &vec![0x5a; 200_000]).await;
            wrote.store(true, Ordering::SeqCst);
            // Keep the pipe open until the node is done.
            peer_w
        });

        // While the permit is held, the body is not read: the peer cannot
        // finish writing it through the window.
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(
            !done.load(Ordering::SeqCst),
            "the body was read with no permit free"
        );
        // Letting the permit go lets the node read the body.
        drop(held);
        let read_body = tokio::time::timeout(std::time::Duration::from_secs(5), node)
            .await
            .expect("the node did not read the body once a permit was free")
            .unwrap();
        assert!(read_body, "the frame was not read whole");
        let _ = writer.await;
    }

    /// A relay listed by key is outside rule 2 (rule 7): its frame longer
    /// than a small message is read at once, with every permit held.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_listed_relays_large_frame_is_read_with_every_permit_held() {
        let permits = std::sync::Arc::new(LargePermits::new(1));
        let _held = permits
            .take("203.0.113.1".parse().unwrap())
            .await
            .expect("the one permit");
        let (mut peer_w, node_r) = tokio::io::duplex(64 * 1024);
        let np = permits.clone();
        let node = tokio::spawn(async move {
            let mut node_r = node_r;
            // Listed by key (rule 7): read at once.
            read_under_permit(
                &mut node_r,
                Some(&np),
                "198.51.100.1".parse().unwrap(),
                true,
            )
            .await;
        });
        let writer = tokio::spawn(async move {
            use cordelia_network::codec::write_raw_frame;
            let _ = write_raw_frame(&mut peer_w, &vec![0x5a; 200_000]).await;
            peer_w
        });
        // The node reads the frame although the only permit is held: it
        // ends without waiting for one.
        tokio::time::timeout(std::time::Duration::from_secs(5), node)
            .await
            .expect("a listed relay's large frame was not read with the permit held")
            .unwrap();
        let _ = writer.await;
    }

    /// A push of entries longer than a small message, for which no permit
    /// comes within STREAM_TIMEOUT, is refused with ERR_LARGE_MESSAGE_LATER and
    /// counts no breach (decision 2026-10-22 (memory), rule 2): the node
    /// stops its receive side with 0x05, which the peer sees, and the
    /// peer's push allowance is untouched. (This waits out the stream
    /// timeout, about ten seconds.)
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_large_frame_with_no_permit_is_refused_later_and_counts_no_breach() {
        within("a_large_frame_with_no_permit_is_refused_later_and_counts_no_breach", 60, async move {
        use cordelia_network::codec::write_protocol_byte;
        use cordelia_network::messages::Protocol;
        use cordelia_network::{connection, transport};

        let id = |seed: u8| {
            std::sync::Arc::new(
                cordelia_crypto::identity::NodeIdentity::from_seed([seed; 32]).unwrap(),
            )
        };
        let here: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();
        let (node_id_key, client_key) = (id(1), id(2));
        let node_end = transport::create_endpoint(&node_id_key, here).unwrap();
        let node_addr = node_end.local_addr().unwrap();
        let node_mgr = connection::ConnectionManager::new(
            node_id_key.clone(),
            node_end,
            vec!["relay".into()],
            node_addr.port(),
        );
        let (accepts, as_node) = (node_mgr.listener().unwrap(), node_mgr.connect_context());

        // Every permit held, from four other subnets.
        let permits = std::sync::Arc::new(LargePermits::new(
            cordelia_core::protocol::LARGE_MESSAGES_AT_ONCE,
        ));
        let mut _held = Vec::new();
        for n in 0..cordelia_core::protocol::LARGE_MESSAGES_AT_ONCE {
            _held.push(
                permits
                    .take(std::net::IpAddr::from([10, n as u8, 0, 1]))
                    .await
                    .expect("budget"),
            );
        }

        let state = a_state();
        let rates = std::sync::Arc::new(std::sync::Mutex::new(Rates::default()));
        let peer = NodeId(client_key.public_key());
        let address: std::net::IpAddr = "198.51.100.7".parse().unwrap();

        // A relay that serves the streams of entries, with the permits.
        let entries = crate::relay_entries::RelayEntries::new(
            u64::MAX,
            &[],
            std::time::Duration::from_secs(600),
        );

        let serving = {
            let (state, rates, permits, peer) =
                (state.clone(), rates.clone(), permits.clone(), peer.clone());
            tokio::spawn(async move {
                let incoming = accepts.accept().await.unwrap();
                let conn = connection::inbound_accept(&as_node, incoming)
                    .await
                    .unwrap()
                    .conn;
                let (mut send, mut recv) = conn.accept_bi().await.unwrap();
                let _ = cordelia_network::codec::read_protocol_byte(&mut recv)
                    .await
                    .unwrap();
                let over = {
                    let serving = crate::relay_entries::Serving {
                        conn: Some(&conn),
                        peer: &peer,
                        address,
                        db: &state.db,
                        rates: &rates,
                        permits: Some(&permits),
                    };
                    entries
                        .serve(
                            Protocol::EntryPush,
                            &mut send,
                            &mut recv,
                            &serving,
                            &mut crate::relay_entries::Proved::default(),
                            &mut crate::relay_entries::ShownWhole::default(),
                        )
                        .await
                };
                // Keep the connection alive so the reset reaches the peer
                // before the connection closes.
                (over, conn)
            })
        };

        let mut client_mgr = connection::ConnectionManager::new(
            client_key.clone(),
            transport::create_endpoint(&client_key, here).unwrap(),
            vec![],
            9474,
        );
        client_mgr.connect_to(node_addr).await.unwrap();
        let conn = client_mgr
            .get_connection(&NodeId(node_id_key.public_key()))
            .unwrap()
            .clone();
        let (mut csend, mut crecv) = conn.open_bi().await.unwrap();
        write_protocol_byte(&mut csend, Protocol::EntryPush)
            .await
            .unwrap();
        // A frame of a megabyte: longer than a small message, and than the
        // stream's window, so the write waits while the node reads none of
        // the body, as a device of the version before waits in its write,
        // until the node stops the receive side. The send is left open
        // (not finished), so the stop is seen on it.
        //
        // The peer waits in its write for longer than the node waits for a
        // permit, so that the node's refusal is what ends it. Written with
        // the codec, the write gave up at its own STREAM_TIMEOUT, the same
        // 10 s as the node's wait and begun a little before it; where it
        // gave up first, it reset its own send side, the node's stop was
        // never seen on it, and `stopped` below waited for ever (about one
        // run in four with ten at once).
        let frame = vec![0x5a; 1_000_000];
        let written = tokio::time::timeout(2 * cordelia_network::codec::STREAM_TIMEOUT, async {
            csend.write_all(&(frame.len() as u32).to_be_bytes()).await?;
            csend.write_all(&frame).await
        })
        .await
        .expect("the node did not stop the stream of a frame it had no permit for");
        let later = quinn::VarInt::from_u32(cordelia_core::protocol::ERR_LARGE_MESSAGE_LATER);
        assert!(
            matches!(written, Err(quinn::WriteError::Stopped(code)) if code == later),
            "the peer's write was not stopped with ERR_LARGE_MESSAGE_LATER: {written:?}"
        );

        // The node resets the send side with ERR_LARGE_MESSAGE_LATER
        // (0x05), which the peer learns when it reads the stream.
        let read = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            crecv.read_to_end(1 << 20),
        )
        .await
        .expect("the node never refused the frame");
        match read {
            Err(quinn::ReadToEndError::Read(quinn::ReadError::Reset(code))) => assert_eq!(
                code,
                quinn::VarInt::from_u32(cordelia_core::protocol::ERR_LARGE_MESSAGE_LATER),
                "the stream was reset with another code"
            ),
            other => panic!("the stream was not reset with ERR_LARGE_MESSAGE_LATER: {other:?}"),
        }
        // The node also stops the receive side with the same code, which
        // the peer learns as its own send being stopped.
        let stopped = tokio::time::timeout(std::time::Duration::from_secs(5), csend.stopped())
            .await
            .expect("the peer's send was never said to be stopped");
        match stopped {
            Ok(Some(code)) => assert_eq!(
                code,
                quinn::VarInt::from_u32(cordelia_core::protocol::ERR_LARGE_MESSAGE_LATER),
                "the receive side was stopped with another code"
            ),
            other => {
                panic!("the receive side was not stopped with ERR_LARGE_MESSAGE_LATER: {other:?}")
            }
        }
        // It was refused, not stored, and counts no breach.
        let (over, _conn) = tokio::time::timeout(std::time::Duration::from_secs(5), serving)
            .await
            .expect("the node's handler did not end once it had refused the frame")
            .unwrap();
        assert!(over.is_none(), "a refused large frame counted a breach");
        assert!(
            !rates.lock().unwrap().is_counting(&peer),
            "a refused large frame was counted against the peer's push allowance"
        );
        })
        .await;
    }

    /// Which inbound handler to run over a pair of pipes.
    enum Handler {
        PeerShare,
        SyncNothing,
    }

    /// Whether the handler reads the body of a frame larger than a small
    /// message (decision 2026-10-22 (memory), rule 2): the pipe is too
    /// small to hold the frame, so the peer's write finishes only if the
    /// handler drains the body. A handler that refuses at the length
    /// leaves it blocked. `false` means the body was not read.
    async fn handler_drains_a_large_frame(which: Handler) -> bool {
        let (mut peer_w, mut node_r) = tokio::io::duplex(64 * 1024);
        let (mut node_w, _peer_r) = tokio::io::duplex(64 * 1024);
        let peer = NodeId([9; 32]);
        // 200,000 bytes: longer than a small message (147,456).
        let frame = vec![0x5au8; 200_000];
        let wrote = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let w = wrote.clone();
        let writer = async {
            let _ = cordelia_network::codec::write_raw_frame(&mut peer_w, &frame).await;
            w.store(true, std::sync::atomic::Ordering::SeqCst);
        };
        let handler = async {
            match which {
                Handler::PeerShare => {
                    let shared = std::sync::Arc::new(std::sync::RwLock::new(Vec::new()));
                    handle_inbound_peer_share(
                        &mut node_w,
                        &mut node_r,
                        &peer,
                        &shared,
                        Role::Relay,
                    )
                    .await;
                }
                Handler::SyncNothing => {
                    answer_sync_with_nothing(&mut node_w, &mut node_r, &peer).await;
                }
            }
        };
        // The handler that refuses at the length returns at once and the
        // write stays blocked, so the join never finishes: the timeout
        // then leaves `wrote` false. A handler that drains the body lets
        // the write finish, and the join returns with `wrote` true.
        let _ = tokio::time::timeout(std::time::Duration::from_millis(400), async {
            tokio::join!(handler, writer)
        })
        .await;
        wrote.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// A device that wakes reads the lists of the repositories it follows
    /// at once, and asks no read where it did not wake (issue #338).
    #[tokio::test]
    async fn a_device_that_wakes_reads_its_lists_at_once() {
        let reach = cordelia_node::device_entries::Reach::new(
            cordelia_node::device_entries::Clock::system(),
        );
        let own = cordelia_api::state::OwnChannels::default();
        // Whether a read was asked: one asked is kept for the next wait.
        async fn asked(own: &cordelia_api::state::OwnChannels) -> bool {
            let soon = std::time::Duration::from_millis(50);
            tokio::time::timeout(soon, own.wait_members_read())
                .await
                .is_ok()
        }
        assert!(!woke(&reach, &own));
        assert!(!asked(&own).await, "no wake, no read asked");
        reach.woke();
        assert!(woke(&reach, &own));
        assert!(asked(&own).await, "the wake asks a read");
        assert!(!woke(&reach, &own), "the wake is read once");
        assert!(!asked(&own).await);
    }

    /// The peer-share and older-kind-sync handlers read a frame only
    /// within a small message (decision 2026-10-22 (memory),
    /// rule 2): no honest message of any version on these streams is
    /// larger, so a longer frame is refused at its length and its body is
    /// not read.
    #[tokio::test]
    async fn the_small_streams_do_not_read_a_frame_over_a_small_message() {
        within(
            "the_small_streams_do_not_read_a_frame_over_a_small_message",
            60,
            async move {
                assert!(
                    !handler_drains_a_large_frame(Handler::PeerShare).await,
                    "peer-share read a frame over a small message"
                );
                assert!(
                    !handler_drains_a_large_frame(Handler::SyncNothing).await,
                    "the older kind's answer-nothing read a frame over a small message"
                );
            },
        )
        .await;
    }

    /// Whether a relay reads and answers a large push (longer than a small
    /// message) from a client, run through the live inbound loop
    /// (`handle_peer_streams`), on the stream `EntryPush` (0x13), whose
    /// permits the loop hands to `serve` in the `Serving` it builds. The
    /// client is listed by key iff `listed`, and is in `peer_relays` (a
    /// relay configured by address alone) iff `addressed`; the large-permit
    /// budget is `budget`. A permit is read and answered within two seconds,
    /// or it is not.
    async fn large_push_answered(listed: bool, addressed: bool, budget: usize) -> bool {
        use cordelia_network::messages::{EntryPush, Protocol, WireMessage};
        use cordelia_network::{codec, connection, transport};
        use std::collections::{HashMap, HashSet};
        use std::net::SocketAddr;
        use std::sync::{Arc, RwLock};

        let id =
            |s: u8| Arc::new(cordelia_crypto::identity::NodeIdentity::from_seed([s; 32]).unwrap());
        let here: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let (node, client) = (id(1), id(2));
        let client_key = NodeId(client.public_key());
        let node_end = transport::create_endpoint(&node, here).unwrap();
        let node_addr = node_end.local_addr().unwrap();
        let node_mgr = connection::ConnectionManager::new(
            node.clone(),
            node_end,
            vec!["relay".into()],
            node_addr.port(),
        );
        let (accepts, as_node) = (node_mgr.listener().unwrap(), node_mgr.connect_context());

        // The relay lists the client by key iff `listed`.
        let relays = if listed {
            vec![cordelia_network::bootstrap::Relay {
                host: "listed.example:9474".into(),
                key: Some(client_key.0),
            }]
        } else {
            vec![]
        };
        let relay_entries = Some(Arc::new(crate::relay_entries::RelayEntries::new(
            u64::MAX,
            &relays,
            std::time::Duration::from_secs(600),
        )));
        // It is a relay configured by address alone (in peer_relays, not
        // listed by key) iff `addressed`.
        let peer_relays = Arc::new(RwLock::new(HashSet::new()));
        if addressed {
            peer_relays.write().unwrap().insert(client_key.clone());
        }
        let peer_states = Arc::new(RwLock::new(HashMap::from([(client_key.clone(), 1u8)])));
        let permits = Arc::new(LargePermits::new(budget));
        let state = a_state();
        let (gov_tx, _g) = tokio::sync::mpsc::unbounded_channel();
        let shared_peers = Arc::new(RwLock::new(Vec::new()));
        let peer_rates = Arc::new(std::sync::Mutex::new(Rates::default()));

        let node_conn = {
            let as_node = as_node.clone();
            tokio::spawn(async move {
                let incoming = accepts.accept().await.unwrap();
                connection::inbound_accept(&as_node, incoming)
                    .await
                    .unwrap()
                    .conn
            })
        };
        let mut client_mgr = connection::ConnectionManager::new(
            client.clone(),
            transport::create_endpoint(&client, here).unwrap(),
            vec![],
            9474,
        );
        client_mgr.connect_to(node_addr).await.unwrap();
        let conn = client_mgr
            .get_connection(&NodeId(node.public_key()))
            .unwrap()
            .clone();
        let node_conn = node_conn.await.unwrap();

        let loop_task = tokio::spawn(handle_peer_streams(
            node_conn,
            client_key,
            "127.0.0.1".parse().unwrap(),
            state,
            shared_peers,
            Role::Relay,
            peer_rates,
            peer_states,
            peer_relays,
            gov_tx,
            relay_entries,
            permits,
            cordelia_core::protocol::MAX_EMPTY_STREAMS_IN_A_ROW,
        ));

        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        codec::write_protocol_byte(&mut send, Protocol::EntryPush)
            .await
            .unwrap();
        // A push of one big entry: a valid message, so a relay that reads
        // it answers (the per-entry word), and a relay that does not read
        // it does not.
        let push = WireMessage::EntryPush(EntryPush {
            entries: vec![serde_bytes::ByteBuf::from(vec![0u8; 200_000])],
        });
        let frame = codec::encode_message(&push).unwrap();
        assert!(
            frame.len() > cordelia_core::protocol::SMALL_MESSAGE_BYTES as usize,
            "the push was meant to be over a small message"
        );
        let _ = codec::write_raw_frame(&mut send, &frame).await;
        // An answer within two seconds means it was read.
        let answered = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            codec::read_frame(&mut recv, Protocol::EntryPush),
        )
        .await
        .is_ok_and(|r| r.is_ok());
        loop_task.abort();
        answered
    }

    /// The live inbound loop hands the permits to the streams of entries
    /// (decision 2026-10-22 (memory), rules 2 and 7; the high finding), and
    /// exempts a relay listed by key alone, not one configured by address.
    /// On a 0x13 EntryPush stream the loop builds a `Serving` with the
    /// permits: with no permit free, a listed relay's large push is read,
    /// an unlisted peer's and a relay-by-address's are not; with a permit
    /// free, an unlisted peer's is read. This catches `permits: None` in
    /// that `Serving`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_inbound_loop_takes_permits_on_the_streams_of_entries() {
        within(
            "the_inbound_loop_takes_permits_on_the_streams_of_entries",
            60,
            async move {
                // A relay listed by key: read though no permit is free (rule 7).
                assert!(
                    large_push_answered(true, false, 0).await,
                    "a listed relay's large entry push was not read"
                );
                // An unlisted peer: not read with no permit (rule 2).
                assert!(
                    !large_push_answered(false, false, 0).await,
                    "an unlisted peer's large entry push was read with no permit"
                );
                // A relay configured by address alone is unlisted: it waits.
                assert!(
                    !large_push_answered(false, true, 0).await,
                    "a relay configured by address alone was exempted"
                );
                // With a permit free, an unlisted peer's entry push is read.
                assert!(
                    large_push_answered(false, false, 1).await,
                    "an unlisted peer's large entry push was not read when a permit was free"
                );
            },
        )
        .await;
    }

    /// A permit a stream held and then failed on is given back (decision
    /// 2026-10-22 (memory), rule 2): five streams fail in turn, and then
    /// four permits can be taken at once.
    #[tokio::test(start_paused = true)]
    async fn a_permit_a_failed_stream_held_is_given_back() {
        use std::net::IpAddr;
        let permits = std::sync::Arc::new(LargePermits::new(
            cordelia_core::protocol::LARGE_MESSAGES_AT_ONCE,
        ));
        // Five streams each take a permit and fail, one after another.
        for n in 0..5u8 {
            let g = permits
                .take(IpAddr::from([10, n, 0, 1]))
                .await
                .expect("a permit for a failing stream");
            drop(g);
        }
        // All four permits are free again.
        let mut held = Vec::new();
        for n in 0..cordelia_core::protocol::LARGE_MESSAGES_AT_ONCE as u8 {
            held.push(
                permits
                    .take(IpAddr::from([172, 16, n, 1]))
                    .await
                    .expect("four permits after five failed"),
            );
        }
        assert!(
            permits.take(IpAddr::from([192, 0, 2, 1])).await.is_none(),
            "a fifth permit was held past the budget"
        );
    }

    /// A waiter whose `take` is cancelled leaves the queue, so a later
    /// asker is still served (decision 2026-10-22 (memory), rule 2). The
    /// waiter is cancelled by an outer timeout while the one permit is
    /// held; once it is free, a take from a third subnet is granted, which
    /// it could not be if the cancelled ticket stayed to hold it back.
    #[tokio::test]
    async fn a_cancelled_waiter_does_not_stall_the_queue() {
        use std::net::IpAddr;
        let permits = std::sync::Arc::new(LargePermits::new(1));
        // The one permit is held by the first subnet.
        let held = permits
            .take(IpAddr::from([10, 0, 0, 1]))
            .await
            .expect("the one permit");
        // A waiter from a second subnet asks, and is cancelled by an outer
        // timeout before any permit frees: its `take` future is dropped.
        let cancelled = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            permits.take(IpAddr::from([198, 51, 100, 1])),
        )
        .await;
        assert!(cancelled.is_err(), "the waiter was meant to be cancelled");
        // The permit is freed.
        drop(held);
        // A take from a third subnet is granted: the cancelled waiter left
        // no ticket behind to hold it back.
        let got = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            permits.take(IpAddr::from([203, 0, 113, 1])),
        )
        .await;
        assert!(
            matches!(got, Ok(Some(_))),
            "a later asker was not served after a cancelled waiter: the queue stalled"
        );
    }

    /// Over QUIC, a large frame that waited for a permit is read and
    /// answered once one frees, not refused (decision 2026-10-22 (memory),
    /// rule 2; the let-go half of the record's test 2). The one permit is
    /// held, the client sends a push of entries longer than a small
    /// message, the permit is let go well within the stream timeout, and
    /// the push is answered rather than refused with
    /// ERR_LARGE_MESSAGE_LATER.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_large_frame_is_read_once_a_permit_frees_over_quic() {
        within(
            "a_large_frame_is_read_once_a_permit_frees_over_quic",
            60,
            async move {
                use cordelia_network::codec::{read_frame, write_protocol_byte, write_raw_frame};
                use cordelia_network::messages::{EntryPush, Protocol, WireMessage};
                use cordelia_network::{connection, transport};

                let id = |seed: u8| {
                    std::sync::Arc::new(
                        cordelia_crypto::identity::NodeIdentity::from_seed([seed; 32]).unwrap(),
                    )
                };
                let here: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();
                let (node_id_key, client_key) = (id(1), id(2));
                let node_end = transport::create_endpoint(&node_id_key, here).unwrap();
                let node_addr = node_end.local_addr().unwrap();
                let node_mgr = connection::ConnectionManager::new(
                    node_id_key.clone(),
                    node_end,
                    vec!["relay".into()],
                    node_addr.port(),
                );
                let (accepts, as_node) = (node_mgr.listener().unwrap(), node_mgr.connect_context());

                // One permit, held from another subnet, so the push must wait.
                let permits = std::sync::Arc::new(LargePermits::new(1));
                let held = permits
                    .take(std::net::IpAddr::from([10, 0, 0, 1]))
                    .await
                    .expect("the one permit");

                let state = a_state();
                let rates = std::sync::Arc::new(std::sync::Mutex::new(Rates::default()));
                let peer = NodeId(client_key.public_key());
                let address: std::net::IpAddr = "198.51.100.7".parse().unwrap();
                // A relay that serves the streams of entries, with the permits.
                let entries = crate::relay_entries::RelayEntries::new(
                    u64::MAX,
                    &[],
                    std::time::Duration::from_secs(600),
                );

                let serving = {
                    let (state, rates, permits, peer) =
                        (state.clone(), rates.clone(), permits.clone(), peer.clone());
                    tokio::spawn(async move {
                        let incoming = accepts.accept().await.unwrap();
                        let conn = connection::inbound_accept(&as_node, incoming)
                            .await
                            .unwrap()
                            .conn;
                        let (mut send, mut recv) = conn.accept_bi().await.unwrap();
                        let _ = cordelia_network::codec::read_protocol_byte(&mut recv)
                            .await
                            .unwrap();
                        {
                            let serving = crate::relay_entries::Serving {
                                conn: Some(&conn),
                                peer: &peer,
                                address,
                                db: &state.db,
                                rates: &rates,
                                permits: Some(&permits),
                            };
                            entries
                                .serve(
                                    Protocol::EntryPush,
                                    &mut send,
                                    &mut recv,
                                    &serving,
                                    &mut crate::relay_entries::Proved::default(),
                                    &mut crate::relay_entries::ShownWhole::default(),
                                )
                                .await;
                        }
                        // Keep the connection alive while the client reads the answer.
                        conn
                    })
                };

                let mut client_mgr = connection::ConnectionManager::new(
                    client_key.clone(),
                    transport::create_endpoint(&client_key, here).unwrap(),
                    vec![],
                    9474,
                );
                client_mgr.connect_to(node_addr).await.unwrap();
                let conn = client_mgr
                    .get_connection(&NodeId(node_id_key.public_key()))
                    .unwrap()
                    .clone();
                let (mut csend, mut crecv) = conn.open_bi().await.unwrap();
                write_protocol_byte(&mut csend, Protocol::EntryPush)
                    .await
                    .unwrap();
                // A valid push longer than a small message: one big entry.
                let push = WireMessage::EntryPush(EntryPush {
                    entries: vec![serde_bytes::ByteBuf::from(vec![0u8; 200_000])],
                });
                let frame = cordelia_network::codec::encode_message(&push).unwrap();
                assert!(
                    frame.len() > cordelia_core::protocol::SMALL_MESSAGE_BYTES as usize,
                    "the push was meant to be over a small message"
                );
                // The frame is longer than the stream's window, so its write waits
                // while the node waits for a permit, as a device of the version
                // before waits in its write.
                let writing = tokio::spawn(async move {
                    let _ = write_raw_frame(&mut csend, &frame).await;
                    csend
                });

                // The node is parked, waiting for a permit. Let the held one go,
                // well within the stream timeout.
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                drop(held);

                // The push is answered, not refused.
                let answered = tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    read_frame(&mut crecv, Protocol::EntryPush),
                )
                .await;
                assert!(
                    answered.is_ok_and(|r| r.is_ok()),
                    "the large frame was not answered once a permit freed"
                );
                let _ = writing.await;
                let _ = serving.await;
            },
        )
        .await;
    }

    /// The peer-share answer is encoded and the message dropped before the
    /// write (decision 2026-10-22 (memory), rule 4): while the write waits
    /// for a peer that does not read, the node holds the encoding alone,
    /// not the list of peers beside it. The node has many peers to share;
    /// the answer is written to a pipe the client never drains.
    #[tokio::test]
    async fn a_peer_share_answer_is_not_held_through_its_write() {
        use crate::counting;
        use cordelia_network::codec::write_raw_frame;
        use cordelia_network::messages::{PeerAddress, PeerShareRequest, WireMessage};

        // Many peers: enough that the answer is a few hundred KB, so the
        // difference between holding the encoding alone and the list beside
        // it is plain.
        let peers: Vec<PeerAddress> = (0..5000u32)
            .map(|n| PeerAddress {
                node_id: vec![(n % 256) as u8; 32],
                addrs: vec![format!("203.0.113.{}:{}", n % 256, 9000 + (n % 1000))],
                last_seen: n as u64,
                exclude: false,
            })
            .collect();
        let shared = std::sync::Arc::new(std::sync::RwLock::new(peers));

        // A pipe wide for the small request, too small for the answer: the
        // answer's write blocks while the client does not read it.
        let (mut client_w, mut node_r) = tokio::io::duplex(64 * 1024);
        let (mut node_w, client_r) = tokio::io::duplex(64 * 1024);
        let peer = NodeId([7; 32]);
        let node = handle_inbound_peer_share(&mut node_w, &mut node_r, &peer, &shared, Role::Relay);
        tokio::pin!(node);

        let client = async {
            let req = cordelia_network::codec::encode_message(&WireMessage::PeerShareRequest(
                PeerShareRequest { max_peers: 65535 },
            ))
            .unwrap();
            let before = counting::live();
            // The request is tiny; the node builds the answer of all the
            // peers and begins to write it. The client does not read, so
            // the write waits.
            write_raw_frame(&mut client_w, &req).await.unwrap();
            for _ in 0..50 {
                tokio::task::yield_now().await;
            }
            counting::live() - before
        };

        let held = tokio::select! {
            _ = &mut node => panic!("the handler ended without blocking in its write"),
            held = client => held,
        };
        println!("held while the peer-share answer is written: {held} bytes");
        // The encoded answer is about 590 KB. Holding the list of peers as a
        // message beside its encoding is about 1.28 MB (measured), so the
        // window below tells the two apart with room to spare.
        assert!(
            held > 300_000,
            "the answer of all the peers was not built: {held} bytes"
        );
        assert!(
            held < 900_000,
            "the node holds {held} bytes: the answer is held as a message through its write"
        );
        drop(client_r);
    }

    // ── A relay out of reach (decision 2026-10-19) ──────────────────

    /// What a device knows of whether it can reach `relays`, each with
    /// whether it holds the change entry it keeps, on a clock that the
    /// test moves.
    fn reach_of(
        relays: &[(&TriedRelay, cordelia_api::state::Holds)],
    ) -> (
        std::sync::Arc<cordelia_node::device_entries::Reach>,
        cordelia_node::device_entries::Clock,
    ) {
        let clock = cordelia_node::device_entries::Clock::system();
        let reach = cordelia_node::device_entries::Reach::new(clock.clone());
        knows(&reach, [1; 32], relays);
        (reach, clock)
    }

    /// The device keeps the change entry `kept`, and each of `relays`
    /// holds it as said.
    fn knows(
        reach: &cordelia_node::device_entries::Reach,
        kept: [u8; 32],
        relays: &[(&TriedRelay, cordelia_api::state::Holds)],
    ) {
        let each: Vec<_> = relays
            .iter()
            .map(|(relay, holds)| (reach_id(relay), *holds, None))
            .collect();
        reach.observe(Some(kept), true, &each);
    }

    /// The wait before the next dial that a failure leaves.
    fn wait_after(tried: &RelayTry) -> u64 {
        let next = tried.next_try.unwrap();
        next.saturating_duration_since(std::time::Instant::now())
            .as_secs_f64()
            .round() as u64
    }

    /// A relay that lacks the change is dialled at the pace of a node that
    /// is cut off (decision 2026-10-19, rule 3): with another relay
    /// connected its wait doubles up to 30 s, not 900 s. Once it holds
    /// the change its next wait is as before, at the cap, with the
    /// failures it counted. A relay in the third state, and every relay
    /// of a node that keeps nothing of reach, is dialled as before.
    #[test]
    fn a_relay_that_lacks_the_change_is_dialled_at_the_pace_of_a_node_cut_off() {
        use cordelia_api::state::Holds;
        use cordelia_core::protocol::{BACKOFF_BASE_SECS, BACKOFF_MAX_SECS};
        let (lacks, holds, third) = (
            ("b.example:9474".to_string(), Some([2; 32])),
            ("a.example:9474".to_string(), Some([1; 32])),
            ("c.example:9474".to_string(), None),
        );
        let (reach, clock) = reach_of(&[
            (&lacks, Holds::Lacks),
            (&holds, Holds::Holds),
            (&third, Holds::Neither),
        ]);
        let (known, reach) = (&*reach, Some(&*reach));
        let mut tries: std::collections::HashMap<TriedRelay, RelayTry> = Default::default();
        // The dials are a while after the start, so that a dial left in
        // flight would be in flight still when the five minutes are over.
        let second = std::time::Duration::from_secs(1);
        clock.run_ahead(100 * second);
        for _ in 0..40 {
            for relay in [&lacks, &holds, &third] {
                known.dial_begins(&reach_id(relay));
                dial_failed(
                    &mut tries,
                    (relay.clone(), false),
                    "down".into(),
                    (false, 10, true),
                    reach,
                );
            }
            assert!(wait_after(&tries[&lacks]) <= BACKOFF_BASE_SECS);
        }
        // Each dial was an attempt, and failed: none is in flight five
        // minutes after the start.
        clock.run_ahead(200 * second);
        assert!(known.is_out_of_reach(&reach_id(&lacks)));
        assert_eq!(wait_after(&tries[&lacks]), BACKOFF_BASE_SECS);
        assert_eq!(wait_after(&tries[&holds]), BACKOFF_MAX_SECS);
        assert_eq!(wait_after(&tries[&third]), BACKOFF_MAX_SECS);
        // It takes the change: the next wait is at the cap, with the
        // failures it counted.
        knows(
            known,
            [1; 32],
            &[(&lacks, Holds::Holds), (&holds, Holds::Holds)],
        );
        dial_failed(
            &mut tries,
            (lacks.clone(), false),
            "down".into(),
            (false, 10, true),
            reach,
        );
        assert_eq!(tries[&lacks].failures, 41);
        assert_eq!(wait_after(&tries[&lacks]), BACKOFF_MAX_SECS);
        // With no relay connected, every relay is paced as cut off.
        assert!(!paced_with_another(false, reach, &holds));
        // A node that keeps nothing of reach: as before.
        assert!(paced_with_another(true, None, &lacks));
    }

    /// A wait already set is cut when the relay comes to lack the change
    /// (decision 2026-10-19, rule 3): a next try 900 s ahead becomes 30 s
    /// ahead, a shorter one stands, the failures counted stand, and the
    /// lookups of names are woken.
    #[tokio::test]
    async fn a_wait_already_set_is_cut_when_the_relay_comes_to_lack_the_change() {
        use cordelia_api::state::Holds;
        use cordelia_core::protocol::{BACKOFF_BASE_SECS, BACKOFF_MAX_SECS};
        let (far, near) = (
            ("b.example:9474".to_string(), Some([2; 32])),
            ("a.example:9474".to_string(), None),
        );
        let (reach, _clock) = reach_of(&[(&far, Holds::Holds), (&near, Holds::Holds)]);
        let now = std::time::Instant::now();
        let mut tries: std::collections::HashMap<TriedRelay, RelayTry> = Default::default();
        for (relay, wait) in [(&far, BACKOFF_MAX_SECS), (&near, 5)] {
            let tried = tries.entry(relay.clone()).or_default();
            tried.failures = 9;
            tried.next_try = Some(now + std::time::Duration::from_secs(wait));
        }
        // Nothing has come to lack the change: nothing is cut.
        cut_waits(&mut tries, &reach.came_to_lack(), now);
        assert_eq!(wait_after(&tries[&far]), BACKOFF_MAX_SECS);
        // A new kept entry, which both lack.
        knows(
            &reach,
            [3; 32],
            &[(&far, Holds::Lacks), (&near, Holds::Lacks)],
        );
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            reach.lookups().notified(),
        )
        .await
        .expect("the lookups are woken");
        cut_waits(&mut tries, &reach.came_to_lack(), now);
        assert_eq!(wait_after(&tries[&far]), BACKOFF_BASE_SECS);
        assert_eq!(wait_after(&tries[&near]), 5);
        assert_eq!((tries[&far].failures, tries[&near].failures), (9, 9));
    }

    /// A device that wakes dials each relay that it does not reach at
    /// once (decision 2026-10-24 (removal), section 8): every wait already
    /// set is cut to now, the failures counted stand, and the relay is
    /// dialled at the tick. **A relay busy at the wake, its dial in flight
    /// from before, is owed its dial:** once that dial has failed and set
    /// a long wait, it is dialled at the next tick. After the wake's dial,
    /// and past the wait, nothing is owed, and the pace stands.
    #[test]
    fn a_wake_has_each_relay_dialled_at_once() {
        use cordelia_core::protocol::{BACKOFF_MAX_SECS, WAKE_WAIT_SECS};
        use std::time::Duration;
        let relay = cordelia_network::bootstrap::RelayAddr {
            host: "b.example:9474".into(),
            addr: std::net::SocketAddr::from(([127, 0, 0, 2], 9474)),
            other: None,
            key: Some([2; 32]),
        };
        let id = tried_relay(&relay);
        let relays = [relay.clone()];
        let now = std::time::Instant::now();
        let mut tries: std::collections::HashMap<TriedRelay, RelayTry> = Default::default();
        let tried = tries.entry(id.clone()).or_default();
        tried.failures = 9;
        tried.next_try = Some(now + Duration::from_secs(BACKOFF_MAX_SECS));
        let mut dialling = Dialling::default();
        // One tick of the dial loop at `now`, with the relay `busy` or not.
        let mut wake = WakeDials::default();
        let mut tick_at = |tries: &mut std::collections::HashMap<TriedRelay, RelayTry>,
                           wake: &mut WakeDials,
                           now: std::time::Instant,
                           busy: bool| {
            wake.cut(tries, &relay, now);
            let tick = Tick {
                now,
                settled: Duration::from_secs(2),
                secs: 2,
                any_connected: true,
                busy,
            };
            let dials = is_dialled(relay_tick(
                tries,
                &mut dialling,
                (&relays, &relay),
                &|_| false,
                tick,
                None,
            ));
            if dials {
                wake.dialled(&relay);
            }
            dials
        };
        // With no wake, the wait stands.
        assert!(!tick_at(&mut tries, &mut wake, now, false));

        // It wakes: the relay is dialled at once.
        wake.woke(&relays, now);
        assert!(tick_at(&mut tries, &mut wake, now, false));
        assert_eq!(tries[&id].next_try, Some(now));
        assert_eq!(tries[&id].failures, 9);
        // That dial fails and sets a long wait: the wake owes no more.
        tries
            .get_mut(&id)
            .unwrap()
            .failed("down".into(), false, 2, true);
        let later = now + Duration::from_secs(1);
        assert!(!tick_at(&mut tries, &mut wake, later, false));

        // It wakes again, with a dial of the relay in flight from before.
        wake.woke(&relays, later);
        assert!(!tick_at(&mut tries, &mut wake, later, true));
        // That dial fails, and its wait is long: the relay is still owed
        // the wake's dial, and has it at the next tick.
        tries
            .get_mut(&id)
            .unwrap()
            .failed("down".into(), false, 2, true);
        assert!(tries[&id].next_try.unwrap() > later + Duration::from_secs(60));
        let next = later + Duration::from_secs(1);
        assert!(tick_at(&mut tries, &mut wake, next, false));

        // Past the wait, a relay busy at the wake is owed nothing.
        wake.woke(&relays, next);
        assert!(!tick_at(&mut tries, &mut wake, next, true));
        tries
            .get_mut(&id)
            .unwrap()
            .failed("down".into(), false, 2, true);
        let past = next + Duration::from_secs(WAKE_WAIT_SECS);
        assert!(!tick_at(&mut tries, &mut wake, past, false));
    }

    /// While a relay that lacks the change has a name that does not
    /// resolve, the names are looked up every half minute (decision
    /// 2026-10-19, rule 3); otherwise every five minutes while some name
    /// resolves, as before.
    #[test]
    fn names_are_looked_up_every_half_minute_while_a_relay_that_lacks_the_change_does_not_resolve()
    {
        use cordelia_api::state::Holds;
        use cordelia_core::protocol::{
            BOOTNODE_RESOLVE_INTERVAL_SECS, BOOTNODE_RESOLVE_RETRY_SECS,
        };
        use cordelia_network::bootstrap::{Relay, RelayAddr};
        let set_up = [
            Relay {
                host: "a.example:9474".into(),
                key: None,
            },
            Relay {
                host: "b.example:9474".into(),
                key: Some([2; 32]),
            },
        ];
        let resolved = [RelayAddr {
            host: "a.example:9474".into(),
            addr: "127.0.0.1:9474".parse().unwrap(),
            other: None,
            key: None,
        }];
        let b = ("b.example:9474".to_string(), Some([2; 32]));
        let a = ("a.example:9474".to_string(), None);
        let wait = |reach: Option<&cordelia_node::device_entries::Reach>, have_any| {
            after_lookup(&set_up, &resolved, have_any, reach).as_secs()
        };
        let (reach, _clock) = reach_of(&[(&a, Holds::Holds), (&b, Holds::Holds)]);
        assert_eq!(wait(Some(&reach), true), BOOTNODE_RESOLVE_INTERVAL_SECS);
        assert_eq!(wait(None, true), BOOTNODE_RESOLVE_INTERVAL_SECS);
        assert_eq!(wait(Some(&reach), false), BOOTNODE_RESOLVE_RETRY_SECS);
        knows(&reach, [3; 32], &[(&a, Holds::Holds), (&b, Holds::Lacks)]);
        assert_eq!(wait(Some(&reach), true), BOOTNODE_RESOLVE_RETRY_SECS);
        // A relay that lacks it and resolves does not make the lookups
        // faster.
        knows(&reach, [3; 32], &[(&a, Holds::Lacks), (&b, Holds::Holds)]);
        assert_eq!(wait(Some(&reach), true), BOOTNODE_RESOLVE_INTERVAL_SECS);
    }

    /// A lookup of a relay's name that resolves is no attempt by itself,
    /// and one that does not is a failed attempt (decision 2026-10-19
    /// §1): over ten minutes of lookups every half minute, the relay whose
    /// name does not resolve is out of reach after five, and the one whose
    /// name resolves, and that is not dialled, is not.
    #[test]
    fn a_lookup_that_resolves_is_no_attempt() {
        use cordelia_api::state::Holds;
        use cordelia_network::bootstrap::{Relay, RelayAddr};
        let set_up = [
            Relay {
                host: "a.example:9474".into(),
                key: None,
            },
            Relay {
                host: "b.example:9474".into(),
                key: None,
            },
        ];
        let resolved = [RelayAddr {
            host: "a.example:9474".into(),
            addr: "127.0.0.1:9474".parse().unwrap(),
            other: None,
            key: None,
        }];
        let (a, b) = (
            ("a.example:9474".to_string(), None),
            ("b.example:9474".to_string(), None),
        );
        let (reach, clock) = reach_of(&[(&a, Holds::Lacks), (&b, Holds::Lacks)]);
        for half_minute in 0..=20 {
            if half_minute > 0 {
                clock.run_ahead(std::time::Duration::from_secs(30));
            }
            after_lookup(&set_up, &resolved, true, Some(&reach));
            let out = half_minute >= 10;
            assert_eq!(reach.is_out_of_reach(&reach_id(&b)), out, "{half_minute}");
            assert!(!reach.is_out_of_reach(&reach_id(&a)), "{half_minute}");
        }
    }

    /// A relay given another key, at the address where another relay is
    /// connected, is not dialled: each tick of the dial loop that passes it
    /// over is a failed attempt at it, so it is out of reach after five
    /// minutes with no dial (decision 2026-10-19 §1). The relay that is
    /// connected there is not.
    #[test]
    fn a_relay_with_the_wrong_key_where_another_is_connected_is_out_of_reach_with_no_dial() {
        use cordelia_api::state::Holds;
        use cordelia_network::bootstrap::RelayAddr;
        let at: std::net::SocketAddr = "127.0.0.1:9474".parse().unwrap();
        let relays = [
            RelayAddr {
                host: "a.example:9474".into(),
                addr: at,
                other: None,
                key: Some([1; 32]),
            },
            RelayAddr {
                host: "b.example:9474".into(),
                addr: at,
                other: None,
                key: Some([2; 32]),
            },
            RelayAddr {
                host: "c.example:9474".into(),
                addr: "127.0.0.1:9475".parse().unwrap(),
                other: None,
                key: Some([3; 32]),
            },
        ];
        let connected = |relay: &RelayAddr| relay.key == Some([1; 32]);
        let (a, b, c) = (
            tried_relay(&relays[0]),
            tried_relay(&relays[1]),
            tried_relay(&relays[2]),
        );
        let (reach, clock) =
            reach_of(&[(&a, Holds::Holds), (&b, Holds::Lacks), (&c, Holds::Lacks)]);
        for tick in 0..=300 {
            if tick > 0 {
                clock.run_ahead(std::time::Duration::from_secs(1));
            }
            assert!(passed_over(&relays, &relays[1], &connected, Some(&reach)));
            assert!(!passed_over(&relays, &relays[2], &connected, Some(&reach)));
            assert_eq!(reach.is_out_of_reach(&reach_id(&b)), tick >= 300, "{tick}");
        }
        // The relay at another address is not passed over, and with no
        // attempt is not out of reach.
        assert!(!reach.is_out_of_reach(&reach_id(&c)));
        // With nothing connected there, it is dialled.
        assert!(!passed_over(&relays, &relays[1], &|_| false, Some(&reach)));
    }

    /// A relay given no key at a keyed relay's place is never connected in
    /// its own right (decision 2026-10-17 §1), whether that relay's name
    /// resolves to its address, or that relay's key answers on the
    /// connection there, with the keyed relay's name missing from the
    /// lookup or moved. Through the dial loop's turn: while a connection
    /// is open there, each tick passes it over, a failed attempt at it,
    /// so it is out of reach after five minutes with no dial (decision
    /// 2026-10-19 §1), and it is not one that makes another relay
    /// connected. The relay given the key there, and a relay given no key
    /// at an address of its own, are connected.
    #[test]
    fn a_relay_given_no_key_at_a_keyed_relays_place_is_passed_over_and_comes_to_be_out_of_reach() {
        use cordelia_api::state::Holds;
        use cordelia_network::bootstrap::{Relay, RelayAddr};
        let (here, apart) = (
            "127.0.0.1:9474".parse().unwrap(),
            "127.0.0.1:9475".parse().unwrap(),
        );
        let named = |host: &str, key| Relay {
            host: host.into(),
            key,
        };
        let at = |host: &str, addr, key| RelayAddr {
            host: host.into(),
            addr,
            other: None,
            key,
        };
        let set_up = [
            named("keyed.example:9474", Some([1; 32])),
            named("keyless.example:9474", None),
            named("alone.example:9474", None),
        ];
        let relays = [
            at("keyed.example:9474", here, Some([1; 32])),
            at("keyless.example:9474", here, None),
            at("alone.example:9474", apart, None),
        ];
        // As the node tells: by its key, or by the address alone; the key
        // given to the first answers here, and a key given to none apart.
        let connected = |relay: &RelayAddr| relay.key.is_none_or(|key| key == [1; 32]);
        let key_at = |addr| match addr == here {
            true => Some([1; 32]),
            false => Some([5; 32]),
        };
        let tick = AtTick {
            set_up: &set_up,
            relays: &relays,
            connected: &connected,
            key_at: &key_at,
        };
        let itself: Vec<bool> = relays
            .iter()
            .map(|relay| connected_as_itself(&tick, relay))
            .collect();
        assert_eq!(itself, [true, false, true]);
        // The keyed relay's name missing from the lookup, or moved, while
        // its key answers on the connection at the other's address.
        let missing = [relays[1].clone(), relays[2].clone()];
        let moved = [
            at(
                "keyed.example:9474",
                "127.0.0.1:1".parse().unwrap(),
                Some([1; 32]),
            ),
            relays[1].clone(),
            relays[2].clone(),
        ];
        for listed in [&missing[..], &moved[..]] {
            let tick = AtTick {
                relays: listed,
                ..tick
            };
            assert!(!connected_as_itself(&tick, &relays[1]), "{listed:?}");
            assert!(connected_as_itself(&tick, &relays[2]), "{listed:?}");
        }
        // Alone, with a key given to none answering at its address, a relay
        // given no key is connected.
        let alone = [relays[1].clone()];
        let only = AtTick {
            set_up: &set_up[1..2],
            relays: &alone,
            ..tick
        };
        assert!(connected_as_itself(&only, &alone[0]));

        // Its turns over five minutes: never dialled, and out of reach at
        // the end; the relays connected in their own right are not dialled
        // either, and are not out of reach.
        let (keyed, keyless, own) = (
            tried_relay(&relays[0]),
            tried_relay(&relays[1]),
            tried_relay(&relays[2]),
        );
        let (reach, clock) = reach_of(&[
            (&keyed, Holds::Holds),
            (&keyless, Holds::Lacks),
            (&own, Holds::Holds),
        ]);
        let mut tries: std::collections::HashMap<TriedRelay, RelayTry> = Default::default();
        let mut dialling = Dialling::default();
        let now = std::time::Instant::now();
        for second in 0..=300 {
            if second > 0 {
                clock.run_ahead(std::time::Duration::from_secs(1));
            }
            let at_second = tick_at(now + std::time::Duration::from_secs(second), true);
            for relay in &relays {
                let dials = is_dialled(relay_turn(
                    &mut tries,
                    &mut dialling,
                    (&tick, relay),
                    at_second,
                    Some(&reach),
                ));
                assert!(!dials, "{second} {relay:?}");
            }
            let out = reach.is_out_of_reach(&reach_id(&keyless));
            assert_eq!(out, second >= 300, "{second}");
        }
        assert!(!reach.is_out_of_reach(&reach_id(&own)));
        assert!(dialling.dials.is_empty());

        // Where the keyed relay is not connected, another key answering
        // there, the relay given no key does not make a relay connected:
        // the dial loop paces as a node that is cut off.
        let stranger = |addr| (addr == here).then_some([9; 32]);
        let keyless_only = |relay: &RelayAddr| relay.key.is_none() && relay.addr == here;
        let cut_off = AtTick {
            relays: &relays[..2],
            connected: &keyless_only,
            key_at: &stranger,
            ..tick
        };
        assert!(!any_connected_as_itself(&cut_off));
        assert!(any_connected_as_itself(&tick));
    }

    /// Two names given no key at one address are two relays on the one
    /// connection, whichever key answers there (decision 2026-10-17 §1):
    /// each is connected in its own right, and neither is passed over. A
    /// key given to a relay of the configuration, answering there, makes
    /// both relays at that relay's place.
    #[test]
    fn two_names_given_no_key_at_one_address_are_two_relays_on_one_connection() {
        use cordelia_network::bootstrap::{Relay, RelayAddr};
        let here: std::net::SocketAddr = "127.0.0.1:9474".parse().unwrap();
        let set_up = [
            Relay {
                host: "localhost:9474".into(),
                key: None,
            },
            Relay {
                host: "127.0.0.1:9474".into(),
                key: None,
            },
            Relay {
                host: "keyed.example:9474".into(),
                key: Some([1; 32]),
            },
        ];
        let relays: Vec<RelayAddr> = set_up[..2]
            .iter()
            .map(|relay| RelayAddr {
                host: relay.host.clone(),
                addr: here,
                other: None,
                key: None,
            })
            .collect();
        let connected = |_: &RelayAddr| true;
        let stranger = |_| Some([5; 32]);
        let tick = AtTick {
            set_up: &set_up,
            relays: &relays,
            connected: &connected,
            key_at: &stranger,
        };
        let itself: Vec<bool> = relays
            .iter()
            .map(|r| connected_as_itself(&tick, r))
            .collect();
        assert_eq!(itself, [true, true]);
        let peer = Some(NodeId([5; 32]));
        let one = one_relay_each(&set_up, &[peer.clone(), peer, None], &relays, &|_| {
            Some(here)
        });
        assert_eq!(one, [OneRelay::Itself, OneRelay::Itself, OneRelay::Itself]);
        // The key given to the third answers there.
        let keyed = |_| Some([1; 32]);
        let tick = AtTick {
            key_at: &keyed,
            ..tick
        };
        let itself: Vec<bool> = relays
            .iter()
            .map(|r| connected_as_itself(&tick, r))
            .collect();
        assert_eq!(itself, [false, false]);
        let peer = Some(NodeId([1; 32]));
        let one = one_relay_each(
            &set_up,
            &[peer.clone(), peer.clone(), peer],
            &relays,
            &|_| Some(here),
        );
        assert_eq!(
            one,
            [
                OneRelay::KeylessAt(2),
                OneRelay::KeylessAt(2),
                OneRelay::Itself
            ]
        );
    }

    /// A default relay named without a key takes the key compiled into the
    /// node (decision 2026-10-17 §1), so it is a relay given a key: another
    /// name given that key is the same relay, and a name given no key at
    /// its address is not. A default relay named with no key is never at
    /// another's address as one given none is.
    #[test]
    fn a_default_relay_named_without_a_key_takes_the_compiled_key() {
        use cordelia_network::bootstrap::{default_relay_key, relays_dialled};
        let default = cordelia_core::protocol::FALLBACK_PEERS[0].to_string();
        let its_key = cordelia_core::protocol::FALLBACK_PEER_KEYS[0].to_string();
        let set_up = relays_dialled(
            "personal",
            &[
                (default.clone(), None),
                ("mine.example:9474".into(), Some(its_key)),
                ("keyless.example:9474".into(), None),
            ],
        )
        .unwrap();
        assert_eq!(set_up[0].key, default_relay_key(&default));
        assert!(set_up[0].key.is_some());
        let shared = std::net::SocketAddr::from(([127, 0, 0, 1], 9474));
        let listed = resolved_at(&set_up, &[shared; 3]);
        let one = one_relay_each(&set_up, &[None, None, None], &listed, &|_| None);
        assert_eq!(
            one,
            [
                OneRelay::Itself,
                OneRelay::SameAs(0),
                OneRelay::KeylessAt(0),
            ]
        );
    }

    /// The relays of `set_up`, whose names resolve to `at`, one address each.
    fn resolved_at(
        set_up: &[cordelia_network::bootstrap::Relay],
        at: &[std::net::SocketAddr],
    ) -> Vec<cordelia_network::bootstrap::RelayAddr> {
        let listed = set_up.iter().zip(at);
        let listed = listed.map(|(relay, addr)| cordelia_network::bootstrap::RelayAddr {
            host: relay.host.clone(),
            addr: *addr,
            other: None,
            key: relay.key,
        });
        listed.collect()
    }

    /// A configured relay at `addr`, with the key `key`.
    fn relay_at(host: &str, addr: &str, key: u8) -> cordelia_network::bootstrap::RelayAddr {
        cordelia_network::bootstrap::RelayAddr {
            host: host.into(),
            addr: addr.parse().unwrap(),
            other: None,
            key: Some([key; 32]),
        }
    }

    /// A tick of the dial loop at `now`, with no other relay connected
    /// unless `any_connected`, and room for a dial.
    fn tick_at(now: std::time::Instant, any_connected: bool) -> Tick {
        Tick {
            now,
            settled: std::time::Duration::from_secs(10),
            secs: 10,
            any_connected,
            busy: false,
        }
    }

    /// Whether a relay's turn dials it.
    fn is_dialled(turn: Turn) -> bool {
        matches!(turn, Turn::Dials(_))
    }

    /// A dial ends for the relays it was begun for, whatever the lookups
    /// did to the list of addresses meanwhile (decision 2026-10-19 §1): a
    /// relay whose address moved, or whose name stopped resolving, while
    /// its dial was in flight is a dial that failed, ended once, and it
    /// comes to a class: out of reach, five minutes on.
    #[test]
    fn a_dial_ends_for_the_relays_it_was_begun_for() {
        use cordelia_api::state::{Class, Holds};
        let b = relay_at("b.example:9474", "127.0.0.1:9474", 2);
        let tried = tried_relay(&b);
        for (answered, moved) in [(true, true), (true, false), (false, true), (false, false)] {
            let (reach, clock) = reach_of(&[(&tried, Holds::Lacks)]);
            let mut tries: std::collections::HashMap<TriedRelay, RelayTry> = Default::default();
            let mut dialling = Dialling::default();
            let now = std::time::Instant::now();
            let dials = is_dialled(relay_tick(
                &mut tries,
                &mut dialling,
                (std::slice::from_ref(&b), &b),
                &|_| false,
                tick_at(now, false),
                Some(&reach),
            ));
            assert!(dials);
            assert_eq!(dialling.dials[0].relays, std::slice::from_ref(&tried));
            // A lookup moves its address, or drops its name.
            let now_listed = match moved {
                true => vec![relay_at("b.example:9474", "127.0.0.1:9475", 2)],
                false => Vec::new(),
            };
            match answered {
                true => {
                    let (answers, refused) = dial_answered(
                        &mut tries,
                        &mut dialling,
                        (&[], &now_listed),
                        (b.addr, &[2; 32]),
                        (10, false),
                        Some(&reach),
                    );
                    assert!(answers.is_empty() && refused.is_empty());
                }
                false => dial_errored(
                    &mut tries,
                    &mut dialling,
                    (&[], &now_listed),
                    vec![(b.addr, "timed out".into(), DialEnd::TimedOut)],
                    (10, false),
                    Some(&reach),
                ),
            }
            assert!(dialling.dials.is_empty());
            assert_eq!(tries[&tried].failures, 1, "ended once");
            clock.run_ahead(std::time::Duration::from_secs(
                cordelia_core::protocol::OUT_OF_REACH_SECS,
            ));
            reach.failed(&reach_id(&tried));
            let of = reach.of(&reach_id(&tried));
            assert_eq!(of.class, Some(Class::OutLacking), "{answered} {moved}");
        }
    }

    /// A relay whose dial ended since the two speak no version that both know
    /// (decision 2026-12-24 (no clean break), rule 8) is listed so, with what
    /// to do: to update this device, or the relay, where it is not one that
    /// comes with Cordelia, by its name or its key. Any other failure keeps
    /// its own words, and so does this one once the relay is connected.
    #[test]
    fn a_relay_of_another_version_is_listed_with_what_to_do() {
        use cordelia_core::protocol::FALLBACK_PEERS;
        use cordelia_network::bootstrap::{Relay, default_relay_key};
        use cordelia_network::connection::ConnectionError;
        use cordelia_network::handshake::HandshakeError;
        let of = |e: HandshakeError| DialEnd::of(&ConnectionError::Handshake(e));
        assert_eq!(
            of(HandshakeError::IncompatibleVersion),
            DialEnd::AnotherVersion
        );
        assert_eq!(of(HandshakeError::Rejected("clock skew")), DialEnd::Failed);

        let default = FALLBACK_PEERS[0];
        let key = default_relay_key(default).unwrap();
        let named =
            |host: &str, key: Option<[u8; 32]>, last: u8| cordelia_network::bootstrap::RelayAddr {
                host: host.into(),
                addr: std::net::SocketAddr::from(([127, 0, 0, last], 9474)),
                other: None,
                key,
            };
        let apart = "This relay and this device run versions that do not work together. Update \
                     Cordelia on this device";
        for (relay, says) in [
            (named(default, Some(key), 1), format!("{apart}.")),
            (named("192.0.2.1:9474", Some(key), 2), format!("{apart}.")),
            (
                named("relay.example.org:9474", None, 3),
                format!("{apart}, or on the relay."),
            ),
        ] {
            let set_up = [Relay {
                host: relay.host.clone(),
                key: relay.key,
            }];
            let resolved = std::slice::from_ref(&relay);
            let mut tries: std::collections::HashMap<TriedRelay, RelayTry> = Default::default();
            let mut ends = |ended: DialEnd| {
                dial_errored(
                    &mut tries,
                    &mut Dialling::default(),
                    (&set_up, resolved),
                    vec![(relay.addr, "handshake error: x".into(), ended)],
                    (10, false),
                    None,
                );
                let listed = |connected: bool| {
                    relay_snapshots(
                        &set_up,
                        resolved,
                        (&tries, &Dialling::default()),
                        &[],
                        &|_| connected,
                    )
                    .pop()
                    .unwrap()
                };
                (listed(false), listed(true))
            };
            let (not, connected) = ends(DialEnd::AnotherVersion);
            assert_eq!(not.error, Some(says));
            assert_eq!(
                (not.state.as_str(), not.another_version),
                ("unreachable", true)
            );
            assert_eq!((connected.error, connected.another_version), (None, false));
            let (failed, _) = ends(DialEnd::Failed);
            assert_eq!(failed.error.as_deref(), Some("handshake error: x"));
            assert!(!failed.another_version);
        }
    }

    /// A failed dial is credited as a timeout, which ends a wake's wait
    /// for the relay, only where it timed out and the relay is still at
    /// the address dialled (decision 2026-10-24 (removal), section 8; the
    /// review of the removal build into main, its M2 and its lows on the
    /// wake): another key answering is recorded as that, and a relay whose
    /// address moved while it was dialled is credited no timeout.
    #[test]
    fn a_failed_dial_counts_for_the_wake_only_where_it_timed_out_at_the_relays_address() {
        use cordelia_api::state::Holds;
        let b = relay_at("b.example:9474", "127.0.0.1:9474", 2);
        let tried = tried_relay(&b);
        for (ended, moved, counts) in [
            (DialEnd::TimedOut, false, true),
            (DialEnd::TimedOut, true, false),
            (DialEnd::AnotherKey([3; 32]), false, false),
            (DialEnd::AnotherVersion, false, false),
            (DialEnd::Failed, false, false),
        ] {
            let (reach, clock) = reach_of(&[(&tried, Holds::Lacks)]);
            let since = clock.now();
            let mut tries: std::collections::HashMap<TriedRelay, RelayTry> = Default::default();
            let mut dialling = Dialling::default();
            let dials = is_dialled(relay_tick(
                &mut tries,
                &mut dialling,
                (std::slice::from_ref(&b), &b),
                &|_| false,
                tick_at(std::time::Instant::now(), false),
                Some(&reach),
            ));
            assert!(dials);
            let now_listed = match moved {
                true => vec![relay_at("b.example:9474", "127.0.0.1:9475", 2)],
                false => vec![b.clone()],
            };
            dial_errored(
                &mut tries,
                &mut dialling,
                (&[], &now_listed),
                vec![(b.addr, "it ended".into(), ended)],
                (10, true),
                Some(&reach),
            );
            assert_eq!(
                reach.dial_failed_since(&tried.0, since),
                counts,
                "{ended:?}, moved {moved}"
            );
            let wrong_key = matches!(ended, DialEnd::AnotherKey(_));
            assert_eq!(tries[&tried].wrong_key, wrong_key, "{ended:?}");
            if wrong_key {
                assert_eq!(tries[&tried].error.as_deref(), Some(ANOTHER_KEY_ANSWERED));
            }
        }
    }

    // ── A relay with two addresses (decision 2026-12-31) ────────────

    const FOUR: &str = "203.0.113.7:9474";
    const SIX: &str = "[2001:db8::7]:9474";

    /// A relay given the key `key`, with the addresses `first` and `other`.
    fn relay_at_both(
        host: &str,
        first: &str,
        other: &str,
        key: u8,
    ) -> cordelia_network::bootstrap::RelayAddr {
        cordelia_network::bootstrap::RelayAddr {
            other: Some(other.parse().unwrap()),
            ..relay_at(host, first, key)
        }
    }

    /// `relay` as the configuration names it.
    fn named_as(
        relay: &cordelia_network::bootstrap::RelayAddr,
    ) -> cordelia_network::bootstrap::Relay {
        cordelia_network::bootstrap::Relay {
            host: relay.host.clone(),
            key: relay.key,
        }
    }

    /// The addresses that `relay` is dialled at now, among `relays`, of which
    /// those that `connected` says are.
    fn dials(
        tries: &mut std::collections::HashMap<TriedRelay, RelayTry>,
        dialling: &mut Dialling,
        relays: &[cordelia_network::bootstrap::RelayAddr],
        relay: &cordelia_network::bootstrap::RelayAddr,
        connected: &dyn Fn(&cordelia_network::bootstrap::RelayAddr) -> bool,
        reach: Option<&cordelia_node::device_entries::Reach>,
    ) -> Vec<String> {
        // Any wait that a failure set is over.
        let now = std::time::Instant::now() + std::time::Duration::from_secs(3600);
        let turn = relay_tick(
            tries,
            dialling,
            (relays, relay),
            connected,
            tick_at(now, false),
            reach,
        );
        match turn {
            Turn::Dials(dial) => dial.tried.iter().map(|at| at.to_string()).collect(),
            _ => Vec::new(),
        }
    }

    /// **One dial tries both addresses, and is one dial** (decision
    /// 2026-12-31, rule 2): the relay has one failure and one wait, whichever
    /// of them failed how. **It timed out only where each did,** in either
    /// order, and a wake waits on for a relay that refused at one of them.
    #[test]
    fn a_dial_of_two_addresses_is_one_dial_and_timed_out_only_where_each_did() {
        use DialEnd::{Failed, TimedOut};
        use cordelia_api::state::Holds;
        let b = relay_at_both("b.example:9474", FOUR, SIX, 2);
        let id = tried_relay(&b);
        let relays = std::slice::from_ref(&b);
        for (four, six, counts) in [
            (TimedOut, TimedOut, true),
            (Failed, TimedOut, false),
            (TimedOut, Failed, false),
            (Failed, Failed, false),
        ] {
            let (reach, clock) = reach_of(&[(&id, Holds::Lacks)]);
            let since = clock.now();
            let (mut tries, mut dialling) = (Default::default(), Dialling::default());
            let none = |_: &cordelia_network::bootstrap::RelayAddr| false;
            let at = dials(&mut tries, &mut dialling, relays, &b, &none, Some(&reach));
            assert_eq!(at, [FOUR, SIX]);
            assert_eq!((dialling.dials.len(), dialling.second_addresses()), (1, 1));
            let ended = [(b.addr, four), (b.other.unwrap(), six)];
            let ended = ended.map(|(at, end)| (at, "it ended".to_string(), end));
            dial_errored(
                &mut tries,
                &mut dialling,
                (&[named_as(&b)], relays),
                ended.to_vec(),
                (10, false),
                Some(&reach),
            );
            assert!(dialling.dials.is_empty());
            assert_eq!(tries[&id].failures, 1, "one dial");
            assert_eq!(wait_after(&tries[&id]), 10, "one wait");
            let failed = reach.dial_failed_since(&id.0, since);
            assert_eq!(failed, counts, "{four:?} {six:?}");
        }
    }

    /// A lookup that changes a relay's addresses while it is dialled (decision
    /// 2026-12-31, rule 2): the dial timed out for it only where it tried each
    /// address that the relay has now. A spoofed lookup so ends no wait.
    #[test]
    fn a_dial_counts_as_timed_out_only_for_the_addresses_that_it_had() {
        use cordelia_api::state::Holds;
        let b = relay_at_both("b.example:9474", FOUR, SIX, 2);
        let id = tried_relay(&b);
        for (now_at, counts) in [
            (relay_at_both(&b.host, SIX, FOUR, 2), true),
            (relay_at(&b.host, FOUR, 2), true),
            (relay_at_both(&b.host, "192.0.2.1:9474", SIX, 2), false),
            (relay_at(&b.host, "192.0.2.1:9474", 2), false),
        ] {
            let (reach, clock) = reach_of(&[(&id, Holds::Lacks)]);
            let since = clock.now();
            let (mut tries, mut dialling) = (Default::default(), Dialling::default());
            let (before, none) = (std::slice::from_ref(&b), |_: &_| false);
            dials(&mut tries, &mut dialling, before, &b, &none, Some(&reach));
            let ended = b
                .addresses()
                .map(|at| (at, "timed out".to_string(), DialEnd::TimedOut));
            dial_errored(
                &mut tries,
                &mut dialling,
                (&[named_as(&b)], std::slice::from_ref(&now_at)),
                ended.collect(),
                (10, false),
                Some(&reach),
            );
            assert_eq!(tries[&id].failures, 1);
            assert_eq!(reach.dial_failed_since(&id.0, since), counts, "{now_at:?}");
        }
    }

    /// The dial itself, over QUIC (decision 2026-12-31, rule 2): where the
    /// first address does not connect, the second is tried at once, and the
    /// connection says which it was made at. Where neither does, each is said
    /// with its end.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_dial_tries_the_second_address_where_the_first_does_not_connect() {
        within(
            "a_dial_tries_the_second_address_where_the_first_does_not_connect",
            30,
            async {
                use cordelia_network::bootstrap::RelayAddr;
                use cordelia_network::{connection, transport};
                let end = |seed: u8, at: &str| {
                    let id = cordelia_crypto::identity::NodeIdentity::from_seed([seed; 32]);
                    let id = std::sync::Arc::new(id.unwrap());
                    let end: connection::Sockets = match at {
                        "" => transport::Dialler::anywhere(&id).unwrap().into(),
                        at => transport::create_endpoint(&id, at.parse().unwrap())
                            .unwrap()
                            .into(),
                    };
                    connection::ConnectionManager::new(id, end, vec![], 9474)
                };
                let node = end(41, "");
                let (relay, stranger) = (end(42, "[::1]:0"), end(43, "127.0.0.1:0"));
                let accepts = |end: &connection::ConnectionManager| {
                    let (endpoint, ctx) = (end.listener().unwrap(), end.connect_context());
                    tokio::spawn(async move {
                        let mut kept = Vec::new();
                        while let Some(incoming) = endpoint.accept().await {
                            kept.push(connection::inbound_accept(&ctx, incoming).await.ok());
                        }
                    })
                };
                let serving = [accepts(&relay), accepts(&stranger)];
                let configured = |key: [u8; 32]| RelayAddr {
                    host: "relay.test:9474".into(),
                    addr: stranger.local_addr().unwrap(),
                    other: relay.local_addr(),
                    key: Some(key),
                };
                let key_of = |end: &connection::ConnectionManager| end.connect_context().public_key;
                let dial = |to: RelayAddr| {
                    let ctx = node.connect_context();
                    async move {
                        let dial = Dial::of(std::slice::from_ref(&to), &to, &|_| false);
                        dial_configured(&ctx, &to, &dial).await
                    }
                };
                let outcome = dial(configured(key_of(&relay))).await;
                let outcome = outcome.unwrap_or_else(|ended| panic!("{ended:?}"));
                assert_eq!(outcome.addr, relay.local_addr().unwrap());
                // The key of neither: each address ended, in order.
                let ended = dial(configured([9; 32])).await.err().unwrap();
                let ended: Vec<_> = ended.iter().map(|(at, _, end)| (*at, *end)).collect();
                let of = |end: &connection::ConnectionManager| {
                    let at = end.local_addr().unwrap();
                    (at, DialEnd::AnotherKey(key_of(end)))
                };
                assert_eq!(ended, [of(&stranger), of(&relay)]);
                serving.iter().for_each(|serving| serving.abort());
            },
        )
        .await;
    }

    /// A wake, second by second, with the dial loop's own turns
    /// ([`relay_turns`]): at which second of the wake the relay that answers
    /// with the key `[2; 32]` is asked, where it is. `relays` have failed for
    /// long, and are all down as the device wakes, but for one more, which is
    /// connected. A dial of the one at `dialled` is in flight, and began at
    /// `began`, before the wake. No IPv6 works here. The relay is up at FOUR
    /// from the eighth second. A dial at an address sends its last packet
    /// seven seconds after it began, and times out after ten.
    fn asked_in_a_wake(
        relays: &[cordelia_network::bootstrap::RelayAddr],
        (dialled, began): (usize, i64),
    ) -> Option<i64> {
        use cordelia_core::protocol::{STREAM_TIMEOUT_SECS, WAKE_WAIT_SECS};
        const UP_FROM: i64 = 8;
        const LAST_PACKET: i64 = 7;
        let up = relay_at("up.example:9474", "192.0.2.9:9474", 9);
        let (first, mut relays) = (relays[dialled].clone(), relays.to_vec());
        relays.push(up);
        let set_up: Vec<_> = relays.iter().map(named_as).collect();
        // How a dial goes that begins at `begins`: when it ends, and how each
        // address did, or none where the relay is reached. Its key must be one
        // of those that may answer.
        let goes = |dial: &Dial, mut begins: i64| {
            let keys = dial.keys_to_answer().unwrap();
            let mut ended = Vec::new();
            for at in &dial.tried {
                let answers = begins.max(UP_FROM);
                if at.is_ipv4() && answers <= begins + LAST_PACKET {
                    begins = answers;
                    if keys.contains(&[2; 32]) {
                        return (begins, None);
                    }
                    ended.push((*at, String::new(), DialEnd::AnotherKey([2; 32])));
                } else {
                    begins += STREAM_TIMEOUT_SECS as i64;
                    ended.push((*at, String::new(), DialEnd::TimedOut));
                }
            }
            (begins, Some(ended))
        };
        // Past any wait that a failure sets but the longest.
        let base = std::time::Instant::now() + std::time::Duration::from_secs(60);
        let at_second = |second: i64| match u64::try_from(second) {
            Ok(after) => base + std::time::Duration::from_secs(after),
            Err(_) => base - std::time::Duration::from_secs(second.unsigned_abs()),
        };
        let mut tries: std::collections::HashMap<TriedRelay, RelayTry> = Default::default();
        for relay in &relays {
            let tried = tries.entry(tried_relay(relay)).or_default();
            tried.failures = 9;
            tried.next_try = Some(base + std::time::Duration::from_secs(900));
            tried.last_tried = Some(at_second(-50));
        }
        tries.get_mut(&tried_relay(&first)).unwrap().last_tried = Some(at_second(began));
        let connected = |relay: &cordelia_network::bootstrap::RelayAddr| relay.key == Some([9; 32]);
        let dial = Dial::of(&relays, &first, &connected);
        let mut in_flight: std::collections::HashSet<_> = dial.tried.iter().copied().collect();
        let mut dials = vec![goes(&dial, began)];
        let mut dialling = Dialling::default();
        dialling.dials.push(dial);
        let mut wake = WakeDials::default();
        wake.woke(&relays, base);
        let at = AtTick {
            set_up: &set_up,
            relays: &relays,
            connected: &connected,
            key_at: &|_| None,
        };
        for second in 0..WAKE_WAIT_SECS as i64 {
            let (over, still): (Vec<_>, Vec<_>) =
                dials.into_iter().partition(|(ends, _)| *ends <= second);
            dials = still;
            for (ends, ended) in over {
                let Some(ended) = ended else {
                    return Some(ends);
                };
                for (at, ..) in &ended {
                    in_flight.remove(at);
                }
                dial_errored(
                    &mut tries,
                    &mut dialling,
                    (&set_up, &relays),
                    ended,
                    (10, true),
                    None,
                );
            }
            let turns = relay_turns(
                &mut tries,
                (&mut dialling, &mut in_flight),
                &mut wake,
                &at,
                (at_second(second), 10),
                None,
            );
            let begun = turns.dials.iter();
            dials.extend(begun.map(|(_, dial)| goes(dial, second)));
        }
        None
    }

    /// **A relay that comes back at IPv4 while its dead IPv6 address is tried
    /// is asked within the wake** (the review of decision 2026-12-31, its
    /// finding 1; decision 2026-10-24 (removal), section 8), whenever the dial
    /// began that is in flight as the device wakes.
    #[test]
    fn a_relay_that_comes_back_at_ipv4_is_asked_within_the_wake() {
        for began in -19..=0 {
            let relay = relay_at_both("a.example:9474", FOUR, SIX, 2);
            let asked = asked_in_a_wake(&[relay], (0, began));
            assert!(asked.is_some(), "not asked, its dial began at {began} s");
        }
    }

    /// **Two entries with the same addresses, each given a key, have one dial**
    /// (decision 2026-12-31, rule 2). One relay is listed twice, as in a key's
    /// rotation. Whichever of the two is listed first, and whichever one's dial
    /// is in flight as the device wakes, whenever it began, the relay is asked
    /// within twenty seconds. With a dial for each, the one dialled last would
    /// wait for the other's: up to 30 seconds, where the wake ends.
    #[test]
    fn an_old_key_does_not_hold_the_new_one_back_through_a_wake() {
        let entry = |key| relay_at_both("relay.example:9474", FOUR, SIX, key);
        let (old, new) = (entry(1), entry(2));
        for relays in [[old.clone(), new.clone()], [new, old]] {
            for (dialled, began) in (0..2).flat_map(|n| (-19..=0).map(move |began| (n, began))) {
                let asked = asked_in_a_wake(&relays, (dialled, began));
                assert!(
                    asked.is_some_and(|at| (8..=20).contains(&at)),
                    "{asked:?}: listed {:?}, and the dial of {dialled} began at {began}",
                    relays.each_ref().map(|relay| relay.key.unwrap()[0])
                );
            }
        }
    }

    /// **The relay that was tried the longest ago has its turn first**
    /// (decision 2026-12-31, rule 3). Two relays share one address of their
    /// two, where the key of the second answers, and wait for each other. As
    /// the device wakes, a dial of the first is in flight. In the order of the
    /// configuration it would be dialled again when that ends, and hold the
    /// shared address to the end of the wake. The second is asked within it,
    /// whenever that dial began.
    #[test]
    fn a_shared_address_is_not_held_by_one_relay_through_a_wake() {
        let first = relay_at_both("first.example:9474", FOUR, SIX, 1);
        let second = relay_at_both("second.example:9474", FOUR, "[2001:db8::8]:9474", 2);
        for began in -19..=0 {
            let asked = asked_in_a_wake(&[first.clone(), second.clone()], (0, began));
            assert!(asked.is_some(), "not asked, the first's began at {began}");
        }
    }

    /// For which relays one dial is made (decision 2026-12-31, rule 2): those
    /// given keys that have the same two addresses, in either order, and are
    /// not connected. Their keys may answer, and no other. Not one that shares
    /// one address of two, nor one given no key, nor one that is connected.
    #[test]
    fn a_dial_of_two_addresses_is_for_each_keyed_relay_with_the_same_ones() {
        let (old, new) = (
            relay_at_both("old.example:9474", FOUR, SIX, 1),
            relay_at_both("new.example:9474", SIX, FOUR, 2),
        );
        let keyless = cordelia_network::bootstrap::RelayAddr {
            key: None,
            ..relay_at_both("keyless.example:9474", FOUR, SIX, 0)
        };
        let relays = [
            old.clone(),
            new.clone(),
            keyless.clone(),
            relay_at_both("shares.example:9474", FOUR, "[2001:db8::8]:9474", 3),
            relay_at("four.example:9474", FOUR, 4),
        ];
        let none = |_: &cordelia_network::bootstrap::RelayAddr| false;
        let both = vec![tried_relay(&old), tried_relay(&new)];
        for relay in [&old, &new] {
            let dial = Dial::of(&relays, relay, &none);
            assert_eq!(dial.relays, both);
            assert_eq!(dial.keys_to_answer(), Some(vec![[1; 32], [2; 32]]));
            assert!(relays[..2].iter().all(|relay| dial.ends_for(relay)));
            assert!(!relays[2..].iter().any(|relay| dial.ends_for(relay)));
        }
        let dial = Dial::of(&relays, &keyless, &none);
        assert_eq!(dial.relays, [tried_relay(&keyless)]);
        assert_eq!(dial.keys_to_answer(), None);
        // The new key is connected: the old one's dial is its own alone.
        let connected = |relay: &cordelia_network::bootstrap::RelayAddr| relay.key == new.key;
        let dial = Dial::of(&relays, &old, &connected);
        assert_eq!(dial.keys_to_answer(), Some(vec![[1; 32]]));
        assert_eq!(dial.tried, [old.addr]);
    }

    /// A dial for two relays that the key of one answered at the first address
    /// (decision 2026-12-31, rule 2): the other did not fail by it, since its
    /// second address was not tried. It is due still, and is dialled there at
    /// the next tick, for itself alone. Then it failed, and both are said.
    #[test]
    fn a_relay_is_dialled_at_its_second_address_where_another_answered_at_the_first() {
        let entry = |key| relay_at_both("relay.example:9474", FOUR, SIX, key);
        let (old, new) = (entry(1), entry(2));
        let relays = [old.clone(), new.clone()];
        let set_up = relays.each_ref().map(named_as);
        let (mut tries, mut dialling) = (std::collections::HashMap::new(), Dialling::default());
        let now = std::time::Instant::now();
        let turn = |tries: &mut _, dialling: &mut _, connected: &dyn Fn(&_) -> bool| {
            let tick = tick_at(now, false);
            match relay_tick(tries, dialling, (&relays, &old), connected, tick, None) {
                Turn::Dials(dial) => (dial.tried.clone(), dial.keys_to_answer().unwrap()),
                turn => panic!("{turn:?}"),
            }
        };
        let (tried, keys) = turn(&mut tries, &mut dialling, &|_| false);
        assert_eq!((tried.len(), keys.len()), (2, 2));
        let (answers, refused) = dial_answered(
            &mut tries,
            &mut dialling,
            (&set_up, &relays),
            (old.addr, &[2; 32]),
            (10, false),
            None,
        );
        assert_eq!((answers, refused), (vec![new], vec![old.clone()]));
        assert_eq!(tries[&tried_relay(&old)].failures, 0);

        let connected = |relay: &cordelia_network::bootstrap::RelayAddr| relay.key == Some([2; 32]);
        let (tried, keys) = turn(&mut tries, &mut dialling, &connected);
        assert_eq!((tried, keys), (vec![old.other.unwrap()], vec![[1; 32]]));
        dial_errored(
            &mut tries,
            &mut dialling,
            (&set_up, &relays),
            vec![(old.other.unwrap(), "timed out".into(), DialEnd::TimedOut)],
            (10, true),
            None,
        );
        let failed = &tries[&tried_relay(&old)];
        assert_eq!((failed.failures, failed.wrong_key), (1, true));
        assert_eq!(
            dialling.says_of(&tried_relay(&old)).unwrap(),
            format!("{FOUR} another key answered, {SIX} timed out")
        );
    }

    /// The turns of a tick, in their order (decision 2026-12-31, rule 3): a
    /// relay never tried first, then the one tried the longest ago. **There is
    /// one dial at an address at a time:** of two relays that share one address
    /// of their two, the first is dialled, and the other waits, though its
    /// first address is its own.
    #[test]
    fn the_turns_go_by_the_last_try_with_one_dial_at_an_address() {
        let named = |host: &str, last: u8, key: u8| {
            let (four, six) = (
                format!("192.0.2.{last}:9474"),
                format!("[2001:db8::{last}]:9474"),
            );
            relay_at_both(host, &four, &six, key)
        };
        let (just, never, long) = (
            named("just.example:9474", 1, 1),
            named("never.example:9474", 2, 2),
            named("long.example:9474", 3, 3),
        );
        // It shares its IPv6 address with the one that was never tried.
        let shares = cordelia_network::bootstrap::RelayAddr {
            other: never.other,
            ..named("shares.example:9474", 4, 4)
        };
        let relays = [just.clone(), shares.clone(), never.clone(), long.clone()];
        let now = std::time::Instant::now() + std::time::Duration::from_secs(3600);
        let mut tries: std::collections::HashMap<TriedRelay, RelayTry> = Default::default();
        for (relay, ago) in [(&just, 20), (&shares, 30), (&long, 40)] {
            let last = now - std::time::Duration::from_secs(ago);
            tries_entry(&mut tries, relay).last_tried = Some(last);
        }
        let set_up = relays.each_ref().map(named_as);
        let at = AtTick {
            set_up: &set_up,
            relays: &relays,
            connected: &|_| false,
            key_at: &|_| None,
        };
        let (mut dialling, mut in_flight) = (Dialling::default(), Default::default());
        let turns = relay_turns(
            &mut tries,
            (&mut dialling, &mut in_flight),
            &mut WakeDials::default(),
            &at,
            (now, 10),
            None,
        );
        let hosts: Vec<&str> = turns
            .dials
            .iter()
            .map(|(relay, _)| relay.host.as_str())
            .collect();
        assert_eq!(
            hosts,
            [
                "never.example:9474",
                "long.example:9474",
                "just.example:9474"
            ]
        );
        assert_eq!((in_flight.len(), dialling.dials.len()), (6, 3));
        assert_eq!(tries[&tried_relay(&never)].last_tried, Some(now));
    }

    /// **A relay whose name failed in a lookup is owed its dial in a wake**
    /// (decision 2026-12-31, rule 8; the review of its build, finding 1). Both
    /// relays were away, and the names were looked up as the network came
    /// back: one failed. It is in the list still, at its last addresses, so
    /// the wake has it dialled at once, whatever wait was set.
    #[test]
    fn a_relay_whose_name_failed_in_a_lookup_is_dialled_in_a_wake() {
        let (a, b) = (
            relay_at_both("a.example:9474", FOUR, SIX, 1),
            relay_at("b.example:9474", "192.0.2.1:9474", 2),
        );
        let addrs = RelayAddrs::default();
        assert!(addresses_found(&addrs, &[a.clone(), b.clone()]).is_some());
        assert_eq!(addresses_found(&addrs, std::slice::from_ref(&b)), None);
        let relays = addrs.read().unwrap().to_vec();
        let now = std::time::Instant::now();
        let mut tries: std::collections::HashMap<TriedRelay, RelayTry> = Default::default();
        tries_entry(&mut tries, &a).failed("timed out".into(), false, 900, true);
        let mut wake = WakeDials::default();
        wake.woke(&relays, now);
        // B is the relay that the device reached.
        let connected = |relay: &cordelia_network::bootstrap::RelayAddr| relay.key == b.key;
        let set_up = [named_as(&a), named_as(&b)];
        let at = AtTick {
            set_up: &set_up,
            relays: &relays,
            connected: &connected,
            key_at: &|_| None,
        };
        let turns = relay_turns(
            &mut tries,
            (&mut Dialling::default(), &mut Default::default()),
            &mut wake,
            &at,
            (now, 10),
            None,
        );
        let dial = Dial::of(&relays, &a, &connected);
        assert_eq!(dial.tried, a.addresses().collect::<Vec<_>>());
        assert_eq!(turns.dials, [(a, dial)]);
    }

    /// **An address where another relay's connection is open is left out of
    /// the dial, and no more** (decision 2026-12-31, rule 3; the review's
    /// finding 5). Relay A is connected at the address that B's name gives
    /// too. B is dialled at the other one, again and again as it fails, and is
    /// passed over never. The shared address has another key, which its status
    /// says. A relay that has the shared address alone is passed over. One with
    /// both of A's, as with an old key, is dialled where nobody is connected.
    #[test]
    fn an_address_where_another_relay_is_connected_is_left_out_of_the_dial() {
        use cordelia_api::state::{Holds, Tried};
        let a = relay_at("a.example:9474", SIX, 1);
        let b = relay_at_both("b.example:9474", FOUR, SIX, 2);
        let relays = [a.clone(), b.clone()];
        let set_up = [named_as(&a), named_as(&b)];
        let id = tried_relay(&b);
        let connected = |relay: &cordelia_network::bootstrap::RelayAddr| relay.key == Some([1; 32]);
        let (reach, clock) = reach_of(&[(&id, Holds::Lacks)]);
        let (mut tries, mut dialling) = (Default::default(), Dialling::default());
        for failures in 1..=3 {
            let since = clock.now();
            let at = dials(
                &mut tries,
                &mut dialling,
                &relays,
                &b,
                &connected,
                Some(&reach),
            );
            assert_eq!(at, [FOUR]);
            dial_errored(
                &mut tries,
                &mut dialling,
                (&set_up, &relays),
                vec![(b.addr, "timed out".into(), DialEnd::TimedOut)],
                (10, true),
                Some(&reach),
            );
            assert_eq!(tries[&id].failures, failures);
            assert!(
                reach.dial_failed_since(&id.0, since),
                "each it tried timed out"
            );
        }
        let peers = [Some(NodeId([1; 32])), None];
        let one = one_relay_each(&set_up, &peers, &relays, &|_| Some(a.addr));
        assert_eq!(one, [OneRelay::Itself, OneRelay::Itself]);
        let listed = relay_snapshots(&set_up, &relays, (&tries, &dialling), &one, &connected);
        assert_eq!(
            (listed[1].state.as_str(), listed[1].error.as_deref()),
            (
                "wrong key",
                Some("203.0.113.7:9474 timed out, [2001:db8::7]:9474 another key answered")
            )
        );
        assert_eq!(listed[1].tried, Tried::Dialled);

        // A third, at the one address alone where A is connected.
        let c = relay_at("c.example:9474", SIX, 3);
        let relays = [a.clone(), c.clone()];
        assert!(passed_over(&relays, &c, &connected, None));
        let set_up = [named_as(&a), named_as(&c)];
        let one = one_relay_each(&set_up, &peers, &relays, &|_| Some(a.addr));
        assert_eq!(one, [OneRelay::Itself, OneRelay::WrongKeyAt(0)]);
        let none = (&Default::default(), &Dialling::default());
        let listed = relay_snapshots(&set_up, &relays, none, &one, &connected);
        let said = "[2001:db8::7]:9474 another key answered";
        assert_eq!(
            (listed[1].error.as_deref(), listed[1].tried),
            (Some(said), Tried::NotDialled)
        );

        // An old key beside the new one, whose relay is connected at IPv4.
        let (new, old) = (
            relay_at_both("new.example:9474", FOUR, SIX, 1),
            relay_at_both("old.example:9474", FOUR, SIX, 2),
        );
        let relays = [new, old];
        assert_eq!(to_dial(&relays, &relays[1], &connected), [b.other.unwrap()]);
    }

    /// **A relay given no key that shares any address with a relay given one is
    /// at its place** (decision 2026-12-31, rule 3; decision 2026-10-17 §1).
    /// While that relay is connected, at whichever of its addresses, the one
    /// given none is dialled nowhere, each tick a failed attempt: at its other
    /// address it would mostly reach that relay again, which would close its
    /// first connection. The status judges it as the dial loop does, and says
    /// what to do. While that relay is not connected, it is dialled, and no
    /// connection is its own. One that shares no address is a relay of its own.
    #[test]
    fn a_relay_given_no_key_that_shares_an_address_with_a_keyed_one_is_passed_over() {
        use cordelia_api::state::Tried;
        let keyed = relay_at_both("keyed.example:9474", FOUR, SIX, 1);
        let (own, other_own) = ("192.0.2.1:9474", "[2001:db8::1]:9474");
        let keyless = |first: &str, other: &str| cordelia_network::bootstrap::RelayAddr {
            key: None,
            ..relay_at_both("keyless.example:9474", first, other, 0)
        };
        for (first, other, beside) in [
            (FOUR, SIX, true),
            (own, SIX, true),
            (FOUR, other_own, true),
            (own, other_own, false),
        ] {
            let relays = [keyed.clone(), keyless(first, other)];
            let set_up = relays.each_ref().map(named_as);
            for at in keyed.addresses() {
                // As the node tells: by its key, or where a connection is open
                // at its first address.
                let connected = |relay: &cordelia_network::bootstrap::RelayAddr| match relay.key {
                    Some(key) => key == [1; 32],
                    None => relay.addr == at,
                };
                assert_eq!(passed_over(&relays, &relays[1], &connected, None), beside);
                let key_at = |addr| (addr == at).then_some([1; 32]);
                let tick = AtTick {
                    set_up: &set_up,
                    relays: &relays,
                    connected: &connected,
                    key_at: &key_at,
                };
                assert!(!connected_as_itself(&tick, &relays[1]));
                // As `one_relay_each_now` finds the peers.
                let reached = (relays[1].addr == at).then_some(NodeId([1; 32]));
                let peers = [Some(NodeId([1; 32])), reached];
                let one = one_relay_each(&set_up, &peers, &relays, &|_| Some(at));
                let none = (&Default::default(), &Dialling::default());
                let listed = relay_snapshots(&set_up, &relays, none, &one, &connected).remove(1);
                let expected = match beside {
                    true => ("unreachable", Some(no_key_at(&keyed.host)), Tried::NoKey),
                    false => ("connecting", None, Tried::Dialled),
                };
                assert_eq!(
                    (listed.state.as_str(), listed.error, listed.tried),
                    expected,
                    "{first} {other} {at}"
                );
            }
            // The keyed relay is not connected.
            let both = relays[1].addresses().collect::<Vec<_>>();
            assert_eq!(to_dial(&relays, &relays[1], &|_| false), both);
            let (answers, _, passed) = answered_at(&set_up, &relays, both[0], &[9; 32]);
            let is = |found: usize| found == 1;
            assert_eq!((is(passed.len()), is(answers.len())), (beside, !beside));
        }
    }

    /// **The status goes by the gravest end, and names each address with its
    /// own** (decision 2026-12-31, rule 9; the review's finding 4). Another key
    /// at IPv4 with IPv6 dead is "wrong key", in either order; so is another
    /// version what to update, before another key.
    #[test]
    fn a_relays_status_says_the_gravest_of_its_addresses_and_names_each() {
        use DialEnd::{AnotherKey, AnotherVersion, Failed, TimedOut};
        let b = relay_at_both("b.example:9474", FOUR, SIX, 2);
        let (set_up, relays) = ([named_as(&b)], [b.clone()]);
        let another = AnotherKey([9; 32]);
        let both = |four: &str, six: &str| format!("{FOUR} {four}, {SIX} {six}");
        let (late, key) = ("timed out", "another key answered");
        for (four, six, state, says) in [
            (TimedOut, TimedOut, "unreachable", both(late, late)),
            (another, TimedOut, "wrong key", both(key, late)),
            (TimedOut, another, "wrong key", both(late, key)),
            (Failed, TimedOut, "unreachable", both("refused", late)),
        ] {
            let (mut tries, mut dialling) = (Default::default(), Dialling::default());
            let mut fails = |four, six| {
                dials(&mut tries, &mut dialling, &relays, &b, &|_| false, None);
                let ended = [(b.addr, four), (b.other.unwrap(), six)];
                let ended = ended.map(|(at, end)| (at, "refused".to_string(), end));
                let listed_as = (&set_up[..], &relays[..]);
                dial_errored(
                    &mut tries,
                    &mut dialling,
                    listed_as,
                    ended.to_vec(),
                    (10, false),
                    None,
                );
                let tried = (&tries, &dialling);
                relay_snapshots(&set_up, &relays, tried, &[], &|_| false).remove(0)
            };
            let listed = fails(four, six);
            assert_eq!((listed.state.as_str(), listed.error), (state, Some(says)));
            assert!(!listed.another_version);
            // Another version at one of them is said before any other end.
            for (four, six) in [(four, AnotherVersion), (AnotherVersion, six)] {
                let listed = fails(four, six);
                assert!(listed.another_version, "{four:?} {six:?}");
                assert_eq!(listed.state, "unreachable");
                assert!(listed.error.unwrap().contains("Update Cordelia"));
            }
        }
    }

    /// A relay whose connection did not last a tick of the governor says at
    /// which address that was, and its turn says that the other one goes first
    /// (decision 2026-12-31, rule 1).
    #[test]
    fn a_relay_whose_connection_did_not_last_says_at_which_address() {
        let b = relay_at_both("b.example:9474", SIX, FOUR, 2);
        let relays = [b.clone()];
        let now = std::time::Instant::now();
        let (mut tries, mut dialling) = (std::collections::HashMap::new(), Dialling::default());
        let mut tick = |tries: &mut _, lasted: u64| {
            let made = tries_entry(tries, &b);
            made.connected_at = Some(now);
            let tick = tick_at(now + std::time::Duration::from_secs(lasted), false);
            relay_tick(tries, &mut dialling, (&relays, &b), &|_| false, tick, None)
        };
        assert_eq!(tick(&mut tries, 1), Turn::DidNotLast);
        assert_eq!(tries[&tried_relay(&b)].failures, 1);
        let lasted = Turn::Dials(Dial::of(&relays, &b, &|_| false));
        tries.clear();
        assert_eq!(tick(&mut tries, 11), lasted);
        assert_eq!(
            dialling.says_of(&tried_relay(&b)).as_deref(),
            Some("[2001:db8::7]:9474 closed the connection at once")
        );
    }

    /// The try of `relay`, made where there is none.
    fn tries_entry<'a>(
        tries: &'a mut std::collections::HashMap<TriedRelay, RelayTry>,
        relay: &cordelia_network::bootstrap::RelayAddr,
    ) -> &'a mut RelayTry {
        tries.entry(tried_relay(relay)).or_default()
    }

    /// There is one dial at an address at a time (decision 2026-12-31, rule
    /// 3): a relay is busy where either of its addresses has one in flight,
    /// and no other relay is for it. A dial of two addresses counts once
    /// against how many may be in flight.
    #[test]
    fn a_relay_is_busy_where_either_of_its_addresses_is_dialled() {
        let both = relay_at_both("a.example:9474", FOUR, SIX, 1);
        let six = relay_at("b.example:9474", SIX, 2);
        let elsewhere = relay_at("c.example:9474", "192.0.2.1:9474", 3);
        let mut dialling = Dialling::default();
        let mut in_flight = std::collections::HashSet::new();
        assert!(!is_busy(&both, &in_flight, &dialling));
        in_flight.insert(both.other.unwrap());
        assert!(is_busy(&both, &in_flight, &dialling));
        assert!(is_busy(&six, &in_flight, &dialling));
        assert!(!is_busy(&elsewhere, &in_flight, &dialling));
        // As many as may be, less one, with two addresses each.
        in_flight.clear();
        for n in 1..=MAX_IN_FLIGHT {
            assert!(!is_busy(&elsewhere, &in_flight, &dialling), "{n}");
            let (first, other) = (format!("192.0.2.9:{n}"), format!("[2001:db8::9]:{n}"));
            let relay = relay_at_both("d.example:9474", &first, &other, 4);
            in_flight.extend(relay.addresses());
            let dial = Dial::of(std::slice::from_ref(&relay), &relay, &|_| false);
            dialling.dials.push(dial);
        }
        assert!(is_busy(&elsewhere, &in_flight, &dialling));
    }

    /// A relay with one address is dialled as it was before it could have two
    /// (decision 2026-12-31): one address in each dial, one failure for each,
    /// and the wait of [`relay_backoff`] after it, to the moment.
    #[test]
    fn a_relay_with_one_address_is_dialled_at_the_pace_that_it_was() {
        let b = relay_at("b.example:9474", FOUR, 2);
        let relays = [b.clone()];
        let (mut tries, mut dialling) = (std::collections::HashMap::new(), Dialling::default());
        for (failures, another) in (1..=12).map(|n| (n, n % 2 == 0)) {
            let before = tries_entry(&mut tries, &b).next_try;
            let due = before.unwrap_or_else(std::time::Instant::now);
            let mut turn = |now| {
                let tick = tick_at(now, another);
                relay_tick(
                    &mut tries,
                    &mut dialling,
                    (&relays, &b),
                    &|_| false,
                    tick,
                    None,
                )
            };
            if before.is_some() {
                assert_eq!(turn(due - std::time::Duration::from_millis(1)), Turn::Waits);
            }
            let dial = Dial {
                relays: vec![tried_relay(&b)],
                ..Dial::at(b.addr)
            };
            assert_eq!(turn(due), Turn::Dials(dial));
            let began = std::time::Instant::now();
            dial_errored(
                &mut tries,
                &mut dialling,
                (&[named_as(&b)], &relays),
                vec![(b.addr, "timed out".into(), DialEnd::TimedOut)],
                (10, another),
                None,
            );
            let tried = &tries[&tried_relay(&b)];
            assert_eq!(tried.failures, failures);
            let waits = tried.next_try.unwrap() - began;
            let pace = relay_backoff(failures, 10, another);
            assert!(waits >= pace && waits < pace + std::time::Duration::from_secs(1));
        }
    }

    /// **On a socket for IPv4 and IPv6, a relay given no key at an IPv4
    /// address is connected** (decision 2026-12-31, rule 7), though QUIC shows
    /// its address written into IPv6: it has its link, it is one of the
    /// device's relays, its next turn does not dial it again, the peers say
    /// its address plainly, and where its connection is made again its tries
    /// are forgotten. So too where a relay's own socket is for both, and the
    /// one that it is set up with dials it.
    #[tokio::test]
    async fn a_relay_given_no_key_is_connected_on_a_socket_for_both() {
        use cordelia_network::bootstrap::{Relay, RelayAddr};
        use cordelia_network::{connection, transport};
        let identity = |seed: u8| {
            let id = cordelia_crypto::identity::NodeIdentity::from_seed([seed; 32]);
            std::sync::Arc::new(id.unwrap())
        };
        let (device, relay) = (identity(1), identity(2));
        for device_dials in [true, false] {
            // One end has the socket for both, as a node that listens on
            // `[::]` has, and the other an IPv4 one: the one for both is the
            // end that is asked.
            let four = transport::create_endpoint(&relay, "127.0.0.1:0".parse().unwrap()).unwrap();
            let both = transport::create_endpoint(&device, "[::]:0".parse().unwrap()).unwrap();
            let mut asked = connection::ConnectionManager::new(device.clone(), both, vec![], 9474);
            let mut other = connection::ConnectionManager::new(relay.clone(), four, vec![], 9474);
            let port = asked.local_addr().unwrap().port();
            let at_other = other.local_addr().unwrap();
            let (dials, accepts, to) = match device_dials {
                true => (&mut asked, &mut other, at_other),
                false => (&mut other, &mut asked, ([127, 0, 0, 1], port).into()),
            };
            let (endpoint, ctx) = (accepts.listener().unwrap(), accepts.connect_context());
            let accepted = tokio::spawn(async move {
                let incoming = endpoint.accept().await.unwrap();
                connection::inbound_accept(&ctx, incoming).await.unwrap()
            });
            dials.connect_to(to).await.unwrap();
            accepts.register(accepted.await.unwrap()).unwrap();

            let peer = NodeId(relay.public_key());
            let shown = asked.get_connection(&peer).unwrap().remote_address();
            assert!(shown.is_ipv6(), "{shown} is not written into IPv6");
            assert_eq!(asked.made_at(&peer), Some(at_other));

            let set_up = [Relay {
                host: "keyless.test:9474".into(),
                key: None,
            }];
            let listed = RelayAddr {
                host: "keyless.test:9474".into(),
                addr: at_other,
                other: None,
                key: None,
            };
            let addrs: RelayAddrs =
                std::sync::Arc::new(std::sync::RwLock::new(vec![listed.clone()].into()));
            let own = cordelia_api::state::OwnChannels::default();
            let relays = relays_with_links(&set_up, &addrs, &asked, &own);
            assert!(relays[0].link.is_some(), "it has no link");
            assert!(is_configured_relay(&addrs, &asked, &peer, false));
            assert!(any_relay_connected(&set_up, &addrs, &asked));
            let (mut tries, mut dialling) = (std::collections::HashMap::new(), Dialling::default());
            tries_entry(&mut tries, &listed).connected_at = Some(std::time::Instant::now());
            let tick = tick_at(std::time::Instant::now(), true);
            let turn = with_tick(&set_up, std::slice::from_ref(&listed), &asked, |at| {
                relay_turn(&mut tries, &mut dialling, (at, &listed), tick, None)
            });
            assert_eq!(turn, Turn::Waits);
            assert_eq!(tries[&tried_relay(&listed)].failures, 0, "closed at once");
            forget_tries(
                &mut tries,
                std::slice::from_ref(&listed),
                &peer,
                asked.made_at(&peer),
            );
            assert!(tries.is_empty());

            let state = a_state();
            let mut governor = governor_for(Role::Personal, &Default::default());
            governor.add_peer(peer.clone(), vec![]);
            governor.mark_connected(&peer);
            let connected: Vec<_> = governor.all_peers().collect();
            publish_peers(&state, &connected, &asked);
            let peers = state.peers.read().unwrap();
            assert_eq!(peers[0].address, at_other.to_string());
            asked.shutdown();
            other.shutdown();
        }
    }

    /// **The names are looked up again where a dial failed and no relay is
    /// connected** (decision 2026-12-31, rule 4), and once in half a minute at
    /// most, counted from any lookup.
    #[tokio::test]
    async fn the_names_are_looked_up_again_once_in_half_a_minute() {
        use cordelia_core::protocol::BOOTNODE_RESOLVE_RETRY_SECS;
        let (reach, _clock) = reach_of(&[]);
        let addrs = RelayAddrs::default();
        let start = std::time::Instant::now();
        let at = |secs| start + std::time::Duration::from_secs(secs);
        let woken = async || {
            let woken = reach.lookups().notified();
            let soon = std::time::Duration::from_millis(20);
            tokio::time::timeout(soon, woken).await.is_ok()
        };
        addrs.write().unwrap().looks_up(start);
        for (secs, looks) in [
            (BOOTNODE_RESOLVE_RETRY_SECS - 1, false),
            (BOOTNODE_RESOLVE_RETRY_SECS, true),
            (BOOTNODE_RESOLVE_RETRY_SECS + 1, false),
            (2 * BOOTNODE_RESOLVE_RETRY_SECS, true),
        ] {
            look_up_again(&addrs, &reach, at(secs));
            assert_eq!(woken().await, looks, "{secs}");
        }
    }

    /// **A lookup while a relay is connected at its second address moves
    /// nothing, and the log says nothing** (decision 2026-12-31, rule 8):
    /// with a real connection, as the dial loop notes it. A lookup that finds
    /// the relay elsewhere, or not at all, leaves the address too. Once the
    /// connection has gone, what was found last is what is dialled.
    #[tokio::test]
    async fn a_lookup_leaves_a_connected_relays_address_alone() {
        use cordelia_network::bootstrap::RelayAddr;
        let (mut conn_mgr, key, addr, _relay) = connected_to_a_relay().await;
        for key in [Some(key), None] {
            let of = |first: std::net::SocketAddr, other| RelayAddr {
                host: "relay.test:9474".into(),
                addr: first,
                other,
                key,
            };
            // The address where it is connected is found second.
            let six = "[2001:db8::7]:9474".parse().unwrap();
            let found = of(six, Some(addr));
            let set_up = [named_as(&found)];
            let addrs = RelayAddrs::default();
            assert!(addresses_found(&addrs, std::slice::from_ref(&found)).is_some());
            assert_eq!(addrs.read().unwrap()[0], found);
            note_connections(&addrs, &set_up, &conn_mgr);
            let connected = of(addr, Some(six));
            assert_eq!(
                addrs.read().unwrap().to_vec(),
                std::slice::from_ref(&connected)
            );
            for _ in 0..3 {
                assert_eq!(addresses_found(&addrs, std::slice::from_ref(&found)), None);
                note_connections(&addrs, &set_up, &conn_mgr);
            }
            assert_eq!(
                addrs.read().unwrap().to_vec(),
                std::slice::from_ref(&connected)
            );
            // Its name fails, and then gives another address of that kind.
            assert_eq!(addresses_found(&addrs, &[]), None);
            assert_eq!(addrs.read().unwrap()[0], connected);
            let moved = of("192.0.2.1:9474".parse().unwrap(), Some(six));
            assert_eq!(addresses_found(&addrs, std::slice::from_ref(&moved)), None);
            assert_eq!(addrs.read().unwrap()[0], connected);
            assert!(any_relay_connected(&set_up, &addrs, &conn_mgr));
            // The connection goes.
            let gone = [(tried_relay(&found), None)];
            addrs.write().unwrap().connected(gone);
            assert_eq!(addrs.read().unwrap()[0], moved);
        }
        conn_mgr.shutdown();
    }

    /// Another key that closed a dial judges the relays at the address as
    /// they resolve when the dial ends, by that key (the review of the
    /// removal build into main, its low 1): a relay that came to the
    /// address while the dial was in flight, with the key that answered or
    /// with none, is not shown with the wrong key; the one dialled is.
    #[test]
    fn another_key_that_closed_a_dial_is_judged_against_the_relays_there_now() {
        let b = relay_at("b.example:9474", "127.0.0.1:9474", 2);
        let mut tries: std::collections::HashMap<TriedRelay, RelayTry> = Default::default();
        let mut dialling = Dialling::default();
        assert!(is_dialled(relay_tick(
            &mut tries,
            &mut dialling,
            (std::slice::from_ref(&b), &b),
            &|_| false,
            tick_at(std::time::Instant::now(), false),
            None,
        )));
        // A lookup puts two more relays at the address: one with the key
        // that then answers, one with none.
        let came = relay_at("c.example:9474", "127.0.0.1:9474", 3);
        let no_key = cordelia_network::bootstrap::RelayAddr {
            key: None,
            ..relay_at("d.example:9474", "127.0.0.1:9474", 0)
        };
        let now_listed = vec![b.clone(), came.clone(), no_key.clone()];
        dial_errored(
            &mut tries,
            &mut dialling,
            (&[], &now_listed),
            vec![(b.addr, "another key".into(), DialEnd::AnotherKey([3; 32]))],
            (10, false),
            None,
        );
        let of = |relay| &tries[&tried_relay(relay)];
        assert!(of(&b).wrong_key);
        assert_eq!(of(&b).error.as_deref(), Some(ANOTHER_KEY_ANSWERED));
        for relay in [&came, &no_key] {
            assert!(!of(relay).wrong_key, "{}", relay.host);
            assert_ne!(of(relay).error.as_deref(), Some(ANOTHER_KEY_ANSWERED));
        }
    }

    /// The wiring of a dial of a configured relay (the review of the
    /// removal build into main, its M2): a host at the relay's address with
    /// another key ends the dial as another key, at once, and not as a
    /// timeout; the relay's own key that stalls Cordelia's handshake ends
    /// it as a timeout. The host with another key has no connection: it was
    /// refused before the node's certificate was sent (decision 2026-10-17
    /// §1), so it was not told who dialled.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_dial_answered_by_another_key_ends_at_once_and_not_as_a_timeout() {
        within(
            "a_dial_answered_by_another_key_ends_at_once_and_not_as_a_timeout",
            60,
            async move {
                use cordelia_network::bootstrap::RelayAddr;
                use cordelia_network::{connection, transport};
                let id = |seed: u8| {
                    std::sync::Arc::new(
                        cordelia_crypto::identity::NodeIdentity::from_seed([seed; 32]).unwrap(),
                    )
                };
                let here: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();
                let manager = |key: &std::sync::Arc<cordelia_crypto::identity::NodeIdentity>| {
                    let end = transport::create_endpoint(key, here).unwrap();
                    let port = end.local_addr().unwrap().port();
                    connection::ConnectionManager::new(key.clone(), end, vec!["relay".into()], port)
                };
                let (node_key, relay_key, stranger_key) = (id(31), id(32), id(33));
                let node = manager(&node_key);
                for (answers, ended) in [
                    (
                        &stranger_key,
                        DialEnd::AnotherKey(stranger_key.public_key()),
                    ),
                    (&relay_key, DialEnd::TimedOut),
                ] {
                    // It takes QUIC and TLS, and then holds the connection silent.
                    let host = manager(answers);
                    let host_end = host.listener().unwrap();
                    let (says, was_connected) = tokio::sync::oneshot::channel();
                    let held = tokio::spawn(async move {
                        let incoming = host_end.accept().await.unwrap();
                        let conn = incoming.await;
                        says.send(conn.is_ok()).unwrap();
                        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                        drop(conn);
                    });
                    let relays = vec![RelayAddr {
                        host: "relay.test:9474".into(),
                        addr: host.local_addr().unwrap(),
                        other: None,
                        key: Some(relay_key.public_key()),
                    }];
                    let dial = Dial::of(&relays, &relays[0], &|_| false);
                    assert_eq!(dial.keys_to_answer(), Some(vec![relay_key.public_key()]));
                    let began = std::time::Instant::now();
                    let ctx = node.connect_context();
                    let dialled = dial_configured(&ctx, &relays[0], &dial).await;
                    let took = began.elapsed();
                    match dialled {
                        Err(ends) => {
                            let ends: Vec<_> =
                                ends.iter().map(|(at, _, end)| (*at, *end)).collect();
                            assert_eq!(ends, [(relays[0].addr, ended)]);
                        }
                        Ok(outcome) => panic!("the dial connected to {}", outcome.node_id),
                    }
                    if matches!(ended, DialEnd::AnotherKey(_)) {
                        assert!(
                            took < std::time::Duration::from_secs(5),
                            "another key ended the dial only after {took:?}"
                        );
                    }
                    assert_eq!(
                        was_connected.await.unwrap(),
                        ended == DialEnd::TimedOut,
                        "{ended:?}: what the host was told"
                    );
                    held.abort();
                }
            },
        )
        .await;
    }

    /// The dial loop's tick begins an attempt at a relay where it dials
    /// it (decision 2026-10-19 §1): while that dial is in flight the
    /// relay is not out of reach, though its five minutes are over.
    #[test]
    fn a_dial_that_the_loop_begins_is_in_flight() {
        use cordelia_api::state::Holds;
        let b = relay_at("b.example:9474", "127.0.0.1:9474", 2);
        let tried = tried_relay(&b);
        let (reach, clock) = reach_of(&[(&tried, Holds::Lacks)]);
        reach.failed(&reach_id(&tried));
        clock.run_ahead(std::time::Duration::from_secs(100));
        let (mut tries, mut dialling) = (Default::default(), Dialling::default());
        let now = std::time::Instant::now();
        let relays = std::slice::from_ref(&b);
        let tick = tick_at(now, false);
        assert!(is_dialled(relay_tick(
            &mut tries,
            &mut dialling,
            (relays, &b),
            &|_| false,
            tick,
            Some(&reach)
        )));
        clock.run_ahead(std::time::Duration::from_secs(200));
        assert!(
            !reach.is_out_of_reach(&reach_id(&tried)),
            "its dial is in flight"
        );
    }

    /// A dial that connected waits for a show on its connection, and a
    /// connection gone before one ends it as failed (decision 2026-10-19
    /// §1): the next tick of the loop finds it not connected, and the
    /// relay is out of reach five minutes after its reference.
    #[test]
    fn a_dial_that_connected_ends_when_its_connection_goes_before_a_show() {
        use cordelia_api::state::Holds;
        let b = relay_at("b.example:9474", "127.0.0.1:9474", 2);
        let tried = tried_relay(&b);
        let (reach, clock) = reach_of(&[(&tried, Holds::Lacks)]);
        let (mut tries, mut dialling) = (Default::default(), Dialling::default());
        let relays = std::slice::from_ref(&b);
        let now = std::time::Instant::now();
        clock.run_ahead(std::time::Duration::from_secs(100));
        let tick = tick_at(now, false);
        assert!(is_dialled(relay_tick(
            &mut tries,
            &mut dialling,
            (relays, &b),
            &|_| false,
            tick,
            Some(&reach)
        )));
        let (answers, _) = dial_answered(
            &mut tries,
            &mut dialling,
            (&[], relays),
            (b.addr, &[2; 32]),
            (10, false),
            Some(&reach),
        );
        assert_eq!(answers, vec![b.clone()]);
        // It closes at once: the next tick finds it not connected.
        let tick = tick_at(now + std::time::Duration::from_secs(1), false);
        relay_tick(
            &mut tries,
            &mut dialling,
            (relays, &b),
            &|_| false,
            tick,
            Some(&reach),
        );
        clock.run_ahead(std::time::Duration::from_secs(200));
        assert!(reach.is_out_of_reach(&reach_id(&tried)));
    }

    /// A relay that lacks the change and closed its connection at once is
    /// paced as a node that is cut off, with another relay connected
    /// (decision 2026-10-19, rule 3): its next dial is within 30 s.
    #[test]
    fn a_relay_that_lacks_the_change_and_closed_at_once_is_dialled_within_half_a_minute() {
        use cordelia_api::state::Holds;
        use cordelia_core::protocol::BACKOFF_BASE_SECS;
        let b = relay_at("b.example:9474", "127.0.0.1:9474", 2);
        let tried = tried_relay(&b);
        let (reach, _clock) = reach_of(&[(&tried, Holds::Lacks)]);
        let now = std::time::Instant::now();
        let mut tries: std::collections::HashMap<TriedRelay, RelayTry> = Default::default();
        let earlier = tries.entry(tried.clone()).or_default();
        earlier.failures = 20;
        earlier.connected_at = Some(now);
        let mut dialling = Dialling::default();
        let relays = std::slice::from_ref(&b);
        let tick = tick_at(now, true);
        relay_tick(
            &mut tries,
            &mut dialling,
            (relays, &b),
            &|_| false,
            tick,
            Some(&reach),
        );
        assert_eq!(tries[&tried].failures, 21);
        assert!(wait_after(&tries[&tried]) <= BACKOFF_BASE_SECS);
    }

    /// A relay listed as "same relay" is not one (decision 2026-10-19 §1,
    /// decision 2026-10-17 §1): it is not among the relays a pass is
    /// given, nor among those a mark is written for. A relay whose name
    /// does not resolve is one.
    #[tokio::test]
    async fn a_same_relay_name_is_never_one() {
        use cordelia_network::bootstrap::Relay;
        use cordelia_network::transport;
        let identity = std::sync::Arc::new(
            cordelia_crypto::identity::NodeIdentity::from_seed([1; 32]).unwrap(),
        );
        let end = transport::create_endpoint(&identity, "127.0.0.1:0".parse().unwrap()).unwrap();
        let conn_mgr =
            cordelia_network::connection::ConnectionManager::new(identity, end, vec![], 9474);
        let set_up = [
            Relay {
                host: "a.example:9474".into(),
                key: Some([7; 32]),
            },
            Relay {
                host: "a-again.example:9474".into(),
                key: Some([7; 32]),
            },
            Relay {
                host: "b.example:9474".into(),
                key: None,
            },
        ];
        let own = cordelia_api::state::OwnChannels::default();
        let relays = relays_with_links(&set_up, &Default::default(), &conn_mgr, &own);
        let names: Vec<&str> = relays.iter().map(|relay| relay.name.as_str()).collect();
        assert_eq!(names, ["a.example:9474", "b.example:9474"]);
        let ids = own.relays_set_up_as();
        assert_eq!(
            ids,
            relays.iter().map(|relay| relay.id()).collect::<Vec<_>>()
        );
        assert_eq!(ids[0].key, Some([7; 32]));
    }

    /// A relay that keeps failing is dialled less and less often: up to a
    /// quarter of an hour apart while another relay is connected, and at
    /// least every half minute while none is.
    #[test]
    fn a_failing_relay_is_dialled_at_a_slowing_pace() {
        use cordelia_core::protocol::{BACKOFF_BASE_SECS, BACKOFF_MAX_SECS};
        let secs = |failures, another| relay_backoff(failures, 10, another).as_secs();
        assert_eq!(secs(1, true), 10);
        assert_eq!(secs(2, true), 20);
        assert_eq!(secs(3, true), 40);
        assert_eq!(secs(40, true), BACKOFF_MAX_SECS);
        assert_eq!(secs(1, false), 10);
        assert_eq!(secs(40, false), BACKOFF_BASE_SECS);
        // Never zero, whatever the tick.
        assert_eq!(relay_backoff(1, 0, true).as_secs(), 1);
    }

    /// Every relay that a node is configured with is one of the relays a
    /// pass is given, by its name, whether or not the name resolves
    /// (decision 2026-10-04 §4.6). One whose name has not resolved has no
    /// connection, as one that is down has none: it is still waited for
    /// when the device wakes, and named as not heard from. A relay with a
    /// key is found by its key, and one with none by the address that its
    /// name resolves to.
    #[tokio::test]
    async fn a_relay_whose_name_does_not_resolve_is_still_one_the_node_is_set_up_with() {
        use cordelia_network::bootstrap::{Relay, RelayAddr};
        use cordelia_network::{connection, transport};
        let identity = |seed: u8| {
            std::sync::Arc::new(
                cordelia_crypto::identity::NodeIdentity::from_seed([seed; 32]).unwrap(),
            )
        };
        let here: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();
        let (device, relay) = (identity(1), identity(2));
        let relay_end = transport::create_endpoint(&relay, here).unwrap();
        let relay_addr = relay_end.local_addr().unwrap();
        let relay_mgr = connection::ConnectionManager::new(relay.clone(), relay_end, vec![], 9474);
        let (accepts, as_relay) = (relay_mgr.listener().unwrap(), relay_mgr.connect_context());
        let accepted = tokio::spawn(async move {
            let incoming = accepts.accept().await.unwrap();
            connection::inbound_accept(&as_relay, incoming)
                .await
                .unwrap()
        });
        let device_end = transport::create_endpoint(&device, here).unwrap();
        let mut conn_mgr =
            connection::ConnectionManager::new(device.clone(), device_end, vec![], 9474);
        conn_mgr.connect_to(relay_addr).await.unwrap();
        let _accepted = accepted.await.unwrap();

        // Four relays in the configuration. Only the first two have names
        // that resolve: the one that is connected, and one that is down.
        let named = |host: &str, key: Option<[u8; 32]>| Relay {
            host: host.into(),
            key,
        };
        let down: std::net::SocketAddr = "127.0.0.1:9".parse().unwrap();
        let set_up = [
            named("reached.test:9474", None),
            named("down.test:9474", None),
            named("no-such-name.test:9474", None),
            named("no-such-name-with-a-key.test:9474", Some([7; 32])),
        ];
        let resolved = |host: &str, addr| RelayAddr {
            host: host.into(),
            addr,
            other: None,
            key: None,
        };
        let addrs: RelayAddrs = std::sync::Arc::new(std::sync::RwLock::new(
            vec![
                resolved("reached.test:9474", relay_addr),
                resolved("down.test:9474", down),
            ]
            .into(),
        ));

        let own = cordelia_api::state::OwnChannels::default();
        let relays = relays_with_links(&set_up, &addrs, &conn_mgr, &own);
        let names: Vec<&str> = relays.iter().map(|relay| relay.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "reached.test:9474",
                "down.test:9474",
                "no-such-name.test:9474",
                "no-such-name-with-a-key.test:9474"
            ]
        );
        let linked: Vec<bool> = relays.iter().map(|relay| relay.link.is_some()).collect();
        assert_eq!(linked, [true, false, false, false]);
        let link = relays[0].link.as_ref().unwrap();
        assert_eq!(
            (link.name(), link.relay().0),
            ("reached.test:9474", relay.public_key())
        );

        // With no name resolved at all, every relay is still listed, and
        // none has a connection: a relay with no key is known only by
        // the address its name resolves to.
        let none: RelayAddrs = Default::default();
        let relays = relays_with_links(&set_up, &none, &conn_mgr, &own);
        assert_eq!(relays.len(), set_up.len());
        assert_eq!(own.relays_set_up(), Some(set_up.len()));
        assert!(relays.iter().all(|relay| relay.link.is_none()));

        // A relay with a key is found by its key, whatever its name
        // resolves to, and whether or not it resolves.
        let keyed = [named(
            "no-such-name-with-a-key.test:9474",
            Some(relay.public_key()),
        )];
        let relays = relays_with_links(&keyed, &none, &conn_mgr, &own);
        assert_eq!(relays.len(), 1);
        assert!(relays[0].link.is_some());

        // One relay under two names given its key (decision 2026-10-17
        // §1): a pass is given it once, under the first name, and the
        // device is set up with one relay.
        let twice = [
            named("keyed.test:9474", Some(relay.public_key())),
            named("again.test:9474", Some(relay.public_key())),
        ];
        let relays = relays_with_links(&twice, &addrs, &conn_mgr, &own);
        let names: Vec<&str> = relays.iter().map(|relay| relay.name.as_str()).collect();
        assert_eq!(names, ["keyed.test:9474"]);
        assert!(relays[0].link.is_some());
        assert_eq!(own.relays_set_up(), Some(1));
        let by_key = cordelia_node::device_entries::every_relay_by_key;
        assert_eq!(
            by_key(&relays, own.relays_set_up()),
            Some(vec![relay.public_key()])
        );

        // Two relays at that one address, each given a key of its own,
        // and the relay's answers there (decision 2026-10-17 §1). The one
        // whose key did not answer is given to a pass with no connection,
        // as one out of reach is, and counted: so the device is not set
        // up by key, and forgets nothing of it and says no "sent".
        let wrong_key = [9; 32];
        let two_keys = [
            named("keyed.test:9474", Some(relay.public_key())),
            named("wrong.test:9474", Some(wrong_key)),
        ];
        let at_one_address: RelayAddrs = std::sync::Arc::new(std::sync::RwLock::new(
            two_keys
                .iter()
                .map(|named| RelayAddr {
                    host: named.host.clone(),
                    addr: relay_addr,
                    other: None,
                    key: named.key,
                })
                .collect::<Vec<_>>()
                .into(),
        ));
        let relays = relays_with_links(&two_keys, &at_one_address, &conn_mgr, &own);
        let names: Vec<&str> = relays.iter().map(|relay| relay.name.as_str()).collect();
        assert_eq!(names, ["keyed.test:9474", "wrong.test:9474"]);
        let linked: Vec<bool> = relays.iter().map(|relay| relay.link.is_some()).collect();
        assert_eq!(linked, [true, false]);
        assert_eq!(own.relays_set_up(), Some(2));
        assert_eq!(by_key(&relays, own.relays_set_up()), None);
        conn_mgr.shutdown();
    }

    /// A device connected to one relay of the test's own: the device's
    /// connections, the relay's key and its address. The relay's side is
    /// kept alive by what is returned with it.
    async fn connected_to_a_relay() -> (
        cordelia_network::connection::ConnectionManager,
        [u8; 32],
        std::net::SocketAddr,
        impl Sized,
    ) {
        connected_to_a_relay_saying(vec![]).await
    }

    /// [`connected_to_a_relay`], to a relay that says `roles` in its
    /// handshake.
    async fn connected_to_a_relay_saying(
        roles: Vec<String>,
    ) -> (
        cordelia_network::connection::ConnectionManager,
        [u8; 32],
        std::net::SocketAddr,
        impl Sized,
    ) {
        use cordelia_network::{connection, transport};
        let identity = |seed: u8| {
            std::sync::Arc::new(
                cordelia_crypto::identity::NodeIdentity::from_seed([seed; 32]).unwrap(),
            )
        };
        let here: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();
        let (device, relay) = (identity(1), identity(2));
        let relay_end = transport::create_endpoint(&relay, here).unwrap();
        let relay_addr = relay_end.local_addr().unwrap();
        let relay_mgr = connection::ConnectionManager::new(relay.clone(), relay_end, roles, 9474);
        let (accepts, as_relay) = (relay_mgr.listener().unwrap(), relay_mgr.connect_context());
        let accepted = tokio::spawn(async move {
            let incoming = accepts.accept().await.unwrap();
            connection::inbound_accept(&as_relay, incoming)
                .await
                .unwrap()
        });
        let device_end = transport::create_endpoint(&device, here).unwrap();
        let mut conn_mgr =
            connection::ConnectionManager::new(device.clone(), device_end, vec![], 9474);
        conn_mgr.connect_to(relay_addr).await.unwrap();
        let accepted = accepted.await.unwrap();
        (
            conn_mgr,
            relay.public_key(),
            relay_addr,
            (relay_mgr, accepted),
        )
    }

    /// A relay of this version names the role `heads` in its handshake,
    /// beside "relay", and a device's connection to it keeps that it does
    /// (decision 2026-10-24 (removal), rule 18): it shows such a relay every
    /// head it keeps. A connection to a relay that says "relay" alone, as a
    /// relay of the version before does, keeps that it does not. A node of
    /// another role names none.
    #[tokio::test]
    async fn a_connection_keeps_whether_its_relay_names_the_role_heads() {
        use cordelia_network::bootstrap::{Relay, RelayAddr};
        assert_eq!(handshake_roles("relay"), ["relay", "heads"]);
        assert_eq!(handshake_roles("personal"), ["personal"]);
        assert_eq!(handshake_roles("bootnode"), ["bootnode"]);
        for (roles, heads) in [
            (handshake_roles("relay"), true),
            (vec!["relay".to_string()], false),
        ] {
            let (conn_mgr, key, addr, _relay) = connected_to_a_relay_saying(roles.clone()).await;
            let peer = NodeId(key);
            assert_eq!(
                conn_mgr.get_peer(&peer).unwrap().handshake.peer_roles,
                roles
            );
            let set_up = [Relay {
                host: "reached.test:9474".into(),
                key: None,
            }];
            let addrs: RelayAddrs = std::sync::Arc::new(std::sync::RwLock::new(
                vec![RelayAddr {
                    host: "reached.test:9474".into(),
                    addr,
                    other: None,
                    key: None,
                }]
                .into(),
            ));
            let own = cordelia_api::state::OwnChannels::default();
            let relays = relays_with_links(&set_up, &addrs, &conn_mgr, &own);
            let link = relays[0].link.as_ref().expect("the relay is connected");
            assert_eq!(link.keeps_heads(), heads, "{roles:?}");
        }
    }

    /// A relay given no key is never taken for another relay (decision
    /// 2026-10-17 §1). Its name resolves to the address of a relay given
    /// a key, whose key answers there: it stays a relay of its own among
    /// the relays a pass is given and the device counts, and the
    /// connection there is not its own, so it is given with none. So the
    /// device is not set up by key, forgets nothing of it, and says no
    /// "sent".
    #[tokio::test]
    async fn a_relay_given_no_key_at_another_relays_address_is_a_relay_of_its_own() {
        use cordelia_network::bootstrap::{Relay, RelayAddr};
        let (mut conn_mgr, key, addr, _relay) = connected_to_a_relay().await;
        let set_up = [
            Relay {
                host: "keyed.test:9474".into(),
                key: Some(key),
            },
            Relay {
                host: "keyless.test:9474".into(),
                key: None,
            },
        ];
        let resolved: Vec<_> = set_up
            .iter()
            .map(|relay| RelayAddr {
                host: relay.host.clone(),
                addr,
                other: None,
                key: relay.key,
            })
            .collect();
        let addrs: RelayAddrs = std::sync::Arc::new(std::sync::RwLock::new(resolved.into()));
        let own = cordelia_api::state::OwnChannels::default();
        let relays = relays_with_links(&set_up, &addrs, &conn_mgr, &own);
        let names: Vec<&str> = relays.iter().map(|relay| relay.name.as_str()).collect();
        assert_eq!(names, ["keyed.test:9474", "keyless.test:9474"]);
        let linked: Vec<bool> = relays.iter().map(|relay| relay.link.is_some()).collect();
        assert_eq!(linked, [true, false]);
        assert_eq!(own.relays_set_up(), Some(2));
        let by_key = cordelia_node::device_entries::every_relay_by_key;
        assert_eq!(by_key(&relays, own.relays_set_up()), None);
        // The name given no key first: it is still not given the
        // connection that the other's key answers on.
        let first = [set_up[1].clone(), set_up[0].clone()];
        let relays = relays_with_links(&first, &addrs, &conn_mgr, &own);
        let linked: Vec<(&str, bool)> = relays
            .iter()
            .map(|relay| (relay.name.as_str(), relay.link.is_some()))
            .collect();
        assert_eq!(
            linked,
            [("keyless.test:9474", false), ("keyed.test:9474", true)]
        );
        // The keyed name missing from the lookup, or moved, while its
        // connection stays open: its key answers on the connection at the
        // other's address, which is still not that one's.
        let keyless_only = RelayAddr {
            host: "keyless.test:9474".into(),
            addr,
            other: None,
            key: None,
        };
        let moved = RelayAddr {
            host: "keyed.test:9474".into(),
            addr: "127.0.0.1:1".parse().unwrap(),
            other: None,
            key: Some(key),
        };
        // So it is where it has an address of its own beside (decision
        // 2026-12-31, rule 3), and its status does not say "connected".
        let beside = RelayAddr {
            other: Some("[::1]:1".parse().unwrap()),
            ..keyless_only.clone()
        };
        for listed in [
            vec![keyless_only.clone()],
            vec![moved, keyless_only],
            vec![beside],
        ] {
            let addrs: RelayAddrs = std::sync::Arc::new(std::sync::RwLock::new(listed.into()));
            let relays = relays_with_links(&set_up, &addrs, &conn_mgr, &own);
            let linked: Vec<bool> = relays.iter().map(|relay| relay.link.is_some()).collect();
            assert_eq!(linked, [true, false]);
            assert_eq!(by_key(&relays, own.relays_set_up()), None);
            let (_, one) = one_relay_each_now(&set_up, &addrs.read().unwrap(), &conn_mgr);
            assert_eq!(one, [OneRelay::Itself, OneRelay::KeylessAt(0)]);
            let none = (&Default::default(), &Dialling::default());
            let stands = relays_now(&set_up, &addrs.read().unwrap(), none, &conn_mgr);
            assert_ne!(stands[1].state, "connected");
            assert_eq!(stands[1].connection, None);
        }
        conn_mgr.shutdown();
    }

    /// Two names given no key at one address are two relays on the one
    /// connection (decision 2026-10-17 §1): each is given to a pass with
    /// that connection, and the device counts two. One connection that
    /// serves two relays never counts as two: the device is not set up by
    /// key, so it forgets nothing and says no "sent".
    #[tokio::test]
    async fn one_connection_that_serves_two_relays_never_counts_as_two() {
        use cordelia_network::bootstrap::{Relay, RelayAddr};
        let (mut conn_mgr, _key, addr, _relay) = connected_to_a_relay().await;
        let set_up = [
            Relay {
                host: "localhost.test:9474".into(),
                key: None,
            },
            Relay {
                host: "loopback.test:9474".into(),
                key: None,
            },
        ];
        let resolved: Vec<_> = set_up
            .iter()
            .map(|relay| RelayAddr {
                host: relay.host.clone(),
                addr,
                other: None,
                key: None,
            })
            .collect();
        let addrs: RelayAddrs = std::sync::Arc::new(std::sync::RwLock::new(resolved.into()));
        let own = cordelia_api::state::OwnChannels::default();
        let relays = relays_with_links(&set_up, &addrs, &conn_mgr, &own);
        let linked: Vec<bool> = relays.iter().map(|relay| relay.link.is_some()).collect();
        assert_eq!(linked, [true, true]);
        assert_eq!(own.relays_set_up(), Some(2));
        let by_key = cordelia_node::device_entries::every_relay_by_key;
        assert_eq!(by_key(&relays, own.relays_set_up()), None);
        // One of them alone is one relay, by its key.
        let one = relays_with_links(&set_up[..1], &addrs, &conn_mgr, &own);
        assert!(by_key(&one, own.relays_set_up()).is_some());
        conn_mgr.shutdown();
    }

    /// **Each connection says the configured relay it was made to**
    /// (decision 2026-10-24, rule 2): where each relay stands names the
    /// connection that is its own, the one a pass is given for it. A relay
    /// given no key has its connection by the address its name resolves
    /// to; one that is down has none; a relay that is the same relay as one
    /// before it has none, and the first is the one named; and a relay
    /// given no key at a keyed relay's place has none, for the connection
    /// there is that relay's.
    #[tokio::test]
    async fn each_connection_says_the_configured_relay_it_was_made_to() {
        use cordelia_network::bootstrap::{Relay, RelayAddr};
        let (mut conn_mgr, key, addr, _relay) = connected_to_a_relay().await;
        let named = |host: &str, key: Option<[u8; 32]>| Relay {
            host: host.into(),
            key,
        };
        let at = |relay: &Relay, addr| RelayAddr {
            host: relay.host.clone(),
            addr,
            other: None,
            key: relay.key,
        };
        let tries = std::collections::HashMap::new();
        let made_to =
            |set_up: &[Relay], resolved: &[RelayAddr]| -> Vec<(String, Option<[u8; 32]>)> {
                relays_now(set_up, resolved, (&tries, &Dialling::default()), &conn_mgr)
                    .into_iter()
                    .map(|relay| (relay.host, relay.connection))
                    .collect()
            };
        let keyless = named("localhost.test:9474", None);
        let down = named("down.test:9474", None);
        let resolved = [
            at(&keyless, addr),
            at(&down, "127.0.0.1:9".parse().unwrap()),
        ];
        assert_eq!(
            made_to(&[keyless.clone(), down.clone()], &resolved),
            [
                ("localhost.test:9474".to_string(), Some(key)),
                ("down.test:9474".to_string(), None),
            ]
        );
        let keyed = named("keyed.test:9474", Some(key));
        let again = named("again.test:9474", Some(key));
        assert_eq!(
            made_to(&[keyed.clone(), again], &[]),
            [
                ("keyed.test:9474".to_string(), Some(key)),
                ("again.test:9474".to_string(), None),
            ]
        );
        let set_up = [keyed.clone(), keyless.clone()];
        let resolved = [at(&keyed, addr), at(&keyless, addr)];
        assert_eq!(
            made_to(&set_up, &resolved),
            [
                ("keyed.test:9474".to_string(), Some(key)),
                ("localhost.test:9474".to_string(), None),
            ]
        );
        conn_mgr.shutdown();
    }

    /// The dial loop reads the key that answers on the connection at a
    /// relay's address (decision 2026-10-17 §1): with a real connection,
    /// whose key is a keyed relay's, and that relay's name missing from the
    /// lookup or moved, the relay given no key at that address is not
    /// connected in its own right. It makes no relay connected for the
    /// loop's pace (only the keyed relay, by its key, where it is listed),
    /// its turns pass it over, and it is out of reach after five minutes.
    /// With the keyed relay's name resolved there, that relay is connected
    /// by its key.
    #[tokio::test]
    async fn the_dial_loop_reads_the_key_that_answers_at_an_address() {
        use cordelia_api::state::Holds;
        use cordelia_network::bootstrap::{Relay, RelayAddr};
        let (mut conn_mgr, key, addr, _relay) = connected_to_a_relay().await;
        let set_up = [
            Relay {
                host: "keyed.test:9474".into(),
                key: Some(key),
            },
            Relay {
                host: "keyless.test:9474".into(),
                key: None,
            },
        ];
        let keyless = RelayAddr {
            host: "keyless.test:9474".into(),
            addr,
            other: None,
            key: None,
        };
        let keyed_at = |addr| RelayAddr {
            host: "keyed.test:9474".into(),
            addr,
            other: None,
            key: Some(key),
        };
        let moved = keyed_at("127.0.0.1:1".parse().unwrap());
        for listed in [vec![keyless.clone()], vec![moved, keyless.clone()]] {
            let at_keyless = |at: &AtTick| connected_as_itself(at, &keyless);
            assert!(!with_tick(&set_up, &listed, &conn_mgr, at_keyless));
            let addrs: RelayAddrs =
                std::sync::Arc::new(std::sync::RwLock::new(listed.clone().into()));
            // Only the keyed relay, listed where it moved, is connected, by
            // its key: the relay given no key never is.
            let keyed_listed = listed.len() == 2;
            assert_eq!(
                any_relay_connected(&set_up, &addrs, &conn_mgr),
                keyed_listed
            );
            let id = tried_relay(&keyless);
            let (reach, clock) = reach_of(&[(&id, Holds::Lacks)]);
            let mut tries: std::collections::HashMap<TriedRelay, RelayTry> = Default::default();
            let mut dialling = Dialling::default();
            let now = std::time::Instant::now();
            for second in 0..=300 {
                if second > 0 {
                    clock.run_ahead(std::time::Duration::from_secs(1));
                }
                let tick = tick_at(now + std::time::Duration::from_secs(second), false);
                let dials = with_tick(&set_up, &listed, &conn_mgr, |at| {
                    is_dialled(relay_turn(
                        &mut tries,
                        &mut dialling,
                        (at, &keyless),
                        tick,
                        Some(&reach),
                    ))
                });
                assert!(!dials, "{second}");
            }
            assert!(reach.is_out_of_reach(&reach_id(&id)));
        }
        let both = vec![keyed_at(addr), keyless.clone()];
        let addrs: RelayAddrs = std::sync::Arc::new(std::sync::RwLock::new(both.clone().into()));
        assert!(any_relay_connected(&set_up, &addrs, &conn_mgr));
        assert!(with_tick(&set_up, &both, &conn_mgr, |at| {
            connected_as_itself(at, &both[0])
        }));
        conn_mgr.shutdown();
    }

    /// A dial answered at a keyed relay's place, by that relay's key
    /// (decision 2026-10-17 §1): the relay given no key there is not
    /// answered, and its dial ends once, failed, with what to do; the
    /// relay given the key is answered. So too where the keyed relay's
    /// name is missing from the lookup, and only its key tells.
    #[test]
    fn a_dial_answered_at_a_keyed_relays_place_ends_the_relay_given_no_key_once() {
        use cordelia_api::state::Holds;
        use cordelia_network::bootstrap::{Relay, RelayAddr};
        let here: std::net::SocketAddr = "127.0.0.1:9474".parse().unwrap();
        let set_up = [
            Relay {
                host: "keyed.example:9474".into(),
                key: Some([1; 32]),
            },
            Relay {
                host: "keyless.example:9474".into(),
                key: None,
            },
        ];
        let resolved: Vec<RelayAddr> = set_up
            .iter()
            .map(|relay| RelayAddr {
                host: relay.host.clone(),
                addr: here,
                other: None,
                key: relay.key,
            })
            .collect();
        let (keyed, keyless) = (tried_relay(&resolved[0]), tried_relay(&resolved[1]));
        for listed in [resolved.clone(), resolved[1..].to_vec()] {
            let (reach, _clock) = reach_of(&[(&keyless, Holds::Lacks)]);
            let mut tries: std::collections::HashMap<TriedRelay, RelayTry> = Default::default();
            let mut dialling = Dialling::default();
            dialling.dials.push(Dial {
                relays: listed.iter().map(tried_relay).collect(),
                ..Dial::at(here)
            });
            reach.dial_begins(&reach_id(&keyless));
            let (answers, refused) = dial_answered(
                &mut tries,
                &mut dialling,
                (&set_up, &listed),
                (here, &[1; 32]),
                (10, true),
                Some(&reach),
            );
            let hosts: Vec<&str> = answers.iter().map(|relay| relay.host.as_str()).collect();
            let keyed_listed = listed.len() == 2;
            assert_eq!(
                hosts,
                if keyed_listed {
                    vec!["keyed.example:9474"]
                } else {
                    vec![]
                }
            );
            assert!(refused.is_empty());
            let tried = &tries[&keyless];
            assert_eq!(tried.failures, 1, "{listed:?}");
            assert_eq!(
                tried.error.as_deref(),
                Some(no_key_at("keyed.example:9474").as_str())
            );
            assert_eq!(tries.contains_key(&keyed), keyed_listed);
        }
    }

    /// What the node warns of in its log when the addresses change
    /// (decision 2026-10-17 §1), written by the call that publishes them:
    /// two relays given keys at one address, a relay given no key at a
    /// keyed relay's address, and two names given no key at one address,
    /// each with what to do. Addresses that do not change are not
    /// published again, and warn of nothing.
    #[test]
    fn the_addresses_found_warn_of_relays_at_one_address_with_what_to_do() {
        use cordelia_network::bootstrap::RelayAddr;
        let at = |host: &str, addr: &str, key: Option<[u8; 32]>| RelayAddr {
            host: host.into(),
            addr: addr.parse().unwrap(),
            other: None,
            key,
        };
        let resolved = vec![
            at("one.example:9474", "127.0.0.1:9474", Some([1; 32])),
            at("two.example:9474", "127.0.0.1:9474", Some([2; 32])),
            at("keyed.example:9474", "127.0.0.2:9474", Some([3; 32])),
            at("keyless.example:9474", "127.0.0.2:9474", None),
            at("localhost:9474", "127.0.0.3:9474", None),
            at("127.0.0.3:9474", "127.0.0.3:9474", None),
        ];
        let addrs: RelayAddrs = Default::default();
        let warnings = addresses_found(&addrs, &resolved);
        assert_eq!(
            warnings,
            Some(vec![
                "two.example:9474 and one.example:9474 resolve to one address: only one key can \
                 answer there, and a relay given another key is shown with the wrong key"
                    .to_string(),
                "127.0.0.3:9474 and localhost:9474 are given no key, and resolve to one address: \
                 they can be two relays on one connection, never counted as one, and then this \
                 device never says that it has sent what it carried. Give the one name only"
                    .to_string(),
                "keyless.example:9474 is given no key, and resolves to the address of \
                 keyed.example:9474: it is never taken for that relay, and is not reached. Give \
                 it that relay's key, or remove it from your configuration"
                    .to_string(),
            ])
        );
        assert_eq!(addrs.read().unwrap().to_vec(), resolved);
        assert_eq!(addresses_found(&addrs, &resolved), None);
    }

    /// A relay given no key that was reached on a connection while it was
    /// alone at its address, and is then found at a keyed relay's place,
    /// is reached no more at its first turn, though it is passed over
    /// (decision 2026-10-17 §1, decision 2026-10-19 §1).
    #[tokio::test]
    async fn a_relay_found_at_a_keyed_relays_place_is_reached_no_more_at_once() {
        use cordelia_api::state::Holds;
        use cordelia_network::bootstrap::{Relay, RelayAddr};
        let (mut conn_mgr, key, addr, _relay) = connected_to_a_relay().await;
        let keyless = RelayAddr {
            host: "keyless.test:9474".into(),
            addr,
            other: None,
            key: None,
        };
        let id = tried_relay(&keyless);
        let (reach, _clock) = reach_of(&[(&id, Holds::Holds)]);
        let peer = NodeId(key);
        let conn = conn_mgr.get_connection(&peer).unwrap().clone();
        let link = cordelia_node::device_entries::Link::new(keyless.host.clone(), peer, conn);
        reach.show_begins(&reach_id(&id));
        let said = cordelia_node::device_entries::Said::Holds;
        reach.show_ends(&reach_id(&id), link.id(), said, Holds::Holds);
        assert!(reach.is_reached(&reach_id(&id)));
        // A relay given its key is set up at that address too.
        let set_up = [
            Relay {
                host: "keyed.test:9474".into(),
                key: Some(key),
            },
            Relay {
                host: keyless.host.clone(),
                key: None,
            },
        ];
        let relays = [
            RelayAddr {
                host: "keyed.test:9474".into(),
                addr,
                other: None,
                key: Some(key),
            },
            keyless.clone(),
        ];
        let connected = |relay: &RelayAddr| relay_connected(&conn_mgr, relay);
        let key_at = |at| key_at(&conn_mgr, at);
        let tick = AtTick {
            set_up: &set_up,
            relays: &relays,
            connected: &connected,
            key_at: &key_at,
        };
        let mut tries: std::collections::HashMap<TriedRelay, RelayTry> = Default::default();
        let mut dialling = Dialling::default();
        let now = tick_at(std::time::Instant::now(), true);
        let dials = is_dialled(relay_turn(
            &mut tries,
            &mut dialling,
            (&tick, &keyless),
            now,
            Some(&reach),
        ));
        assert!(!dials);
        assert!(!reach.is_reached(&reach_id(&id)));
        conn_mgr.shutdown();
    }

    /// T3. An address's allowance lasts as long as what was counted against
    /// it, whether or not its connections do. Otherwise closing every
    /// connection and connecting again, under new keys, would start it
    /// afresh. An address that has used nothing is forgotten.
    #[test]
    fn an_addresss_allowance_outlasts_its_connections() {
        use cordelia_core::protocol::{MAX_CONNECTIONS_PER_IP, PUSH_BYTES_PER_PEER_PER_MINUTE};
        let peer = |n: u8| NodeId([n; 32]);
        let address: std::net::IpAddr = "192.0.2.7".parse().unwrap();
        let quiet: std::net::IpAddr = "192.0.2.8".parse().unwrap();
        let mut rates = Rates::default();

        // The address's connections push all it is allowed in a minute.
        for n in 1..=MAX_CONNECTIONS_PER_IP as u8 {
            assert_eq!(
                rates.pushed(&peer(n), address, PUSH_BYTES_PER_PEER_PER_MINUTE),
                Ok(()),
                "{n}"
            );
        }
        // Another address connects and pushes nothing.
        assert_eq!(rates.pushed(&peer(50), quiet, 0), Ok(()));

        // Every connection closes, and the allowances are tidied.
        rates.prune(&[], &[]);

        // A new connection from the first address, under a new key, finds
        // the address's allowance used.
        assert!(rates.pushed(&peer(60), address, 1).is_err());
        // The quiet address was forgotten.
        assert!(!rates.by_address.contains_key(&quiet));
    }

    /// What a peer is handed of channels from their secrets counts against
    /// the bytes that may be fetched in a minute: one allowance, for the
    /// connection and for its address, that the answers to its shows count
    /// against too. A page that either has no room for
    /// is not handed, and nothing is counted for it: no breach either,
    /// however often it is asked for. A page leaves room in both for the
    /// answer to a show, and only that answer uses it (decision
    /// 2026-10-04 §16). The entry that answers a show is always counted,
    /// and takes the allowance over. What a peer pushes is counted apart.
    #[test]
    fn what_a_peer_is_handed_counts_against_one_allowance() {
        use cordelia_core::protocol::{
            BAN_THRESHOLD, MAX_CONNECTIONS_PER_IP, PUSH_BYTES_PER_PEER_PER_MINUTE,
        };
        const MINUTE: u64 = PUSH_BYTES_PER_PEER_PER_MINUTE;
        // The room that a page leaves for the answer to a show.
        const SHOW: u64 = cordelia_core::protocol::SHOW_ANSWER_ROOM_BYTES;
        let address: std::net::IpAddr = "192.0.2.7".parse().unwrap();
        let peer = |n: u8| NodeId([n; 32]);
        let mut rates = Rates::default();
        assert_eq!(rates.pull_room(&peer(1), address), MINUTE - SHOW);

        // Handed, and answered, and handed: one count.
        assert!(rates.handed(&peer(1), address, MINUTE / 2));
        assert_eq!(rates.fetch_room(&peer(1), address), MINUTE / 2);
        assert_eq!(rates.pull_room(&peer(1), address), MINUTE / 2 - SHOW);
        rates.answered(&peer(1), address, MINUTE / 4);
        assert_eq!(rates.fetch_room(&peer(1), address), MINUTE / 4);
        // A byte more than there is room for beside the answer to a
        // show: it is not handed, and nothing is counted for it.
        assert!(!rates.handed(&peer(1), address, MINUTE / 4 - SHOW + 1));
        assert_eq!(rates.fetch_room(&peer(1), address), MINUTE / 4);
        // What fits to the byte is handed, and the room for the answer
        // to a show is what is left.
        assert!(rates.handed(&peer(1), address, MINUTE / 4 - SHOW));
        assert_eq!(rates.fetch_room(&peer(1), address), SHOW);
        assert_eq!(rates.pull_room(&peer(1), address), 0);
        // A page that is not handed is no breach, asked for many more
        // times than cut a peer off: the next request of another kind
        // that goes over is the first breach.
        for _ in 0..3 * BAN_THRESHOLD {
            assert!(!rates.handed(&peer(1), address, 1));
        }
        assert_eq!(rates.by_peer[&peer(1)].breach_count, 0);
        assert_eq!(rates.by_address[&address].breach_count, 0);
        // What it pushes is another allowance.
        assert_eq!(rates.pushed(&peer(1), address, MINUTE), Ok(()));
        assert_eq!(
            rates.pushed(&peer(1), address, 1),
            Err(OverLimit { cut_off: false })
        );

        // The entry that answers a show is counted always, and takes the
        // connection over by that entry: nothing is handed it in a page
        // until the minute has let all of it go.
        let mut rates = Rates::default();
        assert!(rates.handed(&peer(1), address, MINUTE - SHOW));
        assert!(!rates.handed(&peer(1), address, 1));
        rates.answered(&peer(1), address, SHOW - 1000);
        assert_eq!(rates.fetch_room(&peer(1), address), 1000);
        rates.answered(&peer(1), address, 5000);
        assert_eq!(rates.fetch_room(&peer(1), address), 0);
        assert_eq!(
            rates.by_peer.get_mut(&peer(1)).unwrap().fetch_bytes.total(),
            MINUTE + 4000
        );
        assert!(!rates.handed(&peer(1), address, 1));
        rates.answered(&peer(1), address, 5000);
        assert_eq!(
            rates.by_peer.get_mut(&peer(1)).unwrap().fetch_bytes.total(),
            MINUTE + 9000
        );
        // It counts for the address too, and is no breach.
        assert_eq!(
            rates
                .by_address
                .get_mut(&address)
                .unwrap()
                .fetch_bytes
                .total(),
            MINUTE + 9000
        );
        assert_eq!(rates.by_peer[&peer(1)].breach_count, 0);

        // The address: its connections are handed in pages, between
        // them, what MAX_CONNECTIONS_PER_IP may be, less the room for one
        // answer to a show. That many keys at it are each handed all that
        // a key may be in pages. One more, which has a connection's
        // allowance of its own, is handed what the address has left for
        // pages, and then nothing.
        let home: std::net::IpAddr = "192.0.2.8".parse().unwrap();
        let keys = MAX_CONNECTIONS_PER_IP as u8;
        for n in 10..10 + keys {
            assert!(!rates.handed(&peer(n), home, MINUTE - SHOW + 1), "{n}");
            assert!(rates.handed(&peer(n), home, MINUTE - SHOW), "{n}");
        }
        let (more, other) = (peer(10 + keys), peer(11 + keys));
        let left = u64::from(MAX_CONNECTIONS_PER_IP as u32 - 1) * SHOW;
        assert_eq!(rates.pull_room(&more, home), left);
        assert!(rates.handed(&more, home, left));
        assert!(!rates.handed(&more, home, 1));
        // The room that is left at that address is the one for the
        // answer to a show, under whichever key.
        assert_eq!(rates.fetch_room(&other, home), SHOW);
        assert_eq!(rates.pull_room(&other, home), 0);

        // A request that hands nothing counts for nothing, also where
        // there is no room, and leaves nothing kept for an address.
        assert!(rates.handed(&peer(1), address, 0));
        assert!(rates.handed(&more, home, 0));
        let quiet: std::net::IpAddr = "192.0.2.9".parse().unwrap();
        assert!(rates.handed(&peer(30), quiet, 0));
        assert!(!rates.by_address.contains_key(&quiet));
        assert!(!rates.by_peer.contains_key(&peer(30)));
    }

    /// T3. A connection has an allowance, and so does its address: the
    /// connections from one address share MAX_CONNECTIONS_PER_IP times
    /// what one may send,
    /// in requests on the streams of entries and in bytes. A peer that
    /// reconnects, or comes back under another key, does not start again
    /// from nothing. Going over three times cuts a peer off.
    #[test]
    fn limits_are_counted_for_a_connection_and_for_its_address() {
        use cordelia_core::protocol::{
            BAN_THRESHOLD, ENTRY_REQUESTS_PER_PEER_PER_MINUTE, MAX_CONNECTIONS_PER_IP,
            PUSH_BYTES_PER_PEER_PER_MINUTE,
        };
        use cordelia_network::messages::Protocol;
        let address: std::net::IpAddr = "192.0.2.7".parse().unwrap();
        let mut rates = Rates::default();
        let peer = |n: u8| NodeId([n; 32]);

        // One connection: its own allowance, then refusals, then cut off.
        for _ in 0..ENTRY_REQUESTS_PER_PEER_PER_MINUTE {
            assert_eq!(
                rates.request(&peer(1), address, Protocol::EntryPush),
                Ok(())
            );
        }
        for breach in 1..=BAN_THRESHOLD {
            let over = rates
                .request(&peer(1), address, Protocol::EntryPush)
                .unwrap_err();
            assert_eq!(over.cut_off, breach == BAN_THRESHOLD, "breach {breach}");
        }

        // The same address under new keys: each has its own allowance, until
        // the address's share is used up.
        let mut allowed = u64::from(ENTRY_REQUESTS_PER_PEER_PER_MINUTE);
        let mut key = 2u8;
        'address: loop {
            for _ in 0..ENTRY_REQUESTS_PER_PEER_PER_MINUTE {
                if rates
                    .request(&peer(key), address, Protocol::EntryPush)
                    .is_err()
                {
                    break 'address;
                }
                allowed += 1;
            }
            key += 1;
            assert!(key < 50, "the address is never refused");
        }
        assert_eq!(
            allowed,
            u64::from(ENTRY_REQUESTS_PER_PEER_PER_MINUTE) * MAX_CONNECTIONS_PER_IP as u64
        );
        // Another address is not affected, for a key not used above.
        let elsewhere: std::net::IpAddr = "192.0.2.8".parse().unwrap();
        assert_eq!(
            rates.request(&peer(99), elsewhere, Protocol::EntryPush),
            Ok(())
        );

        // Bytes: a connection may push so many in a minute.
        let mut rates = Rates::default();
        assert_eq!(
            rates.pushed(&peer(1), address, PUSH_BYTES_PER_PEER_PER_MINUTE),
            Ok(())
        );
        assert!(rates.pushed(&peer(1), address, 1).is_err());
        // A peer that has gone is forgotten; its address's count is not.
        rates.prune(&[], &[address]);
        assert!(
            rates
                .pushed(&peer(1), address, PUSH_BYTES_PER_PEER_PER_MINUTE)
                .is_ok(),
            "a new connection has its own allowance"
        );
        // The address's share is MAX_CONNECTIONS_PER_IP connections'
        // worth: new keys there push a connection's allowance each until
        // it is used, and then no key pushes a byte.
        for n in 2..MAX_CONNECTIONS_PER_IP as u8 {
            assert_eq!(
                rates.pushed(&peer(n), address, PUSH_BYTES_PER_PEER_PER_MINUTE),
                Ok(()),
                "{n}"
            );
        }
        assert!(
            rates.pushed(&peer(60), address, 1).is_err(),
            "the address's share is used"
        );
    }

    /// On the streams of entries, the only peer whose requests are not
    /// counted is a relay that the operator lists by key. One that the
    /// governor calls a relay of this node's by its address, or by its
    /// address and its word, is counted as any peer is. The older kind's
    /// requests are counted as they were: not for a relay of this node's
    /// own.
    #[test]
    fn requests_on_the_streams_of_entries_are_counted_but_for_a_relay_listed_by_key() {
        use cordelia_network::messages::Protocol;
        for of_entries in [
            Protocol::EntryShow,
            Protocol::ChannelProve,
            Protocol::EntryPull,
            Protocol::EntryPush,
            Protocol::RelayEntries,
            // Counted with them.
            Protocol::Handshake,
            Protocol::ChannelAnnounce,
        ] {
            // Called a relay by the governor, and not listed by key.
            assert!(
                requests_are_counted(of_entries, true, false),
                "{of_entries:?}"
            );
            assert!(requests_are_counted(of_entries, false, false));
            // Listed by key, whatever the governor calls it.
            assert!(!requests_are_counted(of_entries, true, true));
            assert!(!requests_are_counted(of_entries, false, true));
        }
        for older in [
            Protocol::ItemPush,
            Protocol::ItemSync,
            Protocol::PeerSharing,
        ] {
            assert!(!requests_are_counted(older, true, false), "{older:?}");
            assert!(!requests_are_counted(older, true, true));
            assert!(requests_are_counted(older, false, false));
            assert!(requests_are_counted(older, false, true));
        }
    }

    /// Requests on the streams of entries of channels from their secrets
    /// are counted, all of them together: a connection may make 3,000 in
    /// a minute, whichever of the five streams each is on. One more is
    /// refused, and is a breach, and as many breaches as cut a peer off
    /// cut it off. The connections of one address share
    /// MAX_CONNECTIONS_PER_IP times that.
    /// The older kind's requests are counted apart, as they were.
    #[test]
    fn requests_on_the_streams_of_entries_are_counted_together() {
        use cordelia_core::protocol::{
            BAN_THRESHOLD, ENTRY_REQUESTS_PER_PEER_PER_MINUTE, MAX_CONNECTIONS_PER_IP,
            WRITES_PER_PEER_PER_MINUTE,
        };
        use cordelia_network::messages::Protocol;
        const OF_ENTRIES: [Protocol; 5] = [
            Protocol::EntryShow,
            Protocol::ChannelProve,
            Protocol::EntryPull,
            Protocol::EntryPush,
            Protocol::RelayEntries,
        ];
        assert_eq!(ENTRY_REQUESTS_PER_PEER_PER_MINUTE, 3_000);
        let address: std::net::IpAddr = "192.0.2.7".parse().unwrap();
        let mut rates = Rates::default();
        let peer = |n: u8| NodeId([n; 32]);

        // One connection: 3,000 requests, on the five streams in turn.
        for n in 0..ENTRY_REQUESTS_PER_PEER_PER_MINUTE as usize {
            assert_eq!(
                rates.request(&peer(1), address, OF_ENTRIES[n % 5]),
                Ok(()),
                "request {n}"
            );
        }
        // One more on any of them is refused, and is a breach: the last
        // of as many as cut a peer off says so.
        for breach in 1..=BAN_THRESHOLD {
            let on = OF_ENTRIES[breach as usize % 5];
            let over = rates.request(&peer(1), address, on).unwrap_err();
            assert_eq!(over.cut_off, breach == BAN_THRESHOLD, "breach {breach}");
        }
        // A request that was refused was not counted: the count is as it
        // was, and so is the address's.
        assert!(rates.is_counting(&peer(1)));

        // The older kind's requests are counted apart: the connection may
        // still push items, as many as it could before.
        for _ in 0..WRITES_PER_PEER_PER_MINUTE {
            assert_eq!(rates.request(&peer(1), address, Protocol::ItemPush), Ok(()));
        }
        assert!(
            rates
                .request(&peer(1), address, Protocol::ItemPush)
                .is_err()
        );
        // A stream of a protocol that has no count of its own is counted
        // with those of entries (decision 2026-10-22 (memory), rule 9):
        // refused where they are used up, and using them up.
        for none_of_its_own in [
            Protocol::Handshake,
            Protocol::KeepAlive,
            Protocol::ChannelAnnounce,
            Protocol::PskExchange,
            Protocol::Pairing,
        ] {
            let refused = rates.request(&peer(1), address, none_of_its_own);
            assert!(refused.is_err(), "{none_of_its_own:?}");
        }
        let (other, elsewhere) = (peer(2), "192.0.2.8".parse().unwrap());
        for _ in 0..ENTRY_REQUESTS_PER_PEER_PER_MINUTE {
            let counted = rates.request(&other, elsewhere, Protocol::KeepAlive);
            assert_eq!(counted, Ok(()));
        }
        let refused = rates.request(&other, elsewhere, Protocol::EntryShow);
        assert!(refused.is_err());

        // The same address under new keys: each has its own count, until
        // the address's share is used up: MAX_CONNECTIONS_PER_IP
        // connections'.
        let mut rates = Rates::default();
        let mut allowed = 0u64;
        let mut key = 1u8;
        'address: loop {
            for n in 0..ENTRY_REQUESTS_PER_PEER_PER_MINUTE as usize {
                if rates
                    .request(&peer(key), address, OF_ENTRIES[n % 5])
                    .is_err()
                {
                    break 'address;
                }
                allowed += 1;
            }
            key += 1;
            assert!(key < 50, "the address is never refused");
        }
        assert_eq!(
            allowed,
            u64::from(ENTRY_REQUESTS_PER_PEER_PER_MINUTE) * MAX_CONNECTIONS_PER_IP as u64
        );
        // Another address is not affected, and nor are the older kind's
        // requests from this one.
        let elsewhere: std::net::IpAddr = "192.0.2.8".parse().unwrap();
        assert_eq!(
            rates.request(&peer(40), elsewhere, Protocol::EntryPull),
            Ok(())
        );
        assert_eq!(
            rates.request(&peer(41), address, Protocol::ItemSync),
            Ok(())
        );

        // An address whose only count is of these requests is not
        // forgotten while that count stands: its connections cannot close
        // and come back to a new one.
        let mut rates = Rates::default();
        assert_eq!(
            rates.request(&peer(1), address, Protocol::EntryShow),
            Ok(())
        );
        rates.prune(&[], &[]);
        assert!(!rates.is_counting(&peer(1)));
        assert!(
            rates.by_address.contains_key(&address),
            "the address's count was forgotten when its connections closed"
        );
    }

    /// A personal node answers a request for peers with an empty list,
    /// whatever it is connected to; a relay and a bootnode answer with the
    /// relays they know, as before (decision 2026-10-14). The node here is
    /// connected to two relays, and one of them asks it, once for each
    /// role.
    #[tokio::test]
    async fn a_personal_node_answers_a_request_for_peers_with_none() {
        use cordelia_network::messages::{PeerShareRequest, Protocol, WireMessage};
        use cordelia_network::{codec, connection, transport};
        type Shared =
            std::sync::Arc<std::sync::RwLock<Vec<cordelia_network::messages::PeerAddress>>>;
        let identity = |seed: u8| {
            std::sync::Arc::new(
                cordelia_crypto::identity::NodeIdentity::from_seed([seed; 32]).unwrap(),
            )
        };
        let here: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();

        // The node, connected to two relays that listen.
        let node = identity(1);
        let node_end = transport::create_endpoint(&node, here).unwrap();
        let mut conn_mgr = connection::ConnectionManager::new(node.clone(), node_end, vec![], 9474);
        let mut relays = Vec::new();
        for seed in [2, 3] {
            let relay = identity(seed);
            let end = transport::create_endpoint(&relay, here).unwrap();
            let addr = end.local_addr().unwrap();
            let roles = vec!["relay".to_string()];
            let mgr = connection::ConnectionManager::new(relay.clone(), end, roles, addr.port());
            let (accepts, as_relay) = (mgr.listener().unwrap(), mgr.connect_context());
            let accepted = tokio::spawn(async move {
                let incoming = accepts.accept().await.unwrap();
                connection::inbound_accept(&as_relay, incoming)
                    .await
                    .unwrap()
            });
            conn_mgr.connect_to(addr).await.unwrap();
            let conn = accepted.await.unwrap().conn;
            relays.push((NodeId(relay.public_key()), conn, mgr));
        }
        let shared: Shared =
            std::sync::Arc::new(std::sync::RwLock::new(conn_mgr.known_peer_addresses()));
        let mut both: Vec<Vec<u8>> = relays.iter().map(|(id, ..)| id.0.to_vec()).collect();
        both.sort();

        // The keys of the peers that the node answers the first relay with,
        // as a node of `role`.
        let (asker_id, asker, _) = &relays[0];
        let node_side = conn_mgr.get_connection(asker_id).unwrap().clone();
        let answered = |role: &'static str| {
            let (asker, node_side, asker_id, shared) = (
                asker.clone(),
                node_side.clone(),
                asker_id.clone(),
                shared.clone(),
            );
            async move {
                let (mut send, mut recv) = asker.open_bi().await.unwrap();
                codec::write_protocol_byte(&mut send, Protocol::PeerSharing)
                    .await
                    .unwrap();
                let ask = WireMessage::PeerShareRequest(PeerShareRequest { max_peers: 20 });
                codec::write_frame(&mut send, &ask).await.unwrap();
                let (mut out, mut into) = node_side.accept_bi().await.unwrap();
                let protocol = codec::read_protocol_byte(&mut into).await.unwrap();
                assert_eq!(protocol, Protocol::PeerSharing);
                handle_inbound_peer_share(&mut out, &mut into, &asker_id, &shared, Role::of(role))
                    .await;
                let _ = out.finish();
                match codec::read_frame(&mut recv, Protocol::PeerSharing).await {
                    Ok(WireMessage::PeerShareResponse(answer)) => {
                        let mut keys: Vec<Vec<u8>> =
                            answer.peers.into_iter().map(|p| p.node_id).collect();
                        keys.sort();
                        keys
                    }
                    other => panic!("a {role} node did not answer with peers: {other:?}"),
                }
            }
        };

        assert!(
            answered("personal").await.is_empty(),
            "a personal node told a relay of the relays it is connected to"
        );
        assert_eq!(
            answered("relay").await,
            both,
            "a relay shares the relays it knows"
        );
        assert_eq!(
            answered("bootnode").await,
            both,
            "a bootnode shares the relays it knows"
        );
    }

    /// Decision 2026-10-22 (memory), rule 12. The keys listed at an
    /// address are those of the relays configured by key at that address
    /// and port; an IPv4 address that a dual-stack socket shows mapped into
    /// IPv6 is the same address. Another port, and a relay configured by
    /// address alone, list nothing.
    #[test]
    fn a_listed_relays_address_is_found_when_shown_mapped_into_ipv6() {
        use cordelia_network::bootstrap::RelayAddr;
        let at = |addr: &str, key: Option<[u8; 32]>| RelayAddr {
            host: "relay.test:9474".into(),
            addr: addr.parse().unwrap(),
            other: None,
            key,
        };
        let relays = [
            at("192.0.2.7:9474", Some([7; 32])),
            at("192.0.2.8:9474", None),
        ];
        let from = |addr: &str| keys_listed_at(&relays, addr.parse().unwrap());
        assert_eq!(from("192.0.2.7:9474"), vec![[7; 32]]);
        assert_eq!(
            from("[::ffff:192.0.2.7]:9474"),
            vec![[7; 32]],
            "a listed relay's address shown mapped into IPv6 was not found"
        );
        assert!(from("192.0.2.7:9475").is_empty());
        assert!(from("[::ffff:192.0.2.8]:9474").is_empty());
    }

    /// Decision 2026-10-22 (memory), rule 13. Whoever has its share of
    /// connections is turned away, those still arriving counted. A relay
    /// listed by key, at its address and port, is let in past every count,
    /// one connection at a time: while one from there is still arriving,
    /// another is counted as anyone's. An address refused for a time is
    /// refused, whoever is there.
    #[test]
    fn a_listed_relay_is_let_in_past_the_counts_one_at_a_time() {
        use cordelia_core::load::TurnedAway;
        use cordelia_core::protocol::{MAX_CONNECTIONS_PER_IP, MAX_INBOUND_CONNECTIONS};
        use cordelia_network::bootstrap::RelayAddr;
        let at = |addr: &str| -> std::net::SocketAddr { addr.parse().unwrap() };
        let relay = |addr: &str, key: Option<[u8; 32]>| RelayAddr {
            host: "relay.test:9474".into(),
            addr: at(addr),
            other: None,
            key,
        };
        let relays = [
            relay("192.0.2.7:9474", Some([7; 32])),
            relay("192.0.2.8:9474", None),
        ];
        let (listed, keyless) = (at("192.0.2.7:9474"), at("192.0.2.8:9474"));
        let other_port = at("192.0.2.7:9475");
        let asks = |from, open: &[std::net::IpAddr], arriving: &[std::net::SocketAddr]| {
            turns_away((from, false), &relays, open.to_vec(), arriving)
        };

        // Nothing open: everyone is let in.
        for from in [listed, keyless, other_port] {
            assert_eq!(asks(from, &[], &[]), None, "{from}");
        }
        // The relay's address has its share, half of it still arriving.
        let half = MAX_CONNECTIONS_PER_IP / 2;
        let open = vec![listed.ip(); half];
        let arriving = vec![other_port; MAX_CONNECTIONS_PER_IP - half];
        let away = Some(TurnedAway::Address);
        assert_eq!(asks(other_port, &open, &arriving), away);
        assert_eq!(asks(listed, &open, &arriving), None);
        // One from the relay is arriving already.
        let mut one_arriving = arriving.clone();
        one_arriving[0] = listed;
        assert_eq!(asks(listed, &open, &one_arriving), away);
        // The node has its share: a relay with no key is anyone.
        let full: Vec<std::net::IpAddr> = (0..MAX_INBOUND_CONNECTIONS)
            .map(|n| std::net::Ipv4Addr::from(0x0a00_0001 + (n as u32) * 256).into())
            .collect();
        for from in [keyless, other_port] {
            assert_eq!(asks(from, &full, &[]), Some(TurnedAway::Bound), "{from}");
        }
        assert_eq!(asks(listed, &full, &[]), None);
        // Refused for a time: the relay's address too.
        assert_eq!(
            turns_away((listed, true), &relays, Vec::new(), &[]),
            Some(TurnedAway::RefusedForATime)
        );
    }

    /// What the end at `writer` may send the other end of its connection,
    /// which reads nothing: the bytes one stream takes, and how many
    /// streams it may have open at once, `held` of them before this.
    ///
    /// The end that dialled holds one already: the stream of the
    /// connection's handshake, which the other end does not count as
    /// closed for as long as the connection lasts (quinn frees a stream
    /// that a peer opened once both its halves are done, and the half the
    /// accepting end writes is stopped by the dialler after its handle has
    /// gone, and so never is).
    async fn what_it_may_send(writer: &quinn::Connection, held: usize) -> (usize, usize) {
        // A write or an opening waits for credit; one that waits this long
        // has none.
        let brief = std::time::Duration::from_millis(1500);
        let (mut send, recv) = writer.open_bi().await.unwrap();
        let chunk = vec![0u8; 16 * 1024];
        let mut taken = 0usize;
        while taken < 8 << 20 {
            match tokio::time::timeout(brief, send.write(&chunk)).await {
                Ok(Ok(n)) => taken += n,
                Ok(Err(e)) => panic!("a write failed: {e}"),
                Err(_) => break,
            }
        }
        let mut open = vec![(send, recv)];
        while open.len() < 256 {
            match tokio::time::timeout(brief, writer.open_bi()).await {
                Ok(Ok((mut send, recv))) => {
                    send.write_all(b"x").await.unwrap();
                    open.push((send, recv));
                }
                _ => break,
            }
        }
        (taken, held + open.len())
    }

    /// Decision 2026-10-22 (memory), rule 12. A connection with a relay
    /// configured by key keeps today's windows and streams in both
    /// directions: dialled to it, and accepted from its address with its
    /// key, the relay may send 1 MiB unread on a stream and have 64
    /// streams open. A peer accepted from another address may send
    /// QUIC_STREAM_RECEIVE_WINDOW on a stream and have
    /// QUIC_MAX_BIDI_STREAMS open. One
    /// accepted from the relay's address with another key is closed once
    /// its TLS completes, before its handshake is read.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_relay_listed_by_key_keeps_todays_windows_and_streams() {
        within("a_relay_listed_by_key_keeps_todays_windows_and_streams", 60, async move {
        use cordelia_core::protocol::{
            QUIC_LISTED_MAX_BIDI_STREAMS, QUIC_LISTED_STREAM_RECEIVE_WINDOW, QUIC_MAX_BIDI_STREAMS,
            QUIC_STREAM_RECEIVE_WINDOW,
        };
        use cordelia_network::bootstrap::RelayAddr;
        use cordelia_network::{connection, transport};

        let id = |seed: u8| {
            std::sync::Arc::new(
                cordelia_crypto::identity::NodeIdentity::from_seed([seed; 32]).unwrap(),
            )
        };
        let here: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();
        let manager = |key: &std::sync::Arc<cordelia_crypto::identity::NodeIdentity>| {
            let end = transport::create_endpoint(key, here).unwrap();
            let port = end.local_addr().unwrap().port();
            connection::ConnectionManager::new(key.clone(), end, vec!["relay".into()], port)
        };
        let (node_key, relay_key, other_key, impostor_key) = (id(21), id(22), id(23), id(24));
        let node = manager(&node_key);
        let node_addr = node.local_addr().unwrap();
        let (node_end, node_ctx) = (node.listener().unwrap(), node.connect_context());
        // The relay sends with today's send window, so that only what the
        // node lets it send holds it back.
        let relay = manager(&relay_key);
        let relay_addr = relay.local_addr().unwrap();
        let (relay_end, mut relay_ctx) = (relay.listener().unwrap(), relay.connect_context());
        let listed = transport::listed_configs(&relay_key).unwrap();
        relay_end.set_server_config(Some((*listed.server).clone()));
        let mut dials = relay_end.clone();
        dials.set_default_client_config(listed.client_for(None).unwrap().0);
        relay_ctx.sockets = dials.into();
        let relays: RelayAddrs = std::sync::Arc::new(std::sync::RwLock::new(vec![RelayAddr {
            host: "relay.test:9474".into(),
            addr: relay_addr,
            other: None,
            key: Some(relay_key.public_key()),
        }].into()));
        let listed_window = QUIC_LISTED_STREAM_RECEIVE_WINDOW as usize;
        let listed_streams = QUIC_LISTED_MAX_BIDI_STREAMS as usize;

        // Dialled: the node dials the relay as a relay configured by key.
        let at_relay = tokio::spawn({
            let (relay_end, relay_ctx) = (relay_end.clone(), relay_ctx.clone());
            async move {
                let incoming = relay_end.accept().await.unwrap();
                connection::inbound_accept(&relay_ctx, incoming)
                    .await
                    .unwrap()
            }
        });
        let configured = relays.read().unwrap()[0].clone();
        let dialled = dial_relay(&node_ctx, &configured, configured.addr, None).await.unwrap();
        let relays_end = at_relay.await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert_eq!(
            what_it_may_send(&relays_end.conn, 0).await,
            (listed_window, listed_streams),
            "a connection dialled to a relay configured by key has another's windows"
        );
        assert!(
            dialled.listed_settings,
            "a dial to a relay configured by key does not say it has the listed settings"
        );
        drop(dialled);

        // Accepted from the relay's address, with its key.
        let at_node = tokio::spawn({
            let (node_end, node_ctx, relays) = (node_end.clone(), node_ctx.clone(), relays.clone());
            async move {
                let incoming = node_end.accept().await.unwrap();
                accept_incoming(&node_ctx, incoming, &relays).await
            }
        });
        let from_relay = connection::outbound_connect(&relay_ctx, node_addr)
            .await
            .unwrap();
        let accepted = at_node.await.unwrap().unwrap();
        assert!(
            accepted.listed_settings,
            "a connection accepted from a listed relay does not say it has the listed settings"
        );
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert_eq!(
            what_it_may_send(&from_relay.conn, 1).await,
            (listed_window, listed_streams),
            "a connection accepted from a relay listed by key has another's windows"
        );

        // Accepted from another address: every peer's windows.
        let other = manager(&other_key);
        let at_node = tokio::spawn({
            let (node_end, node_ctx, relays) = (node_end.clone(), node_ctx.clone(), relays.clone());
            async move {
                let incoming = node_end.accept().await.unwrap();
                accept_incoming(&node_ctx, incoming, &relays).await
            }
        });
        let from_other = connection::outbound_connect(&other.connect_context(), node_addr).await;
        let accepted = at_node.await.unwrap();
        assert!(
            from_other.is_ok() && accepted.is_ok(),
            "a peer from another address than a listed relay's was not accepted: {:?}",
            accepted.err()
        );
        assert!(
            !accepted.as_ref().unwrap().listed_settings,
            "a peer from another address is said to have the listed settings"
        );
        let from_other = from_other.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert_eq!(
            what_it_may_send(&from_other.conn, 1).await,
            (
                QUIC_STREAM_RECEIVE_WINDOW as usize,
                QUIC_MAX_BIDI_STREAMS as usize
            ),
            "a peer from another address has the windows of a relay listed by key"
        );

        // From the relay's address with another key: here the relay is
        // configured at the address the impostor dials from.
        let impostor = manager(&impostor_key);
        let at_impostor: RelayAddrs =
            std::sync::Arc::new(std::sync::RwLock::new(vec![RelayAddr {
                host: "relay.test:9474".into(),
                addr: impostor.local_addr().unwrap(),
                other: None,
                key: Some(relay_key.public_key()),
            }].into()));
        let at_node = tokio::spawn({
            let (node_end, node_ctx) = (node_end.clone(), node_ctx.clone());
            async move {
                let incoming = node_end.accept().await.unwrap();
                accept_incoming(&node_ctx, incoming, &at_impostor).await
            }
        });
        let dialled_by_impostor =
            connection::outbound_connect(&impostor.connect_context(), node_addr).await;
        let accepted = at_node.await.unwrap();
        assert!(
            matches!(accepted, Err(connection::ConnectionError::NotTheRelay(_))),
            "a connection from a listed relay's address with another key was accepted: {:?}",
            accepted.map(|outcome| outcome.node_id)
        );
        assert!(
            dialled_by_impostor.is_err(),
            "the impostor's handshake was read"
        );
        })
        .await;
    }

    /// Decision 2026-10-22 (memory), rule 12, the check's NAT case: relay B
    /// dials relay A by key from an address that A has not configured. B's
    /// end of their connection carries the listed settings, and A's every
    /// peer's. A receive window bounds what the other end may send, so each
    /// asks for its pages by its own end's settings: A for pages whose
    /// worst case is a small page, B for full ones.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn behind_a_nat_each_relay_asks_for_pages_by_its_own_ends_settings() {
        within(
            "behind_a_nat_each_relay_asks_for_pages_by_its_own_ends_settings",
            60,
            async move {
                use cordelia_network::bootstrap::RelayAddr;
                use cordelia_network::{connection, transport};

                let id = |seed: u8| {
                    std::sync::Arc::new(
                        cordelia_crypto::identity::NodeIdentity::from_seed([seed; 32]).unwrap(),
                    )
                };
                let here: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();
                let manager = |key: &std::sync::Arc<cordelia_crypto::identity::NodeIdentity>| {
                    let end = transport::create_endpoint(key, here).unwrap();
                    let port = end.local_addr().unwrap().port();
                    connection::ConnectionManager::new(key.clone(), end, vec!["relay".into()], port)
                };
                let listing = |addr: std::net::SocketAddr, key: [u8; 32]| -> RelayAddrs {
                    std::sync::Arc::new(std::sync::RwLock::new(
                        vec![RelayAddr {
                            host: "relay.test:9474".into(),
                            addr,
                            other: None,
                            key: Some(key),
                        }]
                        .into(),
                    ))
                };
                let (a_key, b_key) = (id(31), id(32));
                let (mut a, mut b) = (manager(&a_key), manager(&b_key));
                // A lists B by key at an address that B does not dial from: B is
                // behind a NAT. B lists A by key at A's address.
                let at_a = listing("127.0.0.1:9".parse().unwrap(), b_key.public_key());
                let at_b = listing(a.local_addr().unwrap(), a_key.public_key());

                let accepting = tokio::spawn({
                    let (end, ctx, relays) =
                        (a.listener().unwrap(), a.connect_context(), at_a.clone());
                    async move {
                        let incoming = end.accept().await.unwrap();
                        accept_incoming(&ctx, incoming, &relays).await
                    }
                });
                let configured = at_b.read().unwrap()[0].clone();
                let dialled = dial_relay(&b.connect_context(), &configured, configured.addr, None)
                    .await
                    .unwrap();
                let accepted = accepting.await.unwrap().unwrap();
                b.register(dialled).unwrap();
                a.register(accepted).unwrap();

                let entries_with = |relays: &RelayAddrs| {
                    let relays = relays.read().unwrap();
                    let set_up = |relay: &RelayAddr| cordelia_network::bootstrap::Relay {
                        host: relay.host.clone(),
                        key: relay.key,
                    };
                    crate::relay_entries::RelayEntries::new(
                        u64::MAX,
                        &relays.iter().map(set_up).collect::<Vec<_>>(),
                        std::time::Duration::from_secs(600),
                    )
                };
                let at_a = crate::relay_entries::listed_links(&entries_with(&at_a), &a);
                let at_b = crate::relay_entries::listed_links(&entries_with(&at_b), &b);
                assert_eq!(
                    at_a.iter()
                        .map(|(relay, _)| relay.clone())
                        .collect::<Vec<_>>(),
                    [NodeId(b_key.public_key())]
                );
                assert!(
                    at_a[0].1.small_windows,
                    "A, on every peer's windows, would ask B for full pages"
                );
                assert_eq!(
                    at_b.iter()
                        .map(|(relay, _)| relay.clone())
                        .collect::<Vec<_>>(),
                    [NodeId(a_key.public_key())]
                );
                assert!(
                    !at_b[0].1.small_windows,
                    "B, which carries the listed settings, would ask A for small pages"
                );
            },
        )
        .await;
    }
}
