//! Connection manager: bridges governor decisions to QUIC connections.
//!
//! Holds active connections keyed by NodeId, executes governor actions
//! (connect/disconnect), manages per-peer handshake and keep-alive state.
//!
//! Spec: seed-drill/specs/network-protocol.md §2.3, §4.1, §4.2, §5

use crate::handshake::{self, HANDSHAKE_TIMEOUT_SECS, HandshakeResult};
use crate::keepalive::KeepAliveState;
use crate::transport::{TransportError, extract_peer_node_id};
use cordelia_core::NodeId;
use cordelia_core::load::ConnectionCounts;
use cordelia_crypto::identity::NodeIdentity;
use quinn::{Connection, Endpoint};
use rustls::pki_types::CertificateDer;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;
use tracing::{debug, info};

/// Why a connection is closed when the peer already has one with this
/// node: this one is the extra, or it takes the place of an earlier one.
const CLOSED_AS_DUPLICATE: &[u8] = b"duplicate";
const CLOSED_AS_REPLACED: &[u8] = b"replaced";

/// Why a connection accepted from the address of a relay listed by key is
/// closed once its TLS completes: the key in its certificate is not that
/// relay's (decision 2026-10-22, memory across connections, rule 12).
pub const CLOSED_AS_NOT_THE_RELAY: &[u8] = b"not the relay";

/// Whether the peer closed a connection because it keeps another one with
/// this node. Two nodes that list each other both dial at start, and one of
/// the two connections is dropped: nothing is wrong.
///
/// A close made during the handshake arrives without its reason, as QUIC
/// requires: it is known only as a close by the peer's application. A node
/// closes a connection it is still opening for this reason alone.
fn closed_for_another(e: &quinn::ConnectionError) -> bool {
    match e {
        quinn::ConnectionError::ApplicationClosed(close) => {
            close.reason.as_ref() == CLOSED_AS_DUPLICATE
                || close.reason.as_ref() == CLOSED_AS_REPLACED
        }
        quinn::ConnectionError::ConnectionClosed(close) => {
            close.error_code == quinn::TransportErrorCode::APPLICATION_ERROR
        }
        _ => false,
    }
}

#[derive(Debug, Error)]
pub enum ConnectionError {
    #[error("transport error: {0}")]
    Transport(#[from] TransportError),

    #[error("handshake error: {0}")]
    Handshake(#[from] crate::handshake::HandshakeError),

    #[error("QUIC connection error: {0}")]
    Quinn(String),

    #[error("peer {0} is not connected")]
    NotConnected(NodeId),

    #[error("peer {0} is already connected")]
    AlreadyConnected(NodeId),

    #[error(
        "{0} is at the address of a relay that you set up. It does not use that relay's key from \
         your configuration."
    )]
    NotTheRelay(NodeId),
}

impl ConnectionError {
    /// Whether a dial ended so by a timeout: QUIC's handshake not done
    /// within STREAM_TIMEOUT_SECS (or QUIC's own timeout), or Cordelia's
    /// handshake not done within HANDSHAKE_TIMEOUT_SECS after it. Where
    /// it is not, the dial was refused, closed or answered wrongly: what
    /// anyone on the path can cause in one round trip (decision
    /// 2026-10-24 (removal), section 8).
    pub fn timed_out(&self) -> bool {
        use crate::codec::CodecError;
        use crate::handshake::HandshakeError;
        match self {
            Self::Quinn(error) => error == "timed out",
            Self::Handshake(HandshakeError::Timeout)
            | Self::Handshake(HandshakeError::Codec(CodecError::Timeout(_))) => true,
            _ => false,
        }
    }
}

/// Metadata for an active peer connection.
pub struct PeerConnection {
    /// The underlying QUIC connection.
    pub conn: Connection,
    /// Peer's verified Ed25519 public key (from TLS cert).
    pub node_id: [u8; 32],
    /// Handshake result (version, channel digest, roles).
    pub handshake: HandshakeResult,
    /// Keep-alive state for this peer.
    pub keepalive: KeepAliveState,
    /// Who opened the connection.
    pub direction: Direction,
    /// The peer's address when the connection was made: where it was
    /// accepted from, or where it was dialled. A connection can move to
    /// another address while it lasts. Whatever is counted by address is
    /// counted under this one, read once, so that a peer does not come by
    /// another address's allowance by moving.
    pub addr: SocketAddr,
    /// Whether this end made the connection with the transport settings
    /// of a relay listed by key (decision 2026-10-22, memory across
    /// connections, rule 12): dialled as one, or accepted from a listed
    /// relay's address with its key.
    pub listed_settings: bool,
    /// When a packet last came in on the connection, as the node last
    /// looked ([`ConnectionManager::note_received`], #41).
    pub received: Received,
}

/// When a packet last came in on a connection (#41): the count of UDP
/// datagrams that QUIC says the connection has received, as the node last
/// looked, and when that count last moved. QUIC keeps no time of the last
/// packet, so the count is looked at, and the time is as good as how often
/// it is looked at. A peer that is still there sends a packet at least
/// every QUIC_KEEPALIVE_INTERVAL_SECS, so a time much longer than that is
/// a peer gone silent, before QUIC_MAX_IDLE_TIMEOUT_SECS closes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Received {
    datagrams: u64,
    at: Instant,
}

impl Received {
    /// What has come in on a connection when it is kept: `datagrams` so
    /// far, at `now`.
    pub fn new(datagrams: u64, now: Instant) -> Self {
        Self { datagrams, at: now }
    }

    /// Note the count of datagrams received, `datagrams`, at `now`. Where
    /// it moved, a packet came in since the last look, and `now` is its
    /// time.
    pub fn note(&mut self, datagrams: u64, now: Instant) {
        if datagrams != self.datagrams {
            *self = Self::new(datagrams, now);
        }
    }

    /// How long it is at `now` since a packet was seen to come in.
    pub fn since(&self, now: Instant) -> Duration {
        now.saturating_duration_since(self.at)
    }
}

/// Data needed by spawned connect/accept tasks. All fields Clone.
#[derive(Clone)]
pub struct ConnectContext {
    pub endpoint: Endpoint,
    pub public_key: [u8; 32],
    pub roles: Vec<String>,
    pub p2p_port: u16,
    /// The configs of a connection with a relay listed by key (decision
    /// 2026-10-22, memory across connections, rule 12); none where they
    /// could not be made, and every connection then has the endpoint's.
    pub listed: Option<crate::transport::ListedConfigs>,
}

/// Result of a successful connect/accept. Returned via channel to the p2p select loop.
pub struct ConnectOutcome {
    pub conn: Connection,
    pub node_id: NodeId,
    pub handshake: HandshakeResult,
    pub addr: SocketAddr,
    pub direction: Direction,
    /// Whether this end made it with the settings of a relay listed by key.
    pub listed_settings: bool,
}

/// Direction of a connection attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Inbound,
    Outbound,
}

/// Manages active QUIC connections to peers.
pub struct ConnectionManager {
    /// Our node identity.
    identity: Arc<NodeIdentity>,
    /// QUIC endpoint.
    endpoint: Endpoint,
    /// Active connections by NodeId.
    connections: HashMap<NodeId, PeerConnection>,
    /// Our advertised roles.
    roles: Vec<String>,
    /// Our P2P listening port (advertised in handshake).
    p2p_port: u16,
    /// The configs of a connection with a relay listed by key.
    listed: Option<crate::transport::ListedConfigs>,
    /// The connections open and those gone, counted as each is made or
    /// goes, and read by nothing here (decision 2026-10-22 §1.2, §7.3).
    counts: Arc<ConnectionCounts>,
}

impl ConnectionManager {
    pub fn new(
        identity: Arc<NodeIdentity>,
        endpoint: Endpoint,
        roles: Vec<String>,
        p2p_port: u16,
    ) -> Self {
        let listed = match crate::transport::listed_configs(&identity) {
            Ok(listed) => Some(listed),
            Err(e) => {
                tracing::warn!(error = %e, "no configs for the relays listed by key: they get every peer's windows");
                None
            }
        };
        Self {
            identity,
            endpoint,
            connections: HashMap::new(),
            roles,
            p2p_port,
            listed,
            counts: Arc::default(),
        }
    }

    /// Count the connections open, and each that goes, in `counts`: the
    /// node's counters (decision 2026-10-22 §7.3).
    pub fn count_into(&mut self, counts: Arc<ConnectionCounts>) {
        counts.set_open(self.connections.len());
        self.counts = counts;
    }

    /// The connection to `node_id` has gone from those kept: counted, and
    /// the gauge set again.
    fn gone(&self, node_id: &NodeId) {
        self.counts.closed(&node_id.0);
        self.counts.set_open(self.connections.len());
    }

    /// Number of active connections.
    pub fn connection_count(&self) -> usize {
        self.connections.len()
    }

    /// Check if we have an active connection to a peer.
    pub fn is_connected(&self, node_id: &NodeId) -> bool {
        self.connections.contains_key(node_id)
    }

    /// Get peer connection metadata.
    pub fn get_peer(&self, node_id: &NodeId) -> Option<&PeerConnection> {
        self.connections.get(node_id)
    }

    /// Get the QUIC connection for a peer.
    pub fn get_connection(&self, node_id: &NodeId) -> Option<&Connection> {
        self.connections.get(node_id).map(|pc| &pc.conn)
    }

    /// Look at each connection for packets that came in since the last
    /// look (#41). The node looks at each tick of its governor, before it
    /// says its peers.
    pub fn note_received(&mut self) {
        let now = Instant::now();
        for peer in self.connections.values_mut() {
            peer.received.note(peer.conn.stats().udp_rx.datagrams, now);
        }
    }

    /// How long since a packet last came in on the connection to
    /// `node_id`, as of the last look ([`Self::note_received`]): what
    /// `cordelia peers` shows as IDLE (#41).
    pub fn idle(&self, node_id: &NodeId) -> Option<Duration> {
        let now = Instant::now();
        self.connections
            .get(node_id)
            .map(|peer| peer.received.since(now))
    }

    /// List all connected peer NodeIds.
    pub fn connected_peers(&self) -> Vec<NodeId> {
        self.connections.keys().cloned().collect()
    }

    /// Clone the context needed for spawned connect/accept tasks.
    pub fn connect_context(&self) -> ConnectContext {
        ConnectContext {
            endpoint: self.endpoint.clone(),
            public_key: self.identity.public_key(),
            roles: self.roles.clone(),
            p2p_port: self.p2p_port,
            listed: self.listed.clone(),
        }
    }

    /// Clone the endpoint for use in the select loop's accept arm.
    pub fn endpoint(&self) -> Endpoint {
        self.endpoint.clone()
    }

    /// Register a pre-handshaked connection.
    ///
    /// One connection is kept per peer. If the peer already has one:
    /// - a closed one is replaced;
    /// - if the peer dialled again, its old connection is gone on its side,
    ///   so the new one replaces it;
    /// - if both sides dialled at once, the connection opened by the lower
    ///   key is kept, so both ends keep the same one;
    /// - otherwise the existing connection stays and the new one is closed
    ///   (`AlreadyConnected`).
    pub fn register(&mut self, outcome: ConnectOutcome) -> Result<NodeId, ConnectionError> {
        if let Some(existing) = self.connections.get(&outcome.node_id) {
            let keep_existing = existing.conn.close_reason().is_none()
                && match (existing.direction, outcome.direction) {
                    (Direction::Inbound, Direction::Inbound) => false,
                    (Direction::Outbound, Direction::Outbound) => true,
                    (existing_direction, _) => {
                        let we_are_lower = self.identity.public_key() < outcome.node_id.0;
                        (existing_direction == Direction::Outbound) == we_are_lower
                    }
                };
            if keep_existing {
                outcome.conn.close(0u32.into(), CLOSED_AS_DUPLICATE);
                return Err(ConnectionError::AlreadyConnected(outcome.node_id));
            }
            if let Some(old) = self.connections.remove(&outcome.node_id) {
                old.conn.close(0u32.into(), CLOSED_AS_REPLACED);
                self.gone(&outcome.node_id);
                debug!(peer = %outcome.node_id, "replaced the peer's earlier connection");
            }
        }

        let node_id = outcome.node_id.clone();
        let received = Received::new(outcome.conn.stats().udp_rx.datagrams, Instant::now());
        let peer_conn = PeerConnection {
            received,
            conn: outcome.conn,
            node_id: outcome.node_id.0,
            handshake: outcome.handshake,
            keepalive: KeepAliveState::new(),
            direction: outcome.direction,
            addr: outcome.addr,
            listed_settings: outcome.listed_settings,
        };

        self.connections.insert(node_id.clone(), peer_conn);
        self.counts.set_open(self.connections.len());
        Ok(node_id)
    }

    /// Connect to a peer at the given address, perform handshake.
    pub async fn connect_to(&mut self, addr: SocketAddr) -> Result<NodeId, ConnectionError> {
        // Establish QUIC connection
        let conn = self
            .endpoint
            .connect(addr, "cordelia")
            .map_err(|e| ConnectionError::Quinn(e.to_string()))?
            .await
            .map_err(|e| ConnectionError::Quinn(e.to_string()))?;

        // Extract peer's node_id from TLS certificate
        let peer_node_id = extract_node_id_from_conn(&conn)?;
        let node_id = NodeId(peer_node_id);

        if self.connections.contains_key(&node_id) {
            conn.close(0u32.into(), CLOSED_AS_DUPLICATE);
            return Err(ConnectionError::AlreadyConnected(node_id));
        }

        // Perform handshake on a bidirectional stream
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| ConnectionError::Quinn(e.to_string()))?;

        let mut stream = tokio::io::join(&mut recv, &mut send);

        let handshake_result = tokio::time::timeout(
            Duration::from_secs(HANDSHAKE_TIMEOUT_SECS),
            handshake::initiate_handshake(
                &mut stream,
                &self.identity.public_key(),
                &self.roles,
                &peer_node_id,
                self.p2p_port,
            ),
        )
        .await
        .map_err(|_| ConnectionError::Handshake(handshake::HandshakeError::Timeout))??;

        info!(peer = %node_id, version = handshake_result.negotiated_version, "handshake complete (outbound)");

        let received = Received::new(conn.stats().udp_rx.datagrams, Instant::now());
        let peer_conn = PeerConnection {
            received,
            conn,
            node_id: peer_node_id,
            handshake: handshake_result,
            keepalive: KeepAliveState::new(),
            direction: Direction::Outbound,
            addr,
            listed_settings: false,
        };

        self.connections.insert(node_id.clone(), peer_conn);
        self.counts.set_open(self.connections.len());
        Ok(node_id)
    }

    /// Drop every connection that has closed (by the peer, by an idle
    /// timeout, or by an error) and return those peers. Without this a dead
    /// connection would still count as connected: the peer would never be
    /// redialled, and its own reconnection would be refused as a duplicate.
    pub fn reap_closed(&mut self) -> Vec<NodeId> {
        let closed: Vec<NodeId> = self
            .connections
            .iter()
            .filter(|(_, peer)| peer.conn.close_reason().is_some())
            .map(|(id, _)| id.clone())
            .collect();
        for id in &closed {
            self.connections.remove(id);
            self.gone(id);
        }
        closed
    }

    /// Whether this end made the connection of `node_id` with the
    /// transport settings of a relay listed by key (rule 12): what a full
    /// page to it may cross in time by.
    pub fn carries_listed_settings(&self, node_id: &NodeId) -> bool {
        self.connections
            .get(node_id)
            .is_some_and(|peer| peer.listed_settings)
    }

    /// The address that the connection of `node_id` was made from, or
    /// to: what the peer is counted under for as long as the connection
    /// lasts, wherever it has moved to since.
    pub fn address_of(&self, node_id: &NodeId) -> Option<std::net::IpAddr> {
        self.connections.get(node_id).map(|peer| peer.addr.ip())
    }

    /// The addresses that the live inbound connections were made from,
    /// leaving out `except` (a peer that is reconnecting replaces its own
    /// connection).
    pub fn inbound_ips(&self, except: &NodeId) -> Vec<std::net::IpAddr> {
        self.connections
            .iter()
            .filter(|(id, peer)| {
                *id != except
                    && peer.direction == Direction::Inbound
                    && peer.conn.close_reason().is_none()
            })
            .map(|(_, peer)| peer.addr.ip())
            .collect()
    }

    /// Disconnect from a peer.
    pub fn disconnect(&mut self, node_id: &NodeId) {
        if let Some(peer) = self.connections.remove(node_id) {
            peer.conn.close(0u32.into(), b"governor disconnect");
            self.gone(node_id);
            debug!(peer = %node_id, "disconnected");
        }
    }

    /// Build a list of known peer addresses for peer-sharing responses.
    /// Uses the peer's remote IP (from QUIC connection) and advertised P2P port.
    pub fn known_peer_addresses(&self) -> Vec<crate::messages::PeerAddress> {
        self.connections
            .iter()
            .filter_map(|(node_id, peer_conn)| {
                let remote = peer_conn.conn.remote_address();
                let listen_port = peer_conn.handshake.peer_p2p_port;
                if listen_port == 0 {
                    return None; // Peer didn't advertise a port
                }
                // Only share relay and bootnode addresses (§8.1: personal nodes
                // are outbound-only, sharing their addresses causes unwanted
                // inbound connections from other personal nodes).
                let roles = &peer_conn.handshake.peer_roles;
                if !roles.iter().any(|r| r == "relay" || r == "bootnode") {
                    return None;
                }
                let listen_addr = std::net::SocketAddr::new(remote.ip(), listen_port);
                Some(crate::messages::PeerAddress {
                    node_id: node_id.0.to_vec(),
                    addrs: vec![listen_addr.to_string()],
                    last_seen: std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_secs(),
                    exclude: false,
                })
            })
            .collect()
    }

    /// Close all connections and the endpoint.
    pub fn shutdown(&mut self) {
        let gone: Vec<NodeId> = self.connections.keys().cloned().collect();
        for (id, peer) in self.connections.drain() {
            peer.conn.close(0u32.into(), b"shutdown");
            debug!(peer = %id, "shutdown disconnect");
        }
        for id in &gone {
            self.gone(id);
        }
        self.endpoint.close(0u32.into(), b"shutdown");
    }

    /// Shutdown and wait for the endpoint to become idle (all connections closed).
    /// This ensures the UDP socket is released before the process exits.
    pub async fn shutdown_and_wait(&mut self) {
        self.shutdown();
        self.endpoint.wait_idle().await;
        tracing::info!("endpoint idle, socket released");
    }

    /// Get the local endpoint address.
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }
}

fn extract_node_id_from_conn(conn: &Connection) -> Result<[u8; 32], ConnectionError> {
    let certs = conn
        .peer_identity()
        .ok_or_else(|| TransportError::IdentityBinding("no peer identity".into()))?
        .downcast::<Vec<CertificateDer<'static>>>()
        .map_err(|_| TransportError::IdentityBinding("unexpected identity type".into()))?;
    extract_peer_node_id(&certs).map_err(ConnectionError::Transport)
}

/// Perform outbound connect: QUIC + handshake. No state mutation.
/// Safe to call from a spawned task.
///
/// Gives up after STREAM_TIMEOUT_SECS if nothing answers. Left to QUIC, an
/// address that never answers would hold the attempt for a minute.
pub async fn outbound_connect(
    ctx: &ConnectContext,
    addr: SocketAddr,
) -> Result<ConnectOutcome, ConnectionError> {
    let connecting = ctx
        .endpoint
        .connect(addr, "cordelia")
        .map_err(|e| ConnectionError::Quinn(e.to_string()))?;
    outbound_on(ctx, connecting, addr, false, None).await
}

/// Outbound connect to a relay configured by key, as [`outbound_connect`],
/// with the transport settings of a connection between relays listed by
/// key (decision 2026-10-22, memory across connections, rule 12): today's
/// windows and 64 streams, where any other peer gets a small message's.
///
/// **`keys`: the keys configured at `addr`,** where every relay configured
/// there has one. Once TLS gives the peer's key, a key that is not among
/// them closes the connection and ends the dial as [`ConnectionError::NotTheRelay`],
/// which is no timeout (decision 2026-10-24 (removal), section 8): a host
/// at a relay's address with another key that then stalls Cordelia's
/// handshake does not end a wake's wait. Which configured relay a key that
/// is among them answers for is the caller's question, as for any dial of
/// a configured relay. `None` asks nothing of the key here.
pub async fn outbound_connect_to_listed(
    ctx: &ConnectContext,
    addr: SocketAddr,
    keys: Option<&[[u8; 32]]>,
) -> Result<ConnectOutcome, ConnectionError> {
    let connecting = match &ctx.listed {
        Some(listed) => ctx
            .endpoint
            .connect_with(listed.client.clone(), addr, "cordelia"),
        None => ctx.endpoint.connect(addr, "cordelia"),
    }
    .map_err(|e| ConnectionError::Quinn(e.to_string()))?;
    outbound_on(ctx, connecting, addr, ctx.listed.is_some(), keys).await
}

async fn outbound_on(
    ctx: &ConnectContext,
    connecting: quinn::Connecting,
    addr: SocketAddr,
    listed_settings: bool,
    keys: Option<&[[u8; 32]]>,
) -> Result<ConnectOutcome, ConnectionError> {
    let conn = tokio::time::timeout(
        Duration::from_secs(cordelia_core::protocol::STREAM_TIMEOUT_SECS),
        connecting,
    )
    .await
    .map_err(|_| ConnectionError::Quinn("timed out".into()))?
    .map_err(|e| ConnectionError::Quinn(e.to_string()))?;

    let peer_node_id = extract_node_id_from_conn(&conn)?;
    let node_id = NodeId(peer_node_id);

    if let Some(keys) = keys
        && !keys.contains(&peer_node_id)
    {
        tracing::warn!(peer = %node_id, %addr, "closing a dial of a configured relay that another key answered");
        conn.close(0u32.into(), CLOSED_AS_NOT_THE_RELAY);
        return Err(ConnectionError::NotTheRelay(node_id));
    }

    // The first stream is opened within the handshake's time: a host that
    // gives no streams, and acknowledges keepalives, would otherwise hold
    // the dial, and its address, for ever.
    let handshake_result =
        tokio::time::timeout(Duration::from_secs(HANDSHAKE_TIMEOUT_SECS), async {
            let (mut send, mut recv) = conn
                .open_bi()
                .await
                .map_err(|e| ConnectionError::Quinn(e.to_string()))?;
            let mut stream = tokio::io::join(&mut recv, &mut send);
            handshake::initiate_handshake(
                &mut stream,
                &ctx.public_key,
                &ctx.roles,
                &peer_node_id,
                ctx.p2p_port,
            )
            .await
            .map_err(ConnectionError::from)
        })
        .await
        .map_err(|_| ConnectionError::Handshake(handshake::HandshakeError::Timeout))??;

    info!(
        peer = %node_id,
        version = handshake_result.negotiated_version,
        "handshake complete (outbound)"
    );

    Ok(ConnectOutcome {
        conn,
        node_id,
        handshake: handshake_result,
        addr,
        direction: Direction::Outbound,
        listed_settings,
    })
}

/// Perform inbound accept: QUIC accept + app handshake on an incoming connection.
/// Safe to call from a spawned task.
pub async fn inbound_accept(
    ctx: &ConnectContext,
    incoming: quinn::Incoming,
) -> Result<ConnectOutcome, ConnectionError> {
    let remote = incoming.remote_address();
    inbound_on(ctx, remote, incoming.into_future(), None).await
}

/// Inbound accept of a connection from the address of a relay configured
/// by key, as [`inbound_accept`], with the transport settings of a
/// connection between relays listed by key (decision 2026-10-22, memory
/// across connections, rule 12): today's windows and 64 streams.
///
/// An address is not an identity: once TLS completes, the connection is
/// closed if the key in the peer's certificate is not `keys` (the keys of
/// the relays configured at that address), before anything is read on it.
/// So whoever else connects from there holds a connection of these
/// settings for its TLS handshake only.
pub async fn inbound_accept_from_listed(
    ctx: &ConnectContext,
    incoming: quinn::Incoming,
    keys: &[[u8; 32]],
) -> Result<ConnectOutcome, ConnectionError> {
    let remote = incoming.remote_address();
    let connecting = match &ctx.listed {
        Some(listed) => incoming
            .accept_with(listed.server.clone())
            .map_err(|e| ConnectionError::Quinn(e.to_string()))?,
        None => incoming
            .accept()
            .map_err(|e| ConnectionError::Quinn(e.to_string()))?,
    };
    inbound_on(ctx, remote, connecting, Some(keys)).await
}

async fn inbound_on(
    ctx: &ConnectContext,
    remote: SocketAddr,
    connecting: impl std::future::Future<Output = Result<Connection, quinn::ConnectionError>>,
    keys: Option<&[[u8; 32]]>,
) -> Result<ConnectOutcome, ConnectionError> {
    // QUIC handshake with 10s timeout
    let conn = tokio::time::timeout(Duration::from_secs(10), connecting)
        .await
        .map_err(|_| {
            tracing::warn!(remote = %remote, "QUIC incoming handshake timed out (10s)");
            ConnectionError::Quinn("incoming handshake timeout".into())
        })?
        .map_err(|e| {
            if closed_for_another(&e) {
                debug!(remote = %remote, "incoming connection dropped by the peer, which keeps another one with this node");
            } else {
                tracing::warn!(remote = %remote, error = %e, "QUIC incoming handshake failed");
            }
            ConnectionError::Quinn(e.to_string())
        })?;

    let peer_node_id = extract_node_id_from_conn(&conn)?;
    let node_id = NodeId(peer_node_id);

    if let Some(keys) = keys
        && !keys.contains(&peer_node_id)
    {
        tracing::warn!(peer = %node_id, remote = %remote, "closing a connection from a listed relay's address with another key");
        conn.close(0u32.into(), CLOSED_AS_NOT_THE_RELAY);
        return Err(ConnectionError::NotTheRelay(node_id));
    }

    debug!(
        peer = %node_id,
        remote = %remote,
        "QUIC connection established, starting app handshake"
    );

    let (mut send, mut recv) = conn
        .accept_bi()
        .await
        .map_err(|e| ConnectionError::Quinn(e.to_string()))?;

    let mut stream = tokio::io::join(&mut recv, &mut send);

    let handshake_result = tokio::time::timeout(
        Duration::from_secs(HANDSHAKE_TIMEOUT_SECS),
        handshake::accept_handshake(
            &mut stream,
            &ctx.public_key,
            &ctx.roles,
            &peer_node_id,
            ctx.p2p_port,
        ),
    )
    .await
    .map_err(|_| ConnectionError::Handshake(handshake::HandshakeError::Timeout))??;

    info!(
        peer = %node_id,
        version = handshake_result.negotiated_version,
        "handshake complete (inbound)"
    );

    Ok(ConnectOutcome {
        conn,
        node_id,
        handshake: handshake_result,
        addr: remote,
        direction: Direction::Inbound,
        listed_settings: keys.is_some() && ctx.listed.is_some(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport;

    /// A dial ends as a timeout only where QUIC's handshake or Cordelia's
    /// timed out (decision 2026-10-24 (removal), section 8): a refusal,
    /// another key or an error of TLS is not one, as anyone on the path
    /// can cause it in one round trip.
    #[test]
    fn a_dial_ends_as_a_timeout_only_where_it_timed_out() {
        use crate::codec::CodecError;
        use crate::handshake::HandshakeError;
        assert!(ConnectionError::Quinn("timed out".into()).timed_out());
        assert!(ConnectionError::Handshake(HandshakeError::Timeout).timed_out());
        assert!(
            ConnectionError::Handshake(HandshakeError::Codec(CodecError::Timeout(10))).timed_out()
        );
        for not in [
            ConnectionError::Quinn("the cryptographic handshake failed: error 42".into()),
            ConnectionError::Quinn("connection refused".into()),
            ConnectionError::Handshake(HandshakeError::Rejected("no".into())),
            ConnectionError::Handshake(HandshakeError::IdentityMismatch),
            ConnectionError::Transport(TransportError::Tls("bad certificate".into())),
            ConnectionError::NotTheRelay(NodeId([1; 32])),
        ] {
            assert!(!not.timed_out(), "{not}");
        }
    }

    /// The time of the last packet moves only where the count of
    /// datagrams moved (#41): a connection that hears nothing grows idle
    /// from the look at which it last heard, and one packet sets it back.
    #[test]
    fn the_last_packet_is_when_the_count_of_datagrams_last_moved() {
        let start = Instant::now();
        let at = |secs: u64| start + Duration::from_secs(secs);
        let mut received = Received::new(7, start);
        assert_eq!(received.since(at(0)), Duration::ZERO);
        received.note(9, at(10));
        assert_eq!(received.since(at(10)), Duration::ZERO);
        // Nothing comes in: each look leaves the time where it was.
        for secs in [20, 30, 40] {
            received.note(9, at(secs));
            assert_eq!(received.since(at(secs)), Duration::from_secs(secs - 10));
        }
        received.note(10, at(50));
        assert_eq!(received.since(at(55)), Duration::from_secs(5));
        // A clock read before the look says no time, not a fault.
        assert_eq!(received.since(at(49)), Duration::ZERO);
    }

    fn make_test_identity() -> Arc<NodeIdentity> {
        Arc::new(NodeIdentity::generate().unwrap())
    }

    fn make_endpoint(id: &NodeIdentity) -> Endpoint {
        transport::create_endpoint(id, "127.0.0.1:0".parse().unwrap()).unwrap()
    }

    /// A connection that the peer drops because it keeps another one with
    /// this node is not a failure to warn about: two nodes that list each
    /// other both dial at start. Any other close, and any other failure,
    /// still is.
    #[test]
    fn a_connection_dropped_for_another_is_told_from_a_failure() {
        let closed = |reason: &'static [u8]| {
            quinn::ConnectionError::ApplicationClosed(quinn::ApplicationClose {
                error_code: 0u32.into(),
                reason: reason.into(),
            })
        };
        assert!(closed_for_another(&closed(CLOSED_AS_DUPLICATE)));
        assert!(closed_for_another(&closed(CLOSED_AS_REPLACED)));
        assert!(!closed_for_another(&closed(b"shutdown")));
        assert!(!closed_for_another(&closed(b"")));
        // During the handshake the reason does not travel: this is what
        // the node that keeps the other connection is told.
        let in_handshake = |error_code| {
            quinn::ConnectionError::ConnectionClosed(quinn::ConnectionClose {
                error_code,
                frame_type: None,
                reason: (&b""[..]).into(),
            })
        };
        assert!(closed_for_another(&in_handshake(
            quinn::TransportErrorCode::APPLICATION_ERROR
        )));
        assert!(!closed_for_another(&in_handshake(
            quinn::TransportErrorCode::PROTOCOL_VIOLATION
        )));
        assert!(!closed_for_another(&quinn::ConnectionError::TimedOut));
        assert!(!closed_for_another(&quinn::ConnectionError::Reset));
    }

    /// A host that finishes QUIC and gives no streams, while it
    /// acknowledges keepalives, ends a dial within HANDSHAKE_TIMEOUT_SECS,
    /// as a timeout (the review of the removal build into main, its low
    /// 2): the first stream is opened within the handshake's time.
    #[tokio::test]
    async fn a_dial_of_a_host_that_gives_no_streams_times_out() {
        let (id_a, id_b) = (make_test_identity(), make_test_identity());
        let ep_b = make_endpoint(&id_b);
        let b_addr = ep_b.local_addr().unwrap();
        let mut no_streams = transport::server_config(&id_b).unwrap();
        let mut settings = quinn::TransportConfig::default();
        settings.max_concurrent_bidi_streams(0u32.into());
        settings.keep_alive_interval(Some(Duration::from_secs(1)));
        no_streams.transport_config(Arc::new(settings));
        let held = tokio::spawn(async move {
            let incoming = ep_b.accept().await.unwrap();
            let conn = incoming
                .accept_with(Arc::new(no_streams))
                .unwrap()
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_secs(120)).await;
            drop(conn);
        });
        let mgr_a = ConnectionManager::new(id_a.clone(), make_endpoint(&id_a), vec![], 0);
        let began = std::time::Instant::now();
        let dialled = tokio::time::timeout(
            Duration::from_secs(HANDSHAKE_TIMEOUT_SECS + 10),
            outbound_connect(&mgr_a.connect_context(), b_addr),
        )
        .await
        .expect("the dial of a host that gives no streams did not end");
        match dialled {
            Err(e) => assert!(e.timed_out(), "{e}"),
            Ok(outcome) => panic!("the dial connected to {}", outcome.node_id),
        }
        assert!(began.elapsed() < Duration::from_secs(HANDSHAKE_TIMEOUT_SECS + 5));
        held.abort();
    }

    #[tokio::test]
    async fn test_connect_and_handshake() {
        let id_a = make_test_identity();
        let id_b = make_test_identity();

        let ep_a = make_endpoint(&id_a);
        let ep_b = make_endpoint(&id_b);
        let b_addr = ep_b.local_addr().unwrap();

        let mut mgr_a = ConnectionManager::new(id_a.clone(), ep_a, vec!["personal".into()], 9474);

        let mut mgr_b = ConnectionManager::new(id_b.clone(), ep_b, vec!["personal".into()], 9474);
        let ep_b_clone = mgr_b.endpoint();
        let ctx_b = mgr_b.connect_context();

        // B accepts in background
        let accept_task = tokio::spawn(async move {
            let incoming = ep_b_clone.accept().await.unwrap();
            inbound_accept(&ctx_b, incoming).await.unwrap()
        });

        // A connects to B
        let node_b_id = mgr_a.connect_to(b_addr).await.unwrap();
        assert_eq!(node_b_id.0, id_b.public_key());
        assert_eq!(mgr_a.connection_count(), 1);
        assert!(mgr_a.is_connected(&node_b_id));

        // Check handshake result
        let peer = mgr_a.get_peer(&node_b_id).unwrap();
        assert_eq!(
            peer.handshake.negotiated_version,
            cordelia_core::protocol::PROTOCOL_VERSION
        );
        assert_eq!(peer.handshake.peer_channel_count, 0);
        assert_eq!(peer.handshake.peer_roles, vec!["personal"]);

        let outcome = accept_task.await.unwrap();
        let node_a_id = mgr_b.register(outcome).unwrap();
        assert_eq!(node_a_id.0, id_a.public_key());
        assert_eq!(mgr_b.connection_count(), 1);

        // Clean up
        mgr_a.shutdown();
    }

    #[tokio::test]
    async fn test_disconnect() {
        let id_a = make_test_identity();
        let id_b = make_test_identity();

        let ep_a = make_endpoint(&id_a);
        let ep_b = make_endpoint(&id_b);
        let b_addr = ep_b.local_addr().unwrap();

        let mut mgr_a = ConnectionManager::new(id_a.clone(), ep_a, vec![], 9474);
        let mgr_b = ConnectionManager::new(id_b.clone(), ep_b, vec![], 9474);
        let ep_b_clone = mgr_b.endpoint();
        let ctx_b = mgr_b.connect_context();

        let accept_task = tokio::spawn(async move {
            let incoming = ep_b_clone.accept().await.unwrap();
            inbound_accept(&ctx_b, incoming).await.unwrap()
        });

        let node_b_id = mgr_a.connect_to(b_addr).await.unwrap();
        assert!(mgr_a.is_connected(&node_b_id));

        mgr_a.disconnect(&node_b_id);
        assert!(!mgr_a.is_connected(&node_b_id));
        assert_eq!(mgr_a.connection_count(), 0);

        let _outcome = accept_task.await.unwrap();
        mgr_a.shutdown();
    }

    #[tokio::test]
    async fn test_duplicate_connect_rejected() {
        let id_a = make_test_identity();
        let id_b = make_test_identity();

        let ep_a = make_endpoint(&id_a);
        let ep_b = make_endpoint(&id_b);
        let b_addr = ep_b.local_addr().unwrap();

        let mut mgr_a = ConnectionManager::new(id_a.clone(), ep_a, vec![], 9474);
        let mgr_b = ConnectionManager::new(id_b.clone(), ep_b, vec![], 9474);
        let ep_b_clone = mgr_b.endpoint();
        let ctx_b = mgr_b.connect_context();

        // B accepts two connections sequentially
        let accept_task = tokio::spawn(async move {
            // Accept first
            let incoming = ep_b_clone.accept().await.unwrap();
            let _outcome = inbound_accept(&ctx_b, incoming).await.unwrap();
            // Accept second (will arrive but mgr_a should reject before handshake)
            if let Some(incoming2) = ep_b_clone.accept().await {
                let _ = incoming2.await; // Just accept the QUIC conn, don't care
            }
        });

        // First connect succeeds
        mgr_a.connect_to(b_addr).await.unwrap();
        assert_eq!(mgr_a.connection_count(), 1);

        // Second connect to same peer should fail (AlreadyConnected check
        // happens after QUIC connects but before handshake)
        let result = mgr_a.connect_to(b_addr).await;
        assert!(matches!(result, Err(ConnectionError::AlreadyConnected(_))));
        assert_eq!(mgr_a.connection_count(), 1); // Still just one

        mgr_a.shutdown();
        let _ = accept_task.await;
    }

    #[tokio::test]
    async fn test_outbound_connect_and_register() {
        let id_a = make_test_identity();
        let id_b = make_test_identity();

        let ep_a = make_endpoint(&id_a);
        let ep_b = make_endpoint(&id_b);
        let b_addr = ep_b.local_addr().unwrap();

        let mut mgr_a = ConnectionManager::new(id_a.clone(), ep_a, vec!["personal".into()], 9474);
        let ctx_a = mgr_a.connect_context();

        let mgr_b = ConnectionManager::new(id_b.clone(), ep_b, vec!["personal".into()], 9474);
        let ep_b_clone = mgr_b.endpoint();
        let ctx_b = mgr_b.connect_context();

        let accept_task = tokio::spawn(async move {
            let incoming = ep_b_clone.accept().await.unwrap();
            inbound_accept(&ctx_b, incoming).await.unwrap()
        });

        let outcome = outbound_connect(&ctx_a, b_addr).await.unwrap();
        assert_eq!(outcome.node_id.0, id_b.public_key());
        assert_eq!(outcome.direction, Direction::Outbound);
        assert_eq!(outcome.addr, b_addr);

        let node_id = mgr_a.register(outcome).unwrap();
        assert_eq!(node_id.0, id_b.public_key());
        assert_eq!(mgr_a.connection_count(), 1);

        let _outcome_b = accept_task.await.unwrap();
        mgr_a.shutdown();
    }

    #[tokio::test]
    async fn test_inbound_accept_and_register() {
        let id_a = make_test_identity();
        let id_b = make_test_identity();

        let ep_a = make_endpoint(&id_a);
        let ep_b = make_endpoint(&id_b);
        let b_addr = ep_b.local_addr().unwrap();
        let ep_b_accept = ep_b.clone();

        let mut mgr_a = ConnectionManager::new(id_a.clone(), ep_a, vec!["personal".into()], 9474);

        let mut mgr_b = ConnectionManager::new(id_b.clone(), ep_b, vec!["personal".into()], 9474);
        let ctx_b = mgr_b.connect_context();

        let accept_task = tokio::spawn(async move {
            let incoming = ep_b_accept.accept().await.unwrap();
            let outcome = inbound_accept(&ctx_b, incoming).await.unwrap();
            assert_eq!(outcome.direction, Direction::Inbound);
            outcome
        });

        let _node_a = mgr_a.connect_to(b_addr).await.unwrap();

        let outcome = accept_task.await.unwrap();
        assert_eq!(outcome.node_id.0, id_a.public_key());

        let node_id = mgr_b.register(outcome).unwrap();
        assert_eq!(node_id.0, id_a.public_key());
        assert_eq!(mgr_b.connection_count(), 1);

        mgr_a.shutdown();
        mgr_b.shutdown();
    }

    /// A connection is counted under the address it was made from. A peer
    /// that moves to another address while its connection lasts is still
    /// counted under the first: the connection says the new address, and
    /// what the manager says of it does not change.
    #[tokio::test]
    async fn a_connection_that_moves_is_counted_under_the_address_it_was_made_from() {
        let id_a = make_test_identity();
        let id_b = make_test_identity();
        // The accepting end listens on every address of this machine.
        let ep_b = transport::create_endpoint(&id_b, "0.0.0.0:0".parse().unwrap()).unwrap();
        let port = ep_b.local_addr().unwrap().port();
        let ep_b_accept = ep_b.clone();
        let ep_a = make_endpoint(&id_a);
        let ep_a_moves = ep_a.clone();
        let mut mgr_a = ConnectionManager::new(id_a.clone(), ep_a, vec!["personal".into()], 9474);
        let mut mgr_b = ConnectionManager::new(id_b.clone(), ep_b, vec!["relay".into()], 9474);
        let ctx_b = mgr_b.connect_context();
        let accept_task = tokio::spawn(async move {
            let incoming = ep_b_accept.accept().await.unwrap();
            inbound_accept(&ctx_b, incoming).await.unwrap()
        });
        let b_id = mgr_a
            .connect_to(format!("127.0.0.1:{port}").parse().unwrap())
            .await
            .unwrap();
        let a_id = mgr_b.register(accept_task.await.unwrap()).unwrap();
        let first: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let second: std::net::IpAddr = "127.0.0.2".parse().unwrap();
        let at_b = mgr_b.get_connection(&a_id).unwrap().clone();
        assert_eq!(at_b.remote_address().ip(), first);
        assert_eq!(mgr_b.address_of(&a_id), Some(first));
        assert_eq!(mgr_b.inbound_ips(&NodeId([0; 32])), [first]);

        // The dialling end moves to another address of this machine, and
        // goes on using the connection: a stream each way.
        let moved = std::net::UdpSocket::bind("127.0.0.2:0").unwrap();
        ep_a_moves.rebind(moved).unwrap();
        let at_a = mgr_a.get_connection(&b_id).unwrap().clone();
        let serve = at_b.clone();
        tokio::spawn(async move {
            while let Ok((mut send, mut recv)) = serve.accept_bi().await {
                let mut byte = [0u8; 1];
                if recv.read_exact(&mut byte).await.is_ok() {
                    let _ = send.write_all(&byte).await;
                    let _ = send.finish();
                }
            }
        });
        let mut seen = first;
        for _ in 0..100 {
            let (mut send, mut recv) = at_a.open_bi().await.unwrap();
            send.write_all(&[7]).await.unwrap();
            send.finish().unwrap();
            let mut byte = [0u8; 1];
            recv.read_exact(&mut byte).await.unwrap();
            seen = at_b.remote_address().ip();
            if seen == second {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        // The connection says where the peer is now.
        assert_eq!(seen, second, "the connection did not move");
        // What it is counted under is where it was made from.
        assert_eq!(mgr_b.address_of(&a_id), Some(first));
        assert_eq!(mgr_b.inbound_ips(&NodeId([0; 32])), [first]);
        assert_eq!(mgr_b.address_of(&NodeId([9; 32])), None);
        // The dialling end counts its peer under the address it dialled.
        assert_eq!(mgr_a.address_of(&b_id), Some(first));

        mgr_a.shutdown();
        mgr_b.shutdown();
    }
    /// The connections open are a gauge set as each is made and each goes,
    /// and each that goes is counted, as a closure of a relay's link
    /// where its peer is a relay that is counted (decision 2026-10-22
    /// §1.2): one made, one disconnected, and one closed and reaped.
    #[tokio::test]
    async fn the_connections_open_and_gone_are_counted_as_each_is_made_and_goes() {
        let id_a = make_test_identity();
        let mut mgr_a = ConnectionManager::new(id_a.clone(), make_endpoint(&id_a), vec![], 9474);
        let counts = Arc::new(ConnectionCounts::default());
        mgr_a.count_into(counts.clone());
        let mut peers = Vec::new();
        let mut accepting = Vec::new();
        for _ in 0..2 {
            let id = make_test_identity();
            let mgr = ConnectionManager::new(id.clone(), make_endpoint(&id), vec![], 9474);
            let (endpoint, ctx, addr) = (
                mgr.endpoint(),
                mgr.connect_context(),
                mgr.local_addr().unwrap(),
            );
            accepting.push(tokio::spawn(async move {
                let incoming = endpoint.accept().await.unwrap();
                inbound_accept(&ctx, incoming).await.unwrap()
            }));
            peers.push((mgr, addr));
        }
        let relay = mgr_a.connect_to(peers[0].1).await.unwrap();
        counts.counts_relay(&relay.0);
        assert_eq!(counts.open(), 1);
        let device = mgr_a.connect_to(peers[1].1).await.unwrap();
        assert_eq!((counts.open(), counts.closed_so_far()), (2, 0));

        mgr_a.disconnect(&device);
        assert_eq!((counts.open(), counts.closed_so_far()), (1, 1));
        assert_eq!(
            counts.closures_of(&relay.0),
            0,
            "a device's link is no relay's"
        );

        // The relay's connection closes, and is reaped.
        mgr_a
            .get_connection(&relay)
            .unwrap()
            .close(0u32.into(), b"gone");
        assert_eq!(mgr_a.reap_closed(), std::slice::from_ref(&relay));
        assert_eq!((counts.open(), counts.closed_so_far()), (0, 2));
        assert_eq!(counts.closures_of(&relay.0), 1);
        assert_eq!(counts.closures_of(&device.0), 0);

        for task in accepting {
            let _ = task.await;
        }
        mgr_a.shutdown();
        for (mut mgr, _) in peers {
            mgr.shutdown();
        }
    }
}
