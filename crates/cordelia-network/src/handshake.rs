//! Handshake mini-protocol (0x01, §4.1).
//!
//! One round-trip on stream 0, immediately after QUIC connection.
//! Both sides must complete before any other protocol stream opens.
//!
//! Validates: magic, version range, timestamp skew, identity binding.
//!
//! Spec: seed-drill/specs/network-protocol.md §4.1

use crate::codec::{read_handshake_frame, read_protocol_byte, write_frame, write_protocol_byte};
use crate::messages::*;
use cordelia_core::protocol;
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};

/// Maximum clock skew tolerance (seconds, §4.1.5, sourced from protocol.rs).
const MAX_CLOCK_SKEW_SECS: u64 = protocol::MAX_CLOCK_SKEW_SECS;

/// Handshake timeout (seconds, §4.1.3, sourced from protocol.rs).
pub const HANDSHAKE_TIMEOUT_SECS: u64 = protocol::HANDSHAKE_TIMEOUT_SECS;

#[derive(Debug, Error)]
pub enum HandshakeError {
    #[error("codec error: {0}")]
    Codec(#[from] crate::codec::CodecError),

    #[error("rejected: {0}")]
    Rejected(&'static str),

    #[error("invalid magic: 0x{0:08X}")]
    InvalidMagic(u32),

    #[error("incompatible version range")]
    IncompatibleVersion,

    #[error("clock skew too large: {delta}s (max {MAX_CLOCK_SKEW_SECS}s)")]
    ClockSkew { delta: u64 },

    #[error("identity mismatch: TLS node_id does not match handshake node_id")]
    IdentityMismatch,

    #[error("timeout")]
    Timeout,

    #[error("unexpected message type")]
    UnexpectedMessage,
}

impl HandshakeError {
    /// Safe reject_reason string for the peer (no information leakage).
    /// Per spec §4.1.5: clock skew reject MUST NOT include local time or delta.
    pub fn reject_reason(&self) -> &'static str {
        match self {
            Self::InvalidMagic(_) => "invalid magic",
            Self::IncompatibleVersion => "incompatible version range",
            Self::ClockSkew { .. } => "clock skew",
            Self::IdentityMismatch => "identity mismatch",
            _ => "refused",
        }
    }
}

/// The reasons a node gives as it refuses a handshake
/// ([`HandshakeError::reject_reason`]).
const REJECT_REASONS: [&str; 5] = [
    "invalid magic",
    "incompatible version range",
    "clock skew",
    "identity mismatch",
    "refused",
];

/// The reason a peer gave, as this node says it: one that a node gives, or
/// that it is none. A peer's own words are never logged or shown (decision
/// 2026-10-22 (memory), rule 15).
fn reason_known(said: &str) -> &'static str {
    REJECT_REASONS
        .into_iter()
        .find(|reason| *reason == said)
        .unwrap_or("for a reason that this version does not know")
}

/// The roles among those a peer said that this version knows: the ones a
/// node may be configured with, and RELAY_ROLE_HEADS. Any other is let go
/// here: nothing reads it, and it would be a peer's own words, kept for as
/// long as the connection lasts and logged (decision 2026-10-22 (memory),
/// rule 15).
fn roles_known(mut said: Vec<String>) -> Vec<String> {
    said.retain(|role| {
        role == protocol::RELAY_ROLE_HEADS || cordelia_core::config::ROLES.contains(&role.as_str())
    });
    said
}

/// Result of a successful handshake.
#[derive(Debug, Clone)]
pub struct HandshakeResult {
    pub peer_node_id: [u8; 32],
    pub negotiated_version: u16,
    pub peer_channel_digest: [u8; 32],
    pub peer_channel_count: u16,
    /// The roles the peer said that this version knows, and no other.
    pub peer_roles: Vec<String>,
    /// Peer's advertised P2P listening port (for peer-sharing address construction).
    pub peer_p2p_port: u16,
    /// When this end checked that the peer's clock is within
    /// MAX_CLOCK_SKEW_SECS of its own: its own time then, in seconds, and
    /// the clock that cannot be set (decision 2026-12-23 (forgetting), rule
    /// 1).
    pub checked_at: (u64, std::time::Instant),
}

/// Compute the channel digest: SHA-256 of sorted channel IDs joined by newline.
/// Every node sends the digest and count of no channels, which alpha.19
/// reads (decision 2026-11-10 (older kind), rule 7).
pub fn compute_channel_digest(channel_ids: &[String]) -> [u8; 32] {
    let mut sorted: Vec<&str> = channel_ids.iter().map(|s| s.as_str()).collect();
    sorted.sort();
    let joined = sorted.join("\n");
    let hash = Sha256::digest(joined.as_bytes());
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&hash);
    digest
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Initiate handshake (client side).
///
/// Writes protocol byte + HandshakePropose, reads HandshakeAccept.
/// `tls_peer_node_id` is the Ed25519 key extracted from the peer's TLS cert.
pub async fn initiate_handshake<S: AsyncRead + AsyncWrite + Unpin + crate::codec::GiveUp>(
    stream: &mut S,
    local_node_id: &[u8; 32],
    roles: &[String],
    tls_peer_node_id: &[u8; 32],
    local_p2p_port: u16,
) -> Result<HandshakeResult, HandshakeError> {
    let channel_digest = compute_channel_digest(&[]);

    // Write protocol byte
    write_protocol_byte(stream, Protocol::Handshake).await?;

    // Send propose
    let propose = WireMessage::HandshakePropose(HandshakePropose {
        magic: HANDSHAKE_MAGIC,
        version_min: PROTOCOL_VERSION,
        version_max: PROTOCOL_VERSION,
        node_id: local_node_id.to_vec(),
        timestamp: now_unix_secs(),
        channel_digest: channel_digest.to_vec(),
        channel_count: 0,
        roles: roles.to_vec(),
        p2p_port: local_p2p_port,
    });
    write_frame(stream, &propose).await?;

    // Read accept
    let response = read_handshake_frame(stream).await?;
    match response {
        WireMessage::HandshakeAccept(accept) => validate_accept(accept, tls_peer_node_id),
        _ => Err(HandshakeError::UnexpectedMessage),
    }
}

/// Accept handshake (server side).
///
/// Reads protocol byte + HandshakePropose, validates, writes HandshakeAccept.
/// `tls_peer_node_id` is the Ed25519 key extracted from the peer's TLS cert.
pub async fn accept_handshake<S: AsyncRead + AsyncWrite + Unpin + crate::codec::GiveUp>(
    stream: &mut S,
    local_node_id: &[u8; 32],
    roles: &[String],
    tls_peer_node_id: &[u8; 32],
    local_p2p_port: u16,
) -> Result<HandshakeResult, HandshakeError> {
    // Read protocol byte
    let proto = read_protocol_byte(stream).await?;
    if proto != Protocol::Handshake {
        return Err(HandshakeError::UnexpectedMessage);
    }

    // Read propose
    let msg = read_handshake_frame(stream).await?;
    let propose = match msg {
        WireMessage::HandshakePropose(p) => p,
        _ => return Err(HandshakeError::UnexpectedMessage),
    };

    // Validate propose
    if let Err(reject_reason) = validate_propose(&propose, tls_peer_node_id) {
        // Send rejection
        let channel_digest = compute_channel_digest(&[]);
        let reject = WireMessage::HandshakeAccept(HandshakeAccept {
            version: 0,
            node_id: local_node_id.to_vec(),
            // A refusal says no time: no peer reads one there, and it would
            // tell a stranger how wrong this clock is (§4.1.5).
            timestamp: 0,
            channel_digest: channel_digest.to_vec(),
            channel_count: 0,
            roles: roles.to_vec(),
            reject_reason: Some(reject_reason.reject_reason().to_string()),
            p2p_port: local_p2p_port,
        });
        write_frame(stream, &reject).await?;
        return Err(reject_reason);
    }

    let checked_at = (now_unix_secs(), std::time::Instant::now());

    // Negotiate version
    let negotiated = PROTOCOL_VERSION.min(propose.version_max);

    // Send accept
    let channel_digest = compute_channel_digest(&[]);
    let accept = WireMessage::HandshakeAccept(HandshakeAccept {
        version: negotiated,
        node_id: local_node_id.to_vec(),
        timestamp: now_unix_secs(),
        channel_digest: channel_digest.to_vec(),
        channel_count: 0,
        roles: roles.to_vec(),
        reject_reason: None,
        p2p_port: local_p2p_port,
    });
    write_frame(stream, &accept).await?;

    // Build result from propose
    let mut peer_digest = [0u8; 32];
    if propose.channel_digest.len() == 32 {
        peer_digest.copy_from_slice(&propose.channel_digest);
    }
    let mut peer_node_id = [0u8; 32];
    if propose.node_id.len() == 32 {
        peer_node_id.copy_from_slice(&propose.node_id);
    }

    Ok(HandshakeResult {
        peer_node_id,
        negotiated_version: negotiated,
        peer_channel_digest: peer_digest,
        peer_channel_count: propose.channel_count,
        peer_roles: roles_known(propose.roles),
        peer_p2p_port: propose.p2p_port,
        checked_at,
    })
}

fn validate_propose(
    propose: &HandshakePropose,
    tls_peer_node_id: &[u8; 32],
) -> Result<(), HandshakeError> {
    // Magic check (§4.1.3)
    if propose.magic != HANDSHAKE_MAGIC {
        return Err(HandshakeError::InvalidMagic(propose.magic));
    }

    // Version negotiation (§4.1.4)
    if propose.version_min > PROTOCOL_VERSION || propose.version_max < PROTOCOL_VERSION {
        return Err(HandshakeError::IncompatibleVersion);
    }

    // Timestamp validation (§4.1.5)
    let now = now_unix_secs();
    let delta = propose.timestamp.abs_diff(now);
    if delta > MAX_CLOCK_SKEW_SECS {
        return Err(HandshakeError::ClockSkew { delta });
    }

    // Identity verification (§4.1.6)
    if propose.node_id.len() != 32 || propose.node_id.as_slice() != tls_peer_node_id {
        return Err(HandshakeError::IdentityMismatch);
    }

    Ok(())
}

fn validate_accept(
    accept: HandshakeAccept,
    tls_peer_node_id: &[u8; 32],
) -> Result<HandshakeResult, HandshakeError> {
    // Check for rejection. A peer that refuses the version refuses it as
    // this end would (decision 2026-12-16 (post-quantum seals), rule 11):
    // the two versions refuse each other both ways, alike.
    if accept.version == 0 {
        let reason = accept.reject_reason.unwrap_or_default();
        if reason == HandshakeError::IncompatibleVersion.reject_reason() {
            return Err(HandshakeError::IncompatibleVersion);
        }
        return Err(HandshakeError::Rejected(reason_known(&reason)));
    }
    // Only this end's own version is taken (§4.1.4): a peer that accepts
    // another is refused as one that rejects it.
    if accept.version != PROTOCOL_VERSION {
        return Err(HandshakeError::IncompatibleVersion);
    }

    // Identity verification (§4.1.6)
    if accept.node_id.len() != 32 || accept.node_id.as_slice() != tls_peer_node_id {
        return Err(HandshakeError::IdentityMismatch);
    }

    // Timestamp validation (§4.1.5)
    let now = now_unix_secs();
    let delta = accept.timestamp.abs_diff(now);
    if delta > MAX_CLOCK_SKEW_SECS {
        return Err(HandshakeError::ClockSkew { delta });
    }

    let mut peer_digest = [0u8; 32];
    if accept.channel_digest.len() == 32 {
        peer_digest.copy_from_slice(&accept.channel_digest);
    }
    let mut peer_node_id = [0u8; 32];
    peer_node_id.copy_from_slice(&accept.node_id);

    Ok(HandshakeResult {
        peer_node_id,
        negotiated_version: accept.version,
        peer_channel_digest: peer_digest,
        peer_channel_count: accept.channel_count,
        peer_roles: roles_known(accept.roles),
        peer_p2p_port: accept.p2p_port,
        checked_at: (now, std::time::Instant::now()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::read_frame;
    use tokio::io::duplex;

    fn test_node_id() -> [u8; 32] {
        [0x42u8; 32]
    }

    fn test_peer_id() -> [u8; 32] {
        [0x43u8; 32]
    }

    #[test]
    fn test_channel_digest_empty() {
        let digest = compute_channel_digest(&[]);
        // SHA-256 of empty string
        let expected = Sha256::digest(b"");
        assert_eq!(digest, expected.as_slice());
    }

    #[test]
    fn test_channel_digest_deterministic() {
        let ids_a = vec!["beta".into(), "alpha".into(), "gamma".into()];
        let ids_b = vec!["gamma".into(), "alpha".into(), "beta".into()];
        assert_eq!(
            compute_channel_digest(&ids_a),
            compute_channel_digest(&ids_b),
        );
    }

    #[test]
    fn test_channel_digest_different_channels() {
        let a = compute_channel_digest(&["alpha".into()]);
        let b = compute_channel_digest(&["beta".into()]);
        assert_ne!(a, b);
    }

    /// Each side sends the digest and count of no channels (decision
    /// 2026-11-10 (older kind), rule 7).
    #[tokio::test]
    async fn test_handshake_success() {
        let node_a = test_node_id();
        let node_b = test_peer_id();
        let roles: Vec<String> = vec!["personal".into()];

        let (mut client, mut server) = duplex(8192);

        let server_task = tokio::spawn({
            let roles = roles.clone();
            async move { accept_handshake(&mut server, &node_b, &roles, &node_a, 9474).await }
        });

        let client_result = initiate_handshake(&mut client, &node_a, &roles, &node_b, 9474)
            .await
            .unwrap();

        assert_eq!(client_result.peer_node_id, node_b);
        assert_eq!(client_result.negotiated_version, PROTOCOL_VERSION);
        assert_eq!(client_result.peer_channel_count, 0);
        assert_eq!(client_result.peer_roles, vec!["personal"]);
        assert_eq!(
            client_result.peer_channel_digest,
            compute_channel_digest(&[])
        );

        let server_result = server_task.await.unwrap().unwrap();
        assert_eq!(server_result.peer_node_id, node_a);
        assert_eq!(server_result.peer_channel_count, 0);
        assert_eq!(
            server_result.peer_channel_digest,
            compute_channel_digest(&[])
        );
    }

    #[tokio::test]
    async fn test_handshake_invalid_magic() {
        let node_a = test_node_id();
        let node_b = test_peer_id();

        let (mut client, mut server) = duplex(8192);

        // Manually send a propose with wrong magic
        let server_task = tokio::spawn(async move {
            accept_handshake(&mut server, &node_b, &[], &node_a, 9474).await
        });

        write_protocol_byte(&mut client, Protocol::Handshake)
            .await
            .unwrap();
        let bad_propose = WireMessage::HandshakePropose(HandshakePropose {
            magic: 0xDEADBEEF,
            version_min: PROTOCOL_VERSION,
            version_max: PROTOCOL_VERSION,
            node_id: node_a.to_vec(),
            timestamp: now_unix_secs(),
            channel_digest: vec![0; 32],
            channel_count: 0,
            roles: vec![],
            p2p_port: 9474,
        });
        write_frame(&mut client, &bad_propose).await.unwrap();

        // Read rejection
        let response = read_frame(&mut client, Protocol::Handshake).await.unwrap();
        match response {
            WireMessage::HandshakeAccept(a) => {
                assert_eq!(a.version, 0);
                assert!(a.reject_reason.is_some());
            }
            _ => panic!("expected HandshakeAccept rejection"),
        }

        let server_err = server_task.await.unwrap();
        assert!(matches!(server_err, Err(HandshakeError::InvalidMagic(_))));
    }

    #[tokio::test]
    async fn test_handshake_identity_mismatch() {
        let node_a = test_node_id();
        let node_b = test_peer_id();
        let wrong_id = [0xFF; 32]; // TLS says one thing, handshake says another

        let (mut client, mut server) = duplex(8192);

        let server_task = tokio::spawn(async move {
            // Server expects TLS peer to be wrong_id but handshake sends node_a
            accept_handshake(&mut server, &node_b, &[], &wrong_id, 9474).await
        });

        // Client sends valid propose with node_a
        let _ = initiate_handshake(&mut client, &node_a, &[], &node_b, 9474).await;

        let server_err = server_task.await.unwrap();
        assert!(matches!(server_err, Err(HandshakeError::IdentityMismatch)));
    }

    // T3-01 (CRITICAL): Clock skew rejection (§4.1.5)
    #[tokio::test]
    async fn test_handshake_clock_skew_rejected() {
        let node_a = test_node_id();
        let node_b = test_peer_id();

        let (mut client, mut server) = duplex(8192);

        let server_task = tokio::spawn(async move {
            accept_handshake(&mut server, &node_b, &[], &node_a, 9474).await
        });

        write_protocol_byte(&mut client, Protocol::Handshake)
            .await
            .unwrap();
        let bad_propose = WireMessage::HandshakePropose(HandshakePropose {
            magic: HANDSHAKE_MAGIC,
            version_min: PROTOCOL_VERSION,
            version_max: PROTOCOL_VERSION,
            node_id: node_a.to_vec(),
            timestamp: now_unix_secs() - 600, // 600s in the past (>300s tolerance)
            channel_digest: vec![0; 32],
            channel_count: 0,
            roles: vec![],
            p2p_port: 9474,
        });
        write_frame(&mut client, &bad_propose).await.unwrap();

        // Read rejection -- verify reject_reason doesn't leak clock delta (BV-17)
        let response = read_frame(&mut client, Protocol::Handshake).await.unwrap();
        match response {
            WireMessage::HandshakeAccept(a) => {
                assert_eq!(a.version, 0);
                assert_eq!(a.reject_reason.as_deref(), Some("clock skew"));
                // Must NOT contain the delta value or local time
                assert!(!a.reject_reason.as_deref().unwrap().contains("600"));
                assert_eq!(a.timestamp, 0);
            }
            _ => panic!("expected HandshakeAccept rejection"),
        }

        let server_err = server_task.await.unwrap();
        assert!(matches!(server_err, Err(HandshakeError::ClockSkew { .. })));
    }

    // T3-01 variant: clock skew in the future
    #[tokio::test]
    async fn test_handshake_clock_skew_future_rejected() {
        let node_a = test_node_id();
        let node_b = test_peer_id();

        let (mut client, mut server) = duplex(8192);

        let server_task = tokio::spawn(async move {
            accept_handshake(&mut server, &node_b, &[], &node_a, 9474).await
        });

        write_protocol_byte(&mut client, Protocol::Handshake)
            .await
            .unwrap();
        let bad_propose = WireMessage::HandshakePropose(HandshakePropose {
            magic: HANDSHAKE_MAGIC,
            version_min: PROTOCOL_VERSION,
            version_max: PROTOCOL_VERSION,
            node_id: node_a.to_vec(),
            timestamp: now_unix_secs() + 600, // 600s in the future
            channel_digest: vec![0; 32],
            channel_count: 0,
            roles: vec![],
            p2p_port: 9474,
        });
        write_frame(&mut client, &bad_propose).await.unwrap();

        let _ = read_frame(&mut client, Protocol::Handshake).await.unwrap(); // read rejection
        let server_err = server_task.await.unwrap();
        assert!(matches!(server_err, Err(HandshakeError::ClockSkew { .. })));
    }

    // T1-01 / T3-04 (HIGH): Version negotiation rejection (§4.1.4)
    #[tokio::test]
    async fn test_handshake_incompatible_version() {
        let node_a = test_node_id();
        let node_b = test_peer_id();

        let (mut client, mut server) = duplex(8192);

        let server_task = tokio::spawn(async move {
            accept_handshake(&mut server, &node_b, &[], &node_a, 9474).await
        });

        write_protocol_byte(&mut client, Protocol::Handshake)
            .await
            .unwrap();
        let bad_propose = WireMessage::HandshakePropose(HandshakePropose {
            magic: HANDSHAKE_MAGIC,
            version_min: 99,
            version_max: 100, // This end takes only its own version
            node_id: node_a.to_vec(),
            timestamp: now_unix_secs(),
            channel_digest: vec![0; 32],
            channel_count: 0,
            roles: vec![],
            p2p_port: 9474,
        });
        write_frame(&mut client, &bad_propose).await.unwrap();

        let response = read_frame(&mut client, Protocol::Handshake).await.unwrap();
        match response {
            WireMessage::HandshakeAccept(a) => {
                assert_eq!(a.version, 0);
                assert_eq!(
                    a.reject_reason.as_deref(),
                    Some("incompatible version range")
                );
            }
            _ => panic!("expected HandshakeAccept rejection"),
        }

        let server_err = server_task.await.unwrap();
        assert!(matches!(
            server_err,
            Err(HandshakeError::IncompatibleVersion)
        ));
    }

    /// A node of the version before, at protocol version 1, and a node of
    /// this one refuse each other both ways (decision 2026-12-16
    /// (post-quantum seals), rule 11): this end refuses its propose, and
    /// takes neither its refusal nor an accept of version 1 from it, each
    /// as `IncompatibleVersion`.
    #[tokio::test]
    async fn a_node_of_the_version_before_is_refused_both_ways() {
        assert_eq!(PROTOCOL_VERSION, 2);
        let (old, new) = (test_node_id(), test_peer_id());
        let propose_of_old = || {
            WireMessage::HandshakePropose(HandshakePropose {
                magic: HANDSHAKE_MAGIC,
                version_min: 1,
                version_max: 1,
                node_id: old.to_vec(),
                timestamp: now_unix_secs(),
                channel_digest: vec![0; 32],
                channel_count: 0,
                roles: vec![],
                p2p_port: 9474,
            })
        };
        // The old node dials: this end refuses it.
        let (mut client, mut server) = duplex(8192);
        let server_task =
            tokio::spawn(async move { accept_handshake(&mut server, &new, &[], &old, 9474).await });
        write_protocol_byte(&mut client, Protocol::Handshake)
            .await
            .unwrap();
        write_frame(&mut client, &propose_of_old()).await.unwrap();
        match read_frame(&mut client, Protocol::Handshake).await.unwrap() {
            WireMessage::HandshakeAccept(accept) => assert_eq!(accept.version, 0),
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            server_task.await.unwrap(),
            Err(HandshakeError::IncompatibleVersion)
        ));

        // This end dials: the old node refuses it, or accepts its own
        // version, and either is refused here.
        let accept_of_old = |version: u16, reject_reason: Option<String>| HandshakeAccept {
            version,
            node_id: old.to_vec(),
            timestamp: now_unix_secs(),
            channel_digest: vec![0; 32],
            channel_count: 0,
            roles: vec![],
            reject_reason,
            p2p_port: 9474,
        };
        let refused = accept_of_old(0, Some("incompatible version range".into()));
        assert!(matches!(
            validate_accept(refused.clone(), &old),
            Err(HandshakeError::IncompatibleVersion)
        ));
        assert!(matches!(
            validate_accept(accept_of_old(1, None), &old),
            Err(HandshakeError::IncompatibleVersion)
        ));
        assert!(validate_accept(accept_of_old(2, None), &old).is_ok());
        // Any other refusal that a node gives is said as it was given.
        assert!(matches!(
            validate_accept(accept_of_old(0, Some("clock skew".into())), &old),
            Err(HandshakeError::Rejected("clock skew"))
        ));
    }

    /// Text that a peer chose: a line of its own in a log, and an escape
    /// sequence.
    const A_PEERS_WORDS: &str = "a peer's words\nERROR \u{1b}[2J";

    /// A frame of a handshake over MAX_HANDSHAKE_BYTES is refused at its
    /// length, by the end that accepts and by the end that dials, before
    /// any of its payload is read or room is made for it (decision
    /// 2026-10-22 (memory), rule 15): the payload is never sent here, and
    /// neither end waits for it.
    #[tokio::test]
    async fn a_handshake_over_its_bound_is_refused_at_its_length() {
        use tokio::io::AsyncWriteExt;
        let (a, b) = (test_node_id(), test_peer_id());
        let over = protocol::MAX_HANDSHAKE_BYTES + 1;
        let refused = |ended: Result<HandshakeResult, HandshakeError>| {
            assert!(
                matches!(
                    ended,
                    Err(HandshakeError::Codec(crate::codec::CodecError::MessageTooLarge { size }))
                        if size == over
                ),
                "{ended:?}"
            );
        };
        let at_once = std::time::Duration::from_secs(5);

        let (mut client, mut server) = duplex(8192);
        write_protocol_byte(&mut client, Protocol::Handshake)
            .await
            .unwrap();
        client.write_all(&over.to_be_bytes()).await.unwrap();
        let accepts = accept_handshake(&mut server, &b, &[], &a, 9474);
        refused(tokio::time::timeout(at_once, accepts).await.unwrap());

        let (mut client, mut server) = duplex(8192);
        server.write_all(&over.to_be_bytes()).await.unwrap();
        let dials = initiate_handshake(&mut client, &a, &[], &b, 9474);
        refused(tokio::time::timeout(at_once, dials).await.unwrap());
    }

    /// What a node of this version says in a handshake, and of any since
    /// alpha.24, which say the same, is well within MAX_HANDSHAKE_BYTES:
    /// each role a node has, with every number at its largest, and each
    /// refusal.
    #[test]
    fn what_a_node_says_in_a_handshake_is_within_its_bound() {
        let mut longest = 0;
        for roles in [vec!["relay", protocol::RELAY_ROLE_HEADS], vec!["personal"]] {
            let roles: Vec<String> = roles.into_iter().map(String::from).collect();
            let mut said = vec![WireMessage::HandshakePropose(HandshakePropose {
                magic: HANDSHAKE_MAGIC,
                version_min: u16::MAX,
                version_max: u16::MAX,
                node_id: vec![0xff; 32],
                timestamp: u64::MAX,
                channel_digest: vec![0xff; 32],
                channel_count: u16::MAX,
                roles: roles.clone(),
                p2p_port: u16::MAX,
            })];
            for reason in REJECT_REASONS.map(Some).into_iter().chain([None]) {
                said.push(WireMessage::HandshakeAccept(HandshakeAccept {
                    version: u16::MAX,
                    node_id: vec![0xff; 32],
                    timestamp: u64::MAX,
                    channel_digest: vec![0xff; 32],
                    channel_count: u16::MAX,
                    roles: roles.clone(),
                    reject_reason: reason.map(String::from),
                    p2p_port: u16::MAX,
                }));
            }
            for message in said {
                let encoded = crate::codec::encode_message(&message).unwrap();
                longest = longest.max(encoded.len());
            }
        }
        assert!(longest < 300, "{longest}");
        assert!(longest * 3 < protocol::MAX_HANDSHAKE_BYTES as usize);
    }

    /// Of the roles a peer says, at either end, only those that a node may
    /// have are kept; and of a refusal, only a reason that a node gives is
    /// said (decision 2026-10-22 (memory), rule 15). The rest is a peer's
    /// own words, which would be logged and shown.
    #[tokio::test]
    async fn a_peers_own_words_in_a_handshake_are_not_kept() {
        let (a, b) = (test_node_id(), test_peer_id());
        let said: Vec<String> = [A_PEERS_WORDS, "relay", "Relay", "heads", ""]
            .map(String::from)
            .to_vec();
        let (mut client, mut server) = duplex(8192);
        let accepts = tokio::spawn({
            let said = said.clone();
            async move { accept_handshake(&mut server, &b, &said, &a, 9474).await }
        });
        let dialled = initiate_handshake(&mut client, &a, &said, &b, 9474)
            .await
            .unwrap();
        let accepted = accepts.await.unwrap().unwrap();
        for kept in [dialled.peer_roles, accepted.peer_roles] {
            assert_eq!(kept, ["relay", "heads"]);
        }

        let refusal = |reason: &str| {
            let refused = HandshakeAccept {
                version: 0,
                node_id: b.to_vec(),
                timestamp: now_unix_secs(),
                channel_digest: vec![0; 32],
                channel_count: 0,
                roles: vec![],
                reject_reason: Some(reason.into()),
                p2p_port: 9474,
            };
            validate_accept(refused, &b).unwrap_err().to_string()
        };
        assert_eq!(refusal("clock skew"), "rejected: clock skew");
        assert_eq!(
            refusal(A_PEERS_WORDS),
            "rejected: for a reason that this version does not know"
        );
        // Each reason that this node gives is one that it knows.
        for error in [
            HandshakeError::InvalidMagic(0),
            HandshakeError::IncompatibleVersion,
            HandshakeError::ClockSkew { delta: 301 },
            HandshakeError::IdentityMismatch,
            HandshakeError::UnexpectedMessage,
        ] {
            assert_eq!(reason_known(error.reject_reason()), error.reject_reason());
        }
    }

    // T2-03 (LOW): Channel digest known vector
    #[test]
    fn test_channel_digest_known_vector() {
        let ids: Vec<String> = vec!["alpha".into(), "beta".into(), "gamma".into()];
        let digest = compute_channel_digest(&ids);
        // SHA-256("alpha\nbeta\ngamma")
        let expected = Sha256::digest(b"alpha\nbeta\ngamma");
        assert_eq!(digest, expected.as_slice());
    }
}
