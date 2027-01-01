//! QUIC transport with Ed25519 identity-bound TLS.
//!
//! Each node generates a self-signed X.509 certificate where:
//!   - Subject CN = Bech32-encoded public key (cordelia_pk1...)
//!   - Certificate key = Ed25519 (RFC 8410, OID 1.3.101.112)
//!   - Validity: 1 year, auto-renewed on startup
//!
//! Custom TLS verifiers accept self-signed certs and extract the
//! Ed25519 public key as the peer's verified `node_id`.
//!
//! Spec: seed-drill/specs/network-protocol.md §2

use cordelia_core::protocol;
use cordelia_crypto::bech32::encode_public_key;
use cordelia_crypto::identity::NodeIdentity;
use quinn::{ClientConfig, Endpoint, ServerConfig};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;

/// Default P2P listen port (§2.1, sourced from protocol.rs).
pub const DEFAULT_P2P_PORT: u16 = protocol::P2P_PORT;

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("TLS error: {0}")]
    Tls(String),

    #[error("QUIC error: {0}")]
    Quic(String),

    #[error("certificate generation error: {0}")]
    CertGen(String),

    #[error("identity binding error: {0}")]
    IdentityBinding(String),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
}

/// Generate a self-signed X.509 certificate bound to a NodeIdentity.
///
/// The certificate's Subject CN is set to the Bech32-encoded public key
/// (cordelia_pk1...), and the key algorithm is Ed25519 (RFC 8410).
///
/// Returns (DER-encoded certificate, DER-encoded PKCS#8 private key).
pub fn generate_self_signed_cert(
    identity: &NodeIdentity,
) -> Result<(Vec<u8>, Vec<u8>), TransportError> {
    self_signed_cert_naming(identity, &identity.public_key())
}

/// A certificate signed with `identity`'s key whose Subject CN names
/// `named`. A node always names its own key; the tests name another, to
/// check that such a certificate is refused.
fn self_signed_cert_naming(
    identity: &NodeIdentity,
    named: &[u8; 32],
) -> Result<(Vec<u8>, Vec<u8>), TransportError> {
    let bech32_pk = encode_public_key(named).map_err(|e| TransportError::CertGen(e.to_string()))?;
    self_signed_cert_with_cn(identity, bech32_pk)
}

/// A certificate signed with `identity`'s key whose Subject CN is `cn`.
fn self_signed_cert_with_cn(
    identity: &NodeIdentity,
    cn: String,
) -> Result<(Vec<u8>, Vec<u8>), TransportError> {
    // rcgen needs the Ed25519 seed in PKCS#8 DER format
    let pkcs8_der = ed25519_seed_to_pkcs8(identity.seed());
    let pkcs8_key = PrivatePkcs8KeyDer::from(pkcs8_der.clone());
    let key_pair = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(&pkcs8_key, &rcgen::PKCS_ED25519)
        .map_err(|e| TransportError::CertGen(e.to_string()))?;

    let mut params = rcgen::CertificateParams::new(vec![])
        .map_err(|e| TransportError::CertGen(e.to_string()))?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, cn);

    let now = time::OffsetDateTime::now_utc();
    params.not_before = now;
    params.not_after = now + time::Duration::days(protocol::TLS_CERT_VALIDITY_DAYS);

    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| TransportError::CertGen(e.to_string()))?;

    Ok((cert.der().to_vec(), pkcs8_der))
}

/// Build PKCS#8 v1 DER from a raw 32-byte Ed25519 seed.
/// Same format as cordelia-crypto's seed_to_pkcs8 but standalone.
fn ed25519_seed_to_pkcs8(seed: &[u8; 32]) -> Vec<u8> {
    let mut der = Vec::with_capacity(48);
    // SEQUENCE (outer)
    der.push(0x30);
    der.push(0x2e); // 46 bytes
    // INTEGER 0 (version v1)
    der.extend_from_slice(&[0x02, 0x01, 0x00]);
    // SEQUENCE { OID 1.3.101.112 (Ed25519) }
    der.extend_from_slice(&[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70]);
    // OCTET STRING { OCTET STRING { 32-byte seed } }
    der.extend_from_slice(&[0x04, 0x22, 0x04, 0x20]);
    der.extend_from_slice(seed);
    der
}

/// The transport settings of every connection, in either direction:
/// keep-alive and idle timeout, and what a peer may make this node hold.
/// A connection to or from a relay listed by key has those of
/// [`listed_transport_config`] in their place.
///
/// Each is set from a small message, the largest thing a device of this
/// version sends (decision 2026-10-22, memory across connections, rules
/// 8, 9 and 11):
///
/// - A peer may have QUIC_MAX_BIDI_STREAMS (8) streams open at once, and
///   no unidirectional ones.
/// - It may send two small messages' worth on the whole connection before
///   this node has read it, and on a stream as much as leaves every stream
///   it may have open within seven eighths of that together: the streams
///   queued behind the one the node reads cannot take the credit that one,
///   or a stream this node opened, needs. So one connection can make a node buffer
///   288 KiB unread, whatever the peer does. Beside that quinn keeps a
///   record of each piece of a stream that came with a gap before it, up
///   to about 268 KiB a stream (parameter-rationale.md §1). A message
///   larger than a stream's window arrives a window at a time, as the node
///   reads it.
/// - This node may have written two small messages' worth on the
///   connection that the peer has not acknowledged (QUIC_SEND_WINDOW). A
///   write beyond it waits for acknowledgements, and the codec gives it up
///   after STREAM_TIMEOUT_SECS. So a peer that never acknowledges what it
///   is sent cannot make a node hold more than that either.
/// - It may send no datagrams: no node sends or reads one, and quinn's
///   default would keep 1.25 MB of them unread on every connection.
fn transport_config() -> quinn::TransportConfig {
    transport_with(Limits {
        streams: protocol::QUIC_MAX_BIDI_STREAMS,
        stream_window: protocol::QUIC_STREAM_RECEIVE_WINDOW,
        window: protocol::QUIC_RECEIVE_WINDOW,
        send_window: protocol::QUIC_SEND_WINDOW,
    })
}

/// The transport settings of a connection between this node and a relay
/// listed by key, in either direction (decision 2026-10-22, memory across
/// connections, rule 12): those of [`transport_config`], with today's
/// windows and streams, QUIC_LISTED_*. A relay's passes and pulls to the
/// relays it works with go a full page at a time, and these keep a page a
/// round trip.
fn listed_transport_config() -> quinn::TransportConfig {
    transport_with(Limits {
        streams: protocol::QUIC_LISTED_MAX_BIDI_STREAMS,
        stream_window: protocol::QUIC_LISTED_STREAM_RECEIVE_WINDOW,
        window: protocol::QUIC_LISTED_RECEIVE_WINDOW,
        send_window: protocol::QUIC_LISTED_SEND_WINDOW,
    })
}

/// What a connection's peer may make this node hold, and what this node
/// may write it unacknowledged.
struct Limits {
    streams: u32,
    stream_window: u32,
    window: u32,
    send_window: u64,
}

fn transport_with(limits: Limits) -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(Duration::from_secs(
        protocol::QUIC_KEEPALIVE_INTERVAL_SECS,
    )));
    transport.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(Duration::from_secs(protocol::QUIC_MAX_IDLE_TIMEOUT_SECS))
            .unwrap(),
    ));
    transport.max_concurrent_bidi_streams(limits.streams.into());
    transport.max_concurrent_uni_streams(protocol::QUIC_MAX_UNI_STREAMS.into());
    transport.stream_receive_window(limits.stream_window.into());
    transport.receive_window(limits.window.into());
    transport.send_window(limits.send_window);
    transport.datagram_receive_buffer_size(None);
    transport
}

/// The configs of a connection with a relay listed by key, as this node
/// dials it and as it accepts it (decision 2026-10-22, memory across
/// connections, rule 12). Quinn takes a connection's transport settings
/// when the connection is made, in either direction, and has no setter
/// for a stream's window after, so a node picks these as it dials or
/// accepts: `Endpoint::connect_with` and `Incoming::accept_with`.
#[derive(Clone)]
pub struct ListedConfigs {
    client: rustls::ClientConfig,
    client_transport: Arc<quinn::TransportConfig>,
    pub server: Arc<ServerConfig>,
}

/// The key that answered a dial and was refused there, once TLS has proved
/// it: empty until then, and for a dial that no other key answered.
pub type RefusedKey = Arc<std::sync::OnceLock<[u8; 32]>>;

impl ListedConfigs {
    /// The config of one dial of a relay listed by key, which only one of
    /// `keys` may answer (decision 2026-10-17 §1). **Any other key is
    /// refused inside the TLS handshake, before this node's certificate is
    /// sent:** whoever answers at a relay's address without its key does
    /// not learn which node dialled. The key refused is in the second
    /// value. `None` refuses no key: a relay at the address was given none.
    pub fn client_for(
        &self,
        keys: Option<&[[u8; 32]]>,
    ) -> Result<(ClientConfig, RefusedKey), TransportError> {
        let refused = RefusedKey::default();
        let mut tls = self.client.clone();
        if let Some(keys) = keys {
            tls.dangerous()
                .set_certificate_verifier(Arc::new(CordeliaServerVerifier {
                    only: Some((keys.to_vec(), refused.clone())),
                }));
        }
        let config = quic_client(tls, self.client_transport.clone())?;
        Ok((config, refused))
    }
}

/// The configs of a connection with a relay listed by key, under
/// `identity`'s certificate.
pub fn listed_configs(identity: &NodeIdentity) -> Result<ListedConfigs, TransportError> {
    let (cert_der, key_der) = generate_self_signed_cert(identity)?;
    Ok(ListedConfigs {
        client: client_tls(cert_der.clone(), key_der.clone())?,
        client_transport: Arc::new(listed_transport_config()),
        server: Arc::new(server_config_with(
            cert_der,
            key_der,
            listed_transport_config(),
        )?),
    })
}

/// Build a quinn ServerConfig that accepts self-signed Ed25519 certificates.
pub fn server_config(identity: &NodeIdentity) -> Result<ServerConfig, TransportError> {
    let (cert_der, key_der) = generate_self_signed_cert(identity)?;
    server_config_with_cert(cert_der, key_der)
}

fn server_config_with_cert(
    cert_der: Vec<u8>,
    key_der: Vec<u8>,
) -> Result<ServerConfig, TransportError> {
    server_config_with(cert_der, key_der, transport_config())
}

fn server_config_with(
    cert_der: Vec<u8>,
    key_der: Vec<u8>,
    transport: quinn::TransportConfig,
) -> Result<ServerConfig, TransportError> {
    let tls_config = server_tls(cert_der, key_der)?;

    let mut server_config = ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(tls_config)
            .map_err(|e| TransportError::Tls(e.to_string()))?,
    ));
    server_config.transport_config(Arc::new(transport));
    // No token for a later connection (QUIC's NEW_TOKEN; quinn gives two,
    // good for two weeks): it would pass for an address that answered from
    // someone who is no longer there (decision 2026-10-22, memory across
    // connections, rule 13). Each connection's own Retry says it.
    let mut no_tokens = quinn::ValidationTokenConfig::default();
    no_tokens.sent(0);
    server_config.validation_token_config(no_tokens);

    Ok(server_config)
}

/// The TLS provider of every connection, in either direction: aws-lc-rs's.
///
/// Its key exchange offers X25519MLKEM768 first: X25519 and ML-KEM-768
/// together, so that a session recorded today cannot be read by whoever
/// breaks X25519 alone later. X25519 comes next, then P-256 and P-384, as
/// ring's provider offered them before. rustls's server takes a group with
/// a post-quantum half where the client offers one that it has too,
/// whatever the order, so two nodes since alpha.24 agree on the hybrid. A
/// client sends a key share for the hybrid in its first message, so that
/// costs no round trip more. A node of alpha.23 or before offers no hybrid:
/// it agrees with one of this version on another group, perhaps after a
/// round trip more, and is then refused by its protocol version.
///
/// The signatures of a handshake are checked with ring's algorithms, as
/// before ([`sig_verify_algos`]): a node's identity is its Ed25519 key,
/// and how a peer's proof of it is checked does not change. A node signs
/// with aws-lc-rs; Ed25519 signs deterministically, so its signature is
/// the same bytes that ring made.
fn tls_provider() -> rustls::crypto::CryptoProvider {
    use rustls::crypto::aws_lc_rs::{self, kx_group};
    rustls::crypto::CryptoProvider {
        kx_groups: vec![
            kx_group::X25519MLKEM768,
            kx_group::X25519,
            kx_group::SECP256R1,
            kx_group::SECP384R1,
        ],
        signature_verification_algorithms: *sig_verify_algos(),
        ..aws_lc_rs::default_provider()
    }
}

/// The TLS config of a node's server side, over [`tls_provider`].
fn server_tls(cert_der: Vec<u8>, key_der: Vec<u8>) -> Result<rustls::ServerConfig, TransportError> {
    server_tls_with(tls_provider(), cert_der, key_der)
}

/// The TLS config of a node's server side, over `provider`: a node's own,
/// or, in the tests, that of a peer with no hybrid.
fn server_tls_with(
    provider: rustls::crypto::CryptoProvider,
    cert_der: Vec<u8>,
    key_der: Vec<u8>,
) -> Result<rustls::ServerConfig, TransportError> {
    let cert = CertificateDer::from(cert_der);
    let key = PrivatePkcs8KeyDer::from(key_der);

    let mut tls_config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| TransportError::Tls(e.to_string()))?
        .with_client_cert_verifier(Arc::new(CordeliaClientVerifier))
        .with_single_cert(vec![cert], key.into())
        .map_err(|e| TransportError::Tls(e.to_string()))?;

    tls_config.alpn_protocols = vec![b"cordelia/1".to_vec()];
    Ok(tls_config)
}

/// Build a quinn ClientConfig that accepts self-signed Ed25519 certificates.
pub fn client_config(identity: &NodeIdentity) -> Result<ClientConfig, TransportError> {
    let (cert_der, key_der) = generate_self_signed_cert(identity)?;
    client_config_with_cert(cert_der, key_der)
}

fn client_config_with_cert(
    cert_der: Vec<u8>,
    key_der: Vec<u8>,
) -> Result<ClientConfig, TransportError> {
    client_config_with(cert_der, key_der, transport_config())
}

/// A client config with `transport` in place of a node's own: in the
/// tests, a stand-in peer's.
fn client_config_with(
    cert_der: Vec<u8>,
    key_der: Vec<u8>,
    transport: quinn::TransportConfig,
) -> Result<ClientConfig, TransportError> {
    quic_client(client_tls(cert_der, key_der)?, Arc::new(transport))
}

/// A client config of `tls`, with the settings of `transport`.
fn quic_client(
    tls: rustls::ClientConfig,
    transport: Arc<quinn::TransportConfig>,
) -> Result<ClientConfig, TransportError> {
    let mut client_config = ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls)
            .map_err(|e| TransportError::Tls(e.to_string()))?,
    ));
    client_config.transport_config(transport);
    Ok(client_config)
}

/// The TLS config of a node's client side, over [`tls_provider`].
fn client_tls(cert_der: Vec<u8>, key_der: Vec<u8>) -> Result<rustls::ClientConfig, TransportError> {
    client_tls_with(tls_provider(), cert_der, key_der)
}

/// The TLS config of a node's client side, over `provider`: a node's own,
/// or, in the tests, that of a peer with no hybrid.
fn client_tls_with(
    provider: rustls::crypto::CryptoProvider,
    cert_der: Vec<u8>,
    key_der: Vec<u8>,
) -> Result<rustls::ClientConfig, TransportError> {
    let cert = CertificateDer::from(cert_der);
    let key = PrivatePkcs8KeyDer::from(key_der);

    let mut tls_config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| TransportError::Tls(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(CordeliaServerVerifier { only: None }))
        .with_client_auth_cert(vec![cert], key.into())
        .map_err(|e| TransportError::Tls(e.to_string()))?;

    tls_config.alpn_protocols = vec![b"cordelia/1".to_vec()];
    Ok(tls_config)
}

/// Create a QUIC endpoint bound to a local address, configured for both
/// client and server roles.
pub fn create_endpoint(
    identity: &NodeIdentity,
    bind_addr: SocketAddr,
) -> Result<Endpoint, TransportError> {
    let socket = std::net::UdpSocket::bind(bind_addr)?;
    let mut endpoint = endpoint_on(socket, Some(server_config(identity)?))?;
    endpoint.set_default_client_config(client_config(identity)?);
    Ok(endpoint)
}

/// What a node that does not listen makes its connections with: **a UDP
/// socket for each address that it dials** (decision 2027-01-01, rule 1).
///
/// A packet that the system holds back stays charged to the socket that
/// sent it. Once they fill the socket's send buffer, nothing goes out on
/// that socket to any address. With a socket for each dial, that costs the
/// device the one relay, and its next dial begins with another socket.
#[derive(Clone)]
pub struct Dialler {
    client: ClientConfig,
    /// The address that it dials from, where the configuration names one.
    from: Option<std::net::IpAddr>,
    dials_ipv6: bool,
}

impl Dialler {
    /// It dials from `ip`, at whichever port the system gives. It is an
    /// error where the system has no such address.
    pub fn at(identity: &NodeIdentity, ip: std::net::IpAddr) -> Result<Self, TransportError> {
        dialling_socket(SocketAddr::new(ip, 0))?;
        Ok(Self {
            client: client_config(identity)?,
            from: Some(ip),
            dials_ipv6: ip.is_ipv6(),
        })
    }

    /// It is bound to no address: it dials an IPv4 address from an IPv4
    /// socket, and an IPv6 one from an IPv6 socket. Where the system opens
    /// no IPv6 socket, it dials IPv4 alone (decision 2027-01-01, rule 3).
    pub fn anywhere(identity: &NodeIdentity) -> Result<Self, TransportError> {
        let opened = dialling_socket((std::net::Ipv6Addr::UNSPECIFIED, 0).into());
        Self::by_what_opened(identity, opened)
    }

    /// [`Dialler::anywhere`], where `opened` is what the system said to an
    /// IPv6 socket.
    fn by_what_opened(
        identity: &NodeIdentity,
        opened: std::io::Result<std::net::UdpSocket>,
    ) -> Result<Self, TransportError> {
        if let Err(e) = &opened {
            tracing::info!(error = %e, "no IPv6 socket here: this node dials IPv4 alone");
        }
        Ok(Self {
            client: client_config(identity)?,
            from: None,
            dials_ipv6: opened.is_ok(),
        })
    }

    /// Whether it dials IPv6 addresses, as the system said at the start.
    pub fn dials_ipv6(&self) -> bool {
        self.dials_ipv6
    }

    /// An endpoint on a new socket, to dial `addr` from. It has no server
    /// configuration, so it accepts no connection. quinn keeps it until the
    /// connection made on it is gone, and then closes the socket.
    pub fn endpoint_to(&self, addr: SocketAddr) -> Result<Endpoint, TransportError> {
        let none: std::net::IpAddr = match addr {
            SocketAddr::V4(_) => std::net::Ipv4Addr::UNSPECIFIED.into(),
            SocketAddr::V6(_) => std::net::Ipv6Addr::UNSPECIFIED.into(),
        };
        let socket = dialling_socket(SocketAddr::new(self.from.unwrap_or(none), 0))?;
        let mut endpoint = endpoint_on(socket, None)?;
        endpoint.set_default_client_config(self.client.clone());
        Ok(endpoint)
    }
}

/// The socket of an endpoint that only dials, bound to `addr` as quinn's
/// `Endpoint::client` binds it: on an IPv6 address it is made dual-stack
/// where the system allows, so that it can dial IPv4 peers too, whatever
/// the host's default (`net.ipv6.bindv6only`). Where the system does not
/// allow it, it dials IPv6 alone, as quinn's did.
fn dialling_socket(addr: SocketAddr) -> std::io::Result<std::net::UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6()
        && let Err(e) = socket.set_only_v6(false)
    {
        tracing::debug!(%e, "unable to make socket dual-stack");
    }
    socket.bind(&addr.into())?;
    Ok(socket.into())
}

/// A node's endpoint over `socket`, with the kernel's receive batching of
/// UDP (GRO) turned off (decision 2026-10-22, memory across connections,
/// rule 10; parameter-rationale.md §1).
///
/// With GRO on, the kernel hands the socket a batch of a peer's datagrams
/// in one buffer, and quinn splits it into packets that share that
/// buffer: a stream frame of one byte that the node has not read keeps
/// the whole batch, up to about 64 KiB, where quinn's reassembler counts
/// one packet. With it off, each frame keeps its own datagram only.
///
/// quinn-udp turns GRO on when quinn wraps the socket, so it is turned
/// off after the wrap, on the same socket (a second descriptor of it).
/// Sending in batches (GSO) is kept. A node never rebinds an endpoint; a
/// rebind (`Endpoint::rebind`) would wrap a new socket and so turn GRO on
/// again, and must go through `receive_batching_off` after its wrap too.
fn endpoint_on(
    socket: std::net::UdpSocket,
    server: Option<ServerConfig>,
) -> Result<Endpoint, TransportError> {
    let runtime = quinn::default_runtime()
        .ok_or_else(|| TransportError::Quic("no async runtime found".into()))?;
    let same_socket = socket.try_clone()?;
    let wrapped = runtime.wrap_udp_socket(socket)?;
    receive_batching_off(&same_socket)?;
    drop(same_socket);
    Endpoint::new_with_abstract_socket(quinn::EndpointConfig::default(), server, wrapped, runtime)
        .map_err(|e| TransportError::Quic(e.to_string()))
}

/// Turn the kernel's receive batching of UDP off on `socket`.
///
/// On Linux it is the socket option `UDP_GRO`. A kernel before 5.0 has no
/// such option (`ENOPROTOOPT`, or `EOPNOTSUPP` where a kernel or a sandbox
/// says so; quinn-udp's own check takes both), and so never batched: that
/// is not an error. No other platform a node runs on batches what a socket
/// receives unless asked: macOS and the BSDs have no such option, and on
/// Windows quinn-udp leaves receive coalescing (URO) off.
#[cfg(target_os = "linux")]
fn receive_batching_off(socket: &std::net::UdpSocket) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    let off: libc::c_int = 0;
    // SAFETY: the descriptor is open for the call (`socket` is borrowed),
    // and the value is a c_int, of the length given.
    let rc = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_UDP,
            libc::UDP_GRO,
            (&off as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    if matches!(
        err.raw_os_error(),
        Some(libc::ENOPROTOOPT) | Some(libc::EOPNOTSUPP)
    ) {
        Ok(())
    } else {
        Err(err)
    }
}

#[cfg(not(target_os = "linux"))]
fn receive_batching_off(_socket: &std::net::UdpSocket) -> std::io::Result<()> {
    Ok(())
}

/// Object identifier of Ed25519 keys (RFC 8410).
const OID_ED25519: &str = "1.3.101.112";

/// The node ID a peer's TLS certificate proves: the Ed25519 key the
/// certificate carries.
///
/// TLS checks that the peer holds the certificate's own key (its
/// `CertificateVerify` signature is verified against it), so that key is the
/// only identity a connection proves. The Subject CN repeats the key as a
/// Bech32 `cordelia_pk1...` string. A peer writes its own CN, so the CN is
/// never the source of the ID, and a certificate whose CN names a different
/// key is refused.
pub fn extract_peer_node_id(cert_chain: &[CertificateDer<'_>]) -> Result<[u8; 32], TransportError> {
    let cert = cert_chain
        .first()
        .ok_or_else(|| TransportError::IdentityBinding("no certificate in chain".into()))?;

    let (_, parsed) = x509_parser::parse_x509_certificate(cert)
        .map_err(|e| TransportError::IdentityBinding(format!("X.509 parse failed: {e}")))?;

    let spki = parsed.public_key();
    if spki.algorithm.algorithm.to_id_string() != OID_ED25519 {
        return Err(TransportError::IdentityBinding(
            "certificate key is not Ed25519".into(),
        ));
    }
    let key: [u8; 32] = spki
        .subject_public_key
        .data
        .as_ref()
        .try_into()
        .map_err(|_| TransportError::IdentityBinding("certificate key is not 32 bytes".into()))?;

    let cn = parsed
        .subject()
        .iter_common_name()
        .next()
        .ok_or_else(|| TransportError::IdentityBinding("no CN in certificate subject".into()))?
        .as_str()
        .map_err(|e| TransportError::IdentityBinding(format!("CN is not UTF-8: {e}")))?;
    // The error does not quote the name, which is the peer's own words, and
    // is logged (decision 2026-10-22, memory across connections, rule 15).
    let named = cordelia_crypto::bech32::decode_public_key(cn)
        .map_err(|_| TransportError::IdentityBinding("the CN names no node key".into()))?;
    if named != key {
        return Err(TransportError::IdentityBinding(
            "certificate names a key other than its own".into(),
        ));
    }

    Ok(key)
}

/// The node key of the peer at the other end of `conn`: the key of the
/// certificate that the peer presented in this connection's TLS handshake
/// ([`extract_peer_node_id`]), which TLS proved the peer holds.
///
/// Whoever checks what a peer signs for this connection takes the peer's
/// key from here, and from nothing that the peer says in a message.
pub fn peer_key(conn: &quinn::Connection) -> Result<[u8; 32], TransportError> {
    let certs = conn
        .peer_identity()
        .ok_or_else(|| TransportError::IdentityBinding("the peer presented no identity".into()))?
        .downcast::<Vec<CertificateDer<'static>>>()
        .map_err(|_| {
            TransportError::IdentityBinding("the peer's identity is not a certificate".into())
        })?;
    extract_peer_node_id(&certs)
}

/// The value that both ends of `conn` export from its one TLS session
/// (decision 2026-10-04 §2.4 item 3, §16): SESSION_VALUE_BYTES of keying
/// material, exported under LABEL_SESSION_VALUE with no context (RFC 8446
/// §7.5, RFC 5705).
///
/// The two ends of one connection get the same bytes, and no other
/// connection gets them: not one between the same two nodes, and not one
/// that either of them has with a third. So what is signed over the value
/// was signed for this connection. Both ends get the same bytes, so what
/// is signed over it must also say which end signed.
pub fn session_value(
    conn: &quinn::Connection,
) -> Result<[u8; protocol::SESSION_VALUE_BYTES], TransportError> {
    let mut value = [0u8; protocol::SESSION_VALUE_BYTES];
    conn.export_keying_material(&mut value, protocol::LABEL_SESSION_VALUE, &[])
        .map_err(|_| TransportError::Tls("the session's value could not be exported".into()))?;
    Ok(value)
}

// ── Custom TLS verifiers ───────────────────────────────────────────

/// Cached signature verification algorithms from the ring provider.
/// Avoids repeated provider instantiation in verifier callbacks. They stay
/// ring's under aws-lc-rs's provider ([`tls_provider`]): each library has
/// its own code for Ed25519, and a peer's signature is checked as before.
fn sig_verify_algos() -> &'static rustls::crypto::WebPkiSupportedAlgorithms {
    use std::sync::OnceLock;
    static ALGOS: OnceLock<rustls::crypto::WebPkiSupportedAlgorithms> = OnceLock::new();
    // rustls marks ring's provider deprecated for its key exchange, which
    // has no hybrid. That is not taken here: a node's key exchange is
    // aws-lc-rs's.
    #[allow(deprecated)]
    let ring = rustls::crypto::ring::default_provider;
    ALGOS.get_or_init(|| ring().signature_verification_algorithms)
}

/// Server certificate verifier: accepts any self-signed Ed25519
/// certificate that names its own key ([`extract_peer_node_id`]). TLS then
/// proves the peer holds that key.
#[derive(Debug)]
struct CordeliaServerVerifier {
    /// The keys that may answer this dial, and where the key that answered
    /// goes if it is none of them ([`ListedConfigs::client_for`]). `None`
    /// where any key may: whether it is the node the caller meant to reach
    /// is then the caller's question.
    only: Option<(Vec<[u8; 32]>, RefusedKey)>,
}

impl rustls::client::danger::ServerCertVerifier for CordeliaServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        extract_peer_node_id(std::slice::from_ref(end_entity))
            .map_err(|e| rustls::Error::General(e.to_string()))?;
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 not supported".into()))
    }

    /// The peer's proof that it holds its certificate's key. The keys that
    /// may answer are asked here, after the proof, so that a key named as
    /// the one that answered is one the peer holds. rustls writes this
    /// node's certificate only once this has passed.
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        let proved =
            rustls::crypto::verify_tls13_signature(message, cert, dss, sig_verify_algos())?;
        if let Some((keys, refused)) = &self.only {
            let answered = extract_peer_node_id(std::slice::from_ref(cert))
                .map_err(|e| rustls::Error::General(e.to_string()))?;
            if !keys.contains(&answered) {
                let _ = refused.set(answered);
                return Err(rustls::CertificateError::ApplicationVerificationFailure.into());
            }
        }
        Ok(proved)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![rustls::SignatureScheme::ED25519]
    }
}

/// Client certificate verifier: accepts any self-signed Ed25519
/// certificate that names its own key ([`extract_peer_node_id`]).
#[derive(Debug)]
struct CordeliaClientVerifier;

impl rustls::server::danger::ClientCertVerifier for CordeliaClientVerifier {
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        extract_peer_node_id(std::slice::from_ref(end_entity))
            .map_err(|e| rustls::Error::General(e.to_string()))?;
        Ok(rustls::server::danger::ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 not supported".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, sig_verify_algos())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![rustls::SignatureScheme::ED25519]
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn offer_client_auth(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A test over real QUIC, bounded as a whole: one that waits for what
    /// never comes fails here on this assertion, with its name, and does
    /// not hold the run of the suite until CI gives up on it.
    async fn within<T>(test: &str, secs: u64, run: impl std::future::Future<Output = T>) -> T {
        match tokio::time::timeout(Duration::from_secs(secs), run).await {
            Ok(done) => done,
            Err(_) => panic!("{test} did not end within {secs} s"),
        }
    }

    #[test]
    fn test_generate_cert() {
        let id = NodeIdentity::generate().unwrap();
        let (cert_der, key_der) = generate_self_signed_cert(&id).unwrap();
        assert!(!cert_der.is_empty());
        assert_eq!(key_der.len(), 48); // PKCS#8 v1 DER for Ed25519
    }

    #[test]
    fn test_extract_node_id_from_cert() {
        let id = NodeIdentity::generate().unwrap();
        let (cert_der, _) = generate_self_signed_cert(&id).unwrap();
        let cert = CertificateDer::from(cert_der);
        let extracted = extract_peer_node_id(&[cert]).unwrap();
        assert_eq!(extracted, id.public_key());
    }

    /// T19. A certificate signed with one key that names another is
    /// refused: the name is the peer's own claim, and only the key is proved.
    #[test]
    fn a_certificate_that_names_another_key_is_refused() {
        let own = NodeIdentity::generate().unwrap();
        let victim = NodeIdentity::generate().unwrap();
        let (cert_der, _) = self_signed_cert_naming(&own, &victim.public_key()).unwrap();
        let err = extract_peer_node_id(&[CertificateDer::from(cert_der)]).unwrap_err();
        assert!(
            err.to_string().contains("names a key other than its own"),
            "{err}"
        );
    }

    /// A certificate whose name is no key is refused, and the error does not
    /// quote the name (decision 2026-10-22, memory across connections, rule
    /// 15): it is a peer's own words, and the error is logged.
    #[test]
    fn a_certificate_that_names_no_key_is_refused_and_not_quoted() {
        let own = NodeIdentity::generate().unwrap();
        let of_another_kind = cordelia_crypto::bech32::bech32_encode("words", &[7; 32]).unwrap();
        for words in ["a peer's words\nERROR", &of_another_kind, ""] {
            let (cert_der, _) = self_signed_cert_with_cn(&own, words.into()).unwrap();
            let err = extract_peer_node_id(&[CertificateDer::from(cert_der)]).unwrap_err();
            assert_eq!(
                err.to_string(),
                "identity binding error: the CN names no node key"
            );
        }
    }

    /// Two nodes, connected: the client's end and the server's.
    async fn connected() -> (quinn::Connection, quinn::Connection, Endpoint, Endpoint) {
        let server_id = NodeIdentity::generate().unwrap();
        let client_id = NodeIdentity::generate().unwrap();
        let server = create_endpoint(&server_id, "127.0.0.1:0".parse().unwrap()).unwrap();
        let client = create_endpoint(&client_id, "127.0.0.1:0".parse().unwrap()).unwrap();
        let server_addr = server.local_addr().unwrap();
        let accepting = {
            let server = server.clone();
            tokio::spawn(async move { server.accept().await.unwrap().await.unwrap() })
        };
        let client_end = client
            .connect(server_addr, "cordelia")
            .unwrap()
            .await
            .unwrap();
        let server_end = accepting.await.unwrap();
        (client_end, server_end, client, server)
    }

    /// A server's check of a client's certificate that keeps each key it is
    /// sent, whether or not the handshake then ends well.
    #[derive(Debug, Default)]
    struct Sees(std::sync::Mutex<Vec<[u8; 32]>>);

    impl rustls::server::danger::ClientCertVerifier for Sees {
        fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
            &[]
        }

        fn verify_client_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            intermediates: &[CertificateDer<'_>],
            now: UnixTime,
        ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
            let sent = extract_peer_node_id(std::slice::from_ref(end_entity)).unwrap();
            self.0.lock().unwrap().push(sent);
            CordeliaClientVerifier.verify_client_cert(end_entity, intermediates, now)
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            CordeliaClientVerifier.verify_tls12_signature(message, cert, dss)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            CordeliaClientVerifier.verify_tls13_signature(message, cert, dss)
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            CordeliaClientVerifier.supported_verify_schemes()
        }
    }

    /// Decision 2026-10-17 §1. A host that answers at a relay's address
    /// with another key is not sent the dialling node's certificate, so it
    /// does not learn which node dialled. The dial names the key that the
    /// host proved. The relay's own key is sent the certificate, and so is
    /// any key where a relay there was given none.
    #[tokio::test]
    async fn a_key_that_is_not_the_relays_is_not_told_who_dialled() {
        within("a_key_that_is_not_the_relays_is_not_told", 30, async {
            let (device, answers) = (
                NodeIdentity::generate().unwrap(),
                NodeIdentity::generate().unwrap(),
            );
            let (own, answered) = (device.public_key(), answers.public_key());
            let sees = Arc::new(Sees::default());
            let (cert, key) = generate_self_signed_cert(&answers).unwrap();
            let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(tls_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_client_cert_verifier(sees.clone())
                .with_single_cert(
                    vec![CertificateDer::from(cert)],
                    PrivatePkcs8KeyDer::from(key).into(),
                )
                .unwrap();
            tls.alpn_protocols = vec![b"cordelia/1".to_vec()];
            let config = ServerConfig::with_crypto(Arc::new(
                quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap(),
            ));
            let host = Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
            let at = host.local_addr().unwrap();
            let client = Dialler::at(&device, "127.0.0.1".parse().unwrap())
                .unwrap()
                .endpoint_to(at)
                .unwrap();
            let configs = listed_configs(&device).unwrap();

            let relay = [9u8; 32];
            for (keys, refuses) in [
                (Some(vec![relay]), true),
                (Some(vec![relay, answered]), false),
                (None, false),
            ] {
                let accepting = {
                    let host = host.clone();
                    tokio::spawn(async move { host.accept().await.unwrap().await })
                };
                let (config, refused) = configs.client_for(keys.as_deref()).unwrap();
                let dialled = client.connect_with(config, at, "cordelia").unwrap().await;
                let accepted = accepting.await.unwrap();
                let sent = std::mem::take(&mut *sees.0.lock().unwrap());
                match refuses {
                    true => {
                        assert_eq!(sent, [[0u8; 32]; 0], "the host was sent a certificate");
                        assert!(accepted.is_err() && dialled.is_err());
                        assert_eq!(refused.get(), Some(&answered));
                    }
                    false => {
                        assert_eq!(sent, [own]);
                        assert!(accepted.is_ok() && dialled.is_ok(), "{accepted:?}");
                        assert_eq!(refused.get(), None);
                    }
                }
            }
        })
        .await;
    }

    /// Both ends of one connection export the same value from its TLS
    /// session, and no other connection exports it: not another between
    /// the same two nodes, and not one with a third. The value is what the
    /// session gives under the label for it, with no context, and under
    /// no other label.
    #[tokio::test]
    async fn both_ends_export_one_value_from_a_session_and_no_other_session_gives_it() {
        let server_id = NodeIdentity::generate().unwrap();
        let client_id = NodeIdentity::generate().unwrap();
        let other_id = NodeIdentity::generate().unwrap();
        let server = create_endpoint(&server_id, "127.0.0.1:0".parse().unwrap()).unwrap();
        let server_addr = server.local_addr().unwrap();
        // The client's end and the server's, of a connection from the
        // node with `identity`.
        let connect = |identity: &NodeIdentity| {
            let client = Dialler::at(identity, "127.0.0.1".parse().unwrap())
                .unwrap()
                .endpoint_to(server_addr)
                .unwrap();
            let server = server.clone();
            async move {
                let accepting =
                    tokio::spawn(async move { server.accept().await.unwrap().await.unwrap() });
                let client_end = client
                    .connect(server_addr, "cordelia")
                    .unwrap()
                    .await
                    .unwrap();
                (client_end, accepting.await.unwrap(), client)
            }
        };
        let (client_end, server_end, _c1) = connect(&client_id).await;
        let (again_client, again_server, _c2) = connect(&client_id).await;
        let (other_client, other_server, _c3) = connect(&other_id).await;

        // Both ends of one connection: the same 32 bytes, each time asked.
        let value = session_value(&client_end).unwrap();
        assert_eq!(value.len(), protocol::SESSION_VALUE_BYTES);
        assert_eq!(session_value(&server_end).unwrap(), value);
        assert_eq!(session_value(&client_end).unwrap(), value);
        assert_ne!(value, [0u8; 32]);

        // A second connection between the same two nodes, and one from
        // another node: each has a value of its own, at both its ends.
        let again = session_value(&again_client).unwrap();
        assert_eq!(session_value(&again_server).unwrap(), again);
        let other = session_value(&other_client).unwrap();
        assert_eq!(session_value(&other_server).unwrap(), other);
        assert!(value != again && value != other && again != other);

        // It is what the session exports under the label for it, with no
        // context, and under no other label or context.
        let exported = |conn: &quinn::Connection, label: &[u8], context: &[u8]| {
            let mut out = [0u8; 32];
            conn.export_keying_material(&mut out, label, context)
                .unwrap();
            out
        };
        assert_eq!(
            protocol::LABEL_SESSION_VALUE,
            b"EXPORTER-cordelia v2 session"
        );
        assert_eq!(
            exported(&server_end, b"EXPORTER-cordelia v2 session", &[]),
            value
        );
        assert_ne!(
            exported(&server_end, b"EXPORTER-cordelia v2 other", &[]),
            value
        );
        assert_ne!(
            exported(&server_end, protocol::LABEL_CHANNEL_PROOF, &[]),
            value
        );
        assert_ne!(
            exported(&server_end, protocol::LABEL_SESSION_VALUE, b"context"),
            value
        );
    }

    /// The key of the peer at the other end is the key of the certificate
    /// it presented, at both ends of a connection.
    #[tokio::test]
    async fn the_peers_key_is_the_key_of_its_certificate() {
        let server_id = NodeIdentity::generate().unwrap();
        let client_id = NodeIdentity::generate().unwrap();
        let server = create_endpoint(&server_id, "127.0.0.1:0".parse().unwrap()).unwrap();
        let client = Dialler::at(&client_id, "127.0.0.1".parse().unwrap())
            .unwrap()
            .endpoint_to(server.local_addr().unwrap())
            .unwrap();
        let server_addr = server.local_addr().unwrap();
        let accepting = {
            let server = server.clone();
            tokio::spawn(async move { server.accept().await.unwrap().await.unwrap() })
        };
        let client_end = client
            .connect(server_addr, "cordelia")
            .unwrap()
            .await
            .unwrap();
        let server_end = accepting.await.unwrap();
        assert_eq!(peer_key(&server_end).unwrap(), client_id.public_key());
        assert_eq!(peer_key(&client_end).unwrap(), server_id.public_key());
    }

    /// The TLS provider of a peer that has X25519 and no hybrid: ring's, as
    /// alpha.23 and the versions before it had, with the one group that is
    /// not left to how a rustls server ranks the others.
    #[allow(deprecated)] // for having no hybrid, which is what is wanted here
    fn x25519_alone() -> rustls::crypto::CryptoProvider {
        use rustls::crypto::ring;
        rustls::crypto::CryptoProvider {
            kx_groups: vec![ring::kx_group::X25519],
            ..ring::default_provider()
        }
    }

    /// A node's certificate and key, of a new identity.
    fn a_cert() -> (Vec<u8>, Vec<u8>) {
        generate_self_signed_cert(&NodeIdentity::generate().unwrap()).unwrap()
    }

    /// What a client and a server of these TLS configs agree on, after a
    /// QUIC handshake held in memory as quinn drives rustls: the group of
    /// the key exchange, as the client reads it and as the server does, and
    /// the kind of handshake, which both ends read alike.
    fn agreed(
        client: rustls::ClientConfig,
        server: rustls::ServerConfig,
    ) -> (
        rustls::NamedGroup,
        rustls::NamedGroup,
        rustls::HandshakeKind,
    ) {
        use rustls::quic::{
            ClientConnection, Connection, KeyChange, ServerConnection, Space, Version,
        };
        let name = ServerName::try_from("cordelia").unwrap();
        let mut client = Connection::Client(
            ClientConnection::new(Arc::new(client), Version::V1, name, b"client".to_vec()).unwrap(),
        );
        let mut server = Connection::Server(
            ServerConnection::new(Arc::new(server), Version::V1, b"server".to_vec()).unwrap(),
        );
        // Each end hands the other all it has to send, in turn, and what it
        // sends under each keys apart, as QUIC's packets do.
        let pass = |from: &mut Connection, to: &mut Connection, space: &mut Space| {
            loop {
                let mut sent = Vec::new();
                let change = from.write_hs(&mut sent);
                if !sent.is_empty() {
                    to.read_hs_in_space(&sent, *space).unwrap();
                }
                match change {
                    Some(KeyChange::Handshake { .. }) => *space = Space::Handshake,
                    Some(KeyChange::OneRtt { .. }) => *space = Space::ApplicationData,
                    None if sent.is_empty() => break,
                    None => {}
                }
            }
        };
        let (mut of_client, mut of_server) = (Space::default(), Space::default());
        for _ in 0..4 {
            pass(&mut client, &mut server, &mut of_client);
            pass(&mut server, &mut client, &mut of_server);
        }
        assert!(
            !client.is_handshaking() && !server.is_handshaking(),
            "the handshake did not end"
        );
        let group = |end: &Connection| end.negotiated_key_exchange_group().unwrap().name();
        assert_eq!(client.handshake_kind(), server.handshake_kind());
        (
            group(&client),
            group(&server),
            client.handshake_kind().unwrap(),
        )
    }

    /// Two nodes of this version agree on the hybrid group,
    /// X25519MLKEM768, at both ends, with the TLS configs a node makes for
    /// each side. The client's first message carries a key share for it, so
    /// the server asks for no other: the handshake is a full one, with no
    /// retry.
    #[test]
    fn two_nodes_of_this_version_agree_on_the_hybrid_group() {
        let (cert, key) = a_cert();
        let client = client_tls(cert, key).unwrap();
        let (cert, key) = a_cert();
        let server = server_tls(cert, key).unwrap();
        assert_eq!(
            agreed(client, server),
            (
                rustls::NamedGroup::X25519MLKEM768,
                rustls::NamedGroup::X25519MLKEM768,
                rustls::HandshakeKind::Full,
            )
        );
    }

    /// The C library behind the key exchange is built from the source that
    /// `Cargo.lock` names, and is never one that the machine has:
    /// `.cargo/config.toml` tells its build so, and cargo gives this test
    /// the same setting.
    #[test]
    fn the_c_library_is_built_from_the_source_that_the_lock_names() {
        assert_eq!(option_env!("AWS_LC_SYS_USE_SYSTEM"), Some("0"));
    }

    /// A peer whose key exchange offers X25519 and no hybrid still connects
    /// with a node of this version, whichever of them dials. They agree on
    /// X25519 either way, in a full handshake with no retry. Over QUIC, each
    /// end then knows the other's key, and both get the one session value.
    #[tokio::test]
    async fn a_peer_that_offers_only_x25519_still_connects_both_ways() {
        let x25519 = (
            rustls::NamedGroup::X25519,
            rustls::NamedGroup::X25519,
            rustls::HandshakeKind::Full,
        );
        let (cert, key) = a_cert();
        let old_client = client_tls_with(x25519_alone(), cert, key).unwrap();
        let (cert, key) = a_cert();
        assert_eq!(agreed(old_client, server_tls(cert, key).unwrap()), x25519);
        let (cert, key) = a_cert();
        let old_server = server_tls_with(x25519_alone(), cert, key).unwrap();
        let (cert, key) = a_cert();
        assert_eq!(agreed(client_tls(cert, key).unwrap(), old_server), x25519);

        within(
            "a_peer_that_offers_only_x25519_still_connects_both_ways",
            30,
            async move {
                let old_id = NodeIdentity::generate().unwrap();
                let new_id = NodeIdentity::generate().unwrap();
                // A node with no hybrid, on both its sides.
                let (cert, key) = generate_self_signed_cert(&old_id).unwrap();
                let tls = server_tls_with(x25519_alone(), cert.clone(), key.clone()).unwrap();
                let mut serving = ServerConfig::with_crypto(Arc::new(
                    quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap(),
                ));
                serving.transport_config(Arc::new(transport_config()));
                let mut old = Endpoint::server(serving, "127.0.0.1:0".parse().unwrap()).unwrap();
                let tls = client_tls_with(x25519_alone(), cert, key).unwrap();
                let mut dialling = ClientConfig::new(Arc::new(
                    quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap(),
                ));
                dialling.transport_config(Arc::new(transport_config()));
                old.set_default_client_config(dialling);
                let new = create_endpoint(&new_id, "127.0.0.1:0".parse().unwrap()).unwrap();

                for (from, to, from_id, to_id) in [
                    (&old, &new, &old_id, &new_id),
                    (&new, &old, &new_id, &old_id),
                ] {
                    let accepting = {
                        let to = to.clone();
                        tokio::spawn(async move { to.accept().await.unwrap().await.unwrap() })
                    };
                    let dialled = from
                        .connect(to.local_addr().unwrap(), "cordelia")
                        .unwrap()
                        .await
                        .unwrap();
                    let accepted = accepting.await.unwrap();
                    assert_eq!(peer_key(&dialled).unwrap(), to_id.public_key());
                    assert_eq!(peer_key(&accepted).unwrap(), from_id.public_key());
                    assert_eq!(
                        session_value(&dialled).unwrap(),
                        session_value(&accepted).unwrap()
                    );
                }
            },
        )
        .await;
    }

    /// A node signs its handshake with aws-lc-rs, where alpha.23 signed
    /// with ring. Ed25519 signs deterministically: the signature is the
    /// same bytes under either, and the same as the node's identity makes.
    #[test]
    fn a_nodes_signature_is_the_same_bytes_under_either_provider() {
        let id = NodeIdentity::generate().unwrap();
        let (_, key) = generate_self_signed_cert(&id).unwrap();
        let message = b"a transcript of a handshake";
        let signed_under = |provider: rustls::crypto::CryptoProvider| {
            let key = provider
                .key_provider
                .load_private_key(PrivatePkcs8KeyDer::from(key.clone()).into())
                .unwrap();
            let signer = key
                .choose_scheme(&[rustls::SignatureScheme::ED25519])
                .unwrap();
            signer.sign(message).unwrap()
        };
        let ours = signed_under(tls_provider());
        assert_eq!(ours, signed_under(x25519_alone()));
        assert_eq!(ours, id.sign(message).to_vec());
    }

    /// T3. A peer can have 8 streams open on one connection at once
    /// (decision 2026-10-22, memory across connections, rule 9). The ninth
    /// waits.
    #[tokio::test]
    async fn a_connection_holds_at_most_8_streams_open() {
        within(
            "a_connection_holds_at_most_8_streams_open",
            60,
            async move {
                let (client, server, _c, _s) = connected().await;
                // The other end takes each stream and keeps it open.
                let holding = tokio::spawn(async move {
                    let mut held = Vec::new();
                    while let Ok(stream) = server.accept_bi().await {
                        held.push(stream);
                    }
                });

                let brief = Duration::from_millis(500);
                let mut open = Vec::new();
                for n in 0..protocol::QUIC_MAX_BIDI_STREAMS {
                    let (mut send, recv) = tokio::time::timeout(brief, client.open_bi())
                        .await
                        .unwrap_or_else(|_| panic!("stream {n} did not open"))
                        .unwrap();
                    send.write_all(b"x").await.unwrap();
                    open.push((send, recv));
                }
                assert!(
                    tokio::time::timeout(brief, client.open_bi()).await.is_err(),
                    "one more stream than the limit opened"
                );
                // Nor a unidirectional one: the protocol has none.
                assert!(
                    tokio::time::timeout(brief, client.open_uni())
                        .await
                        .is_err(),
                    "a unidirectional stream opened"
                );
                holding.abort();
            },
        )
        .await;
    }

    /// T3. One connection cannot make a node hold more than two small
    /// messages' worth that it has not read, however many streams the peer
    /// uses (decision 2026-10-22, memory across connections, rule 8): a
    /// stream's window on each stream it may open, which together are
    /// seven eighths of QUIC_RECEIVE_WINDOW.
    #[tokio::test]
    async fn a_connection_buffers_at_most_two_unread_messages() {
        within(
            "a_connection_buffers_at_most_two_unread_messages",
            60,
            async move {
                // On every stream it may open, as much as each takes: no more than
                // the window in all, and no more than a stream's window on one.
                let (client, _server_reads_nothing, _c, _s) = connected().await;
                let chunk = vec![0u8; 16 * 1024];
                let (mut in_all, mut most) = (0usize, 0usize);
                let mut streams = Vec::new();
                for _ in 0..protocol::QUIC_MAX_BIDI_STREAMS {
                    let (mut send, recv) = client.open_bi().await.unwrap();
                    let mut on_this = 0usize;
                    // A write waits for credit; one that waits this long has none.
                    while let Ok(Ok(n)) =
                        tokio::time::timeout(Duration::from_millis(1500), send.write(&chunk)).await
                    {
                        on_this += n;
                    }
                    in_all += on_this;
                    most = most.max(on_this);
                    streams.push((send, recv));
                }
                assert_eq!(
                    in_all,
                    (protocol::QUIC_STREAM_RECEIVE_WINDOW * protocol::QUIC_MAX_BIDI_STREAMS)
                        as usize,
                    "the connection took {in_all} bytes unread"
                );
                assert!(in_all <= protocol::QUIC_RECEIVE_WINDOW as usize);
                assert_eq!(
                    most,
                    protocol::QUIC_STREAM_RECEIVE_WINDOW as usize,
                    "a stream took {most} bytes unread"
                );
            },
        )
        .await;
    }

    /// The value of `field` in a config, as quinn shows it: quinn has no
    /// getters for its transport settings, but its `Debug` names every
    /// field (a count of streams or a window as `VarInt(n)`).
    fn shown_in(config: &impl std::fmt::Debug, field: &str) -> u64 {
        let shown = format!("{config:?}");
        let named = format!(" {field}: ");
        let at = shown
            .find(&named)
            .unwrap_or_else(|| panic!("the config shows no {field}"))
            + named.len();
        let digits: String = shown[at..]
            .chars()
            .skip_while(|c| !c.is_ascii_digit())
            .take_while(char::is_ascii_digit)
            .collect();
        digits.parse().unwrap()
    }

    fn send_window_of(config: &impl std::fmt::Debug) -> u64 {
        shown_in(config, "send_window")
    }

    /// The windows and the streams a config carries: what a peer may send
    /// on a stream and on the connection, what this node may write it
    /// unacknowledged, and how many streams the peer may have open.
    fn limits_of(config: &impl std::fmt::Debug) -> (u64, u64, u64, u64) {
        (
            shown_in(config, "stream_receive_window"),
            shown_in(config, "receive_window"),
            shown_in(config, "send_window"),
            shown_in(config, "max_concurrent_bidi_streams"),
        )
    }

    /// Decision 2026-10-22, memory across connections, rule 12. A node's
    /// configs of a connection with a relay listed by key carry today's
    /// windows and 64 streams, as the client that dials the relay and as
    /// the server it is accepted by; every other config carries the
    /// windows and streams of every peer.
    #[test]
    fn a_relay_listed_by_key_has_the_windows_and_streams_of_before() {
        let id = NodeIdentity::generate().unwrap();
        let listed = (
            u64::from(protocol::QUIC_LISTED_STREAM_RECEIVE_WINDOW),
            u64::from(protocol::QUIC_LISTED_RECEIVE_WINDOW),
            protocol::QUIC_LISTED_SEND_WINDOW,
            u64::from(protocol::QUIC_LISTED_MAX_BIDI_STREAMS),
        );
        assert_eq!(listed, (1_048_576, 2_097_152, 2_097_152, 64));
        let configs = listed_configs(&id).unwrap();
        assert_eq!(limits_of(&listed_transport_config()), listed);
        assert_eq!(limits_of(&configs.client_for(None).unwrap().0), listed);
        assert_eq!(limits_of(&configs.server.transport), listed);

        let every_peer = (
            u64::from(protocol::QUIC_STREAM_RECEIVE_WINDOW),
            u64::from(protocol::QUIC_RECEIVE_WINDOW),
            protocol::QUIC_SEND_WINDOW,
            u64::from(protocol::QUIC_MAX_BIDI_STREAMS),
        );
        assert_eq!(limits_of(&transport_config()), every_peer);
        assert_eq!(limits_of(&client_config(&id).unwrap()), every_peer);
        assert_eq!(
            limits_of(&server_config(&id).unwrap().transport),
            every_peer
        );
    }

    /// T3. What a node may have written on one connection that the peer has
    /// not acknowledged is QUIC_SEND_WINDOW, at both ends: as the client
    /// that dials, and as the server that is dialled. It is two small
    /// messages (decision 2026-10-22, memory across connections, rule 11).
    #[test]
    fn the_send_window_is_two_messages_at_both_ends() {
        let id = NodeIdentity::generate().unwrap();
        let window = protocol::QUIC_SEND_WINDOW;
        assert_eq!(window, 2 * u64::from(protocol::SMALL_MESSAGE_BYTES));
        assert_eq!(send_window_of(&transport_config()), window);
        assert_eq!(send_window_of(&client_config(&id).unwrap()), window);
        assert_eq!(
            send_window_of(&server_config(&id).unwrap().transport),
            window
        );
    }

    /// Decision 2026-10-22, memory across connections, rules 8, 9 and 11.
    /// The configs of every connection but one with a relay listed by key
    /// carry two small messages on the connection each way, an eighth of
    /// seven eighths of that on a stream, and 8 streams, as the client that
    /// dials and as the server that is dialled.
    #[test]
    fn the_windows_and_streams_are_set_from_a_small_message() {
        let id = NodeIdentity::generate().unwrap();
        let small = u64::from(protocol::SMALL_MESSAGE_BYTES);
        let set = ((2 * small - 2 * small / 8) / 8, 2 * small, 2 * small, 8);
        assert_eq!(limits_of(&transport_config()), set);
        assert_eq!(limits_of(&client_config(&id).unwrap()), set);
        assert_eq!(limits_of(&server_config(&id).unwrap().transport), set);
    }

    /// A path to `server` over UDP, as a client sees it: the address to
    /// dial, and a switch that, while it is on, drops everything the client
    /// sends. What the server sends always gets through. So a client behind
    /// it that is cut off goes on receiving, and acknowledges nothing.
    async fn path_to(
        server: SocketAddr,
    ) -> (
        SocketAddr,
        Arc<std::sync::atomic::AtomicBool>,
        tokio::task::JoinHandle<()>,
    ) {
        use std::sync::atomic::{AtomicBool, Ordering};
        let front = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let back = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        back.connect(server).await.unwrap();
        let addr = front.local_addr().unwrap();
        let cut = Arc::new(AtomicBool::new(false));
        let cutting = cut.clone();
        let carrying = tokio::spawn(async move {
            let mut client = None;
            let (mut up, mut down) = (vec![0u8; 65536], vec![0u8; 65536]);
            loop {
                tokio::select! {
                    Ok((n, from)) = front.recv_from(&mut up) => {
                        client = Some(from);
                        if !cutting.load(Ordering::SeqCst) {
                            let _ = back.send(&up[..n]).await;
                        }
                    }
                    Ok(n) = back.recv(&mut down) => {
                        if let Some(client) = client {
                            let _ = front.send_to(&down[..n], client).await;
                        }
                    }
                }
            }
        });
        (addr, cut, carrying)
    }

    /// A node's end of a connection from a stand-in peer behind
    /// [`path_to`], with the path cut once the connection is made. The peer
    /// offers 64 MB of credit on a stream and on the connection, so only
    /// the node's own send window holds back what it writes.
    async fn a_peer_that_stops_acknowledging() -> (
        quinn::Connection,
        quinn::Connection,
        Arc<std::sync::atomic::AtomicBool>,
        (Endpoint, Endpoint, tokio::task::JoinHandle<()>),
    ) {
        let node_id = NodeIdentity::generate().unwrap();
        let peer_id = NodeIdentity::generate().unwrap();
        let node = create_endpoint(&node_id, "127.0.0.1:0".parse().unwrap()).unwrap();
        let (dial, cut, carrying) = path_to(node.local_addr().unwrap()).await;

        let mut credit = transport_config();
        credit.stream_receive_window((64u32 << 20).into());
        credit.receive_window((64u32 << 20).into());
        let (cert, key) = generate_self_signed_cert(&peer_id).unwrap();
        let mut peer = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        peer.set_default_client_config(client_config_with(cert, key, credit).unwrap());

        let accepting = {
            let node = node.clone();
            tokio::spawn(async move { node.accept().await.unwrap().await.unwrap() })
        };
        let peer_end = peer.connect(dial, "cordelia").unwrap().await.unwrap();
        let node_end = accepting.await.unwrap();
        // Let the handshake settle, then acknowledge nothing more.
        tokio::time::sleep(Duration::from_millis(200)).await;
        cut.store(true, std::sync::atomic::Ordering::SeqCst);
        (node_end, peer_end, cut, (node, peer, carrying))
    }

    /// T3. A peer that stops acknowledging cannot make a node hold more
    /// than its send window of what the node writes: the node's writes take
    /// that much, and then wait. Once the peer acknowledges again, they go
    /// on.
    #[tokio::test]
    async fn a_peer_that_stops_acknowledging_is_held_to_the_send_window() {
        let (node_end, _peer_end, cut, _held) = a_peer_that_stops_acknowledging().await;
        let window = protocol::QUIC_SEND_WINDOW as usize;
        let (mut send, _recv) = node_end.open_bi().await.unwrap();

        // Write until a write waits: 16 MB offered, 64 KB at a time.
        let chunk = vec![0u8; 64 * 1024];
        let mut taken = 0usize;
        while taken < 16 << 20 {
            match tokio::time::timeout(Duration::from_millis(1000), send.write(&chunk)).await {
                Ok(Ok(n)) => taken += n,
                Ok(Err(e)) => panic!("a write failed: {e}"),
                Err(_) => break,
            }
        }
        assert_eq!(
            taken, window,
            "the node took {taken} bytes that the peer did not acknowledge"
        );

        // The peer acknowledges again: what waited goes, and more is taken.
        cut.store(false, std::sync::atomic::Ordering::SeqCst);
        let more = tokio::time::timeout(Duration::from_secs(10), send.write_all(&chunk)).await;
        assert!(
            matches!(more, Ok(Ok(()))),
            "a write did not go on once the peer acknowledged"
        );
    }

    /// T3. A message written to a peer that does not acknowledge waits for
    /// the window for STREAM_TIMEOUT_SECS, as any write does, and then
    /// fails. The stream is reset, so what was written on it is let go: a
    /// message on another stream is taken at once, though the peer still
    /// acknowledges nothing.
    #[tokio::test]
    async fn a_message_that_meets_the_send_window_fails_after_the_stream_timeout() {
        let (node_end, _peer_end, _cut, _held) = a_peer_that_stops_acknowledging().await;
        let (mut send, mut recv) = node_end.open_bi().await.unwrap();
        // A frame of a small message, its length included.
        let message = vec![0u8; protocol::SMALL_MESSAGE_BYTES as usize - 4];

        // Two fill the window, and are taken at once. The third waits.
        for _ in 0..2 {
            let began = std::time::Instant::now();
            crate::codec::write_raw_frame(&mut send, &message)
                .await
                .unwrap();
            assert!(began.elapsed() < Duration::from_secs(1));
        }
        let began = std::time::Instant::now();
        // Through a join of the two halves, as a request and its answer
        // are written: the join gives up the stream it writes to.
        let third =
            crate::codec::write_raw_frame(&mut tokio::io::join(&mut recv, &mut send), &message)
                .await;
        let waited = began.elapsed();
        assert!(
            matches!(third, Err(crate::codec::CodecError::Timeout(_))),
            "{third:?}"
        );
        let timeout = Duration::from_secs(protocol::STREAM_TIMEOUT_SECS);
        assert!(
            waited >= timeout - Duration::from_millis(50)
                && waited < timeout + Duration::from_secs(2),
            "the write waited {waited:?}"
        );

        let (mut other, _recv) = node_end.open_bi().await.unwrap();
        let taken = tokio::time::timeout(
            Duration::from_secs(1),
            crate::codec::write_raw_frame(&mut other, &message),
        )
        .await;
        assert!(
            matches!(taken, Ok(Ok(()))),
            "the stream that timed out still held the window: {taken:?}"
        );
    }

    /// A node takes no datagrams: a peer with quinn's own settings, which
    /// would send them, is told that it may not, and so is a node.
    #[tokio::test]
    async fn a_node_takes_no_datagrams() {
        let node_id = NodeIdentity::generate().unwrap();
        let peer_id = NodeIdentity::generate().unwrap();
        let node = create_endpoint(&node_id, "127.0.0.1:0".parse().unwrap()).unwrap();
        let (cert, key) = generate_self_signed_cert(&peer_id).unwrap();
        let mut peer = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        peer.set_default_client_config(
            client_config_with(cert, key, quinn::TransportConfig::default()).unwrap(),
        );
        let accepting = {
            let node = node.clone();
            tokio::spawn(async move { node.accept().await.unwrap().await.unwrap() })
        };
        let peer_end = peer
            .connect(node.local_addr().unwrap(), "cordelia")
            .unwrap()
            .await
            .unwrap();
        let _node_end = accepting.await.unwrap();
        assert_eq!(peer_end.max_datagram_size(), None);
        assert!(peer_end.send_datagram(vec![b'x'].into()).is_err());

        let (client, server, _c, _s) = connected().await;
        assert_eq!(client.max_datagram_size(), None);
        assert_eq!(server.max_datagram_size(), None);
    }

    /// T19. A node cannot connect under a key it does not hold: a listening
    /// node refuses a client whose certificate names someone else's key.
    #[tokio::test]
    async fn a_client_that_names_another_key_cannot_connect() {
        let server_id = NodeIdentity::generate().unwrap();
        let attacker = NodeIdentity::generate().unwrap();
        let victim = NodeIdentity::generate().unwrap();

        let server = create_endpoint(&server_id, "127.0.0.1:0".parse().unwrap()).unwrap();
        let server_addr = server.local_addr().unwrap();
        let accepted = tokio::spawn(async move {
            let incoming = server.accept().await.unwrap();
            let result = incoming.await;
            server.close(0u32.into(), b"done");
            result.is_ok()
        });

        let (cert, key) = self_signed_cert_naming(&attacker, &victim.public_key()).unwrap();
        let mut client = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client.set_default_client_config(client_config_with_cert(cert, key).unwrap());
        // In TLS 1.3 the client finishes first, so its side may briefly look
        // connected; what matters is that the server never accepts it.
        if let Ok(conn) = client.connect(server_addr, "cordelia").unwrap().await {
            conn.closed().await;
        }
        assert!(
            !accepted.await.unwrap(),
            "the server accepted a client that named a key it does not hold"
        );
        client.close(0u32.into(), b"done");
    }

    /// T19. Nor can a node answer under a key it does not hold: a client
    /// refuses a server whose certificate names someone else's key.
    #[tokio::test]
    async fn a_server_that_names_another_key_is_refused() {
        let attacker = NodeIdentity::generate().unwrap();
        let victim = NodeIdentity::generate().unwrap();
        let client_id = NodeIdentity::generate().unwrap();

        let (cert, key) = self_signed_cert_naming(&attacker, &victim.public_key()).unwrap();
        let server = Endpoint::server(
            server_config_with_cert(cert, key).unwrap(),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let server_addr = server.local_addr().unwrap();
        let serving = tokio::spawn(async move {
            if let Some(incoming) = server.accept().await {
                let _ = incoming.await;
            }
        });

        let client = Dialler::at(&client_id, "127.0.0.1".parse().unwrap())
            .unwrap()
            .endpoint_to(server_addr)
            .unwrap();
        let result = client.connect(server_addr, "cordelia").unwrap().await;
        assert!(
            result.is_err(),
            "the client connected to a server that named a key it does not hold"
        );
        client.close(0u32.into(), b"done");
        serving.abort();
    }

    /// The value of `UDP_GRO` on this process's UDP socket bound to
    /// `addr`, found among its descriptors by the address it is bound to:
    /// an endpoint does not show its socket. None if the kernel has no such
    /// option.
    #[cfg(target_os = "linux")]
    fn receive_batching_at(addr: SocketAddr) -> Option<libc::c_int> {
        use std::os::fd::RawFd;
        let SocketAddr::V4(addr) = addr else {
            panic!("an IPv4 address is looked for")
        };
        let bound_to = |fd: RawFd| {
            // SAFETY: a sockaddr_in of the length given; getsockname
            // fails on a descriptor that is not a socket.
            let mut at: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
            let rc = unsafe {
                libc::getsockname(fd, (&mut at as *mut libc::sockaddr_in).cast(), &mut len)
            };
            let mut kind: libc::c_int = 0;
            let mut kind_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            // SAFETY: as above, a c_int of the length given.
            let typed = unsafe {
                libc::getsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_TYPE,
                    (&mut kind as *mut libc::c_int).cast(),
                    &mut kind_len,
                )
            };
            rc == 0
                && typed == 0
                && kind == libc::SOCK_DGRAM
                && at.sin_family == libc::AF_INET as libc::sa_family_t
                && u16::from_be(at.sin_port) == addr.port()
                && u32::from_be(at.sin_addr.s_addr) == u32::from(*addr.ip())
        };
        let fd = (0..65536)
            .find(|&fd| bound_to(fd))
            .unwrap_or_else(|| panic!("no UDP socket of this process is bound to {addr}"));
        let mut value: libc::c_int = -1;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: as above.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_UDP,
                libc::UDP_GRO,
                (&mut value as *mut libc::c_int).cast(),
                &mut len,
            )
        };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            assert!(
                matches!(
                    err.raw_os_error(),
                    Some(libc::ENOPROTOOPT) | Some(libc::EOPNOTSUPP)
                ),
                "{err}"
            );
            return None;
        }
        Some(value)
    }

    /// Decision 2026-10-22, memory across connections, rule 10. A node's socket takes no batches of
    /// datagrams: `UDP_GRO` reads as off on the socket of an endpoint as
    /// `create_endpoint` and a [`Dialler`] make it. An endpoint
    /// that quinn makes by itself has it on, so the option is read from
    /// the right socket, and it is turned off after quinn wraps the
    /// socket, not before.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_nodes_socket_takes_no_batches_of_datagrams() {
        let id = NodeIdentity::generate().unwrap();
        let loopback: SocketAddr = "127.0.0.1:0".parse().unwrap();

        let by_quinn = Endpoint::server(server_config(&id).unwrap(), loopback).unwrap();
        let Some(on) = receive_batching_at(by_quinn.local_addr().unwrap()) else {
            // A kernel before 5.0 has no UDP_GRO, and never batches.
            return;
        };
        assert_eq!(
            on, 1,
            "quinn did not turn UDP_GRO on, so this reads nothing"
        );

        let node = create_endpoint(&id, loopback).unwrap();
        assert_eq!(
            receive_batching_at(node.local_addr().unwrap()),
            Some(0),
            "a node's endpoint takes datagrams in batches"
        );

        let dialler = Dialler::at(&id, "127.0.0.1".parse().unwrap())
            .unwrap()
            .endpoint_to(loopback)
            .unwrap();
        assert_eq!(
            receive_batching_at(dialler.local_addr().unwrap()),
            Some(0),
            "a node's endpoint that only dials takes datagrams in batches"
        );

        // And each still connects and carries a stream both ways.
        let accepting = {
            let node = node.clone();
            tokio::spawn(async move {
                let conn = node.accept().await.unwrap().await.unwrap();
                let (mut send, mut recv) = conn.accept_bi().await.unwrap();
                let got = recv.read_to_end(1 << 20).await.unwrap();
                send.write_all(&got).await.unwrap();
                send.finish().unwrap();
                conn.closed().await;
            })
        };
        let conn = dialler
            .connect(node.local_addr().unwrap(), "cordelia")
            .unwrap()
            .await
            .unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let sent = vec![7u8; 256 * 1024];
        send.write_all(&sent).await.unwrap();
        send.finish().unwrap();
        let back = recv.read_to_end(1 << 20).await.unwrap();
        assert_eq!(back, sent);
        conn.close(0u32.into(), b"done");
        let _ = accepting.await;
    }

    /// An endpoint that only dials, bound to an IPv6 address, is
    /// dual-stack, as quinn's `Endpoint::client` made it; on an IPv4
    /// address it is IPv4 alone. Where the system has no IPv6, there is
    /// nothing to check.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_dialling_socket_on_ipv6_is_dual_stack() {
        let v4 = dialling_socket("127.0.0.1:0".parse().unwrap()).unwrap();
        assert!(v4.local_addr().unwrap().is_ipv4());
        let v6 = match dialling_socket("[::]:0".parse().unwrap()) {
            Ok(socket) => socket,
            Err(e) if e.raw_os_error() == Some(libc::EAFNOSUPPORT) => {
                eprintln!("no IPv6 on this system: {e}");
                return;
            }
            Err(e) => panic!("{e}"),
        };
        let v6 = socket2::Socket::from(v6);
        assert!(
            !v6.only_v6().unwrap(),
            "an IPv6 dialling socket is IPv6 alone"
        );
    }

    #[test]
    fn test_server_config_builds() {
        let id = NodeIdentity::generate().unwrap();
        let sc = server_config(&id);
        assert!(sc.is_ok());
    }

    #[test]
    fn test_client_config_builds() {
        let id = NodeIdentity::generate().unwrap();
        let cc = client_config(&id);
        assert!(cc.is_ok());
    }

    #[tokio::test]
    async fn test_endpoint_creation() {
        let id = NodeIdentity::generate().unwrap();
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let endpoint = create_endpoint(&id, addr).unwrap();
        let local_addr = endpoint.local_addr().unwrap();
        assert!(local_addr.port() > 0);
        endpoint.close(0u32.into(), b"test done");
    }

    #[tokio::test]
    async fn test_quic_connect_and_extract_identity() {
        let id_a = NodeIdentity::generate().unwrap();
        let id_b = NodeIdentity::generate().unwrap();
        let pk_a = id_a.public_key();
        let pk_b = id_b.public_key();

        let ep_a = create_endpoint(&id_a, "127.0.0.1:0".parse().unwrap()).unwrap();
        let ep_b = create_endpoint(&id_b, "127.0.0.1:0".parse().unwrap()).unwrap();
        let b_addr = ep_b.local_addr().unwrap();

        // Server accepts in background
        let server = tokio::spawn(async move {
            let incoming = ep_b.accept().await.unwrap();
            let conn = incoming.await.unwrap();
            let certs = conn
                .peer_identity()
                .unwrap()
                .downcast::<Vec<CertificateDer<'static>>>()
                .unwrap();
            let node_id = extract_peer_node_id(&certs).unwrap();
            conn.close(0u32.into(), b"done");
            ep_b.close(0u32.into(), b"done");
            node_id
        });

        // Client connects
        let conn_a = ep_a.connect(b_addr, "cordelia").unwrap().await.unwrap();
        let b_certs = conn_a
            .peer_identity()
            .unwrap()
            .downcast::<Vec<CertificateDer<'static>>>()
            .unwrap();
        let b_node_id = extract_peer_node_id(&b_certs).unwrap();
        assert_eq!(b_node_id, pk_b);

        conn_a.close(0u32.into(), b"done");
        ep_a.close(0u32.into(), b"done");

        // Verify server saw client's identity
        let a_node_id = server.await.unwrap();
        assert_eq!(a_node_id, pk_a);
    }

    /// **A device dials an IPv4 and an IPv6 address, each from a new socket
    /// of its kind** (decision 2027-01-01, rules 1 and 3): an endpoint at
    /// 127.0.0.1 and one at `[::1]` are reached, and two dials have two
    /// ports. This machine must have an IPv6 loopback.
    #[tokio::test]
    async fn a_device_dials_each_address_from_a_socket_of_its_own() {
        let device = NodeIdentity::generate().unwrap();
        let dialler = Dialler::anywhere(&device).unwrap();
        assert!(dialler.dials_ipv6());
        for here in ["127.0.0.1:0", "[::1]:0"] {
            let relay = NodeIdentity::generate().unwrap();
            let relay = create_endpoint(&relay, here.parse().unwrap()).unwrap();
            let at = relay.local_addr().unwrap();
            let client = dialler.endpoint_to(at).unwrap();
            let from = client.local_addr().unwrap();
            assert_eq!(from.is_ipv6(), at.is_ipv6(), "{at} was dialled from {from}");
            let other = dialler.endpoint_to(at).unwrap().local_addr().unwrap();
            assert_ne!(from.port(), other.port(), "two dials had one socket");
            let accepted = tokio::spawn(async move {
                let conn = relay.accept().await.unwrap().await.unwrap();
                conn.closed().await;
            });
            let dial = client.connect(at, "cordelia").unwrap();
            let conn = tokio::time::timeout(Duration::from_secs(5), dial).await;
            conn.expect("it was not reached")
                .unwrap()
                .close(0u32.into(), b"done");
            accepted.await.unwrap();
        }
    }

    /// Where the system opens no IPv6 socket, a device starts, and dials
    /// IPv4 alone (decision 2027-01-01, rule 3).
    #[tokio::test]
    async fn where_the_system_has_no_ipv6_a_device_dials_ipv4_alone() {
        let device = NodeIdentity::generate().unwrap();
        let refused = Err(std::io::Error::from(std::io::ErrorKind::Unsupported));
        let dialler = Dialler::by_what_opened(&device, refused).unwrap();
        assert!(!dialler.dials_ipv6());
        let client = dialler.endpoint_to("127.0.0.1:1".parse().unwrap());
        assert!(client.unwrap().local_addr().unwrap().is_ipv4());
    }

    /// An address that the configuration names is the one that it dials
    /// from, and one that the system does not have is an error at the start.
    #[tokio::test]
    async fn a_device_dials_from_the_address_that_it_names() {
        let device = NodeIdentity::generate().unwrap();
        let here: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let dialler = Dialler::at(&device, here).unwrap();
        assert!(!dialler.dials_ipv6());
        let client = dialler.endpoint_to((here, 1).into()).unwrap();
        assert_eq!(client.local_addr().unwrap().ip(), here);
        assert!(Dialler::at(&device, "192.0.2.1".parse().unwrap()).is_err());
    }

    /// An endpoint that only dials out reaches a listening one, which sees
    /// its identity, and cannot itself be connected to.
    #[tokio::test]
    async fn test_client_endpoint_dials_out_and_accepts_nothing() {
        let id_client = NodeIdentity::generate().unwrap();
        let id_server = NodeIdentity::generate().unwrap();
        let localhost: std::net::IpAddr = "127.0.0.1".parse().unwrap();

        let client = Dialler::at(&id_client, localhost)
            .unwrap()
            .endpoint_to((localhost, 1).into())
            .unwrap();
        let server = create_endpoint(&id_server, "127.0.0.1:0".parse().unwrap()).unwrap();
        let client_addr = client.local_addr().unwrap();
        let server_addr = server.local_addr().unwrap();
        assert_ne!(client_addr.port(), 0, "the system picked a port");

        // Out: the connection works, and the server learns who dialled.
        let accepting = server.clone();
        let seen = tokio::spawn(async move {
            let conn = accepting.accept().await.unwrap().await.unwrap();
            let certs = conn
                .peer_identity()
                .unwrap()
                .downcast::<Vec<CertificateDer<'static>>>()
                .unwrap();
            let id = extract_peer_node_id(&certs).unwrap();
            // Keep the connection until the client has checked its side.
            conn.closed().await;
            id
        });
        let conn = client
            .connect(server_addr, "cordelia")
            .unwrap()
            .await
            .unwrap();
        conn.close(0u32.into(), b"done");
        assert_eq!(seen.await.unwrap(), id_client.public_key());

        // In: nothing answers. The dialler gets no connection, and the
        // client endpoint is never handed one.
        let dial = server.connect(client_addr, "cordelia").unwrap();
        let attempt = tokio::time::timeout(Duration::from_secs(2), dial).await;
        assert!(
            !matches!(attempt, Ok(Ok(_))),
            "a client-only endpoint accepted a connection"
        );
        let handed = tokio::time::timeout(Duration::from_millis(200), client.accept()).await;
        assert!(
            handed.is_err(),
            "accept() yielded on a client-only endpoint"
        );

        client.close(0u32.into(), b"done");
        server.close(0u32.into(), b"done");
    }

    // T1-1: Transport parameter verification (BV-19 regression)
    // Verify the transport config has keep_alive_interval and idle timeout set.
    #[test]
    fn test_transport_config_has_keepalive() {
        // Build server and client configs -- they should compile and build successfully.
        // The actual keepalive is set in server_config() and client_config() via
        // transport.keep_alive_interval(Some(Duration::from_secs(15)))
        // transport.max_idle_timeout(Some(IdleTimeout::try_from(Duration::from_secs(60))))
        // This test verifies the configs build without error (the values are hardcoded).
        let id = NodeIdentity::generate().unwrap();
        let sc = server_config(&id).expect("server config should build with keepalive");
        let cc = client_config(&id).expect("client config should build with keepalive");
        // If keep_alive_interval or max_idle_timeout were invalid, these would fail
        let _ = (sc, cc);
    }

    /// A path to `server` over UDP that delays every datagram `each_way`
    /// in each direction, in order: the address to dial.
    async fn delayed_path_to(server: SocketAddr, each_way: Duration) -> SocketAddr {
        let front = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let back = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        back.connect(server).await.unwrap();
        let addr = front.local_addr().unwrap();
        let client = Arc::new(std::sync::Mutex::new(None::<SocketAddr>));
        // Each direction: a reader that stamps each datagram, and a sender
        // that sends it once its time has come.
        let (up_tx, mut up_rx) =
            tokio::sync::mpsc::unbounded_channel::<(tokio::time::Instant, Vec<u8>)>();
        let (down_tx, mut down_rx) =
            tokio::sync::mpsc::unbounded_channel::<(tokio::time::Instant, Vec<u8>)>();
        {
            let (front, client) = (front.clone(), client.clone());
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                while let Ok((n, from)) = front.recv_from(&mut buf).await {
                    *client.lock().unwrap() = Some(from);
                    let _ = up_tx.send((tokio::time::Instant::now() + each_way, buf[..n].to_vec()));
                }
            });
        }
        {
            let back = back.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                while let Ok(n) = back.recv(&mut buf).await {
                    let _ =
                        down_tx.send((tokio::time::Instant::now() + each_way, buf[..n].to_vec()));
                }
            });
        }
        {
            let back = back.clone();
            tokio::spawn(async move {
                while let Some((at, datagram)) = up_rx.recv().await {
                    tokio::time::sleep_until(at).await;
                    let _ = back.send(&datagram).await;
                }
            });
        }
        tokio::spawn(async move {
            while let Some((at, datagram)) = down_rx.recv().await {
                tokio::time::sleep_until(at).await;
                let to = *client.lock().unwrap();
                if let Some(to) = to {
                    let _ = front.send_to(&datagram, to).await;
                }
            }
        });
        addr
    }

    /// One exchange: the client writes `asked` bytes on a stream it opens
    /// and finishes it, the server reads them to the end and answers with
    /// `answered` bytes; the time from the first byte written to the last
    /// byte of the answer read.
    async fn exchange(
        client: &quinn::Connection,
        server: &quinn::Connection,
        asked: usize,
        answered: usize,
    ) -> Duration {
        let serving = {
            let server = server.clone();
            tokio::spawn(async move {
                let (mut send, mut recv) = server.accept_bi().await.unwrap();
                recv.read_to_end(4 << 20).await.unwrap();
                send.write_all(&vec![1u8; answered]).await.unwrap();
                send.finish().unwrap();
                let _ = send.stopped().await;
            })
        };
        let began = std::time::Instant::now();
        let (mut send, mut recv) = client.open_bi().await.unwrap();
        send.write_all(&vec![2u8; asked.max(1)]).await.unwrap();
        send.finish().unwrap();
        let got = recv.read_to_end(4 << 20).await.unwrap();
        let took = began.elapsed();
        assert_eq!(got.len(), answered);
        serving.await.unwrap();
        took
    }

    /// The windows and streams of a config to measure: what a peer may send
    /// on a stream, on the connection, what this end may write unacknowledged,
    /// and how many streams the peer may open.
    fn limits(
        stream_window: u32,
        window: u32,
        send_window: u64,
        streams: u32,
    ) -> quinn::TransportConfig {
        transport_with(Limits {
            streams,
            stream_window,
            window,
            send_window,
        })
    }

    /// What each exchange takes at round trips of 200, 300 and 400 ms
    /// (decision 2026-10-22, memory across connections, §2.3), with each
    /// end's settings as a node of this version gives them, or as one of
    /// the version before has them. Printed; run by hand:
    /// `cargo test -p cordelia-network --lib what_each_exchange_takes -- --ignored --nocapture`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "a measurement, printed: run by hand"]
    async fn what_each_exchange_takes_at_a_round_trip_of_200_ms() {
        let mib = 1u32 << 20;
        // A node of the version before, on every connection.
        let before = move || limits(mib, 2 * mib, 2 * u64::from(mib), 64);
        // Each end's settings, made afresh for each connection: the
        // server's (the end that is dialled), the client's.
        type Settings<'a> = Box<dyn Fn() -> quinn::TransportConfig + 'a>;
        let every_peer: fn() -> quinn::TransportConfig = transport_config;
        let listed: fn() -> quinn::TransportConfig = listed_transport_config;
        // What crosses: its name, the settings at each end, the bytes the
        // asker writes and the bytes it is answered with, how many
        // exchanges in turn make it, and whether the end that was dialled
        // asks (the client answering it).
        let cases: Vec<(&str, Settings, Settings, usize, usize, usize, bool)> = vec![
            (
                "a device's push of 128 KiB to its relay",
                Box::new(every_peer),
                Box::new(listed),
                128 * 1024,
                16,
                1,
                false,
            ),
            (
                "a device's pass of 10 pages of 128 KiB, dialling by key",
                Box::new(every_peer),
                Box::new(listed),
                64,
                128 * 1024,
                10,
                false,
            ),
            (
                "a device's pass of 10 pages of 128 KiB, on every peer's windows",
                Box::new(every_peer),
                Box::new(every_peer),
                64,
                128 * 1024,
                10,
                false,
            ),
            (
                "a device of the version before pushes 896 KiB",
                Box::new(every_peer),
                Box::new(before),
                896 * 1024,
                16,
                1,
                false,
            ),
            (
                "an older kind's fetch answer of 1 MiB, relays not listed by key",
                Box::new(every_peer),
                Box::new(every_peer),
                64,
                1 << 20,
                1,
                false,
            ),
            (
                "a full page of 896 KiB between relays listed by key",
                Box::new(listed),
                Box::new(listed),
                64,
                896 * 1024,
                1,
                false,
            ),
            // The check's NAT case (rule 12): relay B dials relay A by key
            // from an address that A has not configured. B's end carries
            // the listed settings, A's every peer's.
            (
                "NAT: B pulls a full page of 896 KiB from A",
                Box::new(every_peer),
                Box::new(listed),
                64,
                896 * 1024,
                1,
                false,
            ),
            (
                "NAT: A pulls from B, a full page of 896 KiB (as asked before)",
                Box::new(every_peer),
                Box::new(listed),
                64,
                896 * 1024,
                1,
                true,
            ),
            (
                "NAT: A pulls from B, 10 pages of one entry of 65,773 B (as A asks)",
                Box::new(every_peer),
                Box::new(listed),
                64,
                65_773,
                10,
                true,
            ),
        ];
        for rtt_ms in [200u64, 300, 400] {
            for (name, at_server, at_client, asked, answered, times, dialled_asks) in &cases {
                let server_id = NodeIdentity::generate().unwrap();
                let client_id = NodeIdentity::generate().unwrap();
                let (cert, key) = generate_self_signed_cert(&server_id).unwrap();
                let server_end = Endpoint::server(
                    server_config_with(cert, key, at_server()).unwrap(),
                    "127.0.0.1:0".parse().unwrap(),
                )
                .unwrap();
                let dial = delayed_path_to(
                    server_end.local_addr().unwrap(),
                    Duration::from_millis(rtt_ms / 2),
                )
                .await;
                let (cert, key) = generate_self_signed_cert(&client_id).unwrap();
                let mut client_end = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
                client_end
                    .set_default_client_config(client_config_with(cert, key, at_client()).unwrap());
                let accepting = {
                    let server_end = server_end.clone();
                    tokio::spawn(async move { server_end.accept().await.unwrap().await.unwrap() })
                };
                let client = client_end.connect(dial, "cordelia").unwrap().await.unwrap();
                let server = accepting.await.unwrap();
                // Past slow start: 4 MiB each way, on 4 streams at once.
                let mut warming = Vec::new();
                for _ in 0..4 {
                    let (c, s) = (client.clone(), server.clone());
                    warming.push(tokio::spawn(async move {
                        exchange(&c, &s, 1 << 20, 1 << 20).await
                    }));
                }
                for w in warming {
                    w.await.unwrap();
                }
                // The median of three.
                let mut took = Vec::new();
                for _ in 0..3 {
                    let began = std::time::Instant::now();
                    for _ in 0..*times {
                        match dialled_asks {
                            false => exchange(&client, &server, *asked, *answered).await,
                            true => exchange(&server, &client, *asked, *answered).await,
                        };
                    }
                    took.push(began.elapsed());
                }
                took.sort();
                let took = took[1].as_secs_f64();
                // An exchange takes about a number of round trips; it fails
                // STREAM_TIMEOUT where one of its messages takes 10 s.
                let one = took / *times as f64;
                let fails_at = protocol::STREAM_TIMEOUT_SECS as f64 * rtt_ms as f64 / one / 1000.0;
                println!(
                    "{rtt_ms} ms | {name} | {took:.2} s | fails past about {fails_at:.2} s a round trip"
                );
                client.close(0u32.into(), b"done");
            }
        }
    }
}
