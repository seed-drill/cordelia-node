//! Protocol constants -- single source of truth for all Cordelia parameters.
//!
//! ## Structure
//!
//! Constants are either **primitives** (axiomatic design choices) or **derived**
//! (computed from primitives). Derived constants use const expressions so the
//! dependency is visible in the source and enforced by the compiler.
//!
//! - `// Primitive:` explains *why* this value was chosen.
//! - Derived constants reference their parent(s) directly in the expression.
//! - Derivation relationships are asserted in the test module.
//!
//! ## Primitive dependency graph
//!
//! ```text
//! STREAM_TIMEOUT_SECS ──> HANDSHAKE_TIMEOUT_SECS
//!                     \──> NODE_STOP_TIMEOUT_SECS (3x stream)
//!
//! TICK_INTERVAL_SECS ──> RATE_WINDOW_SECS ──> BAN_WINDOW_SECS
//!                     \──> SYNCS_PER_PEER_PER_MINUTE
//!
//! REPUSH_INTERVAL_SECS ──> REALTIME_SYNC_INTERVAL_SECS (2x repush)
//!
//! PING_INTERVAL_SECS ──> DEAD_TIMEOUT_SECS ──> HYSTERESIS_SECS
//!                    \──> BACKOFF_BASE_SECS
//!                    \──> CLEAR_FAILURE_DELAY_SECS
//!                    \──> PEER_SHARES_PER_PEER_PER_MINUTE
//!
//! PEER_SHARE_INTERVAL_SECS ──> MIN_WARM_TENURE_SECS
//!                          \──> CHURN_JITTER_SECS
//!                          \──> BAN_TRANSIENT_SECS ──> BACKOFF_MAX_SECS
//!                          \                       \──> BATCH_SYNC_INTERVAL_SECS
//!
//! CHURN_INTERVAL_SECS ──> STALE_THRESHOLD_SECS
//!                     \──> BAN_IDENTITY_SECS
//!                     \──> BAN_SYSTEMATIC_SECS
//! ```
//!
//! Spec: docs/specs/parameter-rationale.md, docs/specs/network-protocol.md

// ── Wire protocol ────────────────────────────────────────────────────

/// Current protocol version (§3.3): 2 since every seal to a device is
/// hybrid (decision 2026-12-16 (post-quantum seals), rules 10 and 11). A
/// handshake offers and takes only this version, so a node of the version
/// before, at 1, and a node of this one refuse each other both ways
/// (`IncompatibleVersion`), and the older node is never handed a hybrid
/// seal.
pub const PROTOCOL_VERSION: u16 = 2;

/// Magic number for handshake validation (§4.1.3).
pub const HANDSHAKE_MAGIC: u32 = 0xC0DE_11A1;

// ── Ports ────────────────────────────────────────────────────────────

/// Default P2P QUIC port (configuration.md §3).
pub const P2P_PORT: u16 = 9474;

/// The most connections the metrics listener holds at once (#105): it
/// accepts no more until one closes, and the rest wait in the system's
/// queue. Each lasts at most STREAM_TIMEOUT_SECS, its whole life: its
/// request, the answer and the close. It has no port of its own: the
/// operator sets its address, and it is off where none is set.
/// Derived: a monitoring host scrapes on one connection at a time. Two of
/// them kept as a pair, and a person's own request, fit with one to spare.
pub const METRICS_MAX_CONNECTIONS: usize = 4;

/// The most bytes of a request's head that the metrics listener reads
/// (#105). A head that does not end within it is refused (431).
/// Derived: a scrape's head is a few hundred bytes. Four of them on the
/// stack of a connection's task cost 16 KiB at most for the listener.
pub const METRICS_REQUEST_MAX_BYTES: usize = 4096;

/// How long the metrics listener waits after the system refuses it a
/// connection, before it tries again (#105). Out of file handles, the
/// system refuses every try at once, and a loop with no wait would take a
/// core.
/// Derived: short beside a scrape's interval (15 s or more), long beside a
/// try (microseconds).
pub const METRICS_ACCEPT_RETRY_MS: u64 = 100;

// ── Transport (QUIC) ─────────────────────────────────────────────────

/// QUIC keep-alive interval in seconds (network-protocol.md §2.1).
/// Primitive: half of QUIC idle timeout to keep NAT mappings alive.
pub const QUIC_KEEPALIVE_INTERVAL_SECS: u64 = 15;

/// QUIC max idle timeout in seconds (network-protocol.md §2.1).
/// Primitive: 4x QUIC keepalive; tolerates 3 lost keepalives before closing.
pub const QUIC_MAX_IDLE_TIMEOUT_SECS: u64 = 60;

/// Most bidirectional QUIC streams a peer may have open on one connection
/// at once (network-protocol.md §2.1): MAX_CONCURRENT_STREAMS, 8 (decision
/// 2026-10-22 (memory), rule 9). A node handles one stream of a connection
/// at a time, so a stream beyond the first only waits, and each open
/// stream may hold 268 KiB of quinn's reassembly beyond its data. What
/// opens streams on one connection at once is a handful: a device's pass,
/// a waking show, a hand-over ask and a command's read; a relay's fetch;
/// between relays, which keep 64 (QUIC_LISTED_MAX_BIDI_STREAMS), a pass, a
/// pull, the older kind's fetch, repush and push retries.
pub const QUIC_MAX_BIDI_STREAMS: u32 = MAX_CONCURRENT_STREAMS as u32;

/// How many streams in a row a peer may open and give no first byte on
/// before its connection is closed (decision 2026-10-22 (memory), rule 9).
/// Derived: QUIC_MAX_BIDI_STREAMS, as many as it may have open at once. A
/// peer that gives up every stream it has open, while a node is slow to
/// reach them, leaves one fewer, because the handshake holds one.
pub const MAX_EMPTY_STREAMS_IN_A_ROW: u32 = QUIC_MAX_BIDI_STREAMS;

/// Unidirectional QUIC streams a peer may open: none. The protocol uses
/// only bidirectional ones.
pub const QUIC_MAX_UNI_STREAMS: u32 = 0;

/// How much a peer may send on one stream before this node has read it:
/// 32,256 bytes (decision 2026-10-22 (memory), rule 8). A node reads the
/// streams a peer opens one at a time; with every stream the peer may have
/// open within seven eighths of the connection's window together, the
/// streams queued behind the one being read can never take all of it, and
/// a stream this node opened itself (the relay's own fetch) always has the
/// eighth left to read back, which is when quinn announces more credit
/// (MAX_DATA, at an eighth of the window). At a stream window of a small
/// message, two streams queued with their windows full held the whole
/// connection, and the stream being read, and a fetch on the same
/// connection, waited out STREAM_TIMEOUT; at an eighth of the window, a
/// peer that was dialled, which may open all its eight streams, held it
/// all while the fetch waited for its eighth. A message larger than the
/// window arrives a window at a time, as the node reads it: a small
/// message in five round trips. A relay listed by key may send more
/// (QUIC_LISTED_STREAM_RECEIVE_WINDOW).
/// Derived: (QUIC_RECEIVE_WINDOW - QUIC_RECEIVE_WINDOW / 8) / QUIC_MAX_BIDI_STREAMS.
pub const QUIC_STREAM_RECEIVE_WINDOW: u32 =
    (QUIC_RECEIVE_WINDOW - QUIC_RECEIVE_WINDOW / 8) / QUIC_MAX_BIDI_STREAMS;

/// How much a peer may send on one connection, over all its streams,
/// before this node has read it: two small messages (rule 8), so that a
/// second request can arrive while the first is read. This is what bounds
/// the memory one connection can make a node hold unread. Left to QUIC's
/// defaults there was no such bound: a thousand streams, each over a
/// megabyte. Derived: 2 x SMALL_MESSAGE_BYTES.
pub const QUIC_RECEIVE_WINDOW: u32 = 2 * SMALL_MESSAGE_BYTES;

// Checked at compile time: every stream a peer that is not a relay listed
// by key may have open, each with its window full, fits seven eighths of
// the connection's window (rule 8), so none of them, and no stream this
// node opened, waits on credit the others hold: the eighth left is what
// quinn waits to have read back before it announces more.
const _: () = assert!(
    QUIC_STREAM_RECEIVE_WINDOW as u64 * QUIC_MAX_BIDI_STREAMS as u64
        <= QUIC_RECEIVE_WINDOW as u64 - QUIC_RECEIVE_WINDOW as u64 / 8
);

/// How much this node may have written on one connection, over all its
/// streams, that the peer has not acknowledged: two small messages (rule
/// 11), so that an answer goes whole and the next before the first is
/// acknowledged. A write beyond it waits for acknowledgements, for
/// STREAM_TIMEOUT_SECS, and then fails, and its stream is reset
/// (ERR_STREAM_TIMEOUT). This is what bounds the memory a peer that reads
/// and never acknowledges can make a node hold. Left to QUIC's default it
/// was ten megabytes. Rationale: parameter-rationale.md §1.
/// Derived: 2 x SMALL_MESSAGE_BYTES, as much as a peer's QUIC_RECEIVE_WINDOW.
pub const QUIC_SEND_WINDOW: u64 = 2 * SMALL_MESSAGE_BYTES as u64;

/// How much a relay listed by key may send on one stream before this node
/// has read it, on a connection between the two (decision 2026-10-22
/// (memory), rule 12): one message, as every connection had before change
/// F. A relay's passes and pulls to the relays it works with go a full
/// page at a time, and at the windows of an unlisted peer a pull of ten
/// full pages would take longer than the time between pulls.
/// Derived: MAX_MESSAGE_BYTES.
pub const QUIC_LISTED_STREAM_RECEIVE_WINDOW: u32 = MAX_MESSAGE_BYTES;

/// How much a relay listed by key may send over all its streams before
/// this node has read it (rule 12): two messages, as before change F.
/// Derived: 2 x MAX_MESSAGE_BYTES.
pub const QUIC_LISTED_RECEIVE_WINDOW: u32 = 2 * MAX_MESSAGE_BYTES;

/// How much this node may have written to a relay listed by key that it
/// has not acknowledged (rule 12): two messages, as before change F.
/// Derived: 2 x MAX_MESSAGE_BYTES, as much as the relay's
/// QUIC_LISTED_RECEIVE_WINDOW.
pub const QUIC_LISTED_SEND_WINDOW: u64 = 2 * MAX_MESSAGE_BYTES as u64;

/// Most bidirectional streams a relay listed by key may have open on a
/// connection with this node (rule 12): 64, as before change F. Between
/// relays a pass, a pull, the older kind's fetch, its repush and its push
/// retries run at once.
pub const QUIC_LISTED_MAX_BIDI_STREAMS: u32 = 64;

/// MAX_EMPTY_STREAMS_IN_A_ROW, on a connection with a relay listed by key
/// (rules 9 and 12). Derived: QUIC_LISTED_MAX_BIDI_STREAMS, as many
/// streams as it may have open at once.
pub const MAX_EMPTY_STREAMS_IN_A_ROW_LISTED: u32 = QUIC_LISTED_MAX_BIDI_STREAMS;

/// TLS certificate validity in days (network-protocol.md §2.2).
/// Primitive: 1 year; self-signed certs, identity is the public key.
pub const TLS_CERT_VALIDITY_DAYS: i64 = 365;

// ══════════════════════════════════════════════════════════════════════
// TIMING PRIMITIVES -- the small set of values everything else derives from
// ══════════════════════════════════════════════════════════════════════

/// Timeout for all QUIC stream read/write operations in seconds (parameter-rationale.md §6).
/// Primitive: single-digit-second responsiveness; covers cross-continent RTT + processing.
/// One value, one layer (codec). If a single read or write takes longer, the peer is unresponsive.
pub const STREAM_TIMEOUT_SECS: u64 = 10;

/// How long a node that is told to stop waits for its parts to finish, in
/// all, before it exits without them (parameter-rationale.md §6).
/// Derived: three stream timeouts. The HTTP server gives a request it is
/// answering one to finish, and the peer-to-peer loop gives its peers one
/// to hear that it is closing, side by side; the rest is margin. A node
/// that waited for ever for one of its parts would be killed by systemd
/// after a minute and a half, and an upgrade would take that long.
pub const NODE_STOP_TIMEOUT_SECS: u64 = 3 * STREAM_TIMEOUT_SECS;

/// Governor tick interval in seconds (network-behaviour.md §5.1).
/// Primitive: resolution of the governor state machine. Matches stream timeout --
/// no point ticking faster than we can complete a stream operation.
pub const TICK_INTERVAL_SECS: u64 = 10;

/// Application-level ping interval in seconds (network-protocol.md §4.2).
/// Primitive: 3x tick interval; frequent enough to detect failures quickly,
/// rare enough to not generate excessive traffic.
pub const PING_INTERVAL_SECS: u64 = 30;

/// Number of missed pings before peer is considered dead (network-protocol.md §4.2).
/// Primitive: 3 strikes; tolerates 1 lost packet + 1 delayed packet before declaring dead.
pub const DEAD_THRESHOLD: u64 = 3;

/// Churn rotation interval in seconds (parameter-rationale.md §3).
/// Primitive: 1 hour; balances anti-Sybil rotation against connection stability.
/// Shorter = more resilient to long-lived attackers but more connection churn.
pub const CHURN_INTERVAL_SECS: u64 = 3600;

/// Peer-sharing request interval in seconds (network-protocol.md §4.3).
/// Primitive: 5 minutes; enough time for a peer to prove itself through
/// one full discovery round before the next one starts.
pub const PEER_SHARE_INTERVAL_SECS: u64 = 300;

/// Relay re-push flush interval in seconds.
/// Primitive: 5s; near-real-time forwarding with effective batching.
/// Items from multiple sources within the window are de-duped by item_id
/// and sent as one push stream per peer. Shorter (1s) batches less
/// effectively. Longer (30s) adds noticeable delivery latency.
pub const REPUSH_INTERVAL_SECS: u64 = 5;

/// Rate limit headroom multiplier.
/// All per-peer rate limits are set to 3x the expected legitimate rate.
/// Allows burst tolerance (reconnect catch-up, publish spikes) while
/// catching sustained abuse (4x+ over a sliding window = clearly malicious).
pub const RATE_LIMIT_HEADROOM: u32 = 3;

// ══════════════════════════════════════════════════════════════════════
// DERIVED TIMING -- all traceable to the primitives above
// ══════════════════════════════════════════════════════════════════════

// ── Keepalive ────────────────────────────────────────────────────────

/// Dead timeout in seconds (network-protocol.md §4.2).
/// Derived: PING_INTERVAL * DEAD_THRESHOLD. 3 missed pings = dead.
pub const DEAD_TIMEOUT_SECS: u64 = PING_INTERVAL_SECS * DEAD_THRESHOLD;

// ── Handshake ────────────────────────────────────────────────────────

/// Handshake timeout in seconds (network-protocol.md §4.1.3).
/// Derived: handshake is a stream operation; same timeout applies.
pub const HANDSHAKE_TIMEOUT_SECS: u64 = STREAM_TIMEOUT_SECS;

/// Maximum clock skew tolerance in seconds (network-protocol.md §4.1.5).
/// Primitive: 5 minutes; generous NTP drift tolerance for poorly-synced nodes.
pub const MAX_CLOCK_SKEW_SECS: u64 = 300;

// ── Governor timing ──────────────────────────────────────────────────

/// Hysteresis duration in seconds to prevent rapid state oscillation (parameter-rationale.md §3).
/// Derived: same window as dead detection. A peer must be stable for
/// the full dead-detection window before we allow a state transition.
pub const HYSTERESIS_SECS: u64 = DEAD_TIMEOUT_SECS;

/// Anti-Sybil: minimum time in Warm before Hot promotion in seconds (parameter-rationale.md §3).
/// Bypassed when hot < hot_min (bootstrap urgency).
/// Derived: must survive 1 full peer-share cycle to prove stability.
pub const MIN_WARM_TENURE_SECS: u64 = PEER_SHARE_INTERVAL_SECS;

/// Churn jitter range in seconds (parameter-rationale.md §3).
/// Derived: spread churn events across 1 peer-share window so nodes
/// don't all rotate simultaneously.
pub const CHURN_JITTER_SECS: u64 = PEER_SHARE_INTERVAL_SECS;

/// Time without activity before a peer is considered stale in seconds (parameter-rationale.md §3).
/// Derived: detect staleness halfway through a churn cycle so we can
/// clean up before the next churn event fires.
pub const STALE_THRESHOLD_SECS: u64 = CHURN_INTERVAL_SECS / 2;

// ── Rate limiting windows ────────────────────────────────────────────

/// Sliding window for rate counters in seconds.
/// Derived: 6 governor ticks. Long enough to smooth bursts,
/// short enough for responsive rate limiting.
pub const RATE_WINDOW_SECS: u64 = 6 * TICK_INTERVAL_SECS;

/// Window for counting rate limit breaches in seconds.
/// Derived: 10 rate windows. Longer window means a peer needs
/// sustained misbehaviour (not just a burst) to trigger a ban.
pub const BAN_WINDOW_SECS: u64 = 10 * RATE_WINDOW_SECS;

// ── Backoff ──────────────────────────────────────────────────────────

/// Reconnect backoff base duration in seconds (parameter-rationale.md §3).
/// Derived: start at 1 ping interval. If we can't connect in the time
/// it takes to send one ping, back off.
///
/// It is also the most that a relay that lacks the change the device
/// keeps waits to be dialled again, whether or not another relay is
/// connected; a longer wait already set is cut to it when the relay comes
/// to lack the change (decision 2026-10-19, rule 3).
pub const BACKOFF_BASE_SECS: u64 = PING_INTERVAL_SECS;

/// Delay before clearing failure state in seconds (configuration.md §3).
/// Derived: 4 ping cycles. Enough time for a transient issue to resolve.
pub const CLEAR_FAILURE_DELAY_SECS: u64 = 4 * PING_INTERVAL_SECS;

/// Backoff saturation: stops doubling after this many disconnects (parameter-rationale.md §3).
/// Primitive: 5 doublings gives base * 32 = 960s max before the ban-derived cap.
pub const BACKOFF_SATURATION: u32 = 5;

/// Maximum connection retries before giving up (configuration.md §3).
/// Primitive: 5 attempts; matches backoff saturation by convention.
pub const MAX_CONNECTION_RETRIES: u32 = 5;

// ── Ban tiers (parameter-rationale.md §3) ────────────────────────────

/// Transient ban: rate limit breach, protocol violation (seconds).
/// Derived: miss 3 peer-share rounds. Enough time to cool off
/// without permanently excluding a misbehaving-but-honest peer.
pub const BAN_TRANSIENT_SECS: u64 = 3 * PEER_SHARE_INTERVAL_SECS;

/// Maximum reconnect backoff in seconds (parameter-rationale.md §3).
/// Derived: capped at transient ban duration. No point backing off
/// longer than the shortest possible ban.
pub const BACKOFF_MAX_SECS: u64 = BAN_TRANSIENT_SECS;

/// Identity ban: identity/PSK fraud (seconds).
/// Derived: 1 full churn cycle. The peer set will have rotated
/// by the time the ban expires.
pub const BAN_IDENTITY_SECS: u64 = CHURN_INTERVAL_SECS;

/// Systematic ban: systematic abuse (seconds).
/// Derived: 8 churn cycles. Serious enough to survive multiple
/// peer set rotations.
pub const BAN_SYSTEMATIC_SECS: u64 = 8 * CHURN_INTERVAL_SECS;

/// Number of rate limit breaches before ban.
/// Primitive: 3 strikes; tolerates clock skew and burst patterns
/// before escalating to a ban.
pub const BAN_THRESHOLD: u32 = 3;

// ── Governor scoring (network-behaviour.md §5.5) ─────────────────────

/// Fraction of warm peers to promote per churn cycle (parameter-rationale.md §3).
/// Primitive: rotate 20% per cycle; gradual turnover without disrupting connectivity.
pub const CHURN_FRACTION: f64 = 0.2;

/// Maximum ban duration after escalation: 7 days.
/// Primitive: absolute calendar-time cap. Even systematic abuse doesn't
/// result in permanent exclusion; the peer can try again after a week.
pub const BAN_ESCALATION_CAP_SECS: u64 = 7 * 24 * 3600;

// ── Governor defaults (personal node, demand-model.md §3.2) ─────────

/// Minimum hot peers (parameter-rationale.md §3).
/// Primitive: 2 provides redundancy; 1 would be a single point of failure.
pub const HOT_MIN: u32 = 2;

/// Maximum hot peers for personal node (parameter-rationale.md §3).
/// Primitive: 2 for personal nodes; minimises resource use for devices
/// that only need to reach 1-2 relays.
pub const HOT_MAX: u32 = 2;

/// Minimum hot relay peers (parameter-rationale.md §3).
/// Primitive: at least 1 relay in hot set ensures items can be pushed
/// to the relay mesh.
pub const HOT_MIN_RELAYS: u32 = 1;

/// Minimum warm peers (parameter-rationale.md §3).
/// Primitive: 3 warm peers provides a promotion buffer when a hot peer
/// disconnects. Must exceed HOT_MIN to allow selection.
pub const WARM_MIN: u32 = 3;

/// Maximum warm peers for personal node (parameter-rationale.md §3).
/// Primitive: 10 warm peers balances discovery breadth against memory
/// and keepalive traffic.
pub const WARM_MAX: u32 = 10;

/// Maximum cold peers for personal node (parameter-rationale.md §3).
/// Primitive: 50 cold peers; address book for future warm promotion.
/// Low cost (no active connections).
pub const COLD_MAX: u32 = 50;

// ── Size limits ──────────────────────────────────────────────────────

/// Maximum wire message size: 1 MB (parameter-rationale.md §5.2).
/// Primitive: 1MB frame fits 4 max-size items. Large enough for batch
/// operations, small enough to bound memory per connection.
pub const MAX_MESSAGE_BYTES: u32 = 1_048_576;

/// The bytes of a frame's length, before its message: a big-endian u32
/// (network-protocol.md §3.1). The codec reads a length into this many
/// bytes, and the counters of the scale test count a frame with them, as
/// a relay reads it and a device writes it (decision 2026-10-22 §1.2).
/// Derived: the size of a u32.
pub const FRAME_LENGTH_BYTES: usize = std::mem::size_of::<u32>();

/// The size every entry must fit in as it travels: 64 KB of ciphertext
/// (parameter-rationale.md §4). One small size for everything, checked by
/// the sender, by each relay and by the device that receives it. Small
/// entries are what let limits on rate and storage mean something.
pub const MAX_ITEM_BYTES: usize = 65_536;

/// What sealing adds to an entry's content: the nonce and the tag of
/// AES-256-GCM. An entry's content can be at most MAX_ITEM_BYTES less this.
pub const ITEM_SEAL_OVERHEAD_BYTES: usize = 12 + 16;

/// The most an entry takes beyond its ciphertext, as it travels and where
/// it is stored: its IDs, hash, author, signature, time and name, and its
/// row and place in each index (parameter-rationale.md §4).
///
/// Every field of an entry has a size it must fit in (below), so this is a
/// bound and not a guess. And every limit on bytes counts an entry as its
/// ciphertext plus this ([`entry_cost`]): without it a thousand entries of
/// three bytes would count as three kilobytes, and a limit on bytes would
/// limit nothing that is small.
pub const ENTRY_OVERHEAD_BYTES: usize = 1024;

/// What one entry with `ciphertext` bytes of ciphertext counts as, against
/// every limit on bytes: a relay's allowance for a connection and for an
/// address, what one channel may hold at a relay, and what a device sends
/// in one push and in one minute.
pub const fn entry_cost(ciphertext: usize) -> u64 {
    (ciphertext + ENTRY_OVERHEAD_BYTES) as u64
}

/// The most an entry's ID may be, in bytes. IDs are `ci_` and 26
/// characters.
pub const MAX_ITEM_ID_LEN: usize = 64;

/// The most a channel's ID may be, in bytes. The longest kind is an inbox:
/// `inbox_` and 64 characters.
pub const MAX_CHANNEL_ID_LEN: usize = 96;

/// The most an entry's type may be, in bytes (`memory`, `invite`, ...).
pub const MAX_ITEM_TYPE_LEN: usize = 32;

/// The most an entry's time may be, in bytes. An RFC 3339 time with
/// nanoseconds and an offset is 35.
pub const MAX_TIMESTAMP_LEN: usize = 40;

/// The size of an entry's content hash, in bytes: a SHA-256.
pub const ITEM_HASH_BYTES: usize = 32;

/// The size of an entry's author, in bytes: an Ed25519 public key.
pub const ITEM_AUTHOR_BYTES: usize = 32;

/// The size of an entry's signature, in bytes: an Ed25519 signature.
pub const ITEM_SIGNATURE_BYTES: usize = 64;

/// The size of a replaceable entry's slot, in bytes (decision 2026-09-30
/// §4.3).
pub const ITEM_SLOT_BYTES: usize = 32;

// Checked at compile time: the fields of the largest entry, with what
// encoding them adds (their names and lengths, 256 bytes), fit in the
// overhead.
const _: () = assert!(
    2 * MAX_ITEM_ID_LEN      // the entry's ID, and its parent's
        + MAX_CHANNEL_ID_LEN
        + MAX_ITEM_TYPE_LEN
        + MAX_TIMESTAMP_LEN
        + ITEM_HASH_BYTES + ITEM_AUTHOR_BYTES + ITEM_SIGNATURE_BYTES + ITEM_SLOT_BYTES
        + 3 * 9 + 2          // key version, revision, length; two flags
        + 256
        <= ENTRY_OVERHEAD_BYTES
);

/// Maximum items per batch fetch (demand-model.md §3.1).
/// Primitive: 100 items per batch; balances throughput against memory
/// pressure and response latency.
pub const MAX_BATCH_SIZE: usize = 100;

/// Default max storage per node: 1 GB (configuration.md §3).
/// Primitive: default storage budget per node; configurable.
pub const MAX_STORAGE_BYTES: u64 = 1_073_741_824;

/// How long local history keeps the text sync replaced or removed: 30
/// days (parameter-rationale.md §10). Configurable; 0 turns history off.
pub const HISTORY_DAYS: u32 = 30;

/// The most local history holds: 256 MB. Over that the oldest records go
/// first (parameter-rationale.md §10). Configurable.
pub const HISTORY_MAX_BYTES: u64 = 256 * 1024 * 1024;

/// How long a history command waits for a sync cycle that is running
/// before it says the node is busy: 10 s (parameter-rationale.md §10).
pub const HISTORY_TURN_WAIT_SECS: u64 = 10;

/// How often local history drops what is too old or over its size: every
/// hour that the machine is awake, and when the node starts
/// (parameter-rationale.md §10).
pub const HISTORY_SWEEP_INTERVAL_SECS: u64 = 3600;

/// And sooner, at the end of a sync cycle, once more than one part in
/// this many of the most it holds has been kept since it was last swept:
/// an eighth (parameter-rationale.md §10).
pub const HISTORY_SWEEP_SHARE: u64 = 8;

/// The most one channel may hold at a relay: 16 MB. A channel is cheap to
/// make, so the relay's total is what bounds storage; this keeps one
/// channel from being most of it. Rationale: parameter-rationale.md §4.
pub const MAX_CHANNEL_BYTES_AT_RELAY: u64 = 16 * 1024 * 1024;

// ── Connection limits (network-protocol.md §9.1) ────────────────────

/// Maximum inbound connections.
/// Primitive: 200 connections; system resource budget for a relay.
pub const MAX_INBOUND_CONNECTIONS: usize = 200;

/// Maximum connections from a single IP: 16 (issue #40;
/// parameter-rationale.md §5). A household, an office or a site has
/// several people's devices behind one address: a team of five, with
/// three devices each, and one more for a connection being made again
/// while the relay still holds the old one. Anti-Sybil: one address
/// holds at most 16 of a relay's 200, and the subnet's 20 still bounds
/// its /24.
pub const MAX_CONNECTIONS_PER_IP: usize = 16;

/// Maximum connections from a single /24 (IPv4) or /48 (IPv6) subnet.
/// Primitive: 20 per subnet; anti-Sybil at the network level.
pub const MAX_CONNECTIONS_PER_SUBNET: usize = 20;

// The bound for an address stays a bound (issue #40): below the subnet's,
// and less than a tenth of the relay's.
const _: () = assert!(MAX_CONNECTIONS_PER_IP < MAX_CONNECTIONS_PER_SUBNET);
const _: () = assert!(MAX_CONNECTIONS_PER_IP * 10 < MAX_INBOUND_CONNECTIONS);

/// Maximum concurrent QUIC streams per connection: 8 (decision 2026-10-22
/// (memory), rule 9). Chosen: a node serves one stream of a connection at
/// a time, and with 8 quinn's reassembly beyond the data is about 2 MiB a
/// connection at most, where with 64 it would be about 17 MiB.
pub const MAX_CONCURRENT_STREAMS: usize = 8;

// ── Rate limits (network-protocol.md §9.2) ──────────────────────────

/// Write operations per peer per minute.
/// Derived: 3x the expected relay repush rate. A relay flushes batched
/// items every REPUSH_INTERVAL_SECS, so expected rate = 60/5 = 12/min.
/// 3x headroom → 36. Allows burst tolerance without triggering bans.
pub const WRITES_PER_PEER_PER_MINUTE: u32 =
    RATE_LIMIT_HEADROOM * (60 / REPUSH_INTERVAL_SECS) as u32;

/// How many bytes of entries one connection may push in a minute: 2 MB.
/// The count of pushes alone bounds little, since a push can be a whole
/// message. Rationale: parameter-rationale.md §4.
pub const PUSH_BYTES_PER_PEER_PER_MINUTE: u64 = 2 * 1024 * 1024;

/// The room that a pull leaves for the answer to a show, in the bytes
/// that a key and its address may be handed in a minute: what one entry
/// of the largest size is counted at (decision 2026-10-04 §16). A relay
/// sizes a page of a channel so that this much is left in both
/// allowances, and only the entry that answers a show may use it: a
/// device that pulls at its full rate, or shares its address with one
/// that does, is still told of a removal.
/// Derived: entry_cost(MAX_ITEM_BYTES).
pub const SHOW_ANSWER_ROOM_BYTES: u64 = entry_cost(MAX_ITEM_BYTES);
// A whole page can still be handed beside it.
const _: () = assert!(SHOW_ANSWER_ROOM_BYTES < PUSH_BYTES_PER_PEER_PER_MINUTE / 2);

/// How many bytes of entries a device pushes to one relay in a minute, at
/// most: 1.5 MB, which leaves a quarter of a relay's allowance spare. A
/// device with a lot to send paces itself, so that it is never the one
/// refused.
pub const OUTBOX_BYTES_PER_MINUTE: u64 = 3 * 512 * 1024;
const _: () = assert!(OUTBOX_BYTES_PER_MINUTE < PUSH_BYTES_PER_PEER_PER_MINUTE);

/// How often a personal node flushes its outbox: its own items that no
/// relay has yet acknowledged, sent as one batched push (decision
/// 2026-09-30-agent-memory-sync §4.4a).
/// Derived: the fastest cadence within a relay's per-peer write limit,
/// 60 / WRITES_PER_PEER_PER_MINUTE = 1.67s, rounded up to 2s (30 pushes/min
/// against 36). One push per interval however many items were written, so
/// a burst of writes can never trip the relay's limit.
pub const OUTBOX_FLUSH_INTERVAL_SECS: u64 = 2;

/// The longest an outbox item that a relay refused waits before it is
/// offered again (to the next relay in turn). The wait doubles from the
/// flush interval after each refusal, so an item no relay will take costs
/// one small push every ten minutes, and one that a relay refused for a
/// passing reason (a full disk) is delivered soon after the reason goes.
/// Rationale: parameter-rationale.md §4.
pub const OUTBOX_REFUSED_RETRY_MAX_SECS: u64 = 600;

/// How long a relay waits before it asks a device again which channels it
/// holds, and before it takes again a channel it dropped to make room.
///
/// A device sends what it writes as it writes it, so a relay asks only for
/// what it lost, dropped or had no room for. The wait is the one a device
/// keeps before it offers again what a relay refused: whichever of the two
/// has the entry, the other hears of it in about ten minutes.
/// Rationale: parameter-rationale.md §4.
pub const RELAY_ASK_AGAIN_SECS: u64 = OUTBOX_REFUSED_RETRY_MAX_SECS;

/// The most channels a relay asks one peer about in one pass, of those the
/// peer lists. The list is the peer's to write: without a bound it could
/// have a relay make a request, and keep a place, for each of any number
/// of names. A person's device holds tens of channels. One that holds more
/// than this is asked about a different part of them each time.
/// Rationale: parameter-rationale.md §4.
pub const MAX_CHANNELS_ASKED_OF_A_PEER: usize = 1024;

// Checked at compile time: one push per flush interval stays within a
// relay's write limit.
const _: () = assert!(OUTBOX_FLUSH_INTERVAL_SECS * WRITES_PER_PEER_PER_MINUTE as u64 >= 60);
const _: () = assert!(BOOTNODE_RESOLVE_RETRY_SECS < BOOTNODE_RESOLVE_INTERVAL_SECS);

/// Write operations per channel per minute.
/// Primitive: 100 writes/min aggregate across all peers.
/// A busy channel with 10 writers each at the per-peer limit.
pub const WRITES_PER_CHANNEL_PER_MINUTE: u32 = 100;

/// Sync requests per peer per minute.
/// Derived: 3x the expected rate (1 sync per governor tick in a rate window).
/// Expected = RATE_WINDOW_SECS / TICK_INTERVAL_SECS = 6. With 3x → 18.
pub const SYNCS_PER_PEER_PER_MINUTE: u32 =
    RATE_LIMIT_HEADROOM * (RATE_WINDOW_SECS / TICK_INTERVAL_SECS) as u32;

/// Peer-share requests per peer per minute.
/// Derived: 3x the expected rate (1 peer-share per ping interval in a rate window).
/// Expected = RATE_WINDOW_SECS / PING_INTERVAL_SECS = 2. With 3x → 6.
/// Side effect: sender-side cooldown drops from 30s to 10s, accelerating
/// mesh discovery during bootstrap.
pub const PEER_SHARES_PER_PEER_PER_MINUTE: u32 =
    RATE_LIMIT_HEADROOM * (RATE_WINDOW_SECS / PING_INTERVAL_SECS) as u32;

// ── Intervals ────────────────────────────────────────────────────────

/// Realtime channel sync interval in seconds (network-protocol.md §4.5).
/// Derived: 2x REPUSH_INTERVAL_SECS. Pull-sync is the primary delivery
/// mechanism for personal nodes. Interval gives relays time to propagate
/// items via single-hop repush before personal nodes pull.
pub const REALTIME_SYNC_INTERVAL_SECS: u64 = 2 * REPUSH_INTERVAL_SECS;

/// Batch channel sync interval in seconds (network-protocol.md §4.5).
/// Derived: same as transient ban duration. Batch channels tolerate
/// delay; syncing more often wastes bandwidth on low-priority data.
pub const BATCH_SYNC_INTERVAL_SECS: u64 = BAN_TRANSIENT_SECS;

// ── Replication ──────────────────────────────────────────────────────

/// Default sync limit (max headers per response, network-protocol.md §4.5).
/// Primitive: 100 headers per response; matches MAX_BATCH_SIZE.
pub const DEFAULT_SYNC_LIMIT: u32 = 100;

/// Default max peers per peer-sharing response (network-protocol.md §4.3).
/// Primitive: 20 peers per response; enough for mesh discovery without
/// enabling address-space enumeration.
pub const DEFAULT_MAX_PEERS_SHARE: u16 = 20;

// The lists of the older streams, each bounded where it is read
// (parameter-rationale.md §1). A list that is read without a bound costs
// some 24 bytes of memory for each byte of the frame that holds it, or
// more: an empty text is one byte on the wire and 24 in memory. Each
// bound is at least what a node of any version sends. The lists that
// other constants bound: the peers shared (DEFAULT_MAX_PEERS_SHARE, the
// most a node asks for), the headers of a page (DEFAULT_SYNC_LIMIT, the
// same). The lists of a fetch, of a push and of the descriptors of
// channels went with the older kind (decision 2026-11-10 (older kind),
// rule 2).

/// The most roles a node may say it has in its handshake
/// (network-protocol.md §4.1). A node says one: the role it is configured
/// with. Primitive: 8, room for a node that one day says more than one.
pub const MAX_HANDSHAKE_ROLES: u32 = 8;

/// The longest frame of a handshake that a node reads, as it dials and as
/// it accepts (decision 2026-10-22 (memory), rule 15): it comes before
/// anything else is known of the peer, and what it holds is kept for as
/// long as the connection lasts. Primitive: 1 KiB. A node's own is under
/// 300 bytes, a refusal with its reason included, so a later version has
/// room for three times what this one says.
pub const MAX_HANDSHAKE_BYTES: u32 = 1024;

/// The most addresses of one peer that a node may tell when it shares
/// peers (network-protocol.md §4.3). A node tells one: where the peer
/// listens. Primitive: 8, room for a peer with an address of each family
/// and more.
pub const MAX_SHARED_PEER_ADDRS: u32 = 8;

/// The length of the shortest ID of a channel of the older kind that a
/// node made: `grp_` and a UUID. Every other kind is longer
/// ([channel-naming.md](https://github.com/seed-drill/cordelia-node/blob/c3cc5756/docs/specs/channel-naming.md)).
/// It is not the shortest a relay stores and lists:
/// an ID that others sent may be 1 to MAX_CHANNEL_ID_LEN bytes.
pub const SHORTEST_CHANNEL_ID_LEN: u32 = 40;

/// The most channel IDs that a node keeps of a list of those a peer holds
/// (network-protocol.md §4.5); the rest of the list is passed over, not
/// refused. A relay lists another relay that it works with every channel
/// it holds, with no other limit than the message's, and the IDs it holds
/// are what others sent it: an honest relay can list more than this, of
/// IDs shorter than a node makes. Derived: as many IDs of the length that
/// a node makes as fit in one message, each with the two bytes that say a
/// text and its length. Whoever asks a peer it is held to takes at most
/// MAX_CHANNELS_ASKED_OF_A_PEER of them in any case.
pub const MAX_LISTED_CHANNEL_IDS: u32 = MAX_MESSAGE_BYTES / (SHORTEST_CHANNEL_ID_LEN + 2);

/// How long a deleted key's tombstone is kept (decision 2026-09-30 §4.4).
/// Primitive: 90 days. When a key's newest revision is a tombstone older
/// than this, every node drops the key's whole slot history. A device
/// offline for longer than this can bring a deleted file back with a stale
/// edit; 90 days covers a laptop left in a drawer for a season.
///
/// It is also how long a delete is held among the entries of a channel
/// from its secret, at a relay and in a device's own store (decision
/// 2026-10-04 §2.3, §7.3), counted from when the node stored the entry:
/// a delete that is carried at a statement is a new entry, and starts
/// again.
pub const KEYED_TOMBSTONE_RETENTION_DAYS: u32 = 90;

/// The index line of a memory that a device deleted (decision 2026-09-30
/// §4.5). Primitives:
///
/// - The two halves of a record (the line removed from the index, and the
///   file's delete) are one deletion if they are published within an hour
///   of each other. A person or an agent that deletes a memory removes
///   both in one go; the hour covers a node that was stopped in between.
/// - A whole record lasts as long as a delete is kept: after that the
///   delete it answers to is gone from every node.
/// - A folder keeps at most 1,024 records: a bound on a table that an
///   agent's edits fill. Past it a record goes for each new one, and
///   never the one just written.
/// - A line is put back at most three times for one record: twice past
///   the first, for a merge that takes it out again, and no more, so that
///   two devices cannot go on undoing each other.
/// - A line is put back once it has been due at every look for a minute,
///   the looks no more than 30 seconds apart: a device that is in step has
///   merged a tie on the index within about half a minute.
pub const INDEX_LINE_PAIR_SECS: i64 = 60 * 60;
pub const INDEX_LINE_KEPT_DAYS: u32 = KEYED_TOMBSTONE_RETENTION_DAYS;
pub const INDEX_LINE_MAX_RECORDS: usize = 1024;
pub const INDEX_LINE_MAX_PUT_BACKS: u32 = 3;
pub const INDEX_LINE_LOOK_SECS: i64 = 60;
pub const INDEX_LINE_LOOK_GAP_SECS: i64 = 30;

/// The most files that a device keeps by name, for each device's key, of
/// those under an entry that no version of Cordelia writes (decision
/// 2026-10-04 §2.3). Primitive: 64. The person acts on the device, and not
/// on each file: past it the notice says that there are more.
/// Rationale: parameter-rationale.md §12.
pub const PLANTED_NOTED_MAX: usize = 64;

/// The largest revision an entry may carry: 2^53 - 1.
/// A revision is chosen by whoever writes the entry. Unbounded, one writer
/// could set it so high that the next revision overflows and the name can
/// never be written again. This bound is exact in a signed 64-bit column
/// and as a JSON number, and is checked wherever an entry is verified.
/// Rationale: parameter-rationale.md §4.
pub const MAX_REV: u64 = (1 << 53) - 1;

/// How often nodes collect expired keyed tombstones. Hourly is plenty
/// against a 90-day retention.
pub const TOMBSTONE_GC_INTERVAL_SECS: u64 = 3600;

/// Tombstone retention in days (data-formats.md §4).
/// Primitive: 7 days; ensures offline nodes can sync deletions
/// when they come back online within a week.
pub const TOMBSTONE_RETENTION_DAYS: u32 = 7;

// ── Queue capacities (network-protocol.md §9.4) ─────────────────────

/// Handshake queue capacity.
pub const QUEUE_HANDSHAKE: usize = 16;

/// Keepalive queue capacity.
pub const QUEUE_KEEPALIVE: usize = 256;

/// Peer-sharing queue capacity.
pub const QUEUE_PEER_SHARING: usize = 32;

/// Channel-announce queue capacity.
pub const QUEUE_CHANNEL_ANNOUNCE: usize = 64;

/// Item-sync queue capacity.
pub const QUEUE_ITEM_SYNC: usize = 64;

/// Item-push queue capacity.
pub const QUEUE_ITEM_PUSH: usize = 128;

// ── Error codes ──────────────────────────────────────────────────────

/// QUIC application error: unknown protocol byte (network-protocol.md §3.3).
pub const ERR_UNKNOWN_PROTOCOL: u32 = 0x02;

/// QUIC application error: connection capacity exceeded (network-protocol.md §9.1).
pub const ERR_CAPACITY: u32 = 0x01;

/// QUIC application error: over a rate limit. A stream is reset with it
/// when a request is over the limit, and the connection is closed with it
/// when the peer keeps going over.
pub const ERR_RATE_LIMIT: u32 = 0x03;

/// QUIC application error: a write that did not end within
/// STREAM_TIMEOUT_SECS. The stream is reset with it, so that what was
/// written on it and not acknowledged is let go (parameter-rationale.md §1).
pub const ERR_STREAM_TIMEOUT: u32 = 0x04;

/// QUIC application error: a frame longer than a small message that a node
/// could not take a large permit for within STREAM_TIMEOUT_SECS (decision
/// 2026-10-22 (memory) §2.1, rule 2; network-protocol.md §9). The node
/// stops its receive side and resets its send side with it. Apart from
/// [`ERR_CAPACITY`] (the node holds no room for the connection), this says
/// the stream may be sent again as it is, a little later. It counts no
/// breach: the peer did nothing over a limit.
pub const ERR_LARGE_MESSAGE_LATER: u32 = 0x05;

// ── Bootstrap ────────────────────────────────────────────────────────

/// The default relays, compiled into the binary (decision
/// 2026-09-30-agent-memory-sync §4.6): the names a personal node dials when
/// its configuration names no relay of its own.
pub const FALLBACK_PEERS: &[&str] = &[
    "relay1.cordelia.seeddrill.ai:9474",
    "relay2.cordelia.seeddrill.ai:9474",
];

/// The default relays' public keys, in the order of [`FALLBACK_PEERS`]. A
/// node refuses any other key at a default relay's address, so answering
/// for a relay's name is not enough to be taken for it.
pub const FALLBACK_PEER_KEYS: &[&str] = &[
    "cordelia_pk13n2p54r4fldfj5hdxr75s9dzc97q5rtdx5vh275yh0tctd94kqxqeaf5vd",
    "cordelia_pk1vpejd4yjphh4dr486ljnys7egyxlsffkeamsfeakegqs5zplqljskydjgh",
];

const _: () = assert!(FALLBACK_PEERS.len() == FALLBACK_PEER_KEYS.len());

/// How often a node looks up its bootnodes' names again, so the addresses
/// it retries follow DNS (a relay moved, or a site's address changed).
pub const BOOTNODE_RESOLVE_INTERVAL_SECS: u64 = 300;

/// How often a node refreshes its record that a connected peer is still
/// there (`cordelia_storage::usage`), and how long a peer is remembered
/// after it was last seen: one day more than the weekly count needs.
pub const SIGHTING_REFRESH_SECS: u64 = 300;
pub const SIGHTING_RETENTION_DAYS: i64 = 8;

/// How often it tries instead while none of the names resolves: a node
/// started before its network was up finds its relays soon after. It is
/// also how often names are looked up while a relay that lacks the change
/// has a name that does not resolve (decision 2026-10-19, rule 3), and how
/// often at most where a dial failed and no relay is connected (decision
/// 2026-12-31, rule 4).
pub const BOOTNODE_RESOLVE_RETRY_SECS: u64 = 30;

// ── A channel from its secret (decision 2026-10-04) ──────────────────

/// How many bits of a revision are its count (decision 2026-10-04 §2.3).
/// A revision is one number, compared as one, and editing adds one to it.
/// Its low 44 bits are its count, and the bits above them its band.
pub const REV_COUNT_BITS: u32 = 44;

/// How many bits of a revision are its band: the nine above the count
/// (decision 2026-10-04 §2.3).
pub const REV_BAND_BITS: u32 = 9;

// Checked at compile time: a band and a count are the whole of a revision.
const _: () = assert!(MAX_REV == (1 << (REV_BAND_BITS + REV_COUNT_BITS)) - 1);

/// How many revisions one band holds.
/// Derived: every count that fits in REV_COUNT_BITS.
pub const REV_BAND_SIZE: u64 = 1 << REV_COUNT_BITS;

/// The count at which the top half of a band begins (decision 2026-10-04
/// §2.3). Editing never gets there, since it is 2^43 edits from the bottom:
/// a revision is in the top half because a device jumped.
/// Derived: half of REV_BAND_SIZE.
pub const REV_BAND_HALF: u64 = REV_BAND_SIZE / 2;

/// The highest number a statement may have, and so the highest band a
/// revision may be in (decision 2026-10-04 §3, §4.1). The first statement
/// is number 1, and a phrase makes at most this many.
pub const MAX_STATEMENT_NUMBER: u64 = 256;

// Checked at compile time: every statement's number is a band.
const _: () = assert!(MAX_STATEMENT_NUMBER < 1 << REV_BAND_BITS);

/// The most devices a statement may list (decision 2026-10-04 §4.1): 64,
/// as a change entry of the old layout may list, which a device still
/// reads (decision 2026-12-16 (post-quantum seals), rule 15). A change
/// this version makes lists at most [`MAX_CHANGE_DEVICES`].
pub const MAX_STATEMENT_DEVICES: usize = 64;

/// The most devices a change made on this version lists (decision
/// 2026-12-16 (post-quantum seals), rule 15): 32. Each is sealed a hybrid
/// seal of 1,180 bytes, and the part for the devices of a change entry has
/// room for 36 with a statement at its bounds; 64 would need 96,336 bytes,
/// more than an entry holds. A change that would list more is refused,
/// naming the devices, for the person to remove some (rule 12).
pub const MAX_CHANGE_DEVICES: usize = 32;

// Checked at compile time: a change lists no more devices than a statement
// may.
const _: () = assert!(MAX_CHANGE_DEVICES <= MAX_STATEMENT_DEVICES);

/// The most removed keys a statement may list (decision 2026-10-04 §4.1).
/// A statement lists every key removed so far, so this is also the most
/// keys one phrase removes.
pub const MAX_STATEMENT_REMOVED: usize = 256;

/// The most statements a statement's chain may name (decision 2026-10-04
/// §4.1): every statement it was made after, back to the first.
pub const MAX_STATEMENT_CHAIN: usize = 256;

/// The most a device's label may be in a statement, in bytes (decision
/// 2026-10-04 §4.1).
pub const MAX_DEVICE_LABEL_BYTES: usize = 64;

/// How much of a statement's hash names it on a chain: its first 16 bytes
/// (decision 2026-10-04 §4.1). Only the phrase signs a statement, so
/// nothing is gained by forging one of these.
pub const STATEMENT_HASH_BYTES: usize = 16;

/// The most a statement takes in its canonical form, with its signature:
/// every list at its bound and every label at its longest.
/// Derived from the bounds above and the widths of the form: a number is
/// eight bytes, a count or a length two, a key 32, a signature 64.
pub const MAX_STATEMENT_BYTES: usize = 8 // number
    + 32 // maker
    + 2 + MAX_STATEMENT_CHAIN * (8 + STATEMENT_HASH_BYTES) // chain
    + 32 // commitment
    + 2 + MAX_STATEMENT_DEVICES * (32 + 2 + MAX_DEVICE_LABEL_BYTES) // devices
    + 2 + MAX_STATEMENT_REMOVED * 32 // removed keys
    + 32 // the phrase's key
    + 2 // the reserved field, which is empty
    + 64; // signature

/// The most a statement of a change made on this version takes, with its
/// signature: as [`MAX_STATEMENT_BYTES`], with [`MAX_CHANGE_DEVICES`]
/// devices (decision 2026-12-16 (post-quantum seals), rule 15). Derived:
/// 17,648 bytes.
pub const MAX_CHANGE_STATEMENT_BYTES: usize = MAX_STATEMENT_BYTES
    - (MAX_STATEMENT_DEVICES - MAX_CHANGE_DEVICES) * (32 + 2 + MAX_DEVICE_LABEL_BYTES);

/// The size of a change entry's content, always: 64 KB, the most an entry
/// holds (decision 2026-10-04 §4.6; decision 2026-12-16 (post-quantum
/// seals), rule 15). One size, so that the entry of one statement takes
/// the room of the one before it at a relay, and its size says nothing.
/// Every change made on this version is of this layout, the hybrid one:
/// the secret is sealed to each device with X25519 and ML-KEM-768.
pub const CHANGE_ENTRY_BYTES: usize = 64 * 1024;

/// The size of a change entry's content in the old layout, 32 KB: each
/// device's secret sealed with X25519 alone, as the versions before this
/// one made it (decision 2026-10-04 §4.6). A device still opens one, by
/// its layout (decision 2026-12-16 (post-quantum seals), rule 14), and a
/// relay keeps one as a head. Nothing on this version makes one.
pub const OLD_CHANGE_ENTRY_BYTES: usize = 32 * 1024;

// Checked at compile time: a change entry is one entry. Its content is a
// power of two, as every entry's is, and within the size every entry must
// fit in. The old layout is the smaller.
const _: () = assert!(CHANGE_ENTRY_BYTES.is_power_of_two());
const _: () = assert!(CHANGE_ENTRY_BYTES <= MAX_ITEM_BYTES);
const _: () = assert!(OLD_CHANGE_ENTRY_BYTES.is_power_of_two());
const _: () = assert!(OLD_CHANGE_ENTRY_BYTES < CHANGE_ENTRY_BYTES);

/// How much of a change entry's content is the part for the devices,
/// sealed: the first 60 KB (decision 2026-12-16 (post-quantum seals), rule
/// 15). At [`MAX_CHANGE_DEVICES`] devices, with a statement at its bounds,
/// it says 55,440 bytes sealed; it has room for 36.
pub const CHANGE_ENTRY_DEVICES_PART_BYTES: usize = 61_440;

/// How much of a change entry's content of the old layout is the part for
/// the devices, sealed: the first 28 KB (decision 2026-10-04 §4.6).
/// **Fixed, and never derived** (decision 2026-10-24 rule 13): a device of
/// v0.2.0-alpha.17 and earlier opened this part at this place and of this
/// size.
pub const OLD_CHANGE_ENTRY_DEVICES_PART_BYTES: usize = 28_672;

/// How much of a change entry's content is the part for the phrase, sealed:
/// 1 KB after the part for the devices, in either layout with a lineage
/// (decision 2026-10-24 rule 13). At every bound it says 354 bytes, and is
/// 382 sealed.
pub const CHANGE_ENTRY_PHRASE_PART_BYTES: usize = 1024;

/// How much of a change entry's content is the lineage, in the clear: the
/// last 3 KB, in either layout with one (decision 2026-10-24 rule 13). A
/// relay reads it.
/// Derived: what the two parts leave of CHANGE_ENTRY_BYTES.
pub const CHANGE_ENTRY_LINEAGE_BYTES: usize =
    CHANGE_ENTRY_BYTES - CHANGE_ENTRY_DEVICES_PART_BYTES - CHANGE_ENTRY_PHRASE_PART_BYTES;

/// How much of a change entry's content was the part for the phrase in the
/// layout of v0.2.0-alpha.17 and earlier, which had no lineage: the last
/// 4 KB of the old layout (decision 2026-10-04 §4.6). A change entry made
/// there is opened for the phrase with it (decision 2026-10-24 rule 13).
/// Derived: what the part for the devices leaves of OLD_CHANGE_ENTRY_BYTES.
pub const CHANGE_ENTRY_PHRASE_PART_BEFORE_BYTES: usize =
    OLD_CHANGE_ENTRY_BYTES - OLD_CHANGE_ENTRY_DEVICES_PART_BYTES;

/// How much of a statement's hash names it in a lineage: its first 8
/// bytes (decision 2026-10-24 rule 13). A relay uses them only to tell
/// apart the statements of one phrase, and only the phrase makes one: two
/// of 256 share 8 bytes with a chance of about 2^-49.
pub const LINEAGE_HASH_BYTES: usize = 8;

/// How much of SHA-256 of LABEL_CHANGE_LINEAGE opens a lineage, as its
/// mark: the first 8 bytes (decision 2026-10-24 rule 13). An entry of the
/// version before has the ciphertext of its part for the phrase there, which
/// is the mark with a chance of 2^-64.
pub const LINEAGE_MARK_BYTES: usize = 8;

/// The most a lineage says: its mark, the time its change was made (8
/// bytes, in seconds), the hash of its statement, a count, and the hash of
/// each statement on a chain at its bound (decision 2026-10-24 rule 13).
/// Derived: 2,074 bytes.
pub const MAX_LINEAGE_BYTES: usize =
    LINEAGE_MARK_BYTES + 8 + LINEAGE_HASH_BYTES + 2 + MAX_STATEMENT_CHAIN * LINEAGE_HASH_BYTES;

// Checked at compile time (decision 2026-10-24 rule 13; decision 2026-12-16
// (post-quantum seals), rule 15): the part for the devices of the old
// layout is where and as large as v0.2.0-alpha.17 had it; in each layout
// the three parts are the whole content, with the lineage last and of one
// size; and the lineage of a chain at its bound fits its share. A
// lineage's hash is no longer than the statement's own.
const _: () = assert!(OLD_CHANGE_ENTRY_DEVICES_PART_BYTES == 28 * 1024);
const _: () = assert!(CHANGE_ENTRY_PHRASE_PART_BEFORE_BYTES == 4096);
const _: () = assert!(
    CHANGE_ENTRY_DEVICES_PART_BYTES + CHANGE_ENTRY_PHRASE_PART_BYTES + CHANGE_ENTRY_LINEAGE_BYTES
        == CHANGE_ENTRY_BYTES
);
const _: () = assert!(
    OLD_CHANGE_ENTRY_DEVICES_PART_BYTES
        + CHANGE_ENTRY_PHRASE_PART_BYTES
        + CHANGE_ENTRY_LINEAGE_BYTES
        == OLD_CHANGE_ENTRY_BYTES
);
const _: () = assert!(CHANGE_ENTRY_LINEAGE_BYTES == 3072);
const _: () = assert!(MAX_LINEAGE_BYTES == 2074);
const _: () = assert!(MAX_LINEAGE_BYTES <= CHANGE_ENTRY_LINEAGE_BYTES);
const _: () = assert!(LINEAGE_HASH_BYTES <= STATEMENT_HASH_BYTES);
const _: () = assert!(LINEAGE_MARK_BYTES <= 32);

/// The size of a secret sealed to one device's key (decision 2026-12-16
/// (post-quantum seals), rules 1 and 15): a hybrid seal of 32 bytes, an
/// ephemeral X25519 key, an ML-KEM ciphertext, a nonce, the 32 bytes and
/// a tag. 1,088 bytes more than the old layout's.
pub const SEALED_SECRET_BYTES: usize = HYBRID_SEAL_OVERHEAD_BYTES + 32;

/// The size of a secret sealed to one device's key in a change entry of
/// the old layout: an ephemeral X25519 key, a nonce, the 32 bytes and a
/// tag. A device still opens one there (rule 14), and seals none.
pub const OLD_SEALED_SECRET_BYTES: usize = 32 + 12 + 32 + 16;

/// The most secrets of earlier generations that a change entry carries for
/// the phrase (decision 2026-10-04 §4.6).
pub const MAX_EARLIER_SECRETS: usize = 8;

// Checked at compile time: at every bound together, each part of a change
// entry fits its share. The part for the devices is the statement with its
// length, and a count and a sealed secret for each device: 32 devices of
// the hybrid layout, with room for 36 and not for 37, and 64 of the old.
// The part for the phrase is a secret, and a count and the earlier
// secrets with their numbers.
const _: () = assert!(SEALED_SECRET_BYTES == 1180);
const _: () = assert!(MAX_CHANGE_STATEMENT_BYTES == 17_648);
const _: () = assert!(
    ITEM_SEAL_OVERHEAD_BYTES
        + 2
        + MAX_CHANGE_STATEMENT_BYTES
        + 2
        + MAX_CHANGE_DEVICES * SEALED_SECRET_BYTES
        == 55_440
);
const _: () = assert!(
    ITEM_SEAL_OVERHEAD_BYTES
        + 2
        + MAX_CHANGE_STATEMENT_BYTES
        + 4 * (32 + 2 + MAX_DEVICE_LABEL_BYTES)
        + 2
        + 36 * SEALED_SECRET_BYTES
        <= CHANGE_ENTRY_DEVICES_PART_BYTES
);
const _: () = assert!(
    ITEM_SEAL_OVERHEAD_BYTES
        + 2
        + MAX_CHANGE_STATEMENT_BYTES
        + 5 * (32 + 2 + MAX_DEVICE_LABEL_BYTES)
        + 2
        + 37 * SEALED_SECRET_BYTES
        > CHANGE_ENTRY_DEVICES_PART_BYTES
);
const _: () = assert!(
    ITEM_SEAL_OVERHEAD_BYTES
        + 2
        + MAX_STATEMENT_BYTES
        + 2
        + MAX_STATEMENT_DEVICES * OLD_SEALED_SECRET_BYTES
        <= OLD_CHANGE_ENTRY_DEVICES_PART_BYTES
);
const _: () = assert!(
    ITEM_SEAL_OVERHEAD_BYTES + 32 + 2 + MAX_EARLIER_SECRETS * (8 + 32)
        <= CHANGE_ENTRY_PHRASE_PART_BYTES
);
const _: () = assert!(ITEM_SEAL_OVERHEAD_BYTES + 32 + 2 + MAX_EARLIER_SECRETS * (8 + 32) == 382);

/// The smallest an entry's content may be: 256 bytes (decision 2026-10-04
/// §2.3). A content is a nonce, a ciphertext and a tag, and its length is
/// a power of two from this up to MAX_ITEM_BYTES: what it holds is filled
/// up inside the encryption, so that a relay sees a size class and no
/// length.
pub const MIN_ENTRY_CONTENT_BYTES: usize = 256;

// Checked at compile time: both ends of the range are powers of two, so
// the sizes between them are the powers of two between them.
const _: () = assert!(MIN_ENTRY_CONTENT_BYTES.is_power_of_two());
const _: () = assert!(MAX_ITEM_BYTES.is_power_of_two());
const _: () = assert!(MIN_ENTRY_CONTENT_BYTES <= MAX_ITEM_BYTES);

/// The most links an entry's chain may have (decision 2026-10-04 §2.3):
/// one for each version the entry descends from, the newest first. What
/// is older than the hundredth is not said.
pub const MAX_ENTRY_LINKS: usize = 100;

/// How much of a hash a link holds: the first 16 bytes of the SHA-256 of
/// a version's value (decision 2026-10-04 §2.3). A link names a version
/// to whoever holds its text, and a hash of this length is not met by
/// another text by chance.
pub const ENTRY_LINK_HASH_BYTES: usize = 16;

/// How much of a key a link holds: the first 16 bytes of the key that
/// signed the entry the version was taken from (decision 2026-10-04
/// §2.3). It is asked of a reader's own devices, which are few, so the
/// start of a key says which of them it is.
pub const ENTRY_LINK_SIGNER_BYTES: usize = 16;

/// The most an entry's chain takes in its content.
/// Derived from MAX_ENTRY_LINKS and the widths of the form: a count is
/// two bytes, and a link is the start of a hash and the start of a key.
pub const MAX_ENTRY_CHAIN_BYTES: usize =
    2 + MAX_ENTRY_LINKS * (ENTRY_LINK_HASH_BYTES + ENTRY_LINK_SIGNER_BYTES);

/// The most an entry's name and its value may be together: 60 KB (decision
/// 2026-10-04 §2.3). The rest of the 64 KB is kept for the entry's chain,
/// so that it always fits, whatever the value: no link is ever left out
/// for room.
pub const MAX_ENTRY_NAME_AND_VALUE_BYTES: usize = 60 * 1024;

// Checked at compile time: at every bound together an entry's content fits
// the size every entry must fit in. It is the nonce and the tag, the
// name's length, the value's kind and its length, the name and the value
// at their bound, and the entry's chain at its longest.
const _: () = assert!(
    ITEM_SEAL_OVERHEAD_BYTES + 2 + 1 + 2 + MAX_ENTRY_NAME_AND_VALUE_BYTES + MAX_ENTRY_CHAIN_BYTES
        <= MAX_ITEM_BYTES
);

/// What an entry takes in clear beside its content (decision 2026-10-04
/// §2.3): the channel's ID, the slot, the author's key, the revision,
/// whether it is a delete, and the two signatures.
pub const ENTRY_CLEAR_BYTES: usize = 32 + 32 + 32 + 8 + 1 + 64 + 64;

// Checked at compile time: the clear fields and the signatures are within
// what every entry is counted with beyond its content, twice over: once
// as they are stored, and once for their place in each index.
const _: () = assert!(2 * ENTRY_CLEAR_BYTES <= ENTRY_OVERHEAD_BYTES);

/// How many words a recovery phrase has (decision 2026-10-04 §5).
pub const PHRASE_WORDS: usize = 12;

/// How many bytes the words of a recovery phrase encode: 128 bits.
/// Everything that comes from the phrase is derived from these.
pub const PHRASE_BYTES: usize = 16;

/// How many of the words typed back at `cordelia phrase` may be a word of
/// the list and not the word that was shown at that number, over the
/// whole typing back and not for each word (decision 2026-10-04 §5, §16):
/// the third such miss stops the command, and nothing is made. Three
/// answers are no way to find a word, and a person who miswrote one word
/// has room to mistype twice. A word that is not in the list is no miss.
pub const PHRASE_TYPED_BACK_MISSES: usize = 3;

/// How long `cordelia phrase` waits before it says of a word typed back
/// that it is not the word shown, at the first such miss (decision
/// 2026-10-04 §5, §16): twice as long at each miss after, and none at the
/// last, which ends the command. The bound on misses is what keeps a
/// guess from finding a word: the pause makes each answer cost time, and
/// keeps a held key or a pasted line from spending every miss at once.
/// Nothing waits where a phrase is proved: no word is judged there.
pub const PHRASE_MISS_PAUSE_SECS: u64 = 2;

/// For how long nothing must have been typed, once a command has said of
/// a word of a recovery phrase that it is not in the list, or at
/// `cordelia phrase` that it is not the word shown, before it asks for
/// the same number again (decision 2026-10-04 §16): what is typed until
/// then is dropped. A person who types the words from paper without
/// looking goes on typing after a slip. The words they go on with are
/// not taken for the number that is asked again, where each would be a
/// miss: one slip then spends one miss, and not all three. A second with
/// no key is a person who has stopped typing.
///
/// It is also how long `cordelia secret set` goes on dropping what comes behind
/// the line of a value (decision 2026-12-22 (native lock), rule 5): a paste of
/// several lines can come in pieces.
pub const PHRASE_QUIET_AFTER_CROSS_SECS: u64 = 1;

/// The label under which a channel's entry key is derived from its secret
/// (decision 2026-10-04 §2.1). Every label below is the `info` of
/// HKDF-SHA256 unless it says otherwise, and no label begins another, so
/// that no two things can ever be derived alike.
pub const LABEL_ENTRY_KEY: &[u8] = b"cordelia v2 entry";

/// The label of a channel's slot key (decision 2026-10-04 §2.1).
pub const LABEL_SLOT_KEY: &[u8] = b"cordelia v2 slot";

/// The label of a channel's signing key, whose public half is the
/// channel's ID (decision 2026-10-04 §2.1).
pub const LABEL_CHANNEL_SIGN: &[u8] = b"cordelia v2 sign";

/// The label of the personal channel's secret, from the person secret
/// (decision 2026-10-04 §2.2).
pub const LABEL_PERSONAL: &[u8] = b"cordelia v2 personal";

/// The label of the secret of a channel of the person's own, by name. The
/// name's length, as two bytes, and the name follow it (decision
/// 2026-10-04 §2.2).
pub const LABEL_OWN: &[u8] = b"cordelia v2 own";

/// The label of a pair channel's secret. The two devices' public keys
/// follow it, the lower first (decision 2026-10-04 §2.2).
pub const LABEL_PAIR: &[u8] = b"cordelia v2 pair";

/// The label of the secret of the phrase's channel, from the phrase
/// (decision 2026-10-04 §2.2).
pub const LABEL_RECOVERY: &[u8] = b"cordelia v2 recovery";

/// The label of a locked channel's secret. The name's length, as two
/// bytes, and the name follow it (decision 2026-10-04 §11).
pub const LABEL_LOCKED: &[u8] = b"cordelia v2 locked";

/// The label of the phrase's signing key, which signs statements and the
/// change entry (decision 2026-10-04 §5).
pub const LABEL_PHRASE_SIGN: &[u8] = b"cordelia v2 phrase sign";

/// The label of the statement key, from the phrase: the key that the part
/// of a change entry for the devices is under (decision 2026-10-04 §4.6).
pub const LABEL_PHRASE_STATEMENT: &[u8] = b"cordelia v2 phrase statement";

/// The label of the key that only the phrase gives, which seals the part
/// of a change entry that is for the phrase (decision 2026-10-04 §4.6).
pub const LABEL_PHRASE_SEAL: &[u8] = b"cordelia v2 phrase seal";

/// The label a statement's commitment to its secret is hashed under: the
/// commitment is SHA-256 of this label and the secret (decision 2026-10-04
/// §4.1).
pub const LABEL_COMMITMENT: &[u8] = b"cordelia v2 commitment";

/// The label a statement is signed under: the phrase's key signs this
/// label and the statement's canonical form (decision 2026-10-04 §4.1).
pub const LABEL_STATEMENT: &[u8] = b"cordelia v2 statement";

/// The label that binds the part of a change entry for the devices to its
/// statement's number and the phrase's key: the three are the associated
/// data of its encryption (decision 2026-10-04 §4.6).
pub const LABEL_CHANGE_DEVICES: &[u8] = b"cordelia v2 change devices";

/// The label that binds the part of a change entry for the phrase, as
/// [`LABEL_CHANGE_DEVICES`] does the other part.
pub const LABEL_CHANGE_PHRASE: &[u8] = b"cordelia v2 change phrase";

/// The label that binds a secret sealed to one device in a change entry
/// to its purpose (decision 2026-10-04 §4.6): the key it is sealed under
/// is derived with this label, the statement's number and the phrase's
/// key. What is sealed to a device for any other use, or for another
/// statement, does not open as that statement's secret.
pub const LABEL_CHANGE_SECRET: &[u8] = b"cordelia v2 change secret";

/// The label whose SHA-256 opens a change entry's lineage: its first
/// LINEAGE_MARK_BYTES are the lineage's mark (decision 2026-10-24 rule
/// 13). It begins no other label, and none begins it.
pub const LABEL_CHANGE_LINEAGE: &[u8] = b"cordelia v2 lineage";

/// The label an entry's author signs it under: the author's key signs this
/// label and what is signed of the entry (decision 2026-10-04 §2.3).
pub const LABEL_ENTRY_AUTHOR: &[u8] = b"cordelia v2 author";

/// The label the channel's signing key signs an entry under, over the
/// same bytes as the author's (decision 2026-10-04 §2.3). Each signature
/// has a label of its own, so that neither is ever taken for the other.
pub const LABEL_ENTRY_CHANNEL: &[u8] = b"cordelia v2 channel";

/// The label that binds an entry's content to its channel's ID, its slot
/// and its revision: the four are the associated data of its encryption
/// (decision 2026-10-04 §2.3).
pub const LABEL_ENTRY_CONTENT: &[u8] = b"cordelia v2 content";

/// The label a record of an addition is signed under: the device that adds
/// signs this label and the record's canonical form (decision 2026-10-04
/// §6).
pub const LABEL_ADDITION: &[u8] = b"cordelia v2 addition";

/// The most a record of an addition takes in its canonical form, with its
/// signature (decision 2026-10-04 §6).
/// Derived from the widths of the form: the new device's key, its label
/// behind its length, the time, the number and the hash of the statement
/// it is made under, the key of the device that adds, and the signature.
pub const MAX_ADDITION_BYTES: usize =
    32 + 2 + MAX_DEVICE_LABEL_BYTES + 8 + 8 + STATEMENT_HASH_BYTES + 32 + 64;

/// The name whose slot the change entry is in, in the phrase's channel
/// (decision 2026-10-04 §2.2, §4.6). The channel holds that one entry. Its
/// content is the two sealed parts of a change entry and holds no name:
/// the name gives the slot, and nothing else. The slot is under the
/// channel's ID, and not under a key of the channel: a device holds no
/// key of the phrase's channel, and has to know the change entry's slot
/// from any other.
pub const CHANGE_ENTRY_NAME: &str = "change";

/// The name of the entry in a pair channel that hands a device what it
/// needs when it is added (decision 2026-10-04 §2.2, §6). Nothing else in
/// a pair channel is read.
pub const HAND_OVER_NAME: &str = "hand-over";

/// How long a key that a person typed on a device opens the pair channel
/// with that key: one hour (decision 2026-10-04 §2.2, §6). A device reads
/// a pair channel only with a key that was typed on it within that time,
/// so nothing that a removed device goes on writing there is read. And it
/// takes from it only a hand-over that was made less than this long before
/// or after the key was typed: a pair channel outlives a phrase, and what
/// was handed long ago is not taken for what a person means now.
pub const PAIR_KEY_TYPED_SECS: i64 = 60 * 60;

/// The most keys typed at `cordelia accept --channel` that are within
/// their hour on a device at one time: eight (decision 2026-10-10 §3.2).
/// A ninth is refused. Each is a share pair channel that the device asks
/// its relays for, for its hour. A key whose hour has gone holds no
/// place: it is kept only to say what became of it (TYPED_KEY_KEPT_SECS).
/// (`cordelia accept` without a channel keeps one key at a time: decision
/// 2026-10-04 §16.)
pub const MAX_TYPED_KEYS: usize = 8;

/// How long a device keeps a key that was typed at `cordelia accept`, to
/// say what became of it: a day (decision 2026-10-04 §5.1). It reads
/// nothing after its hour.
/// Derived: 24 times PAIR_KEY_TYPED_SECS.
pub const TYPED_KEY_KEPT_SECS: i64 = 24 * PAIR_KEY_TYPED_SECS;

/// How long the device that adds keeps a hand-over in its store, from the
/// time the hand-over says it was made: two hours (decision 2026-10-04 §3,
/// §6). A hand-over holds the person secret. No device takes one that was
/// made an hour or more before a key was typed, and a typed key opens the
/// pair channel for an hour: after two hours nobody can take it.
/// Derived: twice PAIR_KEY_TYPED_SECS.
pub const HAND_OVER_KEPT_SECS: i64 = 2 * PAIR_KEY_TYPED_SECS;

/// The most records of additions a hand-over carries (decision 2026-10-04
/// §6): the record of the addition, and the record of the adder's own
/// addition. A chain of additions is two long at most.
pub const MAX_HAND_OVER_RECORDS: usize = 2;

/// What a hand-over seals to the device it is for, in one hybrid seal
/// (decision 2026-12-16 (post-quantum seals), rule 16): the person secret
/// and the statement key, 64 bytes, sealed to 1,212. Nothing of either is
/// in the clear in a pair channel, whose secret is X25519 of two public
/// keys.
pub const HAND_OVER_SEALED_BYTES: usize = HYBRID_SEAL_OVERHEAD_BYTES + 32 + 32;

/// The change entry that a hand-over brings, as it goes beside the
/// hand-over: the channel's ID, the slot, the two signatures, and the
/// content, at most a change entry's size. The entry's author and its
/// revision are the statement's phrase key and number, and are not written
/// twice.
pub const HAND_OVER_CHANGE_ENTRY_BYTES: usize = 32 + 32 + 64 + 64 + CHANGE_ENTRY_BYTES;

/// How many entries the change entry that a hand-over brings goes beside
/// it in, in the pair channel (decision 2026-12-16 (post-quantum seals),
/// rule 16): three. A change entry of 64 KB no longer fits in the
/// hand-over, whose value is at most 60 KB; in three, each is an entry of
/// 32 KB.
pub const HAND_OVER_PARTS: usize = 3;

/// The first part of the name of each of those entries: the SHA-256 of
/// the change entry, as they carry it, follows it in hex, and then `/` and
/// the part's number from 0. The hand-over names the hash.
pub const HAND_OVER_PART_PREFIX: &str = "hand-over/";

/// The most one of those entries carries of the change entry: a third,
/// rounded up.
/// Derived: HAND_OVER_CHANGE_ENTRY_BYTES / HAND_OVER_PARTS, rounded up.
pub const HAND_OVER_PART_BYTES: usize = HAND_OVER_CHANGE_ENTRY_BYTES.div_ceil(HAND_OVER_PARTS);

/// The most a hand-over takes (decision 2026-10-04 §6; decision 2026-12-16
/// (post-quantum seals), rule 16): the time it was made, the statement
/// behind its length, the seal of the secret and the statement key, the
/// hash of the change entry that goes beside it, a count of records, and
/// each record behind its length. A statement handed may be of the old
/// layout, of 64 devices, until the person renews: 22,495 bytes. With a
/// statement of 32 devices it is 19,359.
pub const MAX_HAND_OVER_BYTES: usize = 8
    + 2
    + MAX_STATEMENT_BYTES
    + HAND_OVER_SEALED_BYTES
    + 32
    + 1
    + MAX_HAND_OVER_RECORDS * (2 + MAX_ADDITION_BYTES);

// Checked at compile time: at every bound together a hand-over, with its
// name, is within what one entry may hold, and is an entry of 32 KB: the
// nonce and the tag, the seven bytes of an entry's form around its name
// and value, and both. So is each part of the change entry beside it, with
// its name. The sizes are the record's.
const _: () = assert!(HAND_OVER_NAME.len() + MAX_HAND_OVER_BYTES <= MAX_ENTRY_NAME_AND_VALUE_BYTES);
const _: () =
    assert!(ITEM_SEAL_OVERHEAD_BYTES + 7 + HAND_OVER_NAME.len() + MAX_HAND_OVER_BYTES <= 32 * 1024);
const _: () = assert!(
    ITEM_SEAL_OVERHEAD_BYTES + 7 + HAND_OVER_PART_PREFIX.len() + 64 + 2 + HAND_OVER_PART_BYTES
        <= 32 * 1024
);
const _: () = assert!(HAND_OVER_SEALED_BYTES == 1212);
const _: () = assert!(MAX_HAND_OVER_BYTES == 22_495);
const _: () =
    assert!(MAX_HAND_OVER_BYTES - (MAX_STATEMENT_BYTES - MAX_CHANGE_STATEMENT_BYTES) == 19_359);
const _: () = assert!(HAND_OVER_PARTS < 10);

/// The most devices a reader counts in all (decision 2026-10-04 §6): those
/// of the statement it has applied, and those added since in the order it
/// saw their records. A record beyond that is kept as not counted, and a
/// statement makes room.
/// Derived: what a change made on this version may list, so that the next
/// change can list every device that counts: 32 (decision 2026-12-16
/// (post-quantum seals), rule 15). A statement of the old layout that a
/// device applied may list up to 64, all of which count: no record of an
/// addition counts then, and the next change is refused until the person
/// removes some (rule 12).
pub const MAX_COUNTED_DEVICES: usize = MAX_CHANGE_DEVICES;

/// The most records of additions a reader keeps as not counted (decision
/// 2026-10-04 §6). A device that counts can sign any number of records,
/// and every reader loads what it keeps each time it asks who counts. Over
/// this bound records go from the end of the order of keeping (decision
/// 2026-10-17 §2.2), which goes by who signed them and not by when they
/// were seen: one that went is seen again as any record is, where it is
/// given again. A record that counts is never dropped for room.
pub const MAX_NOT_COUNTED_RECORDS: usize = 256;

/// How many keys that the bound kept out each adder that may add keeps
/// among the records a reader keeps, and among the rows a recovery shows,
/// whatever another key signs, of the records the relays hold (decision
/// 2026-10-17 §2.2), where `counted` devices count. It is what is left of
/// each bound once the records that let a key add, or the rows of the
/// devices that count, have their places, shared among the `counted`
/// adders there can be: the lesser of (MAX_NOT_COUNTED_RECORDS - (counted
/// - 1)) / counted and (RECOVERY_MAX_DEVICES_SHOWN - counted) / counted.
pub const fn kept_out_per_adder(counted: usize) -> usize {
    let kept = (MAX_NOT_COUNTED_RECORDS - (counted - 1)) / counted;
    let shown = (RECOVERY_MAX_DEVICES_SHOWN - counted) / counted;
    if kept < shown { kept } else { shown }
}

/// [`kept_out_per_adder`] where MAX_COUNTED_DEVICES count: 7. A statement
/// of the old layout that lists more devices, up to MAX_STATEMENT_DEVICES,
/// counts each of them until a change is made on this version, and keeps
/// fewer for each adder meanwhile: 3 where 64 count (decision 2026-12-16
/// (post-quantum seals), rule 15).
pub const KEPT_OUT_PER_ADDER: usize = kept_out_per_adder(MAX_COUNTED_DEVICES);

// Checked at compile time: each adder that may add keeps at least one key
// that the bound kept out, in both bounds, also where a statement of the
// old layout counts as many devices as a statement may list.
const _: () = assert!(KEPT_OUT_PER_ADDER >= 1);
const _: () = assert!(kept_out_per_adder(MAX_STATEMENT_DEVICES) >= 1);

/// The heads of a person's changes that a device keeps, and that a relay
/// keeps in a slot (decision 2026-10-24 (removal), rules 1 and 14): the
/// change a device follows and up to seven set aside. Only the phrase
/// makes a head, and an honest person has two at most, now and then. A
/// ninth closes the device, which fails closed. It bounds what a device
/// knows of removals too ([`MAX_KNOWN_REMOVED`]).
pub const MAX_CHANGE_HEADS: usize = 8;

/// The heads that a relay keeps room for in a slot whose entry carries a
/// lineage, where it has the room (decision 2026-10-24 (removal), rule
/// 15): from when it takes the first such entry there, it counts the slot
/// at this many of that entry's size. So a second head made apart from the
/// first, a removal among them, always has room, and a removed device that
/// fills the relay with the old channels it holds cannot keep a removal
/// out. The relay makes no room for it: where it has none, the share is
/// not counted, and a second head is refused for room as any new entry is.
pub const CHANGE_HEADS_ROOM: usize = 2;

// Checked at compile time: the room kept is for heads that a relay keeps.
const _: () = assert!(CHANGE_HEADS_ROOM >= 2 && CHANGE_HEADS_ROOM <= MAX_CHANGE_HEADS);

/// The role that a relay of this version names in its handshake, beside
/// "relay" (decision 2026-10-24 (removal), rule 18): it keeps every head
/// in a slot, and hands each before it says that it holds the entry shown
/// (rules 14 and 16). A device shows such a relay every head it keeps; at
/// a relay that does not name it, none numbered above the change it
/// follows, since a relay of the version before takes an entry of a
/// higher revision in place of the one it holds, a removal included. A
/// node of the version before reads only "relay" and "bootnode" among the
/// roles, and takes up to MAX_HANDSHAKE_ROLES of them, so it passes this
/// one over.
pub const RELAY_ROLE_HEADS: &str = "heads";

/// The most keys a device keeps as removed (decision 2026-10-24
/// (removal), rule 2): every key that a change it has seen and checked
/// lists as removed, on any branch. They only grow. Past the bound the
/// device is closed: it seals nothing and sends nothing, which fails
/// closed.
/// Derived: MAX_STATEMENT_REMOVED x MAX_CHANGE_HEADS, the removed keys of
/// every head a device keeps, each at its bound.
pub const MAX_KNOWN_REMOVED: usize = MAX_STATEMENT_REMOVED * MAX_CHANGE_HEADS;

/// The most keys a device keeps as holding the secret of one change
/// because a record of an addition under it adds them (decision
/// 2026-10-24 (removal), rule 3), apart from the records themselves and
/// their bound of MAX_NOT_COUNTED_RECORDS. Past it the change is not
/// clear, which fails closed. Only a key that counts under the change
/// writes a record that a device keeps, but any key that counts can push
/// past it, a stolen device among them before its removal is known.
pub const MAX_KNOWN_HOLDERS: usize = 2048;

/// The margin of a removed key's cut time (decision 2026-10-24 (removal),
/// rule 2): the time of the change that first removes the key, by its
/// maker's clock, less this. What of that key's reached a device at or
/// after the cut time, in a generation the removal was made after, is not
/// carried (rule 7), and a record it signed then counts for nothing (rule
/// 6). A handshake allows MAX_CLOCK_SKEW_SECS of skew at each end, so two
/// nodes that one relay accepts are within twice that of each other.
/// The time in the record of a device's addition is set against when this
/// device first saw it by the same margin (decision 2026-10-04 §6).
/// Derived: 2 x MAX_CLOCK_SKEW_SECS.
pub const REMOVAL_TAKEN_MARGIN_SECS: u64 = 2 * MAX_CLOCK_SKEW_SECS;

/// The arrivals a device keeps for one file (decision 2026-10-24
/// (removal), rule 7): each version another key signed that it stored,
/// and each link that stands in a stored chain more times than in any
/// chain of the file stored before, with its key, generation and time.
/// The oldest go first past it, and a cut time before the oldest kept
/// takes the file back to the version before the first event that went,
/// which fails safe.
pub const MAX_FILE_ARRIVALS: usize = 1024;

/// How long a device keeps the secret of a generation it left (decision
/// 2026-10-04 §3): 90 days, by a time that another node agreed to, and then
/// the secret is forgotten (decision 2026-12-23 (forgetting), rules 1 and
/// 2). It is for a carry that a person asks for.
pub const LEFT_SECRET_KEPT_DAYS: u32 = 90;

/// How long a node keeps the copy of its database from before an upgrade
/// changed it (decision 2026-12-24 (a copy before a step), rule 2): 7 days,
/// by a time that another node agreed to (parameter-rationale.md §16).
pub const COPY_BEFORE_A_STEP_SECS: i64 = 7 * 24 * 60 * 60;

/// The first part of the name, in the personal channel, of a device's word
/// that it has applied a statement (decision 2026-10-04 §8). The device's
/// key follows it, as a device's key is written: each device has a slot of
/// its own, and only its own entry there is its word.
pub const PERSONAL_APPLIED_PREFIX: &str = "applied/";

/// The first part of the name, in the personal channel, of a record of an
/// addition (decision 2026-10-04 §6). Records are not carried to the next
/// statement's personal channel: the next statement's own list is what
/// stands (§7.3).
pub const PERSONAL_ADDED_PREFIX: &str = "added/";

/// What an entry takes on the wire beside its content (decision 2026-10-04
/// §2.3, §2.4): its clear fields and its two signatures, and the content's
/// length as four bytes.
pub const ENTRY_WIRE_OVERHEAD_BYTES: usize = ENTRY_CLEAR_BYTES + 4;

/// The most an entry takes on the wire: the largest content, and what an
/// entry takes beside it.
pub const MAX_ENTRY_WIRE_BYTES: usize = ENTRY_WIRE_OVERHEAD_BYTES + MAX_ITEM_BYTES;

// Checked at compile time: an entry on the wire is within what it is
// counted at, so a limit on bytes that counts entries bounds what travels.
const _: () = assert!(MAX_ENTRY_WIRE_BYTES as u64 <= entry_cost(MAX_ITEM_BYTES));

/// The label that a proof is signed under, that a connection holds a
/// channel's key (decision 2026-10-04 §2.4, item 3): the channel's signing
/// key signs this label, the value that both ends export from the one TLS
/// session, the node key of the end that proves, and the channel's ID. The
/// label is the proof's own, so that an entry's signature is never taken
/// for a proof, nor a proof for one.
pub const LABEL_CHANNEL_PROOF: &[u8] = b"cordelia v2 proof";

/// How long the value is that both ends of a connection export from its
/// TLS session, for a proof to be made over: 32 bytes (decision 2026-10-04
/// §2.4, item 3). One length, so that where the value ends and what
/// follows it begins is never in doubt.
pub const SESSION_VALUE_BYTES: usize = 32;

/// The label under which both ends of a connection export that value from
/// its TLS session (decision 2026-10-04 §2.4, item 3, and §16), with no
/// context. It is a label of its own: nothing else that is ever exported
/// from a session has it, so the value is of use for the proof and for
/// nothing else. It begins as the labels of exporters do (RFC 5705 §4).
pub const LABEL_SESSION_VALUE: &[u8] = b"EXPORTER-cordelia v2 session";

/// The most channels that one connection may have proved the keys of, and
/// so the most a relay remembers for it (decision 2026-10-04 §2.4, item
/// 3). Whoever holds a secret can prove its channel, held or not, and a
/// secret costs nothing to make: without a bound one connection could
/// have a relay remember any number of them. Once a connection has proved
/// this many, a proof for one more is answered as one that fails. A
/// person's device holds tens of channels.
/// Derived: the most channels a relay asks one peer about in a pass,
/// MAX_CHANNELS_ASKED_OF_A_PEER.
pub const MAX_CHANNELS_PROVED_ON_A_CONNECTION: usize = MAX_CHANNELS_ASKED_OF_A_PEER;

/// How much of a connection's places channels that a device no longer
/// proves must hold before the device has it made again for a channel that
/// is none of its own (decision 2026-10-17 §4): one in eight of them, which
/// is 128 of 1,024. A key channel's read takes a place each, two a pass
/// (KEM_KEYS_READ_PER_PASS), so a connection is made again for them once
/// in 64 whole passes at most.
pub const PLACES_LET_GO_SHARE: usize = 8;

/// How many of the places that a relay remembers for one connection a
/// read of a generation that was left keeps back, beyond those that the
/// device's own channels still need there (decision 2026-10-04 §16): one
/// in sixty-four of them, which is 16 of 1,024. It is for a name that the
/// device comes to hold while the read goes on, and for the pair channel
/// of a device that is being added.
pub const LEFT_PROOFS_MARGIN_SHARE: usize = 64;

/// How many places of one connection a read of a generation that was
/// left keeps back for the device's own channels (decision 2026-10-04
/// §16): as many as the device has channels of its own that are not yet
/// proved there, `own_not_proved`, and a margin
/// (LEFT_PROOFS_MARGIN_SHARE). `most` is how many a relay remembers for
/// one connection.
///
/// **Never more than half of them.** A device that holds more channels
/// than half a connection's places cannot keep a place back for each and
/// still read: it then shares a connection half and half, and the read
/// has the connection made again as often as it needs.
pub const fn left_proofs_kept_back(own_not_proved: usize, most: usize) -> usize {
    let kept = own_not_proved.saturating_add(most / LEFT_PROOFS_MARGIN_SHARE);
    if kept > most / 2 { most / 2 } else { kept }
}

/// The protocol byte of a stream on which a connection shows an entry, and
/// is answered with what the receiver holds (decision 2026-10-04 §2.4,
/// item 5). The five streams of entries are 0x10 to 0x14, apart from the
/// eight of the older kind: show, prove, pull and push, and the one
/// between relays that work together. A peer that does not know them
/// refuses the stream, and reads none of them as one of its own.
pub const PROTOCOL_ENTRY_SHOW: u8 = 0x10;

/// The protocol byte of a stream on which a connection proves that it
/// holds a channel's key (decision 2026-10-04 §2.4, items 3 and 4).
pub const PROTOCOL_CHANNEL_PROVE: u8 = 0x11;

/// The protocol byte of a stream on which a connection asks for a page of
/// the entries of a channel it has proved (decision 2026-10-04 §2.4,
/// item 3).
pub const PROTOCOL_ENTRY_PULL: u8 = 0x12;

/// The protocol byte of a stream on which a connection sends entries to be
/// stored (decision 2026-10-04 §2.4, items 1 and 2).
pub const PROTOCOL_ENTRY_PUSH: u8 = 0x13;

/// The protocol byte of the stream between relays that their operator
/// lists together (decision 2026-10-04 §2.4, item 6): on it a relay tells
/// which channels it holds, hands a channel's entries without the proof,
/// and passes on an entry it took, each with how long it has held the
/// channel and when the channel was last used. A relay refuses the stream
/// from any peer that its operator does not list by key, and a node that
/// is no relay refuses it from everyone.
pub const PROTOCOL_RELAY_ENTRIES: u8 = 0x14;

/// The most channels in one answer of a relay that tells a relay it works
/// with which channels it holds (decision 2026-10-04 §2.4, item 6). Each
/// is its ID, its mark, two times and a count: a thousand of them are
/// well within one message.
pub const RELAY_CHANNELS_PAGE_MAX: u32 = 1000;

/// How many bytes mark one holding of a channel at a relay: 8, random,
/// made when the relay takes a channel that it does not hold. A place in
/// a channel is a count of what the relay stored in this holding of it. A
/// relay that drops a channel and takes it again counts from 1 again,
/// under another mark: so whoever kept a place from the earlier holding
/// is handed the channel from the start, and not from a place that means
/// something else now.
pub const CHANNEL_MARK_BYTES: usize = 8;

/// The most entries in one page of a channel, as a relay hands it to a
/// connection that has proved the channel's key (decision 2026-10-04
/// §2.4, item 3).
/// Derived: what one page of the older kind lists, DEFAULT_SYNC_LIMIT.
pub const ENTRY_PAGE_MAX_ENTRIES: u32 = DEFAULT_SYNC_LIMIT;

/// The most the entries of one page take on the wire together. A page
/// travels in one message, and 128 KB of the message is left for what is
/// around the entries, as it is around a push of the older kind.
pub const ENTRY_PAGE_MAX_BYTES: usize = MAX_MESSAGE_BYTES as usize - 128 * 1024;

// Checked at compile time: a page always has room for one entry, whatever
// its size, so a channel is never stuck behind an entry that fits no page.
// And a full page, counted as entries are counted, is within what one
// connection may be handed in a minute.
const _: () = assert!(MAX_ENTRY_WIRE_BYTES <= ENTRY_PAGE_MAX_BYTES);
const _: () = assert!(
    ENTRY_PAGE_MAX_BYTES as u64 + ENTRY_PAGE_MAX_ENTRIES as u64 * ENTRY_OVERHEAD_BYTES as u64
        <= PUSH_BYTES_PER_PEER_PER_MINUTE
);

// ── The small message, and the large permits (decision 2026-10-22) ────

/// The most entries, on the wire, that a page for an unlisted peer holds,
/// and that a device of this version puts in one push (decision
/// 2026-10-22 (memory) §2.1, rule 1): 128 KiB. Chosen: the least power of
/// two that holds an entry of the largest size on the wire
/// ([`MAX_ENTRY_WIRE_BYTES`], 65,773) and others beside it. It holds one
/// such entry, not two, so a channel is never stuck behind an entry that
/// fits no page while a page still stays small.
pub const SMALL_PAGE_BYTES: usize = 128 * 1024;

// Checked at compile time: a small page holds one entry of the largest
// size, is a power of two, and does not hold two.
const _: () = assert!(SMALL_PAGE_BYTES.is_power_of_two());
const _: () = assert!(MAX_ENTRY_WIRE_BYTES <= SMALL_PAGE_BYTES);
const _: () = assert!(SMALL_PAGE_BYTES < 2 * MAX_ENTRY_WIRE_BYTES);
const _: () = assert!(SMALL_PAGE_BYTES <= ENTRY_PAGE_MAX_BYTES);

/// A small message (decision 2026-10-22 (memory) §2.1, rule 1): 144 KiB.
/// Nothing a device of this version sends or is sent is larger; a longer
/// frame from an unlisted peer is read only under a large permit (rule
/// 2). Derived: [`SMALL_PAGE_BYTES`] and 16 KiB more for a page's own
/// fields and the length of each of its entries, which come to well under
/// that for 100 entries.
pub const SMALL_MESSAGE_BYTES: u32 = SMALL_PAGE_BYTES as u32 + 16 * 1024;

// Checked at compile time: every message a device of this version sends
// or is sent fits a small message (rule 1): a page or a push
// (SMALL_PAGE_BYTES of entries, with room around them), a whole show (a
// change entry and its wire overhead), a show's answer (one entry of the
// largest size), a hand-over (an entry of the largest size on the wire).
const _: () = assert!(SMALL_MESSAGE_BYTES <= MAX_MESSAGE_BYTES);
// The room over a page holds a page's own fields and the length prefix of
// each entry: a CBOR byte-string header is at most 9 bytes, and a page
// carries at most ENTRY_PAGE_MAX_ENTRIES of them, with a little over for
// the message's own fields (the mark, the next place, the array header).
const _: () = assert!(
    SMALL_MESSAGE_BYTES as usize - SMALL_PAGE_BYTES >= ENTRY_PAGE_MAX_ENTRIES as usize * 9 + 64
);
const _: () = assert!(MAX_ENTRY_WIRE_BYTES as u64 <= SMALL_MESSAGE_BYTES as u64);
const _: () = assert!(SHOW_ANSWER_ROOM_BYTES <= SMALL_MESSAGE_BYTES as u64);
const _: () =
    assert!((CHANGE_ENTRY_BYTES + ENTRY_WIRE_OVERHEAD_BYTES) as u32 <= SMALL_MESSAGE_BYTES);

/// How many entries a relay asks for in a page from a relay it lists by
/// key, where its own end of their connection does not carry the listed
/// settings (decision 2026-10-22 (memory), rule 12): 1. A receive window
/// bounds what the other end may send, so the asker's end decides whether
/// a full page crosses in time, and only the asker can see it: on every
/// peer's windows a full page of 896 KiB fails the stream timeout past a
/// round trip of about 0.33 s. Derived: as many entries of the largest
/// size on the wire as a small page holds, so that the page asked for is
/// never larger than a small page, whatever its entries' sizes.
pub const SMALL_WINDOWS_PULL_ENTRIES: u32 = (SMALL_PAGE_BYTES / MAX_ENTRY_WIRE_BYTES) as u32;

// Checked at compile time: a page asked for on every peer's windows holds
// at least one entry, and its worst case fits a small page.
const _: () = assert!(SMALL_WINDOWS_PULL_ENTRIES >= 1);
const _: () =
    assert!(SMALL_WINDOWS_PULL_ENTRIES as usize * MAX_ENTRY_WIRE_BYTES <= SMALL_PAGE_BYTES);
const _: () = assert!(SMALL_WINDOWS_PULL_ENTRIES <= ENTRY_PAGE_MAX_ENTRIES);

/// How many large messages a node reads at once, across all its
/// connections (decision 2026-10-22 (memory) §2.1, rule 2): 4. A frame
/// from an unlisted peer that is longer than a small message is read only
/// under one of these large permits, and at most one is held for each /24
/// (IPv4) or /48 (IPv6) of the peers' addresses. Chosen: a relay at R1
/// carries few devices of the version before, and each sends a large
/// message only when a batch has built up; four let four of them go at
/// full pace at once. A device of this version never needs one (rules 3
/// and 5).
pub const LARGE_MESSAGES_AT_ONCE: usize = 4;

/// The most one channel from its secret may hold at a relay (decision
/// 2026-10-04 §2.5), in bytes as entries are counted ([`entry_cost`]).
/// Derived: what a channel of the older kind may hold. The two kinds are
/// counted apart, each against a cap of its own.
pub const MAX_ENTRY_CHANNEL_BYTES_AT_RELAY: u64 = MAX_CHANNEL_BYTES_AT_RELAY;

/// The most entries that a relay holds of one channel from its secret: as
/// many of the smallest as its room has place for. A device that reads a
/// channel from its start notes what a relay hands of it, to say at the end
/// what the relay lacks (decision 2026-10-04 §16), and notes no more than
/// this.
/// Derived: MAX_ENTRY_CHANNEL_BYTES_AT_RELAY by
/// entry_cost(MIN_ENTRY_CONTENT_BYTES).
pub const MAX_ENTRIES_OF_A_CHANNEL_AT_RELAY: usize =
    (MAX_ENTRY_CHANNEL_BYTES_AT_RELAY / entry_cost(MIN_ENTRY_CONTENT_BYTES)) as usize;

/// How many channels from their secrets one address may make a relay hold
/// for the first time in an hour: 256 (decision 2026-10-04 §2.5).
///
/// After a removal every channel of a person's own is new: the personal
/// channel, and one for each name. So is a pair channel, each time a
/// device is added. At 16 an hour, which is what the older kind allows, a
/// person with thirty names would wait two hours for the last of them,
/// and a home with three devices shares one address. At 256 a home of
/// several people, each with tens of names, moves within the hour.
///
/// What it still bounds: a channel costs nothing to make, so without an
/// allowance one address could make a relay hold any number of them. A
/// relay's cap is what bounds its storage, and it drops its newest
/// channels first, so the channels that an address makes in an hour can
/// push out only one another and what is newer still.
pub const NEW_ENTRY_CHANNELS_PER_ADDRESS_PER_HOUR: usize = 256;

/// How long a relay keeps a channel from its secret that nobody uses: 90
/// days (decision 2026-10-04 §2.5). A channel whose key no connection has
/// proved, and of which nobody has shown an entry that the relay holds,
/// for that long is dropped.
pub const ENTRY_CHANNEL_UNUSED_DAYS: u32 = 90;

/// How much later than the time a relay keeps for a channel a use of the
/// channel must be, for the relay to write it down: more than an hour
/// (decision 2026-10-04 §16). A proof, or an entry shown that the relay
/// holds, is use of a channel, and a device makes both on every pass: if
/// each were written, every one would be a write to the relay's disk for
/// whoever asks. Against the ENTRY_CHANNEL_UNUSED_DAYS that an unused
/// channel is kept, an hour is nothing.
pub const ENTRY_CHANNEL_USED_STEP_SECS: u64 = 60 * 60;

/// How often a relay drops the channels from their secrets that nobody
/// uses (decision 2026-10-04 §2.5), and when it starts. The uses that the
/// relay keeps in memory are written first, in the same hold of its lock.
/// Derived: as often as expired deletes are collected,
/// TOMBSTONE_GC_INTERVAL_SECS. Hourly is plenty against 90 days.
pub const ENTRY_CHANNEL_SWEEP_INTERVAL_SECS: u64 = TOMBSTONE_GC_INTERVAL_SECS;

/// How often, at most, a relay logs that it refused entries at its cap
/// (decision 2026-12-22 (what a relay keeps), rule 6): the first refusal
/// at once, then one line in each interval, with the count since the
/// line before. A relay at its cap may refuse every push of every
/// device: one line an hour says that it is full, and how fast it
/// refuses, without a line for each. Derived: an hour, as the relay's
/// sweeps, ENTRY_CHANNEL_SWEEP_INTERVAL_SECS.
pub const RELAY_NO_ROOM_WARN_INTERVAL_SECS: u64 = ENTRY_CHANNEL_SWEEP_INTERVAL_SECS;

/// How often a relay writes the uses of channels that it keeps in memory:
/// once a minute, in one transaction, and at its sweep and a clean stop as
/// well (issue #214). A proof, and an entry shown that the relay holds,
/// are reads: none writes with the relay's lock held. Each channel's time
/// is still written at most once in ENTRY_CHANNEL_USED_STEP_SECS, so a
/// shorter interval writes no more rows in an hour, in smaller batches. A
/// time on disk, and what a listed relay is told of it, lags the last use
/// by at most this and the step; a relay that stops uncleanly loses at
/// most this much of its uses, against ENTRY_CHANNEL_UNUSED_DAYS. In the
/// same hold of the lock it counts what it holds, for the metrics listener
/// (#105).
pub const RELAY_USES_WRITE_INTERVAL_SECS: u64 = 60;

/// How often a relay looks at its store's write-ahead log, in a take of
/// its lock of its own, of kind Checkpoint (issue #224): every second,
/// from when it starts. Where the relay has written
/// RELAY_CHECKPOINT_LOG_PAGES to the log since its last whole checkpoint,
/// it checkpoints then; otherwise it lets go at once. At a clean stop the
/// log is written back and truncated. A relay's connection has SQLite's
/// automatic checkpoint off, which would otherwise run inside whichever
/// commit crossed those pages, and hold that push for two syncs more. The
/// checkpoint is passive: it waits for no reader. Chosen from a
/// measurement (parameter-rationale.md §12.7): a second keeps the log
/// short between two checkpoints at the most a relay can take in, and a
/// look that finds the log short costs a take of the lock and some µs.
pub const RELAY_CHECKPOINT_INTERVAL_SECS: u64 = 1;

/// The pages a relay writes to its store's log before its timer
/// checkpoints it (issue #224): SQLite's own threshold for its automatic
/// checkpoint, kept, so that at the scale test's rates (a write every few
/// seconds) a relay checkpoints as often as SQLite did, and a push pays
/// for no more syncs than it did; only the checkpoint's own two are moved
/// out of the push, into a take of their own. A checkpoint each second
/// whatever was written would cost about four syncs a push at those rates
/// (parameter-rationale.md §12.7).
pub const RELAY_CHECKPOINT_LOG_PAGES: u64 = 1000;

/// The bytes of its write-ahead log's file that a relay's store keeps once
/// a checkpoint has written the log back whole, and the next commit starts
/// it again (issue #224; SQLite's `journal_size_limit`): a longer file is
/// cut to this. Chosen above the longest log a second can make: at a
/// thousand pushes a second, more than a relay's limits let it take for
/// long, the log reached 27 MiB between two checkpoints; 64 MiB is that
/// with room, rounded up to a power of two. Below it the log is written
/// over in place; a file cut below a second's log must grow again under
/// the next second's commits, which cost every push (parameter-rationale.md
/// §12.7). Above it, as after a reader held the log for long, the file is
/// cut back.
pub const RELAY_LOG_KEPT_BYTES: i64 = 64 * 1024 * 1024;

/// How often a device sweeps from its own store the deletes that it has
/// held for KEYED_TOMBSTONE_RETENTION_DAYS: once a day (decision
/// 2026-10-04 §16). A channel that a sweep took a delete of is read
/// again from its start at every relay. Swept each hour, a folder in
/// which a file is deleted every day would have its whole channel read
/// again as often as a delete came of age; swept once a day, it is read
/// again once a day at most. Against the 90 days that a delete is held,
/// a day is nothing. The node's hourly timer asks
/// (TOMBSTONE_GC_INTERVAL_SECS), and a device sweeps where this long has
/// gone by since it last did.
pub const DEVICE_DELETE_SWEEP_INTERVAL_SECS: u64 = 24 * 60 * 60;

/// How often a device reads each channel it holds again from its start, at
/// each relay: once a week (decision 2026-10-04 §16; decision 2026-10-10
/// §6.3). A device goes on from the place that a relay gives it, and does not
/// send again what a relay said it stored. A relay that was in other hands for
/// a while, or whose store was restored from a backup, can be wrong in both.
/// Each such read ends with the device sending again what of its own the relay
/// did not hand.
///
/// Chosen by its load (demand-model.md §2.3, §2.4): a person's own memory
/// grows by some 36 to 72 MB in a year, and a device moves some 1.5 to 2 KB
/// a second. Read again at two relays, a year's memory is at most 0.24 KB a
/// second by the week, and 1.7 KB a second, as much as everything else, by
/// the day.
pub const CHANNEL_READ_AGAIN_SECS: u64 = 7 * 24 * 60 * 60;
// Seldomer than whatever else has a channel read again.
const _: () = assert!(CHANNEL_READ_AGAIN_SECS > DEVICE_DELETE_SWEEP_INTERVAL_SECS);
const _: () = assert!(CHANNEL_READ_AGAIN_SECS > SHARED_READ_AGAIN_SECS);

/// How often a relay passes the entries it took on to the relays it works
/// with (decision 2026-10-04 §2.4, item 6).
/// Derived: as often as it passes on items of the older kind,
/// REPUSH_INTERVAL_SECS.
pub const ENTRY_OFFER_INTERVAL_SECS: u64 = REPUSH_INTERVAL_SECS;

/// The most bytes of entries that wait at a relay for its next offer to
/// the relays it works with (decision 2026-10-22, memory across
/// connections, rule 17). What it takes beyond that is not passed on: the
/// other relays pull it. So an offer to one relay holds no more either.
/// Derived: what one connection may push in a minute,
/// PUSH_BYTES_PER_PEER_PER_MINUTE.
pub const RELAY_OFFER_MAX_BYTES: usize = PUSH_BYTES_PER_PEER_PER_MINUTE as usize;
// An entry of any size is passed on where nothing else waits.
const _: () = assert!(MAX_ENTRY_WIRE_BYTES <= RELAY_OFFER_MAX_BYTES);

/// How often a relay asks each relay it works with which channels from
/// their secrets it holds, and pulls what it lacks (decision 2026-10-04
/// §2.4, item 6).
/// Derived: as often as a node fetches items of the older kind from its
/// hot peers, REALTIME_SYNC_INTERVAL_SECS.
pub const RELAY_ENTRY_PULL_INTERVAL_SECS: u64 = REALTIME_SYNC_INTERVAL_SECS;

/// The most pages of one channel that a relay pulls from a relay it works
/// with in one pass. A longer channel is gone on with in the next pass,
/// so that one long channel does not keep every other waiting.
pub const RELAY_ENTRY_PULL_PAGES: usize = 10;

/// The most pages of the list of the channels it holds that a relay reads
/// from a relay it works with in one pass (decision 2026-10-04 §2.4, item
/// 6). A longer list is gone on with in the next pass, from where this
/// one stopped, so that a list which never ends keeps a relay asking no
/// longer than this, and nothing is remembered of more than a page of it
/// at a time. Ten pages are ten thousand channels.
pub const RELAY_CHANNEL_PAGES_PER_PASS: usize = 10;

/// How many requests one connection may make in a minute on the streams of
/// entries of channels from their secrets, all of them counted together:
/// 3,000 (decision 2026-10-04 §16). A request beyond it is refused, and is
/// a breach, as a write or a sync of the older kind beyond its count is.
/// All the connections from one address share MAX_CONNECTIONS_PER_IP
/// times this.
///
/// Without it a connection could ask without end: every proof is a
/// signature for the relay to check, and every pull a look at its store.
///
/// It is sized for a device with 256 names, which is what an address may
/// make a relay take in an hour: a pull of each every ten seconds, and of
/// the personal channel and the messages channel (1,548 a minute); a show
/// for each pass and each time it sends; and what it pushes. A device asks
/// at three quarters of it (OWN_ENTRY_REQUESTS_PER_MINUTE), and its shows
/// beside. Its day's proofs, as many as a relay remembers for a
/// connection (1,024), would take it over its own pace in the minute they
/// come: it holds the rest back to the next minute (decision 2026-10-17
/// §3).
pub const ENTRY_REQUESTS_PER_PEER_PER_MINUTE: u32 = 3_000;

/// How many requests a device makes of one relay in a minute, at most, on
/// the streams that prove a channel's key, pull a page and push entries
/// (decision 2026-10-04 §16): three quarters of what a relay allows one
/// connection, ENTRY_REQUESTS_PER_PEER_PER_MINUTE, as what a device pushes
/// in a minute (OUTBOX_BYTES_PER_MINUTE) is three quarters of what a relay
/// allows. A device paces itself, so that it is never the one refused for
/// going over: a request over a relay's count is a breach, and a few of
/// those cut a device off. What it does not ask in one minute, it asks in
/// the next: so the minute of a day's proofs, at 256 names, holds some of
/// its pulls and pushes back (decision 2026-10-17 §3). Its shows are not
/// held back by this, and are few: a device must still hear of a removal.
pub const OWN_ENTRY_REQUESTS_PER_MINUTE: u32 = ENTRY_REQUESTS_PER_PEER_PER_MINUTE / 4 * 3;

/// The most slots for which a relay remembers, for one connection, the
/// last entry that it was shown whole there by each author, where the two
/// signatures held (decision 2026-10-04 §2.4, item 5). The connection may
/// then show that same entry in short: by its channel, slot, author,
/// revision and ID alone. A device shows one entry, the change entry of
/// the phrase it follows, so 8 is room to spare. A ninth is not
/// remembered, and is shown whole each time; all are forgotten when the
/// connection closes.
pub const MAX_SLOTS_SHOWN_ON_A_CONNECTION: usize = 8;

/// How long the leave lasts that a relay's answer to a show gives a device
/// on that connection (decision 2026-10-04 §4.6): 10 seconds from an
/// answer which says that the relay holds no later change than the one
/// the device keeps. A device opens a stream for a channel of its own, and
/// takes what comes back on it, only with leave. So what a device sends on
/// its own timer, at each publish and from what it sends again, comes
/// after a show, and a pass that is long shows again as it goes.
/// Derived: the time between two passes, REALTIME_SYNC_INTERVAL_SECS.
pub const SHOW_LEAVE_SECS: u64 = REALTIME_SYNC_INTERVAL_SECS;

/// How long a device that wakes waits for the relays it is set up with
/// (decision 2026-10-04 §4.6): when the node starts, or reaches a relay
/// after having reached none, it neither takes from a channel of its own
/// nor sends to one until each of them has answered a show, or this long
/// has gone by. Connections come up one at a time: without the wait a
/// device would take what the first relay held, and send it what waited,
/// before a second, which had a change, had answered. The cost is that
/// with one relay out of reach a device waits this long before it syncs.
pub const WAKE_WAIT_SECS: u64 = 30;

/// How often a device proves again, on a connection that lasts, the key of
/// each channel of its own and of each name that its personal channel
/// lists: once a day (decision 2026-10-04 §2.5). A relay drops a channel
/// that nobody has used for ENTRY_CHANNEL_UNUSED_DAYS, and a proof is use.
/// So a name whose only device is gone is not dropped while any device of
/// the person's is on.
pub const CHANNEL_PROOF_AGAIN_SECS: u64 = 24 * 60 * 60;

/// The first part of the name, in the personal channel, of a device's word
/// that it syncs a name (decision 2026-10-04 §2.2, §7.3). The name
/// follows it, in its one spelling. Each device that syncs the name has an
/// entry of its own there, and an entry that is no delete lists the name.
/// A device proves the channel of every name that is listed, whether or
/// not it syncs the name itself (§2.5).
pub const PERSONAL_NAME_PREFIX: &str = "name/";

/// The first part of the name, in the personal channel, of a device's word
/// that it has left (decision 2026-10-04 §5.2). The device's key follows
/// it, as a device's key is written: each device has a slot of its own,
/// and only its own entry there is its word. A device writes it in the
/// personal channel that it is leaving, by its own command, before it
/// starts again under another phrase or with another key.
pub const PERSONAL_LEFT_PREFIX: &str = "left/";

/// The label that a key's fingerprint is hashed under (decision 2026-10-04
/// §6): SHA-256 of this label and the key. The fingerprint is shown as
/// words of the list that a recovery phrase uses, eleven bits to a word,
/// from its first bit on.
pub const LABEL_FINGERPRINT: &[u8] = b"cordelia v2 fingerprint";

/// How many words of a key's fingerprint are shown beside a label,
/// wherever a device is shown for a decision (decision 2026-10-04 §6):
/// four, which is 44 bits. A label is whatever the device that added a key
/// called it, and two keys can have one label.
pub const FINGERPRINT_WORDS_SHOWN: usize = 4;

/// How long the fetch may take that a command makes before it prepares a
/// change (decision 2026-10-04 §7.1, step 1): two minutes at most. Nothing
/// depends on its being whole: the command says what it could not fetch,
/// and a removal is never held up by what another device goes on writing.
pub const CHANGE_FETCH_MAX_SECS: u64 = 120;

/// How many whole passes that fetch asks for, at most, where a pass ends
/// before it has read every channel to its end (decision 2026-10-04 §7.1,
/// step 1): a pass that found a relay at another turn, or a channel
/// longer than one pass takes, is read on by the next. After the last,
/// the command says that not everything was fetched. A relay that keeps
/// giving no leave is so asked three times, and not for two minutes.
pub const CHANGE_FETCH_PASSES: usize = 3;

/// A command that makes a statement says how many more the phrase can
/// make once fewer than this are left (decision 2026-10-04 §4.1).
pub const STATEMENTS_LEFT_SAID_BELOW: u64 = 16;

/// How long a device that is given a new key waits for its relays to be
/// sent the word that it has left, and the deletes over what it handed
/// (decision 2026-10-04 §5.2, §6), before it forgets the secret that they
/// are written with. It says which relays were not sent them.
/// Derived: the wait of a device that wakes, WAKE_WAIT_SECS, which is how
/// long a relay that answers at all has had to answer.
pub const LEAVING_SEND_WAIT_SECS: u64 = WAKE_WAIT_SECS;

/// How long a folder's first cycle in a channel waits, once one relay has
/// handed the whole of the name's channel, for each other relay that the
/// device is set up with to hand it too (decision 2026-10-04 §6). A
/// folder with no record in a channel yet waits for a relay, and never
/// for a device: so a file that another device has already sent meets the
/// folder's as on any first sync, and is not published a second time. A
/// folder that has a record there publishes nothing before that either,
/// after each start of the node (§2.3).
/// Derived: the wait of a device that wakes, WAKE_WAIT_SECS, which is how
/// long a relay that answers at all has had to answer.
pub const FIRST_FETCH_WAIT_SECS: u64 = WAKE_WAIT_SECS;

/// How long a device reads one relay in one asking for the shares that wait
/// for it, over every key that it asks for (decision 2026-10-10 §3.3). The
/// relay is then passed over until the next asking, and what the others
/// gave is judged.
/// Derived: the wait of a device that wakes, WAKE_WAIT_SECS, which is how
/// long a relay that answers at all has had to answer. A key that finds
/// nothing is one round trip, so MEMBERS_ASKED_PER_PASS of them take some
/// 10 s at a relay 300 ms away.
pub const SHARES_ASK_MAX_SECS: u64 = WAKE_WAIT_SECS;

/// What follows the statement's number in a device's word that it has
/// applied a statement, once it has sent what it carried (decision
/// 2026-10-04 §8). The word is the number alone until then. A device
/// writes it under its own key, in the personal channel of the statement's
/// generation, so it cannot be claimed for it.
pub const PERSONAL_APPLIED_SENT: &str = " sent";

/// The first part of the name, in the personal channel, of a device's word
/// that it has sent what it carried to the relays it reaches, where the
/// others are out of reach (decision 2026-10-19 §4, rule 4). The device's
/// key follows it. It is no prefix of another, and none is of it.
pub const PERSONAL_REACHED_PREFIX: &str = "reached/";

/// The most relays that the carried word names by key, and the most that a
/// reader reads from one (decision 2026-10-19, rules 4 and 5). A device is
/// set up with two relays by default; eight is four times that, and keeps
/// the word one content of 512 bytes. A device set up with more names the
/// first eight in the order of its configuration, and says how many more.
pub const REACHED_WORD_MAX_RELAYS: usize = 8;

/// The most that either count of the carried word may say (decision
/// 2026-10-19, rule 5): how many more relays hold what a device carried,
/// and at how many it may still wait. A word written by another device is
/// read only within it, so that no line says a number that no
/// configuration holds.
pub const REACHED_WORD_MAX_COUNT: u64 = 256;

// The carried word at its bound is one content of 512 bytes (decision
// 2026-10-19 §10): the seal, the 7 bytes of an entry's form around its
// name and value, the name (the prefix and a key as it is written, 70
// bytes), and the value: the statement's number (8 bytes), the count of
// keys (1) and the keys, and the two counts (2 bytes each).
const _: () = assert!(
    (ITEM_SEAL_OVERHEAD_BYTES
        + 7
        + PERSONAL_REACHED_PREFIX.len()
        + 70
        + 8
        + 1
        + 32 * REACHED_WORD_MAX_RELAYS
        + 2
        + 2)
    .next_power_of_two()
        == 512
);
// Either count fits its two bytes.
const _: () = assert!(REACHED_WORD_MAX_COUNT <= u16::MAX as u64);
const _: () = assert!(REACHED_WORD_MAX_RELAYS <= u8::MAX as usize);

/// The two spans of time, in seconds, over which a command that removes a
/// device says how much that device wrote that this one received
/// (decision 2026-10-04 §7.1): the last day, and the last week. Both are
/// read from local history, which is kept for HISTORY_DAYS.
pub const RECEIVED_LAST_DAY_SECS: i64 = 24 * 60 * 60;
pub const RECEIVED_LAST_WEEK_SECS: i64 = 7 * RECEIVED_LAST_DAY_SECS;

// Checked at compile time: a week of what was received is within what
// local history keeps by default.
const _: () = assert!(RECEIVED_LAST_WEEK_SECS <= HISTORY_DAYS as i64 * 24 * 60 * 60);

/// How long a thing that will pass by itself has lasted before the status
/// line shows it as amber (decision 2026-10-04 §10.1): no relay
/// connected; a relay that is connected and does not hold the latest
/// change; and, after a change, names that are not yet in the new
/// generation or not yet sent. Five minutes: a machine that wakes, a
/// relay that restarts and a device that has just applied a change are
/// each through it in less, and what lasts longer is worth a person's
/// knowing. The first two are counted by the node's own clock, which
/// does not run while the machine sleeps.
///
/// It is also for how long, after a device joined or another was added,
/// `cordelia devices` says of a device that it has not heard from only
/// that, with no advice (§8): that device's word that it has applied the
/// change is through in less too.
pub const STATUS_AMBER_WAIT_SECS: u64 = 300;

/// For how many days after a device applied a removal the status line
/// shows as amber that some device has not applied it (decision
/// 2026-10-04 §8, §10.1). After that it is said in `cordelia devices`
/// only: a device that lies in a drawer does not keep every status line
/// amber for good.
pub const REMOVAL_NOT_APPLIED_SHOWN_DAYS: u32 = 7;

/// For how long after a relay refused something for room, or for the
/// address's allowance, the status line takes it that the relay still
/// refuses (decision 2026-10-04 §10.1). A device keeps the time of a
/// relay's last refusal, and offers again what was refused after a wait
/// that doubles up to OUTBOX_REFUSED_RETRY_MAX_SECS: a relay that still
/// refuses has refused again within twice that, and one that has not has
/// taken what it was offered, or was offered nothing more.
pub const NO_ROOM_STANDS_SECS: u64 = 2 * OUTBOX_REFUSED_RETRY_MAX_SECS;

/// How long a relay that the device is set up with has not been reached,
/// with every attempt at it in that time failed, before it is out of
/// reach (decision 2026-10-19 §1). It is the time after which the status
/// line shows what passes by itself (STATUS_AMBER_WAIT_SECS): a relay's
/// restart, and a machine that wakes, are each through it in less. A
/// relay stays out of reach until it is reached, or until its reference
/// moves: a start, a sleep, or a change of the change entry the device
/// keeps. A wake for any other reason does not move it. The command after
/// a change ends without success only once each relay that lacks the
/// change has been out of reach for this long since the change, or has
/// refused the change for this long. A dial, or a connection that waits
/// for a show, that has been in flight for this long is taken to have
/// failed: a result that was lost holds no relay up for good, and a dial
/// that is answered at all is answered well within it.
pub const OUT_OF_REACH_SECS: u64 = STATUS_AMBER_WAIT_SECS;

// A device that wakes has heard from its relays, or given them up, well
// within the five minutes (decision 2026-10-19 §10).
const _: () = assert!(OUT_OF_REACH_SECS > 2 * WAKE_WAIT_SECS);
// A relay that lacks the change has an attempt in its five minutes: a
// lookup of a name that does not resolve, and a dial, each come at least
// this often (rule 3).
const _: () = assert!(OUT_OF_REACH_SECS > BOOTNODE_RESOLVE_RETRY_SECS);
const _: () = assert!(OUT_OF_REACH_SECS > BACKOFF_BASE_SECS);

/// How long no whole pass has read every channel of the device's own to its
/// end at a relay that answers, nor brought anything new from it, before the
/// status says so: fifteen minutes (decision 2026-10-19 §4, rule 15). Also
/// how long a read of a channel from its start keeps the weekly read of
/// another from being begun at that relay (decision 2026-10-04 §16).
/// Chosen: above the time that a full channel takes to read from its start,
/// at what a relay hands a connection in a minute less what it keeps for the
/// answer to a show and what the shared pass may take: some eleven minutes.
/// So a device that reads its channels again (CHANNEL_READ_AGAIN_SECS) says
/// nothing of a relay that is well.
pub const RELAY_READS_SHORT_SECS: u64 = 15 * 60;
const _: () = assert!(
    RELAY_READS_SHORT_SECS
        > 60 * MAX_ENTRY_CHANNEL_BYTES_AT_RELAY
            / (PUSH_BYTES_PER_PEER_PER_MINUTE - SHOW_ANSWER_ROOM_BYTES - SHARED_BYTES_PER_MINUTE)
);

/// The room left below what a relay holds of one channel once the status
/// warns that the personal channel nears it, in bytes as entries are
/// counted: 4 MiB (decision 2026-10-19 §2, §6).
///
/// Nothing but a removal frees room in the personal channel in under 90
/// days, so this is the budget a person has after the warning. It holds
/// the entries that are written whatever the total (an `applied/` and a
/// `left/` word for each of 64 devices, and 320 records of an addition:
/// 640 KiB), a recovery's 512 names, a device that joins with as many
/// folders mapped, and 1,740 words more for names added meanwhile.
pub const PERSONAL_CHANNEL_HEADROOM_BYTES: u64 = 4 * 1024 * 1024;

/// Where the status turns amber for the personal channel, as this
/// device's store holds it: past 12 MiB (decision 2026-10-19 §2, rule 3).
/// Nothing is refused at the line.
/// Derived: MAX_ENTRY_CHANNEL_BYTES_AT_RELAY - PERSONAL_CHANNEL_HEADROOM_BYTES.
pub const PERSONAL_CHANNEL_WARN_BYTES: u64 =
    MAX_ENTRY_CHANNEL_BYTES_AT_RELAY - PERSONAL_CHANNEL_HEADROOM_BYTES;

// Checked at compile time (decision 2026-10-19 §6): the headroom holds
// what is written whatever the total and what a recovery and a joining
// device write before they have read the channel; and the longest word,
// a text or a delete, is an entry of the smallest content, so that every
// word is counted alike. A word is `name/` and a name of at most 200
// bytes (`sync::valid_sync_name`), with the name's length, the value's
// kind, an empty text's length and an empty chain, sealed.
const _: () = assert!(
    PERSONAL_CHANNEL_HEADROOM_BYTES
        >= 2 * MAX_COUNTED_DEVICES as u64 * entry_cost(MIN_ENTRY_CONTENT_BYTES)
            + (MAX_COUNTED_DEVICES + MAX_NOT_COUNTED_RECORDS) as u64
                * entry_cost(2 * MIN_ENTRY_CONTENT_BYTES)
            + 2 * RECOVERY_MAX_NAMES as u64 * entry_cost(MIN_ENTRY_CONTENT_BYTES)
);
const _: () = assert!(
    ITEM_SEAL_OVERHEAD_BYTES + 2 + PERSONAL_NAME_PREFIX.len() + 200 + 1 + 2 + 2
        <= MIN_ENTRY_CONTENT_BYTES
);
const _: () = assert!(PERSONAL_CHANNEL_WARN_BYTES < MAX_ENTRY_CHANNEL_BYTES_AT_RELAY);

/// The most characters of a file's name that a command prints, and that
/// the node puts in a line of its status (decision 2026-10-04 §16):
/// another device may have written the name, and a name may be as long
/// as an entry's text. What is cut is marked as cut.
pub const FILE_NAME_SHOWN_CHARS: usize = 120;

/// How long a node that finds the lock on its data directory held tries
/// it again before it says that another node is running there (decision
/// 2026-10-04 §10.1): half a second. A command that opens the database
/// itself asks the lock by taking it, and lets go of it at once: a node
/// started in that moment is not stopped by it. A node that holds the
/// lock holds it for as long as it runs, and a second node still refuses
/// within this.
pub const NODE_LOCK_WAIT_MS: u64 = 500;

/// The size at which a person's node cuts the log file that launchd writes
/// its output to on macOS (issue #394): 10 MiB. The file is renamed to
/// `cordelia.log.1` and a new one begins, so the log holds at most about
/// twice this. At about 1.3 MB a day, measured on one Mac, a file lasts a
/// week.
pub const LOG_CUT_BYTES: u64 = 10 * 1024 * 1024;

// ── A carry that a person asks for, and a recovery ──────────────────

/// How long a carry by command reads one name at the relays, at most
/// (decision 2026-10-04 §7.3): the fetch of the new channel, and then the
/// name's channel in each generation that the device left. What was not
/// read to its end by then is said, and the command can be run again.
/// **It is each relay's own time** (decision 2026-10-17 (recovery), rule
/// 14.1): the relays are read beside one another, and none waits for
/// another.
/// Derived: as long as the fetch before a change, CHANGE_FETCH_MAX_SECS.
pub const CARRY_READ_MAX_SECS: u64 = CHANGE_FETCH_MAX_SECS;

/// How much a relay hands of one channel in one turn of a carry's read
/// (decision 2026-10-17 (recovery), rule 14.2): the turn ends with the
/// page that reaches it, and the next channel has its turn. So what fills
/// one channel takes one page of each round, and never the time of the
/// others; and a channel of one short page is read to its end in one turn.
/// It is counted as the allowance of a minute is, each entry's content and
/// ENTRY_OVERHEAD_BYTES.
/// Derived: half of what a page for a device holds, SMALL_PAGE_BYTES. A
/// page that is not a channel's last holds about that, or more: it had no
/// room for the next entry, of MAX_ENTRY_WIRE_BYTES at most.
pub const CARRY_TURN_BYTES: usize = SMALL_PAGE_BYTES / 2;

/// How long a channel that a carry is being made into holds back the
/// first cycle of a folder that has just been mapped to its name, at
/// most (decision 2026-10-04 §7.3): a device that comes to sync a name
/// carries it first. A carry that never says it has ended holds nothing
/// up for longer than this.
/// Derived: a little longer than the carry may read, CARRY_READ_MAX_SECS.
pub const CARRY_FIRST_MAX_SECS: u64 = CARRY_READ_MAX_SECS + 60;

/// How long a recovery reads the personal channel of the change it
/// recovers from, at most, counted from its first round (decision
/// 2026-10-17 §3.2): it reads on from the place each relay reached, a
/// round of CARRY_READ_MAX_SECS at a time, and begins no round that
/// would end after this. Derived: what a channel at its cap
/// (MAX_ENTRY_CHANNEL_BYTES_AT_RELAY) takes to read at what a device
/// takes from one relay in a minute (PUSH_BYTES_PER_PEER_PER_MINUTE),
/// less the room a relay keeps for the answer to a show
/// (SHOW_ANSWER_ROOM_BYTES), and one round more: so a relay that hands
/// what it may is read to its end.
pub const RECOVERY_READ_ON_MAX_SECS: u64 = 60 * MAX_ENTRY_CHANNEL_BYTES_AT_RELAY
    / (PUSH_BYTES_PER_PEER_PER_MINUTE - SHOW_ANSWER_ROOM_BYTES)
    + CARRY_READ_MAX_SECS;

// Checked at compile time: a recovery reads on for more than one round.
const _: () = assert!(RECOVERY_READ_ON_MAX_SECS > CARRY_READ_MAX_SECS);

/// How many readings of CARRY_READ_MAX_SECS a recovery makes of the
/// personal channel of the change it recovers from at each relay, at most
/// (decision 2026-10-17 §3.2): each round asked of a relay is one of its
/// own, whether it hands part of the channel or says that its connection
/// changed, so that what one relay does never costs another a reading, and
/// there are this many rounds at most. The bound is counted in readings and
/// not in seconds since the first round, so that what a reading takes
/// beyond its CARRY_READ_MAX_SECS (a page in flight at its end, the handing
/// of what it read to the command) never costs the reading that reaches a
/// channel at its cap. Derived: as many readings as fit in
/// RECOVERY_READ_ON_MAX_SECS.
pub const RECOVERY_READ_ON_READS: u64 = RECOVERY_READ_ON_MAX_SECS / CARRY_READ_MAX_SECS;

/// How much of the personal channel a relay has to hand in one reading for
/// a recovery to read on there (decision 2026-10-17 (recovery), rule
/// 14.6). One that hands less would not come to the end of a channel at its
/// cap in RECOVERY_READ_ON_READS readings, by far: it stalls, or hands the
/// same entries again, which count once.
/// Derived: a quarter of what a relay that hands what it may hands in a
/// reading, PUSH_BYTES_PER_PEER_PER_MINUTE in each of its two minutes.
pub const RECOVERY_READ_ON_MIN_BYTES: u64 =
    PUSH_BYTES_PER_PEER_PER_MINUTE * (CARRY_READ_MAX_SECS / 60) / 4;

/// How long a recovery reads the phrase's own channel at the relays, at
/// most (decision 2026-10-17 (recovery), rule 14.6). It holds the change
/// entries of MAX_CHANGE_HEADS heads at most, a page each, and mostly one.
/// Derived: the wait of a device that wakes, WAKE_WAIT_SECS, which is how
/// long a relay that answers at all has had to answer.
pub const RECOVERY_PHRASE_READ_SECS: u64 = WAKE_WAIT_SECS;

// Checked at compile time: no reading of a command is longer than a carry
// may read, which the command waits for.
const _: () = assert!(RECOVERY_PHRASE_READ_SECS <= CARRY_READ_MAX_SECS);

/// How many words of a key's fingerprint name a removed key at `cordelia
/// sync carry --from` (decision 2026-10-04 §7.3): the first six, which is
/// 66 bits. A statement lists removed keys bare, so a machine that never
/// knew a device has no label for it.
pub const CARRY_FROM_WORDS: usize = 6;

/// The label under which the phrase's signing key signs a person's word
/// for a carry (decision 2026-10-04 §7.3, §9): which name, which keys
/// that do not count, and which files above a version that is held. A
/// signature under it is no statement and no entry.
pub const LABEL_CARRY_WORD: &[u8] = b"cordelia v2 carry word";

/// How long a person's word for a carry stands (decision 2026-10-04
/// §7.3): ten minutes from when the phrase signed it. The command hands
/// it to the node at once; a word that is found later is no word.
pub const CARRY_WORD_SECS: i64 = 10 * 60;

/// How long a read of a channel of the device's own stands, from the end
/// of its last round, on the node's monotonic clock (decision 2026-10-17
/// §4.2, §5.2): the read that `cordelia sync unmap` shows, for the
/// `discard` that follows it. A read older than this is kept no more.
/// Derived: as long as a word of the phrase for a carry stands. It is a
/// `u64`: it bounds a `Duration`, where CARRY_WORD_SECS is compared with a
/// time in seconds of the wall clock.
pub const LET_GO_READ_STANDS_SECS: u64 = CARRY_WORD_SECS as u64;
const _: () = assert!(CARRY_WORD_SECS > 0);

/// How often a command that was typed the phrase makes its proofs again
/// for one channel, at most (decision 2026-10-04 §16): a proof holds on
/// the connection whose session it was made over, and where the node
/// says that a connection has changed since, the command asks for the
/// sessions again and makes the proofs anew. After the second time it
/// says which relay it could not read.
pub const CARRY_PROOFS_MADE_AGAIN: usize = 2;

/// The label under which the key of one run of a command signs a batch
/// of versions that it hands the node on the phrase's word (decision
/// 2026-10-04 §16): the batch's number, and the hash of its versions as
/// they are handed. The word names that key, and the command makes it
/// for the one run: a signature under this label is no word, no
/// statement and no entry.
pub const LABEL_CARRY_BATCH: &[u8] = b"cordelia v2 carry batch";

/// The most bytes of entries that the node hands a command in one answer
/// (decision 2026-10-04 §7.3, §9), where the command reads a channel
/// whose secret the node does not hold: a channel may hold more than one
/// answer of the local API carries, so it is handed a part at a time. An
/// entry over the bound is handed alone.
/// Derived: half of what one message of the wire holds, MAX_MESSAGE_BYTES.
pub const CARRY_PART_MAX_BYTES: usize = MAX_MESSAGE_BYTES as usize / 2;

/// The most bytes of one request's body that the local API of a device
/// reads as JSON (decision 2026-10-04 §16): a body over it is refused,
/// and is not read. What a command hands the node in one request is
/// sized against this ([`CARRY_HANDED_MAX_BYTES`]).
pub const LOCAL_API_BODY_MAX_BYTES: usize = 2 * 1024 * 1024;

/// The most bytes of versions that a command hands the node in one
/// request (decision 2026-10-04 §7.3): each version counted as it is
/// written in the request's body, with its chain, and with its name and
/// its text as they are escaped there. A version over the bound is
/// handed alone.
/// Derived: a quarter of LOCAL_API_BODY_MAX_BYTES. A batch within the
/// bound, and one version alone of the largest size that an entry holds,
/// escaped as far as a text can be, each fit a request's body beside the
/// word and the batch's signature.
pub const CARRY_HANDED_MAX_BYTES: usize = LOCAL_API_BODY_MAX_BYTES / 4;

/// The most names a recovery carries (decision 2026-10-04 §9; decision
/// 2026-10-17 (recovery), rule 14.15): a device that is gone listed names
/// too, and can have listed any number of its own. The names it leaves are
/// named.
/// Derived: half of MAX_CHANNELS_PROVED_ON_A_CONNECTION. The new machine
/// proves the channel of each name that it holds on each connection. The
/// other half is for its other channels, and for what it reads of the
/// generations that were left.
pub const RECOVERY_MAX_NAMES: usize = MAX_CHANNELS_PROVED_ON_A_CONNECTION / 2;

/// The most devices a recovery shows at its prompt, of the statement's
/// and of those added since (decision 2026-10-04 §9). Beyond it the
/// command says how many it could not show, and the look takes nothing
/// from those.
pub const RECOVERY_MAX_DEVICES_SHOWN: usize = 256;

/// The most secrets of generations before its own that a machine which
/// recovers is handed, and keeps as a device keeps a secret it left
/// (decision 2026-10-04 §3, §9): the one of the generation it recovered
/// from, and as many before it as a change entry gives the phrase.
/// Derived: MAX_EARLIER_SECRETS and one.
pub const RECOVERY_MAX_LEFT_SECRETS: usize = MAX_EARLIER_SECRETS + 1;

// ── Messages between your own agents (decision 2026-10-09) ──────────

/// The label that the messages channel's secret is derived under, from
/// the person secret (decision 2026-10-09 §2.1). A label of its own, and
/// not a name under LABEL_OWN, so that no place which lists names has to
/// pass over one.
pub const LABEL_AGENT_MESSAGES: &[u8] = b"cordelia v2 messages";

/// The label that a message's ID is hashed under (decision 2026-10-09
/// §2.2): the first 16 bytes of SHA-256 of this label, the signer's key
/// and the value.
pub const LABEL_AGENT_MESSAGE_ID: &[u8] = b"cordelia v2 message id";

/// The label that a mark in a device's list of what its agents read is
/// hashed under (decision 2026-10-09 §2.2): the first 16 bytes of SHA-256
/// of this label, the message's ID and the name of the agent that read it.
pub const LABEL_AGENT_MESSAGE_READ: &[u8] = b"cordelia v2 message read";

/// The first part of the name of a message, or of the entry that clears
/// one (decision 2026-10-09 §2.2): the sender's key follows it, as a
/// device's key is written, then `/` and the slot's place in its ring.
pub const AGENT_MESSAGE_PREFIX: &str = "msg/";

/// The first part of the name of a device's list of what its agents read
/// (decision 2026-10-09 §2.2, §2.4): the device's key follows it.
pub const AGENT_MESSAGE_READ_PREFIX: &str = "read/";

/// The first part of the name of a device's list of what a person read on
/// it (decision 2026-10-25, rule 1): the device's key follows it. With a
/// key it is 77 bytes, the longest name that the channel's value is sized
/// by (`AGENT_MESSAGE_VALUE_BYTES`), so the size does not change.
pub const AGENT_MESSAGE_PERSON_PREFIX: &str = "person/";

/// The first part of the name of a device's list of the bounds a person
/// set on it (decision 2026-10-25, rule 2): the device's key follows it,
/// 75 bytes in all.
pub const AGENT_MESSAGE_PAIR_BOUNDS_PREFIX: &str = "hold/";

/// How many slots a device has for its messages (decision 2026-10-09
/// §2.3), how many numbers of one signer are live at a reader (§2.5), and
/// how many places a reader gives one signer in an hour (§6). With its
/// four lists (of what its agents read, of what a person read on it, of
/// the bounds a person set on it, decision 2026-10-25, and of the shared
/// messages it read, `sread/`, decision 2026-10-10), a device has 68
/// slots of the messages channel, and 64 devices' are within what a relay
/// holds of one channel. It is above the device's hourly limit, so an
/// honest device's hour of messages is never overwritten within the hour.
/// It is also the highest bound a person can set for a pair (decision
/// 2026-10-25, rule 2): one lap of a device's ring, above which a bound
/// stops no loop between two agents of one device.
pub const AGENT_MESSAGE_RING: usize = 64;

/// The content of every entry of the messages channel, whatever it holds
/// (decision 2026-10-09 §2.2): one size class, so that a relay learns no
/// length, and a slot that is written again is never larger.
pub const AGENT_MESSAGE_CONTENT_BYTES: usize = 2048;

/// The value of every entry of the messages channel: a message, the entry
/// that clears one, or a list (decision 2026-10-09 §2.2).
/// Derived: AGENT_MESSAGE_CONTENT_BYTES, less the seal
/// (ITEM_SEAL_OVERHEAD_BYTES), less the 7 bytes of an entry's form around
/// its name and value (the name's length, the value's kind and length,
/// and the chain's count), less the longest name: `msg/`, a key as it is
/// written (70 bytes), `/` and two digits. So every entry of the channel
/// seals at the one size through `Entry::seal` as it is.
pub const AGENT_MESSAGE_VALUE_BYTES: usize = AGENT_MESSAGE_CONTENT_BYTES
    - ITEM_SEAL_OVERHEAD_BYTES
    - 7
    - (AGENT_MESSAGE_PREFIX.len() + 70 + 1 + 2);

/// The most bytes of a message's body that a reader takes (decision
/// 2026-10-09 §2.2): the bound of the form, so that a message from a
/// device of an earlier version, which sent up to this, is still shown.
pub const AGENT_MESSAGE_BODY_MAX_BYTES: usize = 1024;
/// The most bytes of a message's body that a device sends (decision
/// 2026-10-09 §2.2, amended 20 December 2026): a few short sentences, and
/// a link to where the rest is. Below AGENT_MESSAGE_BODY_MAX_BYTES, which
/// a reader still takes.
pub const AGENT_MESSAGE_BODY_SENT_MAX_BYTES: usize = 512;

/// The most bytes of a name in a message's `from` and `to` (decision
/// 2026-10-09 §2.2): a name's own bound, which a test in `cordelia-api`
/// ties to this.
pub const AGENT_MESSAGE_NAME_MAX_BYTES: usize = 200;

/// The bounds of a link's three parts (decision 2026-10-09 §2.2): an
/// owner's and a repository's longest names where links are made, and the
/// digits of a number below 2^32.
pub const AGENT_MESSAGE_LINK_OWNER_MAX_BYTES: usize = 39;
pub const AGENT_MESSAGE_LINK_REPO_MAX_BYTES: usize = 100;
pub const AGENT_MESSAGE_LINK_NUMBER_MAX_DIGITS: usize = 10;

/// The most bytes of a link, `owner/repo#n` (decision 2026-10-09 §2.2).
/// Derived: the three parts at their bounds, with `/` and `#`.
pub const AGENT_MESSAGE_LINK_MAX_BYTES: usize = AGENT_MESSAGE_LINK_OWNER_MAX_BYTES
    + 1
    + AGENT_MESSAGE_LINK_REPO_MAX_BYTES
    + 1
    + AGENT_MESSAGE_LINK_NUMBER_MAX_DIGITS;

/// A message's ID, in bytes (decision 2026-10-09 §2.2): 128 bits, as a
/// link's hash is in a chain.
pub const AGENT_MESSAGE_ID_BYTES: usize = 16;

/// How many hex characters of a message's ID are shown (decision
/// 2026-10-09 §2.2): enough to tell apart the few hundred messages a
/// device holds. A longer prefix is taken where two match.
pub const AGENT_MESSAGE_ID_SHOWN_CHARS: usize = 8;

/// A mark in a device's list of what its agents read, in bytes (decision
/// 2026-10-09 §2.2): 128 bits, as an ID is.
pub const AGENT_MESSAGE_READ_MARK_BYTES: usize = 16;

/// The most marks in a device's list of what its agents read (decision
/// 2026-10-09 §2.2, §2.4). Also the most IDs in its list of what a person
/// read on it, and the most rows of messages it does not hold that a
/// device keeps of each key's lists of a person's reads (decision
/// 2026-10-25, rule 1).
/// Derived: as many as fit in a value after the form's byte and the
/// count's two.
pub const AGENT_MESSAGE_READ_MARKS_MAX: usize =
    (AGENT_MESSAGE_VALUE_BYTES - 1 - 2) / AGENT_MESSAGE_READ_MARK_BYTES;

/// How long a message is shown on a device, from its shown time, and when
/// its sender clears it at the relays (decision 2026-10-09 §7.1): 30 days.
/// Messages are coordination, not a record. Also how long a kept value
/// waits for every relay to take it (§2.3), and how long a device keeps a
/// person's read of a message it does not hold (decision 2026-10-25, rule
/// 1).
pub const AGENT_MESSAGE_KEPT_DAYS: u32 = 30;

/// How far ahead of a sender's clock a `sent` of its own may be and still
/// hold its sending back (decision 2026-10-09 §7.1): ten minutes. A row
/// further ahead is passed over, so a clock that was ahead for a moment
/// does not lock a device out. A reader uses no such bound. Also the
/// clock's margin in `AGENT_MESSAGE_PAIR_BOUND_LISTED_SECS` (decision
/// 2026-10-25, rule 3.5).
pub const AGENT_MESSAGE_AHEAD_MAX_SECS: u64 = 600;

/// The most numbers that one message is sent under (decision 2026-10-09
/// §2.3): a restore a lap behind needs one more, and behind two relays
/// two; four leaves room, and bounds a relay that answers falsely. Also
/// the most revisions of each of a device's lists in a row for a relay's
/// answer of another (decision 2026-10-25, rules 1 and 2).
pub const AGENT_MESSAGE_SENDS_MAX: usize = 4;

/// How long a bound a person sets for a pair holds where `--for` gives
/// none (decision 2026-10-25, rule 2): 8 hours, a working day, so that
/// what is allowed for a task is gone by the next morning.
pub const AGENT_MESSAGE_PAIR_BOUND_SECS: u32 = 28_800;

/// The longest a bound a person sets for a pair holds, and the `for` of a
/// 10 (decision 2026-10-25, rules 2 and 3.3): 7 days, a week away, after
/// which a bound that was forgotten ends by itself.
pub const AGENT_MESSAGE_PAIR_BOUND_MAX_SECS: u32 = 604_800;

/// The shortest `--for` a person can give (decision 2026-10-25, rule 2):
/// one minute, as `--for` is given in whole minutes at the least.
pub const AGENT_MESSAGE_PAIR_BOUND_MIN_SECS: u32 = 60;

/// How long after its `at`, by its own clock, a device lists the latest
/// bound it set for a pair (decision 2026-10-25, rule 3.5): so that every
/// bound it overrode has ended first, with a clock's ten minutes.
/// Derived: AGENT_MESSAGE_PAIR_BOUND_MAX_SECS and
/// AGENT_MESSAGE_AHEAD_MAX_SECS.
pub const AGENT_MESSAGE_PAIR_BOUND_LISTED_SECS: u64 =
    AGENT_MESSAGE_PAIR_BOUND_MAX_SECS as u64 + AGENT_MESSAGE_AHEAD_MAX_SECS;

/// The most messages an honest command sends from one folder in an hour
/// (decision 2026-10-09 §6). A message to every name counts as one.
pub const AGENT_MESSAGES_PER_FOLDER_PER_HOUR: usize = 20;

/// The most messages an honest command sends from one device in an hour,
/// each sending again counted as one (decision 2026-10-09 §6): below the
/// ring, so a device with many folders does not go round its ring before
/// anyone reads.
pub const AGENT_MESSAGES_PER_DEVICE_PER_HOUR: usize = 60;

/// How many messages between two agents that are shown on a device and
/// that no person has read stop that device sending between them
/// (decision 2026-10-09 §6): the usual hold, the bound of every pair
/// until a person sets another, and again when it ends (decision
/// 2026-10-25, rule 3).
pub const AGENT_MESSAGE_PAIR_UNREAD_MAX: usize = 10;

/// The usual hold where `[messages] hold` is not set (the owner's ruling
/// of 24 November 2026): how many messages between two agents that no
/// person has read stop a device sending between them. A node that has
/// not read its configuration, as a test's, holds at
/// AGENT_MESSAGE_PAIR_UNREAD_MAX.
pub const AGENT_MESSAGE_PAIR_HOLD_DEFAULT: usize = 50;

/// How many lines of new messages `cordelia msg summary` prints, and how
/// many IDs its count line lists (decision 2026-10-09 §4.1).
pub const AGENT_MESSAGE_SUMMARY_LINES: usize = 5;

/// The most Unicode scalar values of a subject that is printed (decision
/// 2026-10-09 §4.1).
pub const AGENT_MESSAGE_SUBJECT_CHARS: usize = 80;

/// The most Unicode scalar values of an agent's name in `summary`, in
/// `read` and in `send`'s line (decision 2026-10-09 §4.1): `github.com/`
/// and an owner and a repository of usual lengths.
pub const AGENT_MESSAGE_AGENT_NAME_CHARS: usize = 48;

/// The `schema` of the object that a person's display reads (decision
/// 2026-12-26 (a display), section 2). It goes up where a field goes away
/// or comes to mean something else, and stays where one is added.
pub const AGENT_MESSAGE_DISPLAY_SCHEMA: u32 = 1;

/// How long `cordelia msg summary` has, in all, from the moment it reads
/// its clock (decision 2026-10-09 §4.1): a hook runs on every prompt, and
/// must never hold an agent up.
pub const AGENT_MESSAGE_SUMMARY_WAIT_MS: u64 = 100;

/// How long `summary` waits for a hook's input, and the most of it that
/// it reads (decision 2026-10-09 §4.1). A hook's input is written before
/// the hook is waited on, so it is there at once; the wait is for a busy
/// machine, and an open pipe that nothing writes to holds nothing up.
pub const AGENT_MESSAGE_HOOK_INPUT_WAIT_MS: u64 = 20;
pub const AGENT_MESSAGE_HOOK_INPUT_MAX_BYTES: usize = 65_536;

/// The random bytes of the value that marks one printing of a body
/// (decision 2026-10-09 §4.1): 48 bits that a body written before them
/// cannot guess.
pub const AGENT_MESSAGE_MARKER_BYTES: usize = 6;

/// How often a sender clears its expired messages, and then checkpoints
/// its log (decision 2026-10-09 §2.3, §7.1).
/// Derived: as often as a relay sweeps its unused channels,
/// ENTRY_CHANNEL_SWEEP_INTERVAL_SECS. A body stays at most an hour past
/// its 30 days while its sender is on.
pub const AGENT_MESSAGE_CLEAR_INTERVAL_SECS: u64 = ENTRY_CHANNEL_SWEEP_INTERVAL_SECS;

/// The highest number a message can have (decision 2026-10-09 §2.3): a
/// message's revision is twice its number, and its clearing's one more,
/// which must stay in the bottom half of band 0.
/// Derived: the highest k for which 2k + 1 is below REV_BAND_HALF.
pub const AGENT_MESSAGE_NUMBER_MAX: u64 = REV_BAND_HALF / 2 - 1;

// Checked at compile time (decision 2026-10-09 §6). The largest message:
// the form, the flags, `sent`, the nonce, `thread` and `answers`; `from`
// and `to` behind their lengths with the kind of `to` between them; the
// link behind its length; and the body behind its length.
const _: () = assert!(
    1 + 1
        + 8
        + 16
        + 2 * AGENT_MESSAGE_ID_BYTES
        + (2 + AGENT_MESSAGE_NAME_MAX_BYTES)
        + 1
        + (2 + AGENT_MESSAGE_NAME_MAX_BYTES)
        + (1 + AGENT_MESSAGE_LINK_MAX_BYTES)
        + (2 + AGENT_MESSAGE_BODY_MAX_BYTES)
        <= AGENT_MESSAGE_VALUE_BYTES
);
// The smallest: a name of one byte, every name, no link, a body of one.
const _: () = assert!(
    1 + 1 + 8 + 16 + 2 * AGENT_MESSAGE_ID_BYTES + 3 + 1 + 2 + 1 + 3 <= AGENT_MESSAGE_VALUE_BYTES
);
// A full list. The entry that clears a message is its form's byte and
// the fill.
const _: () = assert!(
    1 + 2 + AGENT_MESSAGE_READ_MARKS_MAX * AGENT_MESSAGE_READ_MARK_BYTES
        <= AGENT_MESSAGE_VALUE_BYTES
);
// With the longest name the entry says 2,020 bytes, and with the seal it
// is the content; with the shortest, `read/` and a key, it is in the same
// class.
const _: () =
    assert!(7 + (AGENT_MESSAGE_PREFIX.len() + 70 + 3) + AGENT_MESSAGE_VALUE_BYTES == 2020);
const _: () = assert!(2020 + ITEM_SEAL_OVERHEAD_BYTES == AGENT_MESSAGE_CONTENT_BYTES);
const _: () = assert!(AGENT_MESSAGE_CONTENT_BYTES.is_power_of_two());
const _: () = assert!(
    (7 + AGENT_MESSAGE_READ_PREFIX.len()
        + 70
        + AGENT_MESSAGE_VALUE_BYTES
        + ITEM_SEAL_OVERHEAD_BYTES)
        .next_power_of_two()
        == AGENT_MESSAGE_CONTENT_BYTES
);
// Every counted device's ring and its four lists, `read/`, `person/` and
// `hold/` (decision 2026-10-25, section 4) and the `sread/` of a shared
// channel (decision 2026-10-10 §6.1), are within one channel at a relay.
const _: () = assert!(
    (MAX_COUNTED_DEVICES * (AGENT_MESSAGE_RING + 4)) as u64
        * entry_cost(AGENT_MESSAGE_CONTENT_BYTES)
        <= MAX_ENTRY_CHANNEL_BYTES_AT_RELAY
);
// The names of a person's reads and of the bounds, with a key, are at most
// the longest name the value is sized by (decision 2026-10-25, section 4).
const _: () =
    assert!(AGENT_MESSAGE_PERSON_PREFIX.len() + 70 <= AGENT_MESSAGE_PREFIX.len() + 70 + 1 + 2);
const _: () =
    assert!(AGENT_MESSAGE_PAIR_BOUNDS_PREFIX.len() + 70 <= AGENT_MESSAGE_PREFIX.len() + 70 + 1 + 2);
// A full list of a person's reads (form 3): its form, its count and 120
// IDs.
const _: () = assert!(
    1 + 2 + AGENT_MESSAGE_READ_MARKS_MAX * AGENT_MESSAGE_ID_BYTES <= AGENT_MESSAGE_VALUE_BYTES
);
// Four bounds of form 4 at the longest names fit, and five do not: the
// form and the count, then for each `a`, the kind, `b`, the bound, `set`,
// `at` and `for` (decision 2026-10-25, rule 2).
const _: () = assert!(
    1 + 1 + 4 * ((2 + AGENT_MESSAGE_NAME_MAX_BYTES) * 2 + 1 + 1 + 8 + 8 + 4)
        <= AGENT_MESSAGE_VALUE_BYTES
);
const _: () = assert!(
    1 + 1 + 5 * ((2 + AGENT_MESSAGE_NAME_MAX_BYTES) * 2 + 1 + 1 + 8 + 8 + 4)
        > AGENT_MESSAGE_VALUE_BYTES
);
// The highest bound fits in its byte; a `for` in its four.
const _: () = assert!(AGENT_MESSAGE_RING <= u8::MAX as usize);
const _: () = assert!(AGENT_MESSAGE_PAIR_UNREAD_MAX <= AGENT_MESSAGE_RING);
const _: () = assert!(AGENT_MESSAGE_PAIR_HOLD_DEFAULT <= AGENT_MESSAGE_RING);
const _: () = assert!(AGENT_MESSAGE_PAIR_BOUND_MIN_SECS < AGENT_MESSAGE_PAIR_BOUND_SECS);
const _: () = assert!(AGENT_MESSAGE_PAIR_BOUND_SECS <= AGENT_MESSAGE_PAIR_BOUND_MAX_SECS);
// An honest device's hour of messages is within one lap of its ring.
const _: () = assert!(AGENT_MESSAGES_PER_DEVICE_PER_HOUR < AGENT_MESSAGE_RING);
// The clearing of the highest number is in the bottom half of band 0.
const _: () = assert!(2 * AGENT_MESSAGE_NUMBER_MAX + 1 < REV_BAND_HALF);

// ── The counters of the scale test (decision 2026-10-22 §1, §7.3) ────

/// The buckets of each histogram of the counters, each an upper bound in
/// microseconds that is a power of two, from 1 µs (2^0) to 16 s (2^24,
/// about 16.8 s); what is longer goes in one bucket more (decision
/// 2026-10-22 §1.2, the lock's wait and hold).
pub const LOAD_HISTOGRAM_BUCKETS: usize = 25;

/// The lengths, in milliseconds, past which a wait or a hold of the lock
/// is counted apart (decision 2026-10-22 §1.2, §7.3): 1 ms, bar 4 (b)'s
/// hold at p99, and 10 ms, bar 4 (a)'s wait at p99, each of which a kind
/// meets where at most 1% of its takes are over it; 5 and 50 ms, the
/// counts of §1.2 and bar 4 (c); 100 ms, a device's waits of bar 5; and
/// 250 ms, which bar 4 (c) holds every write under.
pub const LOCK_COUNTED_OVER_MS: [u64; 6] = [1, 5, 10, 50, 100, 250];

/// The relays that a node counts apart, each by its key (decision
/// 2026-10-22 §1.2): a device's requests to each relay, and the closures
/// of the link to each relay it is set up with or lists. Twice
/// REACHED_WORD_MAX_RELAYS; past it the rest are counted together.
/// Derived: 2 × REACHED_WORD_MAX_RELAYS.
pub const LOAD_RELAYS_COUNTED: usize = 2 * REACHED_WORD_MAX_RELAYS;

/// The median hold of a relay's lock that decision 2026-10-22 §1.4
/// measured: an idle pull, 12 µs.
pub const LOCK_HOLD_MEDIAN_NANOS: u64 = 12_000;

/// The most that timing one take of the lock may cost (decision
/// 2026-10-22 §1.1, rule 5): under it, every take is timed.
/// Derived: 1% of LOCK_HOLD_MEDIAN_NANOS.
pub const LOCK_TIMING_COST_MAX_NANOS: u64 = LOCK_HOLD_MEDIAN_NANOS / 100;

// The largest bucket is 16 s and more (decision 2026-10-22 §1.2): 2^24 µs
// is over 16 s, and 2^23 µs is not.
const _: () = assert!(1u64 << (LOAD_HISTOGRAM_BUCKETS - 1) >= 16_000_000);
const _: () = assert!(1u64 << (LOAD_HISTOGRAM_BUCKETS - 2) < 16_000_000);

// ── The checks that passed, remembered (parameter-rationale.md §16) ──

/// The label under which a signature that held is remembered: a hash of
/// this label, the key, the length of the message, the message and the
/// signature. Each kind of thing remembered has a label of its own, so that
/// no two kinds are ever one hash. It is of this program's memory alone:
/// nothing is sent, stored or signed under it, or under the two after it.
pub const LABEL_REMEMBERED_SIGNATURE: &[u8] = b"cordelia remembered signature";

/// The label under which a usable public key is remembered: a hash of this
/// label and the key.
pub const LABEL_REMEMBERED_KEY: &[u8] = b"cordelia remembered key";

/// The label under which a channel's ID is remembered: a hash of this label
/// and the channel's secret.
pub const LABEL_REMEMBERED_CHANNEL: &[u8] = b"cordelia remembered channel";

/// The label under which the ID of an entry is remembered: a hash of this
/// label and every part of the entry but its content, both its signatures
/// among them.
pub const LABEL_REMEMBERED_ENTRY: &[u8] = b"cordelia remembered entry";

/// The signatures that held, remembered by a hash each while the program
/// runs, so that the same one is not checked again. Where there is no room
/// for one more, all are dropped, and each is checked again when asked.
/// Derived: seven eighths of 2^14, as many as a table of 2^14 places takes:
/// about 540 KB.
pub const SIGNATURES_REMEMBERED: usize = (1 << 14) / 8 * 7;

/// The usable public keys remembered so, each with its X25519 form: the
/// keys of devices, and the IDs of channels, which are keys.
/// Derived: seven eighths of 2^12, as many as a table of 2^12 places takes:
/// about 270 KB.
pub const KEYS_REMEMBERED: usize = (1 << 12) / 8 * 7;

/// The channel IDs remembered so, each by a hash of the channel's secret.
/// Derived: seven eighths of 2^10, as many as a table of 2^10 places takes:
/// about 70 KB.
pub const CHANNEL_IDS_REMEMBERED: usize = (1 << 10) / 8 * 7;

/// The IDs of entries remembered so: those of the change entries that a
/// device keeps, of which there are eight at the most.
/// Derived: seven eighths of 2^4, as many as a table of 2^4 places takes:
/// about 1 KB.
pub const ENTRY_IDS_REMEMBERED: usize = (1 << 4) / 8 * 7;

/// The long contents of entries whose SHA-256 is remembered so, each by its
/// very bytes: the change entries that a device keeps, of which there are eight
/// at the most, and as many long files again. The one asked for longest ago
/// goes first.
/// Derived: at most CHANGE_ENTRY_BYTES each, 1 MB in all.
pub const CONTENTS_REMEMBERED: usize = 16;

/// The shortest content that is remembered so: a change entry of the old
/// layout. To hash a shorter one costs little.
pub const LONG_CONTENT_BYTES: usize = OLD_CHANGE_ENTRY_BYTES;

/// The most seconds between two writes of a sync cycle's report to the
/// database while the node runs, where the cycles say the same: a report
/// that says something else is written at once. So after a restart the last
/// cycle's time is at most this much older than it was.
pub const SYNC_REPORT_WRITE_SECS: i64 = 60;

/// How long `cordelia menu --json` waits for the node, in milliseconds, for
/// everything that it asks together (cordelia-node#50). What did not come by
/// then is left out, and the menu says that the node is busy. A bar gives
/// the command 2 seconds.
/// Derived: the 1.5 seconds that the whole answer may take, less a quarter
/// of a second for the command's own start and work.
pub const MENU_ASKS_MILLIS: u64 = 1_250;

/// The most rows of one list in the menu: one more then opens the whole
/// list in a terminal (cordelia-node#50).
pub const MENU_LIST_ROWS: usize = 50;

/// The most characters of a name or a path in a row of the menu: a longer
/// one is cut in its middle.
pub const MENU_NAME_CHARS: usize = 64;

/// How long a folder is held by the never-sync list before git is asked
/// again, where it did not say which project the folder is
/// (cordelia-node#50); and how long what a Claude Code folder records is
/// kept. Where git answered, it is asked again once the repository's
/// configuration file has changed, or after NEVER_REMOTES_STAND_SECS.
pub const NEVER_ASKED_AGAIN_SECS: u64 = 30;

/// How long what git said of a repository's remotes stands for the never-sync
/// list, where its configuration file is as it was (cordelia-node#50): that
/// file can read others, and so can the person's own.
pub const NEVER_REMOTES_STAND_SECS: u64 = 3600;

/// For how long, in seconds, a personal node gives again an answer to a
/// status that it worked out, while no row of its database has changed and
/// nothing else that the answer is made of but the clock. So an age or an
/// uptime in it is this much old at the most.
pub const STATUS_ANSWER_KEPT_SECS: u64 = 2;

/// For how long, in seconds, a personal node gives again three parts of a
/// status that it worked out (what waits at the relays, the messages and the
/// shared channels), while no row of its database has changed and nothing else
/// that they are made of but the clock. So what the clock alone changes in them
/// is this much late at the most, and STATUS_ANSWER_KEPT_SECS more.
pub const STATUS_PARTS_STAND_SECS: u64 = 60;

/// The statements that a connection to the database keeps prepared, by
/// their text: SQLite would work each out again at each read. Past it the
/// one that was used longest ago goes.
pub const STATEMENTS_KEPT_PREPARED: usize = 128;

// Every key of every shared channel that a device can hold is remembered
// at once, with as many again for its own channels and devices.
const _: () = assert!(KEYS_REMEMBERED >= 2 * SHARED_MAX_CHANNELS * SHARED_MAX_KEYS);
// Both signatures of one entry of each of those keys are, and more than
// as many again.
const _: () = assert!(SIGNATURES_REMEMBERED >= 2 * 2 * SHARED_MAX_CHANNELS * SHARED_MAX_KEYS);

// ── A shared channel, for messages between people (decision 2026-10-10) ─

/// The label a shared channel's secret is derived under, from its seed
/// (decision 2026-10-10 §2.1): the `info` is this label and the hash of the
/// card's relays ([`LABEL_SHARED_RELAYS`]). No seed gives the secret of a
/// channel of anyone's own, and no person secret a shared channel's.
pub const LABEL_SHARED: &[u8] = b"cordelia v2 shared";

/// The label a card's list of relays is hashed under (decision 2026-10-10
/// §2.1): SHA-256 of this label and the list in its one form. A card with
/// other relays is another channel.
pub const LABEL_SHARED_RELAYS: &[u8] = b"cordelia v2 relays";

/// The label of a share pair channel's secret (decision 2026-10-10 §3.1).
/// The two devices' public keys follow it, the lower first, as they follow
/// [`LABEL_PAIR`]: a channel of its own kind, so that a share is never read
/// where a hand-over is looked for, nor a hand-over where a share is.
pub const LABEL_SHARE_PAIR: &[u8] = b"cordelia v2 share pair";

/// The label a new seed is sealed to each key that stays under, when a
/// channel is made anew (decision 2026-10-10 §7): the old channel's ID and
/// the new one's follow it. What is sealed to a key for any other use does
/// not open as a new seed, nor a seed for one channel as another's.
pub const LABEL_ANEW_SEAL: &[u8] = b"cordelia v2 anew seal";

/// The label that a mark of a shared message sent by an agent of the
/// person's is hashed under (decision 2026-10-10 §6.1): the first 16 bytes
/// of SHA-256 of this label, the channel's ID, the message's ID and the
/// sending agent's name.
pub const LABEL_SHARED_SENT: &[u8] = b"cordelia v2 message sent";

/// The label under which a device signs an act in its list in the personal
/// channel (decision 2026-10-10 §3.4): its device key signs this label, the
/// item's kind and every other field of the item.
pub const LABEL_SHARED_ACT: &[u8] = b"cordelia v2 act";

/// A shared channel's seed, in bytes (decision 2026-10-10 §2.1): as every
/// secret of a channel. It comes from the operating system's random source,
/// and nothing derives one.
pub const SHARED_SEED_BYTES: usize = 32;

/// The most relays a shared channel lives at (decision 2026-10-10 §2.1,
/// §8.5): the person's own channels are carried by two relays by default,
/// so that losing one stops nothing.
pub const SHARED_MAX_RELAYS: usize = 2;

/// The most shared channels a person holds (decision 2026-10-10 §3.4,
/// §8.5). It sets a device's store, the bytes of reading again and the
/// requests of a pass; thirty-two waits on the rules of places.
pub const SHARED_MAX_CHANNELS: usize = 16;

/// The most drops a device's list keeps, apart from the places of its
/// channels (decision 2026-10-10 §3.4): four times the places.
pub const SHARED_MAX_DROPPED: usize = 64;

/// The most subscriptions a person's agents hold (decision 2026-10-10
/// §3.4, §4.1).
pub const SHARED_MAX_SUBSCRIPTIONS: usize = 32;

/// The most labels of keys a person keeps (decision 2026-10-10 §3.4): as
/// many as the keys a channel shows, 48 (decision 2026-12-16 (post-quantum
/// seals), rule 15).
/// Derived: SHARED_MAX_KEYS.
pub const SHARED_MAX_LABELS: usize = SHARED_MAX_KEYS;

/// The most bytes of a label that a person gives a key (decision 2026-10-10
/// §5.2).
/// Derived: a device's label in a statement, MAX_DEVICE_LABEL_BYTES.
pub const SHARED_LABEL_MAX_BYTES: usize = MAX_DEVICE_LABEL_BYTES;

/// What every act in a device's list carries beside its item (decision
/// 2026-10-10 §3.4): its time, its count, its maker's key and its maker's
/// signature.
const SHARED_ACT_BYTES: usize = 8 + 8 + 32 + 64;

/// The most a device's list in the personal channel takes, at every bound
/// (decision 2026-10-10 §3.4).
/// Derived from the bounds above and the widths of the form: the form;
/// then each part, a count of one byte and its items. A
/// filing is the channel's ID, the card (the seed, and the relays behind
/// their count), the name behind a length of one byte, and how it came (a
/// byte, and a key or a channel's ID); a drop is a channel's ID; a
/// subscription is the channel's ID, the agent's name behind a length of
/// one byte, and its state; a label is a key, and the label behind a
/// length of two bytes, as a statement writes one. Each carries its act.
pub const SHARED_LIST_MAX_VALUE_BYTES: usize = 1
    + 1
    + SHARED_MAX_CHANNELS
        * (32
            + (SHARED_SEED_BYTES + 1 + SHARED_MAX_RELAYS * 32)
            + (1 + AGENT_MESSAGE_NAME_MAX_BYTES)
            + (1 + 32)
            + SHARED_ACT_BYTES)
    + 1
    + SHARED_MAX_DROPPED * (32 + SHARED_ACT_BYTES)
    + 1
    + SHARED_MAX_SUBSCRIPTIONS * (32 + (1 + AGENT_MESSAGE_NAME_MAX_BYTES) + 1 + SHARED_ACT_BYTES)
    + 1
    + SHARED_MAX_LABELS * (32 + (2 + SHARED_LABEL_MAX_BYTES) + SHARED_ACT_BYTES);

/// The latest time, in seconds since 1970, that an act may say, and the
/// highest count an item may say (decision 2026-10-10 §3.4): 2^40, some
/// 34,000 years from 1970. A new act is never dated above it, and at this
/// time alone the count orders acts.
pub const SHARED_ACT_TIME_MAX: u64 = 1 << 40;

/// The most keys a device shows in one shared channel, and the most that
/// stay when it is made anew (decision 2026-10-10 §2.4, §6.3, §7; decision
/// 2026-12-16 (post-quantum seals), rule 15): 48. What 48 keys write, a
/// ring of messages and an anew record of 64 KB each, is 12.0 MiB of a
/// channel's 16 at a relay; 64 is over. No longer tied to a person's
/// devices that count, which are 32.
pub const SHARED_MAX_KEYS: usize = 48;

/// The most rows a device keeps, in a shared channel's table of keys, of
/// keys that store nothing (decision 2026-10-10 §6.3). A key that stores an
/// entry always keeps its row: at most 5,461 that the person does not know,
/// and 128 that the person does.
pub const SHARED_KEYS_KEPT: usize = 1_024;

/// The most bytes a relay hands the shared pass of a device in a minute
/// (decision 2026-10-10 §8.4), so that the device's own channels always
/// have three quarters of what a relay hands it.
/// Derived: a quarter of PUSH_BYTES_PER_PEER_PER_MINUTE.
pub const SHARED_BYTES_PER_MINUTE: u64 = PUSH_BYTES_PER_PEER_PER_MINUTE / 4;

/// The most entries of a shared channel that one step of a take-out takes
/// out of a device's store under one hold of the device's lock (decision
/// 2026-10-10 §6.3, "in steps"): the entries of one key, its 64 slots of
/// messages and its anew record, so that a step takes a key's entries out
/// with the revisions its row keeps, and never splits a key. That is at
/// most 214,016 bytes as a relay counts them, overwritten under
/// `secure_delete`: some milliseconds, far below the 100 ms of the scale
/// test's bar 5 (decision 2026-10-22). A drop, a move, a key that stops
/// being known and a quiet key each take their entries out a step at a
/// time, the lock let go between steps.
/// Derived: AGENT_MESSAGE_RING + 1.
pub const SHARED_TAKE_OUT_STEP_ENTRIES: usize = AGENT_MESSAGE_RING + 1;

/// How often a device reads a shared channel again from its start, at most
/// (decision 2026-10-10 §6.3, §8.4): once a day. One asked for within the
/// day begins when the day is up.
pub const SHARED_READ_AGAIN_SECS: u64 = 24 * 60 * 60;

/// How long, at most, the entries of a shared channel a device moved from
/// wait in its store for the offer it wrote there to be at each relay of
/// the old card (decision 2026-10-10 §7, §6.3): the pass pushes the offer
/// alone until each relay answers that it holds it, and the entries are
/// then taken out as of any channel moved from. A relay of the card that
/// is not one of the device's own never answers, and the entries go at the
/// end of this time. Derived: AGENT_MESSAGE_KEPT_DAYS, in seconds, as a
/// quiet key is let go.
pub const SHARED_OFFER_DELIVERED_SECS: u64 = AGENT_MESSAGE_KEPT_DAYS as u64 * 24 * 60 * 60;

/// How long, at most, `cordelia shared reset` and the end of a removal wait
/// for each relay that the device is connected to to answer the push of a
/// reset's offer, or for one to store it (decision 2026-10-24 (removal),
/// rule 23): the minute in which the share of what the shared pass pushes
/// comes free, a pass, and five seconds for the answer. A push that no relay
/// has answered by then is not said to be refused.
pub const SHARED_OFFER_ANSWER_WAIT_SECS: u64 = 75;

/// How many requests the shared pass makes of one relay in a minute, at
/// most, on a counter of its own (decision 2026-10-10 §8.4). With the
/// device's own, OWN_ENTRY_REQUESTS_PER_MINUTE, and its shows of a minute,
/// it is within what a relay allows a connection: 2,250 + 72 + 600 = 2,922
/// of 3,000.
pub const SHARED_REQUESTS_PER_MINUTE: u32 = 600;

/// The most bytes the shared pass pushes to one relay in a minute (decision
/// 2026-10-10 §8.4), so that the device's own channels always have three
/// quarters of what the device pushes.
/// Derived: a quarter of OUTBOX_BYTES_PER_MINUTE.
pub const SHARED_PUSH_BYTES_PER_MINUTE: u64 = OUTBOX_BYTES_PER_MINUTE / 4;

/// How many words of a key's fingerprint show another person's device
/// (decision 2026-10-10 §3.2, §5.3): six, which is 66 bits. A search over
/// keys made to match them costs some 2^26 times more than one to match
/// the 40 bits of eight characters of a key: costly, not impossible.
pub const SHARED_KEY_WORDS_SHOWN: usize = 6;

/// The content of a device's anew record in a shared channel, an offer or
/// empty (decision 2026-10-10 §2.3, §7): one size class, so that an offer
/// written over the empty record is never larger. 64 KB (decision
/// 2026-12-16 (post-quantum seals), rule 15): an offer seals the new seed
/// to each key that stays in a hybrid seal of 1,180 bytes, 58,283 bytes at
/// 48 keys.
pub const SHARED_ANEW_CONTENT_BYTES: usize = 64 * 1024;

/// The first part of the name of a device's anew record in a shared
/// channel (decision 2026-10-10 §2.3): the device's key follows it, as a
/// device's key is written.
pub const SHARED_ANEW_PREFIX: &str = "anew/";

/// The value of an anew record (decision 2026-10-10 §2.3).
/// Derived: the most an entry's name and value may be together
/// (MAX_ENTRY_NAME_AND_VALUE_BYTES), less its name: `anew/` and a key as
/// it is written (70 bytes). So it seals at its one size,
/// SHARED_ANEW_CONTENT_BYTES, through `Entry::seal` as it is: 61,365
/// bytes, of which an offer's fields take 60,707 at 50 keys.
pub const SHARED_ANEW_VALUE_BYTES: usize =
    MAX_ENTRY_NAME_AND_VALUE_BYTES - (SHARED_ANEW_PREFIX.len() + 70);

/// The first part of the name of a share in a share pair channel (decision
/// 2026-10-10 §3.1): the channel's ID follows it, in hex.
pub const SHARE_PREFIX: &str = "share/";

/// The content of a share (decision 2026-10-10 §3.1; decision 2026-12-16
/// (post-quantum seals), rule 15): 2 KB. The card it hands is sealed to
/// the taker in a hybrid seal.
pub const SHARE_CONTENT_BYTES: usize = 2048;

/// The value of a share (decision 2026-10-10 §3.1).
/// Derived: SHARE_CONTENT_BYTES, less the seal, less the 7 bytes of an
/// entry's form, less its name: `share/` and a channel's ID in hex (64
/// bytes). 1,943 bytes, of which 1,286 are used.
pub const SHARE_VALUE_BYTES: usize =
    SHARE_CONTENT_BYTES - ITEM_SEAL_OVERHEAD_BYTES - 7 - (SHARE_PREFIX.len() + 2 * 32);

/// The most a card takes (decision 2026-10-10 §2.1): its seed, and two
/// relays behind their count.
pub const SHARED_CARD_MAX_BYTES: usize = SHARED_SEED_BYTES + 1 + SHARED_MAX_RELAYS * 32;

/// The card a share hands, sealed to the taker (decision 2026-12-16
/// (post-quantum seals), rules 1, 2 and 15): a hybrid seal of the card,
/// filled with zeros to its largest, so that every share's seal is of one
/// size whatever its card.
pub const SHARE_SEALED_CARD_BYTES: usize = HYBRID_SEAL_OVERHEAD_BYTES + SHARED_CARD_MAX_BYTES;

/// The first part of the name, in the messages channel, of a device's list
/// of the shared messages its agents read and sent (decision 2026-10-10
/// §6.1): the device's key follows it.
pub const SHARED_READ_PREFIX: &str = "sread/";

/// The first part of the name, in the personal channel, of a device's list
/// of shared channels, subscriptions and labels (decision 2026-10-10 §3.4):
/// the device's key follows it, and only its own entry there is its list.
pub const PERSONAL_SHARED_PREFIX: &str = "shared/";

/// The first part of the name, in the personal channel, of the entry that
/// a device which knows of a removal writes beside a channel it makes with
/// `shared new` (decision 2026-10-24 (removal), rule 25, amended 13
/// November): the channel's ID follows it, in hex. It names the change the
/// device follows, and is not carried to the next change.
pub const PERSONAL_MADE_PREFIX: &str = "made/";

/// The value of that entry: the number of the change the device follows,
/// as eight bytes big-endian, and its hash.
/// Derived: 8 + STATEMENT_HASH_BYTES.
pub const PERSONAL_MADE_VALUE_BYTES: usize = 8 + STATEMENT_HASH_BYTES;

// Checked at compile time: the entry, with its name, is one content of the
// smallest size, so that it is counted in the personal channel's room as a
// word is.
const _: () = assert!(
    ITEM_SEAL_OVERHEAD_BYTES
        + 2
        + PERSONAL_MADE_PREFIX.len()
        + 2 * 32
        + 1
        + 2
        + PERSONAL_MADE_VALUE_BYTES
        + 2
        <= MIN_ENTRY_CONTENT_BYTES
);

// ── A repository's list (decision 2026-11-06 (joining)) ─────────────

/// The most bytes of a repository's `.cordelia/members` that a device
/// reads (decision 2026-11-06 (joining), rule 1): 16 KiB, room for the
/// channel line with a long `without`, and 64 devices with their labels.
/// A larger file is not read, and the last list read stands.
pub const MEMBERS_FILE_MAX_BYTES: usize = 16_384;

/// The most bytes of the channel line that a reset prints for a list
/// (decision 2026-11-06 (joining), rule 5): half of a list, so that the
/// other half has room for the lines of its devices. Past it the line names
/// no more of the keys left out, and the reset says how many it does not.
pub const MEMBERS_LINE_MAX_BYTES: usize = MEMBERS_FILE_MAX_BYTES / 2;

// Checked at compile time: the lines of as many devices as a list may name,
// each a key of 70 characters, a space, the longest label and an end of
// line, fit beside the longest channel line and its end of line.
const _: () = assert!(
    MEMBERS_LINE_MAX_BYTES + 1 + SHARED_MAX_KEYS * (70 + 1 + MEMBERS_LABEL_MAX_CHARS + 1)
        <= MEMBERS_FILE_MAX_BYTES
);

/// The longest label a device's line may give (rule 1): 32 characters of
/// `a-z`, `0-9`, `.`, `_` and `-`.
pub const MEMBERS_LABEL_MAX_CHARS: usize = 32;

/// How long git is given to end after TERM, where a read of a clone has
/// not ended within `STREAM_TIMEOUT_SECS`, before its process group is
/// killed (decision 2026-11-06 (joining), rule 3): git ends on TERM in
/// well under this.
pub const MEMBERS_GIT_TERM_SECS: u64 = 2;

/// How often the node reads each list it follows (decision 2026-11-06
/// (joining), rules 3 and 4): every ten minutes, at its start, and when a
/// person follows a repository. As `RELAY_ASK_AGAIN_SECS`: a join waits
/// about ten minutes on each side once the list is read, one for the
/// member's device to hand the channel over and one for the new member's
/// to take it.
pub const MEMBERS_READ_INTERVAL_SECS: u64 = 600;

/// How old the last read of a list that counted may be before the status
/// no longer says the repository in one line (decision 2026-11-06
/// (joining), rule 7): two read intervals. Its lines then show, with how
/// long ago it was read. A test that lowers the read interval does not
/// lower this.
pub const MEMBERS_READ_OVERDUE_SECS: u64 = 2 * MEMBERS_READ_INTERVAL_SECS;

/// How many listed keys the node hands a repository's channel to at each
/// read (decision 2026-11-06 (joining), rule 4.2): the next four in the
/// list's order. Derived: a share lives for two reads, so at most
/// `MAX_TYPED_KEYS` of the node's wait at once, and a device that is off
/// for days holds no place.
pub const MEMBERS_HANDED_AT_ONCE: usize = MAX_TYPED_KEYS / 2;

/// The most keys the node typed at reads of repositories' lists that one
/// whole pass asks the relays for, across every repository the device
/// follows (decision 2026-11-06 (joining), rule 4.4): the rest are asked
/// for at the passes after, each within the hour of its read. A device
/// follows 16 repositories at most (`SHARED_MAX_CHANNELS`), of 64 keys
/// each, so a thousand keys can be typed at once, and each asking is a
/// proof and a pull of a share pair channel, so six passes a minute ask
/// 384 at most: with the shared pass's first pages and proofs and the
/// person's own typings, 592 of `SHARED_REQUESTS_PER_MINUTE`. A list's 64
/// keys are asked for in two passes.
pub const MEMBERS_ASKED_PER_PASS: usize = 32;

/// The characters of a commit that the status and its line show (decision
/// 2026-11-06 (joining), rule 7): the start of its hex, as git's own short
/// form is. Twelve tell commits apart in any repository a team shares;
/// `--json` gives the whole commit.
pub const MEMBERS_COMMIT_SHOWN_CHARS: usize = 12;

/// The labels of a list's members that the plain status shows of each
/// repository before "and <n> more" (rule 7), and of the keys new on the
/// list at a commit (rule 4.5): `--json` and `shared list` give each.
pub const MEMBERS_LABELS_SHOWN: usize = 6;

// Checked at compile time (decision 2026-10-10 §14). The largest card is
// the seed and two relays behind their count: with the form, the time and
// the key it is for, it fits a share; and it fits an anew record, whose
// largest offer, the form, the time, the new ID, the relays, a count and
// a seal for each key that stays, fits too.
const _: () = assert!(1 + 8 + 32 + SHARE_SEALED_CARD_BYTES <= SHARE_VALUE_BYTES);
const _: () = assert!(1 + 8 + 32 + SHARE_SEALED_CARD_BYTES == 1286);
const _: () = assert!(SHARE_VALUE_BYTES == 1943);
const _: () = assert!(SHARED_CARD_MAX_BYTES <= SHARED_ANEW_VALUE_BYTES);
const _: () = assert!(
    1 + 8 + 32 + (1 + SHARED_MAX_RELAYS * 32) + 1 + SHARED_MAX_KEYS * (32 + SEALED_SECRET_BYTES)
        == 58_283
);
const _: () = assert!(
    1 + 8 + 32 + (1 + SHARED_MAX_RELAYS * 32) + 1 + 50 * (32 + SEALED_SECRET_BYTES)
        <= SHARED_ANEW_VALUE_BYTES
);
const _: () = assert!(
    1 + 8 + 32 + (1 + SHARED_MAX_RELAYS * 32) + 1 + 51 * (32 + SEALED_SECRET_BYTES)
        > SHARED_ANEW_VALUE_BYTES
);
// A share and an anew record each seal at their size with their name: a
// share at exactly its size, and an anew record within its own and above
// the size below it, which Entry::seal fills up to it.
const _: () = assert!(
    7 + SHARE_PREFIX.len() + 2 * 32 + SHARE_VALUE_BYTES + ITEM_SEAL_OVERHEAD_BYTES
        == SHARE_CONTENT_BYTES
);
const _: () = assert!(SHARE_CONTENT_BYTES.is_power_of_two());
const _: () = assert!(
    7 + SHARED_ANEW_PREFIX.len() + 70 + SHARED_ANEW_VALUE_BYTES + ITEM_SEAL_OVERHEAD_BYTES
        <= SHARED_ANEW_CONTENT_BYTES
);
const _: () = assert!(
    7 + SHARED_ANEW_PREFIX.len() + 70 + SHARED_ANEW_VALUE_BYTES + ITEM_SEAL_OVERHEAD_BYTES
        > SHARED_ANEW_CONTENT_BYTES / 2
);
const _: () = assert!(SHARED_ANEW_CONTENT_BYTES.is_power_of_two());
// A list at its bounds, with its name, is one entry.
const _: () = assert!(
    PERSONAL_SHARED_PREFIX.len() + 70 + SHARED_LIST_MAX_VALUE_BYTES
        <= MAX_ENTRY_NAME_AND_VALUE_BYTES
);
// What 48 keys write in a shared channel, a ring and an anew record each
// (decision 2026-12-16 (post-quantum seals), rule 15), and not 64; the 66
// slots of each of a person's devices in the messages channel (above); and
// a list of each, counted as the largest entry: each within one channel at
// a relay.
const _: () = assert!(
    SHARED_MAX_KEYS as u64
        * (AGENT_MESSAGE_RING as u64 * entry_cost(AGENT_MESSAGE_CONTENT_BYTES)
            + entry_cost(SHARED_ANEW_CONTENT_BYTES))
        <= MAX_ENTRY_CHANNEL_BYTES_AT_RELAY
);
const _: () = assert!(
    64 * (AGENT_MESSAGE_RING as u64 * entry_cost(AGENT_MESSAGE_CONTENT_BYTES)
        + entry_cost(SHARED_ANEW_CONTENT_BYTES))
        > MAX_ENTRY_CHANNEL_BYTES_AT_RELAY
);
const _: () = assert!(
    MAX_COUNTED_DEVICES as u64 * entry_cost(MAX_ITEM_BYTES) <= MAX_ENTRY_CHANNEL_BYTES_AT_RELAY
);
// The shared pass's share of what a relay hands has room for one entry of
// the largest size, as counted; and 16 channels, each read again from its
// start once a day, are within what the share hands in a day.
const _: () = assert!(entry_cost(MAX_ITEM_BYTES) <= SHARED_BYTES_PER_MINUTE);
const _: () = assert!(
    SHARED_MAX_CHANNELS as u64 * MAX_ENTRY_CHANNEL_BYTES_AT_RELAY
        <= SHARED_BYTES_PER_MINUTE * (SHARED_READ_AGAIN_SECS / 60)
);
// The shared pass's requests, the device's own and its shows of a minute,
// one for each whole pass and each pass that sends and as many again, are
// within what a relay allows a connection (decision 2026-10-10 §8.4).
const _: () = assert!(
    SHARED_REQUESTS_PER_MINUTE as u64
        + OWN_ENTRY_REQUESTS_PER_MINUTE as u64
        + 2 * (60 / REALTIME_SYNC_INTERVAL_SECS + 60 / OUTBOX_FLUSH_INTERVAL_SECS)
        <= ENTRY_REQUESTS_PER_PEER_PER_MINUTE as u64
);
// An anew record, as counted, fits the shared pass's share of a push.
const _: () = assert!(entry_cost(SHARED_ANEW_CONTENT_BYTES) <= SHARED_PUSH_BYTES_PER_MINUTE);
// The time bound is above every time the node reads: the last second that
// a time in RFC 3339 can be, 9999-12-31T23:59:59Z.
const _: () = assert!(SHARED_ACT_TIME_MAX > 253_402_300_799);

// The lengths counted apart rise, and each is within the histogram's last
// bound (decision 2026-10-22 §1.2).
const _: () = {
    let mut i = 0;
    while i < LOCK_COUNTED_OVER_MS.len() {
        assert!(LOCK_COUNTED_OVER_MS[i] * 1000 < 1u64 << (LOAD_HISTOGRAM_BUCKETS - 1));
        assert!(i == 0 || LOCK_COUNTED_OVER_MS[i - 1] < LOCK_COUNTED_OVER_MS[i]);
        i += 1;
    }
};
// Bar 4 (a)'s 10 ms and (b)'s 1 ms are counted: each falls inside a bucket
// (8,193 to 16,384 µs, and 513 to 1,024 µs), which the histogram cannot
// read against it (decision 2026-10-22 §3, bar 4).
const _: () = {
    let mut i = 0;
    while LOCK_COUNTED_OVER_MS[i] != 10 {
        i += 1;
    }
    assert!(LOCK_COUNTED_OVER_MS[i] * 1000 > 1 << 13);
    assert!(LOCK_COUNTED_OVER_MS[i] * 1000 < 1 << 14);
    assert!(LOCK_COUNTED_OVER_MS[0] == 1);
};

// ── The hybrid seal (decision 2026-12-16 (post-quantum seals)) ─────────

/// The label of a hybrid seal's key (decision 2026-12-16 (post-quantum
/// seals), rule 1): HKDF-SHA256 of the ML-KEM secret and the X25519 one,
/// under this label, the purpose with its length, and the transcript.
pub const LABEL_HYBRID_SEAL: &[u8] = b"cordelia v2 hybrid seal";

/// The purpose of a hand-over's seal (rule 2): this label, the adder's key
/// and the new device's.
pub const LABEL_HAND_OVER_SEAL: &[u8] = b"cordelia v2 hand-over seal";

/// The purpose of a share's seal (rule 2): this label, the sharer's key,
/// the taker's and the channel's ID.
pub const LABEL_SHARE_SEAL: &[u8] = b"cordelia v2 share seal";

/// The label of a device's ML-KEM seed (rule 5): 64 bytes of HKDF-SHA256
/// of the seed in `identity.key` under it, d then z.
pub const LABEL_KEM_SEED: &[u8] = b"cordelia v2 kem seed";

/// The label a device signs its ML-KEM key under (rule 6), with its
/// Ed25519 key and the key's value.
pub const LABEL_KEM_KEY: &[u8] = b"cordelia v2 kem key";

/// An ML-KEM-768 encapsulation key (FIPS 203 §8): 384 bytes for each of
/// its three polynomials, and the 32 of the matrix's seed.
pub const ML_KEM_768_KEY_BYTES: usize = 384 * 3 + 32;

/// An ML-KEM-768 ciphertext (FIPS 203 §8): three polynomials of 10 bits a
/// coefficient and one of 4, 256 coefficients each.
pub const ML_KEM_768_CIPHERTEXT_BYTES: usize = 32 * (10 * 3 + 4);

/// An ML-KEM seed, d then z (FIPS 203 §7.1): what a device's key pair is
/// derived from (rule 5).
pub const ML_KEM_SEED_BYTES: usize = 32 + 32;

/// What a hybrid seal adds to what it seals (rule 1): the ephemeral X25519
/// key, the ML-KEM ciphertext, a nonce and a tag.
pub const HYBRID_SEAL_OVERHEAD_BYTES: usize = 32 + ML_KEM_768_CIPHERTEXT_BYTES + 12 + 16;

/// The form byte of an ML-KEM-768 key (rule 6). No other form is a key.
pub const KEM_FORM_ML_KEM_768: u8 = 1;

/// A device's ML-KEM key as it travels (rule 6): its form byte, then the
/// key.
pub const KEM_KEY_VALUE_BYTES: usize = 1 + ML_KEM_768_KEY_BYTES;

// The sizes the record gives (rules 1, 6 and 15): a seal adds 1,148 bytes,
// so a 32-byte secret sealed is 1,180, the ML-KEM ciphertext more than
// today's 92.
const _: () = assert!(ML_KEM_768_KEY_BYTES == 1184);
const _: () = assert!(ML_KEM_768_CIPHERTEXT_BYTES == 1088);
const _: () = assert!(ML_KEM_SEED_BYTES == 64);
const _: () = assert!(HYBRID_SEAL_OVERHEAD_BYTES == 1148);
const _: () = assert!(
    HYBRID_SEAL_OVERHEAD_BYTES + 32 == OLD_SEALED_SECRET_BYTES + ML_KEM_768_CIPHERTEXT_BYTES
);
const _: () = assert!(KEM_KEY_VALUE_BYTES == 1185);

// ── The key channel (decision 2026-12-16 (post-quantum seals)) ─────────

/// The label of a device's key channel (rule 7): its secret is HKDF-SHA256
/// of the device's public key under this label. Anyone can derive it: it
/// is a place to publish, and a relay keeps there only the entries of the
/// key it is derived from (rule 8).
pub const LABEL_KEY_CHANNEL: &[u8] = b"cordelia v2 key channel";

/// The name of the one entry a device writes in its key channel (rule 7):
/// its signed ML-KEM key.
pub const KEM_ENTRY_NAME: &str = "kem";

/// The first part of the name, in the personal channel, of a device's
/// signed ML-KEM key (rule 7): the device's key follows it, as a device's
/// key is written. The person's own devices read each other's there.
pub const PERSONAL_KEM_PREFIX: &str = "kem/";

/// A device's ML-KEM key as an entry carries it (rule 6): its value, the
/// form byte and the key, then the device's signature.
pub const SIGNED_KEM_KEY_BYTES: usize = KEM_KEY_VALUE_BYTES + 64;

/// The content of the entry that carries a device's signed ML-KEM key, in
/// its key channel or the personal channel (rule 15): 2 KB, one entry a
/// device at a relay.
pub const KEM_ENTRY_CONTENT_BYTES: usize = 2048;

/// How long a command that is typed a key waits for that device's ML-KEM
/// key to be read at the relays, before it refuses (rule 9): a minute.
/// `add-device`, `share` and `accept --channel` wait so, and the listing
/// of `shared reset` waits so once, for every key it lacks (decision
/// 2026-12-19 (one model), rule 3); a device that runs this version
/// publishes its key at its first pass.
pub const KEM_KEY_WAIT_SECS: u64 = 60;

/// How many keys' key channels a device reads at a relay in a pass, at
/// most (rule 7): two, each a proof and a pull, counted against the shared
/// pass's own count of requests. A key a command waits for goes first.
pub const KEM_KEYS_READ_PER_PASS: usize = 2;

/// How long a device waits before it reads again the key channel of a key
/// it found no ML-KEM key for, where no command asks for it (rule 9): ten
/// minutes, as a repository's list is read again
/// ([`MEMBERS_READ_INTERVAL_SECS`]).
pub const KEM_KEY_READ_AGAIN_SECS: i64 = MEMBERS_READ_INTERVAL_SECS as i64;

/// How long a key that is not held stays wanted after it was last asked
/// for (rule 9): an hour, as long as a command's ask lasts
/// ([`PAIR_KEY_TYPED_SECS`]). The node asks again for each key it still
/// wants at each whole pass, or at each read of a list, so a key that has
/// gone from every list and every channel is wanted no more, and its row
/// goes.
pub const KEM_KEY_WANTED_SECS: i64 = PAIR_KEY_TYPED_SECS;

// Checked at compile time: the signed key, with its name, is one entry of
// 2 KB in its key channel, and with its name in the personal channel too.
const _: () = assert!(SIGNED_KEM_KEY_BYTES == 1249);
const _: () = assert!(
    ITEM_SEAL_OVERHEAD_BYTES + 7 + KEM_ENTRY_NAME.len() + SIGNED_KEM_KEY_BYTES
        > KEM_ENTRY_CONTENT_BYTES / 2
);
const _: () = assert!(
    ITEM_SEAL_OVERHEAD_BYTES + 7 + PERSONAL_KEM_PREFIX.len() + 70 + SIGNED_KEM_KEY_BYTES
        <= KEM_ENTRY_CONTENT_BYTES
);
const _: () = assert!(KEM_ENTRY_CONTENT_BYTES.is_power_of_two());
const _: () = assert!(KEM_KEYS_READ_PER_PASS >= 1);

/// Every label, for the tests that set one against another.
pub const LABELS: [&[u8]; 51] = [
    LABEL_ENTRY_KEY,
    LABEL_SLOT_KEY,
    LABEL_CHANNEL_SIGN,
    LABEL_PERSONAL,
    LABEL_OWN,
    LABEL_PAIR,
    LABEL_RECOVERY,
    LABEL_LOCKED,
    LABEL_PHRASE_SIGN,
    LABEL_PHRASE_STATEMENT,
    LABEL_PHRASE_SEAL,
    LABEL_COMMITMENT,
    LABEL_STATEMENT,
    LABEL_CHANGE_DEVICES,
    LABEL_CHANGE_PHRASE,
    LABEL_CHANGE_SECRET,
    LABEL_CHANGE_LINEAGE,
    LABEL_ENTRY_AUTHOR,
    LABEL_ENTRY_CHANNEL,
    LABEL_ENTRY_CONTENT,
    LABEL_ADDITION,
    LABEL_CHANNEL_PROOF,
    LABEL_SESSION_VALUE,
    LABEL_FINGERPRINT,
    LABEL_CARRY_WORD,
    LABEL_CARRY_BATCH,
    LABEL_AGENT_MESSAGES,
    LABEL_AGENT_MESSAGE_ID,
    LABEL_AGENT_MESSAGE_READ,
    LABEL_SHARED,
    LABEL_SHARED_RELAYS,
    LABEL_SHARE_PAIR,
    LABEL_ANEW_SEAL,
    LABEL_SHARED_SENT,
    LABEL_SHARED_ACT,
    LABEL_HYBRID_SEAL,
    LABEL_HAND_OVER_SEAL,
    LABEL_SHARE_SEAL,
    LABEL_KEM_SEED,
    LABEL_KEM_KEY,
    LABEL_KEY_CHANNEL,
    LABEL_REMEMBERED_SIGNATURE,
    LABEL_REMEMBERED_KEY,
    LABEL_REMEMBERED_CHANNEL,
    LABEL_REMEMBERED_ENTRY,
    LABEL_SECRET_VALUE,
    LABEL_SECRET_KEY,
    LABEL_SECRET_HASH,
    LABEL_SECRET_SIGNED,
    LABEL_OPENER,
    LABEL_PHRASE_OPENER,
];

// ── Secrets (decision 2026-12-22 (secrets)) ─────────────────────────

/// The first byte of a secret's entry whose reference is to a KV version 2
/// value in a vault (rule 1). A reader lists a name of any other form as
/// one that needs a newer version, and does not run it.
pub const SECRET_FORM_VAULT: u8 = 1;

/// The most bytes of a secret's name (rule 1). An agent writes it on a
/// command line, and it stands in each session's context (rule 6).
pub const SECRET_NAME_MAX_BYTES: usize = 64;

/// The most secrets that a device keeps and reads (rule 1).
pub const SECRETS_MAX: usize = 128;

/// The name of the person's own channel that holds the names of their
/// secrets (rule 8). No folder can have it: a `:` is in no name's set. So
/// none maps it, on any version. Every device holds it, by what it is and
/// not by a row that says so, and no device says that it does.
pub const SECRETS_CHANNEL_NAME: &str = ":secrets";

/// How long a device leaves [`SECRETS_CHANNEL_NAME`] alone at a relay that
/// holds none of it, where secrets are off and the device holds none of it
/// either (rule 8): a person who never turns secrets on pays for a proof on
/// each connection, and one pull in ten minutes.
pub const SECRETS_ASK_AGAIN_SECS: u64 = 600;

/// The most names in [`SECRETS_CHANNEL_NAME`] that a device holds, of whatever
/// kind (rule 8). What another device writes above that is not stored: one that
/// was taken over can sign as many as it likes. It has room for
/// [`SECRETS_LOCKED_MAX`] names of the native lock, which have as many places
/// again above it.
pub const SECRETS_HELD_MAX: usize = 1024 + SECRETS_LOCKED_MAX;

/// The most that goes along at a change of devices of what stands under a name
/// that is no secret's (rule 8). Of the names of secrets [`SECRETS_MAX`] go, and
/// as many deletes.
pub const SECRETS_OTHERS_CARRIED_MAX: usize = 512;

/// The most bytes of a vault's name (rule 1). It names two files of the
/// data directory.
pub const SECRET_VAULT_NAME_MAX_BYTES: usize = 32;

/// The most bytes of one segment of a mount or a path, and of a field
/// (rule 1).
pub const SECRET_SEGMENT_MAX_BYTES: usize = 64;

/// The most bytes of a whole reference: its four parts, each with the
/// newline that ends it (rule 1).
pub const SECRET_REFERENCE_MAX_BYTES: usize = 512;

/// The most bytes of a login's accessor (rule 9). A login with a longer
/// one is not kept: it could not be named at a removal.
pub const SECRET_ACCESSOR_MAX_BYTES: usize = 64;

/// The most logins of one device to one vault that another one keeps, those that it
/// saw first (decision 2026-12-22 (secrets), rule 9).
pub const SECRET_LOGINS_SEEN_MAX: usize = 64;

/// The most places of the names of secrets that a device keeps of each key that
/// signed them, those that it saw first (decision 2026-12-22 (secrets), rule 9).
pub const SECRET_PLACES_SEEN_MAX: usize = SECRETS_HELD_MAX;

/// The most vaults that the list of one removed device shows (decision 2026-12-22
/// (secrets), rule 9).
pub const SECRET_VAULTS_SHOWN_MAX: usize = 16;

/// The first byte of the word that a device writes of itself in the channel of
/// the names of secrets (decision 2026-12-22 (secrets), rule 9).
pub const SECRET_FORM_DEVICE: u8 = 1;

/// The most logins to one vault that a device's word has, its latest (decision 2026-12-22 (secrets), rule 9).
pub const SECRET_DEVICE_ACCESSORS_MAX: usize = 16;

/// The most vaults that a device's word has, and that another device keeps of
/// it (decision 2026-12-22 (secrets), rule 9).
pub const SECRET_DEVICE_VAULTS_MAX: usize = 8;

/// The most that a run reads of an answer of the program `bao` (rule 3),
/// in memory that is overwritten after.
pub const SECRET_ANSWER_MAX_BYTES: usize = 262_144;

/// The most bytes of a secret's value (rule 3), and the most that is read
/// of each of a login's two files.
pub const SECRET_VALUE_MAX_BYTES: usize = 65_536;

/// How long one call of the program `bao` may take (rule 3), but for
/// `bao login`, which waits for a person. Without it, a vault that does not
/// answer keeps the program waiting.
pub const SECRET_BAO_TIMEOUT_SECS: u64 = 10;

/// The fewest bytes of a value that a run looks for in a program's output
/// (rule 5): a shorter one would hide ordinary output.
pub const SECRET_CLEAN_MIN_BYTES: usize = 8;

/// The fewest bytes of one line of a value of several lines that a run
/// looks for by itself (rule 5): a key that is indented, or one line of it,
/// is found so. An ordinary line of as many bytes that also stands in the
/// value is hidden with it.
pub const SECRET_CLEAN_LINE_MIN_BYTES: usize = 16;

/// The fewest characters of a wrapped base64 or hex of a value that a run
/// holds back where a read ends at a line's end (rule 5). Fewer are written,
/// and the search goes on from them: many an ordinary line ends in a
/// character that such a form begins with, and "port 8080" would show as
/// "port 808" for as long as the program is quiet.
pub const SECRET_CLEAN_WRAP_HELD_MIN_BYTES: usize = 4;

/// The most names in the line that a session starts with (rule 6).
pub const SECRET_SESSION_NAMES_MAX: usize = 20;

/// The rounds of the slow hash in a row of the leak check (rule 7):
/// PBKDF2-HMAC-SHA256.
pub const SECRET_ROW_ROUNDS: u32 = 2000;

/// The most slow hashes that one text gets in the leak check (rule 7). A
/// text that needs more is refused, as one that holds a value is.
pub const SECRET_CHECK_SLOW_MAX: usize = 1000;

/// The fewest bytes of a value whose row in the leak check is kept on disk
/// (rule 7). A shorter one can be guessed from its row by whoever gets the
/// disk, so its row is in the node's memory alone.
pub const SECRET_ROW_DISK_MIN_BYTES: usize = 24;

/// How many days the leak check knows a value after it last ran here (rule
/// 7).
pub const SECRET_ROW_DAYS: u32 = 30;

/// The most values of one secret that the leak check knows (rule 7).
pub const SECRET_ROWS_PER_NAME: usize = 8;

// ── The native lock (decision 2026-12-22 (native lock)) ─────────────

/// What the seal of a secret's value is bound to (rule 1): this label, the hash of
/// the entry's name, and the record above the value.
pub const LABEL_SECRET_VALUE: &[u8] = b"cordelia v2 secret value";

/// The purpose of the seal of that value's key to an opener (rule 1): this label,
/// the opener's key and the hash of the entry's name.
pub const LABEL_SECRET_KEY: &[u8] = b"cordelia v2 secret key";

/// The label of the hash in a value's record (rule 1): of this label, the value's key
/// and the value.
pub const LABEL_SECRET_HASH: &[u8] = b"cordelia v2 secret hash";

/// The label an opener signs a value's record under (rule 1), with the hash
/// of the entry's name and the record.
pub const LABEL_SECRET_SIGNED: &[u8] = b"cordelia v2 secret signed";

/// The label the recovery phrase signs its word for an opener under (rule 3).
pub const LABEL_OPENER: &[u8] = b"cordelia v2 opener";

/// The label of the seed that the recovery phrase gives as an opener (rule
/// 3): HKDF-SHA256 of the phrase's bytes under it.
pub const LABEL_PHRASE_OPENER: &[u8] = b"cordelia v2 phrase opener";

/// The first part of the name of a value's entry in
/// [`SECRETS_CHANNEL_NAME`] (rule 1): the secret's name follows it.
pub const SECRET_VALUE_PREFIX: &str = "value/";

/// The first part of the name of an opener's entry in
/// [`SECRETS_CHANNEL_NAME`] (rule 3): the key of the device whose it is follows it, as
/// a device's key is written, and then a `/` and what the opener asks, as a number.
pub const SECRET_OPENER_PREFIX: &str = "opener/";

/// The name of the entry of the recovery phrase as an opener (rule 3).
pub const SECRET_PHRASE_OPENER_NAME: &str = "opener/phrase";

/// The first byte of a value's record (rule 1). A later form goes under a name
/// of its own (rule 7), so a reader refuses any other here.
pub const SECRET_FORM_NATIVE: u8 = 1;

/// The first byte of an opener's record (rule 3), by the same rule.
pub const SECRET_FORM_OPENER: u8 = 1;

/// The most bytes of a value that Cordelia keeps itself (rule 1).
pub const SECRET_NATIVE_VALUE_MAX_BYTES: usize = 4096;

/// The most bytes of a value that is typed or pasted at the prompt of `cordelia secret set`
/// (rule 5), on its one line. It is less than the 4,095 that a system hands on of a line,
/// so no other reader of a terminal would cut it. A longer one comes from a file.
pub const SECRET_TYPED_VALUE_MAX_BYTES: usize = 4_000;

/// The most openers that a value is sealed to, the recovery phrase among them
/// (rules 1 and 3).
pub const SECRET_OPENERS_MAX: usize = 8;

/// The most copies that a value's record may have where it is read (rule 1): one for each
/// device that a person can have, and 8 for the phrase and keys of the person's own. It is
/// more than this version writes ([`SECRET_OPENERS_MAX`]), so that a later one can write
/// more, and this one does not refuse its values and keep the old ones.
pub const SECRET_COPIES_READ_MAX: usize = MAX_CHANGE_DEVICES + SECRET_OPENERS_MAX;

/// The most openers that go along at a change of devices (rule 4), counted in all: three
/// times as many as a record may have copies. A device can have one of each kind, and
/// three kinds are planned (section 5).
pub const SECRET_OPENERS_CARRIED_MAX: usize = 3 * SECRET_COPIES_READ_MAX;

/// What a secret asks before it opens, and what an opener asks (rules 1, 3 and 5):
/// nothing. A higher number asks for more. This version opens no value that asks for
/// anything else, and 0 is no value's and no opener's.
pub const SECRET_ASKS_NOTHING: u8 = 1;

/// What the recovery phrase asks as an opener (rule 3): that somebody types it. There is
/// no higher number.
pub const SECRET_ASKS_THE_PHRASE: u8 = 255;

/// The most names of the native lock that a device has places for in
/// [`SECRETS_CHANNEL_NAME`]: `SECRETS_MAX` values, as many removed names, the
/// openers, and `SECRET_OPENERS_MAX` that are gone. They are counted apart, at the door
/// and at a change of devices, so that nothing else there pushes one out, and none of
/// them pushes out a name.
/// An opener's record, which the phrase alone makes, comes in where none is left too.
pub const SECRETS_LOCKED_MAX: usize =
    2 * SECRETS_MAX + SECRET_OPENERS_CARRIED_MAX + SECRET_OPENERS_MAX;

/// How far ahead of the time that another node agreed to a date may be, in
/// seconds (rule 4). What is dated further ahead does not count yet.
pub const SECRET_DATE_AHEAD_MAX_SECS: u64 = 86_400;

/// Whose an opener is, in the phrase's word for it (rule 3): nobody's any more. The
/// phrase says that it is gone, and nothing is sealed to it from then on.
pub const SECRET_OPENER_GONE: u8 = 0;

/// Whose an opener is, in the phrase's word for it (rule 3): a device's. It
/// counts for as long as the device does.
pub const SECRET_OPENER_OF_A_DEVICE: u8 = 1;

/// Whose an opener is, in the phrase's word for it (rule 3): the person's own,
/// for all their devices.
pub const SECRET_OPENER_OF_THE_PERSON: u8 = 2;

/// What keeps an opener's seed, in the phrase's word for it (rule 3): a TPM.
pub const SECRET_KEEPER_TPM: u8 = 1;

/// What keeps an opener's seed (rule 3): a Mac's Secure Enclave.
pub const SECRET_KEEPER_ENCLAVE: u8 = 2;

/// What keeps an opener's seed (rule 3): nothing but the recovery phrase.
pub const SECRET_KEEPER_PHRASE: u8 = 3;

/// The socket of the service that keeps an opener's seed with the TPM on Linux (rule 2):
/// systemd's, from version 256 on.
pub const SECRET_CHIP_SOCKET: &str = "/run/systemd/io.systemd.Credentials";

/// The name that an opener's seed has at that service (rule 2). The service opens what it
/// kept under this name alone.
pub const SECRET_CHIP_NAME: &str = "cordelia-secrets";

/// The kinds of key that the service says it used, each by the first 16 bytes of what it
/// gives back, that need the TPM and are bound to one user (rule 2): with and without a
/// signed policy, and each with the TPM's own storage key pinned. **Every other is
/// refused.**
pub const SECRET_CHIP_KINDS: [[u8; 16]; 4] = [
    0xef4a_c136_79a9_480e_a7db_6889_7f9f_165d_u128.to_be_bytes(),
    0xadbc_4ca3_efb6_4201_ba88_1b6f_2e40_95ea_u128.to_be_bytes(),
    0x2a1f_877a_4275_431a_b3f9_ed1f_5d8f_6601_u128.to_be_bytes(),
    0x16e4_9294_9f94_4002_8675_8f94_b7c5_2bc7_u128.to_be_bytes(),
];

/// The kind of key that the service uses where it finds no TPM, and says nothing: one on the
/// disk (rule 2). Where it is this one, the refusal can say why.
pub const SECRET_CHIP_KIND_ON_THE_DISK: [u8; 16] =
    0x55b9_ed1d_3859_4d43_a831_9d2e_bb33_2ac6_u128.to_be_bytes();

/// How long the short process that has an opener's seed may take in all (rule 2). Its
/// alarm ends it then, and the chip is said to be busy. It begins with the command's turn
/// at the chip ([`SECRET_CHIP_TURN_MAX_SECS`]).
pub const SECRET_CHIP_TIMEOUT_SECS: u64 = 20;

/// How long a command waits for its turn at the chip (rule 2): a chip does one thing at a
/// time, and takes some four seconds for each. Then the chip is said to be busy.
pub const SECRET_CHIP_TURN_MAX_SECS: u64 = 90;

// An agent's tool gives a command up after two minutes, and then nobody reads why.
const _: () = assert!(SECRET_CHIP_TURN_MAX_SECS + SECRET_CHIP_TIMEOUT_SECS < 120);

/// How long that process waits before it asks the chip again, where the service cut the
/// connection (rule 2): it takes 16 of one user at once. And how long a command waits before
/// it asks for its turn again.
pub const SECRET_CHIP_AGAIN_MS: u64 = 250;

/// The most bytes of what the chip gives back for a seed (rule 2): the block that the node
/// keeps.
pub const SECRET_CHIP_BLOCK_MAX_BYTES: usize = 8_192;

/// The phrase's word for an opener (rule 3): its date, whose it is (a key, and
/// which of the two kinds), what keeps its seed, what it asks, the opener's key, and
/// the phrase's signature.
pub const SECRET_WORD_BYTES: usize = 8 + 32 + 1 + 1 + 1 + 32 + 64;

/// An opener's record (rule 3): its form, the phrase's word, and the opener's
/// ML-KEM key, which the opener signed.
pub const SECRET_OPENER_RECORD_BYTES: usize = 1 + SECRET_WORD_BYTES + SIGNED_KEM_KEY_BYTES;

/// One copy in a value's record (rule 1): the opener's key, and the value's key of
/// 32 bytes in a hybrid seal to that opener.
pub const SECRET_COPY_BYTES: usize = 32 + HYBRID_SEAL_OVERHEAD_BYTES + 32;

/// The record that an opener is gone (rule 3): its form and the phrase's word.
pub const SECRET_GONE_RECORD_BYTES: usize = 1 + SECRET_WORD_BYTES;

/// The most bytes of a value's record that is read (rule 1): its form, the phrase's word for the
/// opener that signed it, who set it, what it asks, its date, a count, the hash of
/// the value and its key, the value under that key, a copy of the key for each opener,
/// and the signature. This version writes 14,098 at most, for [`SECRET_OPENERS_MAX`].
pub const SECRET_NATIVE_RECORD_MAX_BYTES: usize = 1
    + SECRET_WORD_BYTES
    + 32
    + 1
    + 8
    + 1
    + 32
    + (ITEM_SEAL_OVERHEAD_BYTES + SECRET_NATIVE_VALUE_MAX_BYTES)
    + SECRET_COPIES_READ_MAX * SECRET_COPY_BYTES
    + 64;

/// The most bytes of a value's record that this version writes: with
/// [`SECRET_OPENERS_MAX`] copies.
pub const SECRET_NATIVE_RECORD_WRITTEN_MAX_BYTES: usize = SECRET_NATIVE_RECORD_MAX_BYTES
    - (SECRET_COPIES_READ_MAX - SECRET_OPENERS_MAX) * SECRET_COPY_BYTES;

/// The most bytes of the one request with which `cordelia secret setup` hands its node all
/// that it made (rule 3): the records of two openers and of [`SECRETS_MAX`] values, and what
/// the chip gave back, each in base64, with its name in JSON. It is over
/// [`LOCAL_API_BODY_MAX_BYTES`], since all of it is kept at once or none.
pub const SECRET_SETUP_BODY_MAX_BYTES: usize = in_base64(SECRET_CHIP_BLOCK_MAX_BYTES)
    + 2 * in_base64(SECRET_OPENER_RECORD_BYTES)
    + SECRETS_MAX * in_base64(SECRET_NATIVE_RECORD_WRITTEN_MAX_BYTES)
    + (SECRETS_MAX + 3) * 128;

/// How many characters `bytes` bytes are in base64.
const fn in_base64(bytes: usize) -> usize {
    bytes.div_ceil(3) * 4
}

/// How long `cordelia secret setup` waits for its node to give what it holds, and to keep
/// what the command made (rule 3), each of them.
pub const SECRET_SETUP_WAIT_SECS: u64 = 30;

// Checked at compile time: the largest record of each kind fits in an entry with
// its name.
const _: () = assert!(SECRET_WORD_BYTES == 139);
const _: () = assert!(SECRET_OPENER_RECORD_BYTES == 1389);
const _: () = assert!(SECRET_COPY_BYTES == 1212);
const _: () = assert!(SECRET_NATIVE_RECORD_MAX_BYTES == 52_882);
const _: () = assert!(SECRET_NATIVE_RECORD_WRITTEN_MAX_BYTES == 14_098);
const _: () = assert!(
    SECRET_VALUE_PREFIX.len() + SECRET_NAME_MAX_BYTES + SECRET_NATIVE_RECORD_MAX_BYTES
        <= MAX_ENTRY_NAME_AND_VALUE_BYTES
);

// ── Assertion tests ──────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    // Wire protocol
    #[test]
    fn test_protocol_version_is_2() {
        assert_eq!(PROTOCOL_VERSION, 2);
    }

    #[test]
    fn test_handshake_magic_network_protocol_4_1_3() {
        assert_eq!(HANDSHAKE_MAGIC, 0xC0DE_11A1);
    }

    // Ports (configuration.md §3)
    #[test]
    fn test_p2p_port_configuration_3() {
        assert_eq!(P2P_PORT, 9474);
    }

    // The metrics listener (#105; parameter-rationale.md §15)
    #[test]
    fn test_metrics_max_connections_parameter_rationale_15() {
        assert_eq!(METRICS_MAX_CONNECTIONS, 4);
        assert_eq!(METRICS_REQUEST_MAX_BYTES, 4096);
        assert_eq!(METRICS_ACCEPT_RETRY_MS, 100);
    }

    // Transport (network-protocol.md §2.1)
    #[test]
    fn test_quic_keepalive_interval_network_protocol_2_1() {
        assert_eq!(QUIC_KEEPALIVE_INTERVAL_SECS, 15);
    }

    #[test]
    fn test_quic_max_idle_timeout_network_protocol_2_1() {
        assert_eq!(QUIC_MAX_IDLE_TIMEOUT_SECS, 60);
    }

    /// A peer that is not a relay listed by key may have 8 streams open
    /// (decision 2026-10-22 (memory), rule 9).
    #[test]
    fn test_quic_max_bidi_streams_network_protocol_2_1() {
        assert_eq!(QUIC_MAX_BIDI_STREAMS, 8);
        assert_eq!(MAX_CONCURRENT_STREAMS, 8);
        assert_eq!(MAX_EMPTY_STREAMS_IN_A_ROW, QUIC_MAX_BIDI_STREAMS);
        assert_eq!(
            MAX_EMPTY_STREAMS_IN_A_ROW_LISTED,
            QUIC_LISTED_MAX_BIDI_STREAMS
        );
    }

    /// A peer may send two small messages on a connection before the
    /// node reads them, and on a stream as much as leaves every stream it
    /// may have open within seven eighths of that together (decision
    /// 2026-10-22 (memory), rule 8).
    #[test]
    fn the_receive_windows_hold_every_stream_within_two_small_messages() {
        assert_eq!(QUIC_STREAM_RECEIVE_WINDOW, 32_256);
        assert_eq!(QUIC_RECEIVE_WINDOW, 294_912);
        assert_eq!(QUIC_RECEIVE_WINDOW, 2 * SMALL_MESSAGE_BYTES);
        // Every stream within seven eighths of the connection's window,
        // which is enforced at compile time beside the constants, and here
        // exactly.
        assert_eq!(
            QUIC_STREAM_RECEIVE_WINDOW * QUIC_MAX_BIDI_STREAMS,
            QUIC_RECEIVE_WINDOW - QUIC_RECEIVE_WINDOW / 8
        );
    }

    #[test]
    fn test_quic_max_uni_streams_network_protocol_2_1() {
        assert_eq!(QUIC_MAX_UNI_STREAMS, 0);
    }

    /// A write that timed out resets its stream with a code of its own,
    /// which no other error uses.
    #[test]
    fn test_err_stream_timeout_parameter_rationale_1() {
        assert_eq!(ERR_STREAM_TIMEOUT, 0x04);
        for other in [ERR_CAPACITY, ERR_UNKNOWN_PROTOCOL, ERR_RATE_LIMIT] {
            assert_ne!(ERR_STREAM_TIMEOUT, other);
        }
    }

    /// A frame too long to take a permit for in time is refused with a
    /// code of its own (decision 2026-10-22 (memory), rule 2), which no
    /// other error uses: it says the stream may be sent again, where
    /// ERR_CAPACITY says the node holds no room for the connection.
    #[test]
    fn the_large_message_later_code_is_its_own() {
        assert_eq!(ERR_LARGE_MESSAGE_LATER, 0x05);
        for other in [
            ERR_CAPACITY,
            ERR_UNKNOWN_PROTOCOL,
            ERR_RATE_LIMIT,
            ERR_STREAM_TIMEOUT,
        ] {
            assert_ne!(ERR_LARGE_MESSAGE_LATER, other);
        }
    }

    /// A small page holds one entry of the largest size and not two, and a
    /// small message holds a page with room around it and every message a
    /// device of this version sends (decision 2026-10-22 (memory), rule
    /// 1).
    #[test]
    fn a_small_message_holds_every_message_of_this_version() {
        assert_eq!(SMALL_PAGE_BYTES, 131_072);
        assert_eq!(SMALL_MESSAGE_BYTES, 147_456);
        // These relations are enforced at compile time beside the
        // constants; restated here as what the rule asks.
        const _: () = assert!(SMALL_PAGE_BYTES.is_power_of_two());
        const _: () = assert!(MAX_ENTRY_WIRE_BYTES <= SMALL_PAGE_BYTES);
        const _: () = assert!(SMALL_PAGE_BYTES < 2 * MAX_ENTRY_WIRE_BYTES);
        const _: () = assert!(SMALL_MESSAGE_BYTES <= MAX_MESSAGE_BYTES);
        // A whole show, a show's answer, and a hand-over on the wire.
        const _: () =
            assert!((CHANGE_ENTRY_BYTES + ENTRY_WIRE_OVERHEAD_BYTES) as u32 <= SMALL_MESSAGE_BYTES);
        const _: () = assert!(SHOW_ANSWER_ROOM_BYTES <= SMALL_MESSAGE_BYTES as u64);
        const _: () = assert!(MAX_ENTRY_WIRE_BYTES as u32 <= SMALL_MESSAGE_BYTES);
    }

    /// The budget of large permits is four (decision 2026-10-22 (memory),
    /// rule 2).
    #[test]
    fn the_large_permit_budget_is_four() {
        assert_eq!(LARGE_MESSAGES_AT_ONCE, 4);
    }

    /// A relay whose own end of a listed relay's connection does not carry
    /// the listed settings asks for one entry a page, a small page at worst
    /// (decision 2026-10-22 (memory), rule 12).
    #[test]
    fn a_relay_on_every_peers_windows_asks_for_one_entry_a_page() {
        assert_eq!(SMALL_WINDOWS_PULL_ENTRIES, 1);
        assert!(SMALL_WINDOWS_PULL_ENTRIES as usize * MAX_ENTRY_WIRE_BYTES <= SMALL_PAGE_BYTES);
    }

    /// Two small messages, as much as a peer may have unread on a
    /// connection (decision 2026-10-22 (memory), rule 11).
    #[test]
    fn test_quic_send_window_parameter_rationale_1() {
        assert_eq!(QUIC_SEND_WINDOW, 294_912);
        assert_eq!(QUIC_SEND_WINDOW, 2 * SMALL_MESSAGE_BYTES as u64);
        assert_eq!(QUIC_SEND_WINDOW, QUIC_RECEIVE_WINDOW as u64);
    }

    /// A connection with a relay listed by key keeps the windows and
    /// streams every connection had before change F (decision 2026-10-22
    /// (memory), rule 12): one message on a stream, two on the connection
    /// each way, and 64 streams.
    #[test]
    fn a_relay_listed_by_key_keeps_the_windows_and_streams_of_before() {
        assert_eq!(QUIC_LISTED_STREAM_RECEIVE_WINDOW, 1_048_576);
        assert_eq!(QUIC_LISTED_RECEIVE_WINDOW, 2_097_152);
        assert_eq!(QUIC_LISTED_SEND_WINDOW, 2_097_152);
        assert_eq!(QUIC_LISTED_MAX_BIDI_STREAMS, 64);
        assert_eq!(QUIC_LISTED_STREAM_RECEIVE_WINDOW, MAX_MESSAGE_BYTES);
        assert_eq!(QUIC_LISTED_SEND_WINDOW, QUIC_LISTED_RECEIVE_WINDOW as u64);
    }

    #[test]
    fn test_tls_cert_validity_days_network_protocol_2_2() {
        assert_eq!(TLS_CERT_VALIDITY_DAYS, 365);
    }

    // Stream I/O (parameter-rationale.md §6)
    #[test]
    fn test_stream_timeout_parameter_rationale_6() {
        assert_eq!(STREAM_TIMEOUT_SECS, 10);
    }

    #[test]
    fn test_node_stop_timeout_parameter_rationale_6() {
        assert_eq!(NODE_STOP_TIMEOUT_SECS, 30);
        assert_eq!(NODE_STOP_TIMEOUT_SECS, 3 * STREAM_TIMEOUT_SECS);
    }

    // Keepalive (network-protocol.md §4.2)
    #[test]
    fn test_ping_interval_network_protocol_4_2() {
        assert_eq!(PING_INTERVAL_SECS, 30);
    }

    #[test]
    fn test_dead_threshold_network_protocol_4_2() {
        assert_eq!(DEAD_THRESHOLD, 3);
    }

    #[test]
    fn test_dead_timeout_network_protocol_4_2() {
        assert_eq!(DEAD_TIMEOUT_SECS, 90);
        assert_eq!(DEAD_TIMEOUT_SECS, PING_INTERVAL_SECS * DEAD_THRESHOLD);
    }

    // Handshake (network-protocol.md §4.1)
    #[test]
    fn test_handshake_timeout_network_protocol_4_1_3() {
        assert_eq!(HANDSHAKE_TIMEOUT_SECS, 10);
    }

    #[test]
    fn test_max_clock_skew_network_protocol_4_1_5() {
        assert_eq!(MAX_CLOCK_SKEW_SECS, 300);
    }

    // Governor defaults (parameter-rationale.md §3)
    #[test]
    fn test_hot_min_parameter_rationale_3() {
        assert_eq!(HOT_MIN, 2);
    }

    #[test]
    fn test_hot_max_personal_parameter_rationale_3() {
        assert_eq!(HOT_MAX, 2);
    }

    #[test]
    fn test_hot_min_relays_parameter_rationale_3() {
        assert_eq!(HOT_MIN_RELAYS, 1);
    }

    #[test]
    fn test_warm_min_parameter_rationale_3() {
        assert_eq!(WARM_MIN, 3);
    }

    #[test]
    fn test_warm_max_personal_parameter_rationale_3() {
        assert_eq!(WARM_MAX, 10);
    }

    #[test]
    fn test_cold_max_personal_parameter_rationale_3() {
        assert_eq!(COLD_MAX, 50);
    }

    #[test]
    fn test_min_warm_tenure_parameter_rationale_3() {
        assert_eq!(MIN_WARM_TENURE_SECS, 300);
    }

    #[test]
    fn test_churn_interval_parameter_rationale_3() {
        assert_eq!(CHURN_INTERVAL_SECS, 3600);
    }

    #[test]
    fn test_churn_jitter_parameter_rationale_3() {
        assert_eq!(CHURN_JITTER_SECS, 300);
    }

    #[test]
    fn test_churn_fraction_parameter_rationale_3() {
        assert!((CHURN_FRACTION - 0.2).abs() < f64::EPSILON);
    }

    // Backoff (parameter-rationale.md §3)
    #[test]
    fn test_backoff_base_parameter_rationale_3() {
        assert_eq!(BACKOFF_BASE_SECS, 30);
    }

    #[test]
    fn test_backoff_max_parameter_rationale_3() {
        assert_eq!(BACKOFF_MAX_SECS, 900);
    }

    #[test]
    fn test_backoff_saturation_parameter_rationale_3() {
        assert_eq!(BACKOFF_SATURATION, 5);
    }

    // Ban tiers (parameter-rationale.md §3)
    #[test]
    fn test_ban_transient_parameter_rationale_3() {
        assert_eq!(BAN_TRANSIENT_SECS, 900);
    }

    #[test]
    fn test_ban_identity_parameter_rationale_3() {
        assert_eq!(BAN_IDENTITY_SECS, 3600);
    }

    #[test]
    fn test_ban_systematic_parameter_rationale_3() {
        assert_eq!(BAN_SYSTEMATIC_SECS, 28800);
    }

    // Size limits (parameter-rationale.md §4-§5)
    #[test]
    fn test_max_message_bytes_parameter_rationale_5_2() {
        assert_eq!(MAX_MESSAGE_BYTES, 1_048_576); // 1 MB
    }

    #[test]
    fn test_frame_length_bytes_network_protocol_3_1() {
        assert_eq!(FRAME_LENGTH_BYTES, 4);
    }

    #[test]
    fn test_max_item_bytes_parameter_rationale_4() {
        assert_eq!(MAX_ITEM_BYTES, 65_536); // 64 KB
    }

    #[test]
    fn test_max_batch_size_demand_model_3_1() {
        assert_eq!(MAX_BATCH_SIZE, 100);
    }

    // Connection limits (network-protocol.md §9.1)
    #[test]
    fn test_max_inbound_connections_network_protocol_9_1() {
        assert_eq!(MAX_INBOUND_CONNECTIONS, 200);
    }

    /// The bound for an address holds a team of five people with three
    /// devices each, and one more for a connection made again (issue #40;
    /// parameter-rationale.md §5).
    #[test]
    fn test_max_connections_per_ip_network_protocol_9_1() {
        assert_eq!(MAX_CONNECTIONS_PER_IP, 16);
        assert_eq!(MAX_CONNECTIONS_PER_IP, 5 * 3 + 1);
    }

    #[test]
    fn test_max_connections_per_subnet_network_protocol_9_1() {
        assert_eq!(MAX_CONNECTIONS_PER_SUBNET, 20);
    }

    // Rate limits (network-protocol.md §9.2)
    #[test]
    fn test_writes_per_peer_per_minute_network_protocol_9_2() {
        // 3x headroom: 3 × (60 / REPUSH_INTERVAL_SECS) = 3 × 12 = 36
        assert_eq!(WRITES_PER_PEER_PER_MINUTE, 36);
    }

    #[test]
    fn test_syncs_per_peer_per_minute_network_protocol_9_2() {
        // 3x headroom: 3 × (60 / 10) = 18
        assert_eq!(SYNCS_PER_PEER_PER_MINUTE, 18);
    }

    #[test]
    fn test_peer_shares_per_peer_per_minute_network_protocol_9_2() {
        // 3x headroom: 3 × (60 / 30) = 6
        assert_eq!(PEER_SHARES_PER_PEER_PER_MINUTE, 6);
    }

    #[test]
    fn test_ban_threshold_network_protocol_9_2() {
        assert_eq!(BAN_THRESHOLD, 3);
    }

    // Intervals (network-protocol.md §4)
    #[test]
    fn test_realtime_sync_interval_network_protocol_4_5() {
        assert_eq!(REALTIME_SYNC_INTERVAL_SECS, 10);
    }

    #[test]
    fn test_batch_sync_interval_network_protocol_4_5() {
        assert_eq!(BATCH_SYNC_INTERVAL_SECS, 900);
    }

    #[test]
    fn test_peer_share_interval_network_protocol_4_3() {
        assert_eq!(PEER_SHARE_INTERVAL_SECS, 300);
    }

    // Replication
    #[test]
    fn test_default_sync_limit_network_protocol_4_5() {
        assert_eq!(DEFAULT_SYNC_LIMIT, 100);
    }

    #[test]
    fn test_default_max_peers_share_network_protocol_4_3() {
        assert_eq!(DEFAULT_MAX_PEERS_SHARE, 20);
    }

    /// The bounds of the lists of the older streams, where they are read
    /// (parameter-rationale.md §1).
    #[test]
    fn test_the_lists_of_the_older_streams_are_bounded() {
        assert_eq!(MAX_HANDSHAKE_ROLES, 8);
        assert_eq!(MAX_HANDSHAKE_BYTES, 1024);
        assert_eq!(MAX_SHARED_PEER_ADDRS, 8);
        assert_eq!(SHORTEST_CHANNEL_ID_LEN, 40);
        assert_eq!(MAX_LISTED_CHANNEL_IDS, 24_966);
        // The shortest ID a node makes is that long.
        assert_eq!(
            format!("grp_{}", "0".repeat(36)).len(),
            SHORTEST_CHANNEL_ID_LEN as usize
        );
    }

    #[test]
    fn test_tombstone_retention_days_data_formats_4() {
        assert_eq!(TOMBSTONE_RETENTION_DAYS, 7);
    }

    // Bootstrap (network-protocol.md §10)
    #[test]
    fn test_srv_record_network_protocol_10() {}

    #[test]
    fn test_fallback_peers_network_protocol_10() {
        assert_eq!(FALLBACK_PEERS.len(), 2);
        assert!(FALLBACK_PEERS[0].ends_with(":9474"));
    }

    // ── Consistency checks ───────────────────────────────────────────

    #[test]
    fn test_max_item_fits_in_message() {
        assert!(MAX_ITEM_BYTES < MAX_MESSAGE_BYTES as usize);
    }

    // ── Derivation assertions ────────────────────────────────────────
    // These enforce the dependency graph. If a primitive changes,
    // these tests show exactly which derived values moved with it.

    #[test]
    fn test_derived_dead_timeout() {
        assert_eq!(DEAD_TIMEOUT_SECS, PING_INTERVAL_SECS * DEAD_THRESHOLD);
    }

    #[test]
    fn test_derived_handshake_timeout() {
        assert_eq!(HANDSHAKE_TIMEOUT_SECS, STREAM_TIMEOUT_SECS);
    }

    #[test]
    fn test_derived_hysteresis() {
        assert_eq!(HYSTERESIS_SECS, DEAD_TIMEOUT_SECS);
    }

    #[test]
    fn test_derived_min_warm_tenure() {
        assert_eq!(MIN_WARM_TENURE_SECS, PEER_SHARE_INTERVAL_SECS);
    }

    #[test]
    fn test_derived_churn_jitter() {
        assert_eq!(CHURN_JITTER_SECS, PEER_SHARE_INTERVAL_SECS);
    }

    #[test]
    fn test_derived_stale_threshold() {
        assert_eq!(STALE_THRESHOLD_SECS, CHURN_INTERVAL_SECS / 2);
    }

    #[test]
    fn test_derived_rate_window() {
        assert_eq!(RATE_WINDOW_SECS, 6 * TICK_INTERVAL_SECS);
    }

    #[test]
    fn test_derived_ban_window() {
        assert_eq!(BAN_WINDOW_SECS, 10 * RATE_WINDOW_SECS);
    }

    #[test]
    fn test_derived_backoff_base() {
        assert_eq!(BACKOFF_BASE_SECS, PING_INTERVAL_SECS);
    }

    #[test]
    fn test_derived_backoff_max() {
        assert_eq!(BACKOFF_MAX_SECS, BAN_TRANSIENT_SECS);
    }

    #[test]
    fn test_derived_clear_failure_delay() {
        assert_eq!(CLEAR_FAILURE_DELAY_SECS, 4 * PING_INTERVAL_SECS);
    }

    #[test]
    fn test_derived_ban_transient() {
        assert_eq!(BAN_TRANSIENT_SECS, 3 * PEER_SHARE_INTERVAL_SECS);
    }

    #[test]
    fn test_derived_ban_identity() {
        assert_eq!(BAN_IDENTITY_SECS, CHURN_INTERVAL_SECS);
    }

    #[test]
    fn test_derived_ban_systematic() {
        assert_eq!(BAN_SYSTEMATIC_SECS, 8 * CHURN_INTERVAL_SECS);
    }

    #[test]
    fn test_derived_syncs_per_minute() {
        assert_eq!(
            SYNCS_PER_PEER_PER_MINUTE as u64,
            RATE_LIMIT_HEADROOM as u64 * RATE_WINDOW_SECS / TICK_INTERVAL_SECS
        );
    }

    #[test]
    fn test_derived_peer_shares_per_minute() {
        assert_eq!(
            PEER_SHARES_PER_PEER_PER_MINUTE as u64,
            RATE_LIMIT_HEADROOM as u64 * RATE_WINDOW_SECS / PING_INTERVAL_SECS
        );
    }

    #[test]
    fn test_derived_realtime_sync_interval() {
        assert_eq!(REALTIME_SYNC_INTERVAL_SECS, 2 * REPUSH_INTERVAL_SECS);
    }

    #[test]
    fn test_derived_batch_sync_interval() {
        assert_eq!(BATCH_SYNC_INTERVAL_SECS, BAN_TRANSIENT_SECS);
    }

    // ── A channel from its secret (decision 2026-10-04) ──────────────

    #[test]
    fn test_revision_bands_decision_2026_10_04_2_3() {
        assert_eq!(REV_BAND_BITS, 9);
        assert_eq!(REV_COUNT_BITS, 44);
        assert_eq!(REV_BAND_SIZE, 1 << 44);
        assert_eq!(REV_BAND_HALF, 1 << 43);
        assert_eq!(MAX_REV, (1 << 53) - 1);
    }

    #[test]
    fn test_statement_bounds_decision_2026_10_04_4_1() {
        assert_eq!(MAX_STATEMENT_NUMBER, 256);
        assert_eq!(MAX_STATEMENT_DEVICES, 64);
        assert_eq!(MAX_CHANGE_DEVICES, 32);
        assert_eq!(MAX_STATEMENT_REMOVED, 256);
        assert_eq!(MAX_STATEMENT_CHAIN, 256);
        assert_eq!(MAX_DEVICE_LABEL_BYTES, 64);
        assert_eq!(STATEMENT_HASH_BYTES, 16);
        // About 21 KB at every bound together; 17,648 bytes with 32
        // devices, as a change made on this version lists at most.
        assert_eq!(MAX_STATEMENT_BYTES, 20_784);
        assert_eq!(MAX_CHANGE_STATEMENT_BYTES, 17_648);
        assert_eq!(
            MAX_STATEMENT_BYTES - MAX_CHANGE_STATEMENT_BYTES,
            32 * (32 + 2 + MAX_DEVICE_LABEL_BYTES)
        );
    }

    #[test]
    fn test_change_entry_decision_2026_10_04_4_6() {
        // 64 KB in the hybrid layout, and 32 in the old (decision
        // 2026-12-16 (post-quantum seals), rule 15).
        assert_eq!(CHANGE_ENTRY_BYTES, 65_536);
        assert_eq!(OLD_CHANGE_ENTRY_BYTES, 32_768);
        // The two sealed parts, and the lineage of decision 2026-10-24
        // rule 13.
        assert_eq!(
            CHANGE_ENTRY_DEVICES_PART_BYTES
                + CHANGE_ENTRY_PHRASE_PART_BYTES
                + CHANGE_ENTRY_LINEAGE_BYTES,
            CHANGE_ENTRY_BYTES
        );
        assert_eq!(SEALED_SECRET_BYTES, 1_180);
        assert_eq!(OLD_SEALED_SECRET_BYTES, 92);
        assert_eq!(SEALED_SECRET_BYTES - OLD_SEALED_SECRET_BYTES, 1_088);
        assert_eq!(MAX_EARLIER_SECRETS, 8);
        // The three labels of a change entry: of each part, and of the
        // secret sealed to each device.
        assert_eq!(LABEL_CHANGE_DEVICES, b"cordelia v2 change devices");
        assert_eq!(LABEL_CHANGE_PHRASE, b"cordelia v2 change phrase");
        assert_eq!(LABEL_CHANGE_SECRET, b"cordelia v2 change secret");
    }

    /// The layout of a change entry with its lineage (decision 2026-10-24
    /// rule 13, unit test 14): the part for the devices where the version
    /// before has it, 1 KB for the phrase, and the lineage in the 3 KB
    /// left, which holds a chain at its bound.
    #[test]
    fn test_change_entry_lineage_decision_2026_10_24_13() {
        // The hybrid layout (decision 2026-12-16 (post-quantum seals), rule
        // 15): 60 KB for the devices, 55,440 used at 32 devices, 96,336
        // needed at 64.
        assert_eq!(CHANGE_ENTRY_DEVICES_PART_BYTES, 61_440);
        assert_eq!(
            28 + 2 + MAX_CHANGE_STATEMENT_BYTES + 2 + 32 * SEALED_SECRET_BYTES,
            55_440
        );
        assert_eq!(
            28 + 2 + MAX_STATEMENT_BYTES + 2 + 64 * SEALED_SECRET_BYTES,
            96_336
        );
        assert_eq!(OLD_CHANGE_ENTRY_DEVICES_PART_BYTES, 28_672);
        assert_eq!(CHANGE_ENTRY_PHRASE_PART_BYTES, 1024);
        assert_eq!(CHANGE_ENTRY_LINEAGE_BYTES, 3072);
        assert_eq!(CHANGE_ENTRY_PHRASE_PART_BEFORE_BYTES, 4096);
        assert_eq!(
            CHANGE_ENTRY_DEVICES_PART_BYTES
                + CHANGE_ENTRY_PHRASE_PART_BYTES
                + CHANGE_ENTRY_LINEAGE_BYTES,
            CHANGE_ENTRY_BYTES
        );
        assert_eq!(
            OLD_CHANGE_ENTRY_DEVICES_PART_BYTES
                + CHANGE_ENTRY_PHRASE_PART_BYTES
                + CHANGE_ENTRY_LINEAGE_BYTES,
            OLD_CHANGE_ENTRY_BYTES
        );
        assert_eq!(
            OLD_CHANGE_ENTRY_DEVICES_PART_BYTES + CHANGE_ENTRY_PHRASE_PART_BEFORE_BYTES,
            OLD_CHANGE_ENTRY_BYTES
        );
        assert_eq!(LINEAGE_HASH_BYTES, 8);
        assert_eq!(LINEAGE_MARK_BYTES, 8);
        // A mark, a time, the statement's hash, a count, and 256 hashes.
        assert_eq!(MAX_LINEAGE_BYTES, 8 + 8 + 8 + 2 + 256 * 8);
        assert_eq!(MAX_LINEAGE_BYTES, 2074);
        // The part for the phrase at its bound: a nonce, a tag, the
        // secret, a count, and eight earlier secrets with their numbers.
        assert_eq!(12 + 16 + 32 + 2 + 8 * (8 + 32), 382);
        assert_eq!(LABEL_CHANGE_LINEAGE, b"cordelia v2 lineage");
    }

    /// The bounds of an entry, and the room that is kept in every entry
    /// for its chain: at every bound together the content is 64,675 bytes
    /// of the 65,536 it may be.
    #[test]
    fn test_entry_bounds_decision_2026_10_04_2_3() {
        assert_eq!(MIN_ENTRY_CONTENT_BYTES, 256);
        assert_eq!(MAX_ENTRY_LINKS, 100);
        assert_eq!(MAX_ENTRY_NAME_AND_VALUE_BYTES, 61_440); // 60 KB
        // A link is 32 bytes: the first 16 of a hash, and of a key.
        assert_eq!(ENTRY_LINK_HASH_BYTES, 16);
        assert_eq!(ENTRY_LINK_SIGNER_BYTES, 16);
        // A count, and 100 links: 3,200 bytes of links.
        assert_eq!(MAX_ENTRY_CHAIN_BYTES, 2 + 100 * 32);
        assert_eq!(MAX_ENTRY_CHAIN_BYTES, 3_202);
        let at_every_bound = ITEM_SEAL_OVERHEAD_BYTES
            + 2
            + 1
            + 2
            + MAX_ENTRY_NAME_AND_VALUE_BYTES
            + MAX_ENTRY_CHAIN_BYTES;
        assert_eq!(at_every_bound, 64_675);
        assert_eq!(MAX_ITEM_BYTES - at_every_bound, 861);
        // Nine sizes: each power of two from 256 bytes to 64 KB.
        let sizes = (MIN_ENTRY_CONTENT_BYTES..=MAX_ITEM_BYTES)
            .filter(|size| size.is_power_of_two())
            .count();
        assert_eq!(sizes, 9);
        // The clear fields and the two signatures.
        assert_eq!(ENTRY_CLEAR_BYTES, 233);
    }

    #[test]
    fn test_phrase_decision_2026_10_04_5() {
        assert_eq!(PHRASE_WORDS, 12);
        assert_eq!(PHRASE_BYTES, 16);
        // Twelve words of eleven bits: the bytes, and four bits of checksum.
        assert_eq!(PHRASE_WORDS * 11, PHRASE_BYTES * 8 + PHRASE_BYTES / 4);
    }

    /// The labels the decision names are spelled as it spells them, and no
    /// label is the beginning of another: two derivations under two labels
    /// never have the same input, whatever follows the label.
    #[test]
    fn test_no_label_begins_another_decision_2026_10_04_2_2() {
        assert_eq!(LABEL_ENTRY_KEY, b"cordelia v2 entry");
        assert_eq!(LABEL_SLOT_KEY, b"cordelia v2 slot");
        assert_eq!(LABEL_CHANNEL_SIGN, b"cordelia v2 sign");
        assert_eq!(LABEL_PERSONAL, b"cordelia v2 personal");
        assert_eq!(LABEL_OWN, b"cordelia v2 own");
        assert_eq!(LABEL_PAIR, b"cordelia v2 pair");
        assert_eq!(LABEL_RECOVERY, b"cordelia v2 recovery");
        assert_eq!(LABEL_LOCKED, b"cordelia v2 locked");
        // The six of a shared channel (decision 2026-10-10 §14).
        assert_eq!(LABEL_SHARED, b"cordelia v2 shared");
        assert_eq!(LABEL_SHARED_RELAYS, b"cordelia v2 relays");
        assert_eq!(LABEL_SHARE_PAIR, b"cordelia v2 share pair");
        assert_eq!(LABEL_ANEW_SEAL, b"cordelia v2 anew seal");
        assert_eq!(LABEL_SHARED_SENT, b"cordelia v2 message sent");
        assert_eq!(LABEL_SHARED_ACT, b"cordelia v2 act");
        // The six of the native lock (decision 2026-12-22 (native lock), §2).
        assert_eq!(LABEL_SECRET_VALUE, b"cordelia v2 secret value");
        assert_eq!(LABEL_SECRET_KEY, b"cordelia v2 secret key");
        assert_eq!(LABEL_SECRET_HASH, b"cordelia v2 secret hash");
        assert_eq!(LABEL_SECRET_SIGNED, b"cordelia v2 secret signed");
        assert_eq!(LABEL_OPENER, b"cordelia v2 opener");
        assert_eq!(LABEL_PHRASE_OPENER, b"cordelia v2 phrase opener");
        for (i, one) in LABELS.iter().enumerate() {
            for (j, other) in LABELS.iter().enumerate() {
                assert!(
                    i == j || !other.starts_with(one),
                    "{:?} begins {:?}",
                    String::from_utf8_lossy(one),
                    String::from_utf8_lossy(other)
                );
            }
        }
    }

    /// The record of an addition, and the hand-over that carries it: at
    /// every bound together a hand-over is 54,275 bytes, and with its name
    /// it is within the 61,440 that one entry may hold.
    #[test]
    fn test_adding_a_device_decision_2026_10_04_6() {
        assert_eq!(LABEL_ADDITION, b"cordelia v2 addition");
        // Two keys, a label of 64 bytes behind its length, a time, a
        // statement's number and hash, and a signature.
        assert_eq!(MAX_ADDITION_BYTES, 226);
        assert_eq!(HAND_OVER_NAME, "hand-over");
        // A typed key opens its pair channel for an hour.
        assert_eq!(PAIR_KEY_TYPED_SECS, 3_600);
        // The device that adds keeps a hand-over for two hours.
        assert_eq!(HAND_OVER_KEPT_SECS, 7_200);
        assert_eq!(MAX_HAND_OVER_RECORDS, 2);
        // The hand-over seals the secret and the statement key in one
        // hybrid seal, and names the change entry that goes beside it in
        // three parts (decision 2026-12-16 (post-quantum seals), rule 16).
        assert_eq!(HAND_OVER_SEALED_BYTES, 1_212);
        assert_eq!(HAND_OVER_CHANGE_ENTRY_BYTES, 192 + 65_536);
        assert_eq!(HAND_OVER_PARTS, 3);
        assert_eq!(HAND_OVER_PART_PREFIX, "hand-over/");
        assert_eq!(HAND_OVER_PART_BYTES, 21_910);
        assert_eq!(MAX_HAND_OVER_BYTES, 22_495);
        assert_eq!(
            MAX_HAND_OVER_BYTES,
            8 + 2 + MAX_STATEMENT_BYTES + 1_212 + 32 + 1 + 2 * 228
        );
        // With a statement of 32 devices, as the record gives it.
        assert_eq!(
            8 + 2 + MAX_CHANGE_STATEMENT_BYTES + 1_212 + 32 + 1 + 2 * 228,
            19_359
        );
        assert!(HAND_OVER_NAME.len() + MAX_HAND_OVER_BYTES <= MAX_ENTRY_NAME_AND_VALUE_BYTES);
        // A reader counts as many devices as a change may list, and
        // keeps a bounded number of records that do not count.
        assert_eq!(MAX_NOT_COUNTED_RECORDS, 256);
        assert_eq!(MAX_COUNTED_DEVICES, 32);
        assert_eq!(MAX_COUNTED_DEVICES, MAX_CHANGE_DEVICES);
    }

    /// What a device keeps of removals (decision 2026-10-24 (removal),
    /// rules 2 and 3, section 11): eight heads, the removed keys of every
    /// head at its bound, and 2,048 keys that records add under one change.
    #[test]
    fn test_what_a_device_keeps_of_removals_decision_2026_10_24_removal_11() {
        assert_eq!(MAX_CHANGE_HEADS, 8);
        assert_eq!(MAX_KNOWN_REMOVED, 2_048);
        assert_eq!(MAX_KNOWN_REMOVED, MAX_STATEMENT_REMOVED * MAX_CHANGE_HEADS);
        assert_eq!(MAX_KNOWN_HOLDERS, 2_048);
        // What a device took before it knew (rules 2, 6 and 7): a margin of
        // twice the skew a handshake allows, and 1,024 arrivals a file.
        assert_eq!(REMOVAL_TAKEN_MARGIN_SECS, 600);
        assert_eq!(REMOVAL_TAKEN_MARGIN_SECS, 2 * MAX_CLOCK_SKEW_SECS);
        assert_eq!(MAX_FILE_ARRIVALS, 1_024);
        assert_eq!(CHANGE_HEADS_ROOM, 2);
        // The role a relay of this version names (rule 18): one of the
        // eight a handshake carries, and neither of the two a node of the
        // version before reads.
        assert_eq!(RELAY_ROLE_HEADS, "heads");
        const { assert!(MAX_HANDSHAKE_ROLES >= 2) };
        // The holders of one change are never fewer than the records it
        // keeps of them, so the bound of records drops no holder first.
        const { assert!(MAX_KNOWN_HOLDERS > MAX_NOT_COUNTED_RECORDS + MAX_COUNTED_DEVICES) };
    }

    /// Each adder that may add keeps its first seven keys that the 32
    /// kept out (decision 2026-10-17 §2.2, with the 32 devices of decision
    /// 2026-12-16 (post-quantum seals), rule 15): the lesser of what is
    /// left of each bound of 256, shared among 32 adders.
    #[test]
    fn test_each_adder_keeps_its_first_seven_kept_out_decision_2026_10_17_2_2() {
        assert_eq!(KEPT_OUT_PER_ADDER, 7);
        // What a reader keeps: 256, less the 31 that let a key add.
        assert_eq!(MAX_NOT_COUNTED_RECORDS - (MAX_COUNTED_DEVICES - 1), 225);
        assert_eq!(225 / MAX_COUNTED_DEVICES, 7);
        // What a recovery shows: 256 rows, less the 32 that count.
        assert_eq!(RECOVERY_MAX_DEVICES_SHOWN - MAX_COUNTED_DEVICES, 224);
        assert_eq!(224 / MAX_COUNTED_DEVICES, 7);
        // At the floor, every adder's share fits each bound.
        const {
            assert!(
                (MAX_COUNTED_DEVICES - 1) + MAX_COUNTED_DEVICES * KEPT_OUT_PER_ADDER
                    <= MAX_NOT_COUNTED_RECORDS
            )
        };
        const {
            assert!(
                MAX_COUNTED_DEVICES + MAX_COUNTED_DEVICES * KEPT_OUT_PER_ADDER
                    <= RECOVERY_MAX_DEVICES_SHOWN
            )
        };
    }

    #[test]
    fn test_what_a_device_holds_of_its_person_decision_2026_10_04_3() {
        assert_eq!(LEFT_SECRET_KEPT_DAYS, 90);
        assert_eq!(CHANGE_ENTRY_NAME, "change");
        // The two kinds of entry in the personal channel that are not
        // carried: neither name begins the other.
        assert_eq!(PERSONAL_APPLIED_PREFIX, "applied/");
        assert_eq!(PERSONAL_ADDED_PREFIX, "added/");
        assert!(!PERSONAL_APPLIED_PREFIX.starts_with(PERSONAL_ADDED_PREFIX));
        assert!(!PERSONAL_ADDED_PREFIX.starts_with(PERSONAL_APPLIED_PREFIX));
    }

    /// An entry on the wire: the largest is 65,773 bytes, within the
    /// 66,560 it is counted at.
    #[test]
    fn test_an_entry_on_the_wire_decision_2026_10_04_2_4() {
        assert_eq!(ENTRY_WIRE_OVERHEAD_BYTES, 237);
        assert_eq!(ENTRY_WIRE_OVERHEAD_BYTES, ENTRY_CLEAR_BYTES + 4);
        assert_eq!(MAX_ENTRY_WIRE_BYTES, 65_773);
        assert!(MAX_ENTRY_WIRE_BYTES as u64 <= entry_cost(MAX_ITEM_BYTES));
    }

    /// The proof that a connection holds a channel's key: its label, and
    /// the length of the session's value.
    #[test]
    fn test_the_proof_of_a_channels_key_decision_2026_10_04_2_4() {
        assert_eq!(LABEL_CHANNEL_PROOF, b"cordelia v2 proof");
        assert_eq!(SESSION_VALUE_BYTES, 32);
        assert!(LABELS.contains(&LABEL_CHANNEL_PROOF));
        assert_eq!(LABELS.len(), 51);
    }

    /// What the commands a person types go by: the place of a device's
    /// word that it has left, a key's fingerprint and how much of it is
    /// shown, the two minutes of the fetch before a change, when a command
    /// says how many statements are left, the wait of a device that is
    /// given a new key, and how many words typed back may miss, with the
    /// pause before a miss is said.
    #[test]
    fn test_the_commands_a_person_types_decision_2026_10_04_5_to_8() {
        assert_eq!(PERSONAL_LEFT_PREFIX, "left/");
        for other in [
            PERSONAL_APPLIED_PREFIX,
            PERSONAL_ADDED_PREFIX,
            PERSONAL_NAME_PREFIX,
        ] {
            assert!(!PERSONAL_LEFT_PREFIX.starts_with(other));
            assert!(!other.starts_with(PERSONAL_LEFT_PREFIX));
        }
        assert_eq!(LABEL_FINGERPRINT, b"cordelia v2 fingerprint");
        assert!(LABELS.contains(&LABEL_FINGERPRINT));
        assert_eq!(FINGERPRINT_WORDS_SHOWN, 4);
        // Four words of eleven bits are within the 256 of the hash.
        const { assert!(FINGERPRINT_WORDS_SHOWN * 11 <= 256) };
        assert_eq!(CHANGE_FETCH_MAX_SECS, 120);
        assert_eq!(STATEMENTS_LEFT_SAID_BELOW, 16);
        const { assert!(STATEMENTS_LEFT_SAID_BELOW < MAX_STATEMENT_NUMBER) };
        assert_eq!(LEAVING_SEND_WAIT_SECS, 30);
        assert_eq!(LEAVING_SEND_WAIT_SECS, WAKE_WAIT_SECS);
        assert_eq!(MAX_TYPED_KEYS, 8);
        assert_eq!(TYPED_KEY_KEPT_SECS, 86_400);
        // A key is kept for longer than it reads, to say what became of it.
        const { assert!(TYPED_KEY_KEPT_SECS > PAIR_KEY_TYPED_SECS) };
        // The words typed back at `cordelia phrase`: the third miss stops
        // the command, after a pause of two seconds before the first is
        // said and of four before the second.
        assert_eq!(PHRASE_TYPED_BACK_MISSES, 3);
        assert_eq!(PHRASE_MISS_PAUSE_SECS, 2);
        // After a cross, what is typed is dropped until a second has gone
        // by with no key: no longer than a miss waits to be said.
        assert_eq!(PHRASE_QUIET_AFTER_CROSS_SECS, 1);
        const { assert!(PHRASE_QUIET_AFTER_CROSS_SECS <= PHRASE_MISS_PAUSE_SECS) };
        let longest = PHRASE_MISS_PAUSE_SECS << (PHRASE_TYPED_BACK_MISSES - 2);
        assert_eq!(longest, 4);
        // Fewer misses than words: a typing back that misses at every
        // word does not reach the last.
        const { assert!(PHRASE_TYPED_BACK_MISSES < PHRASE_WORDS) };
    }

    /// What a carry that a person asks for, and a recovery, go by
    /// (decision 2026-10-04 §7.3, §9).
    #[test]
    fn test_a_carry_by_command_and_a_recovery_decision_2026_10_04_7_3_and_9() {
        assert_eq!(CARRY_READ_MAX_SECS, 120);
        assert_eq!(CARRY_FIRST_MAX_SECS, 180);
        // The first cycle waits for longer than the carry may read.
        const { assert!(CARRY_FIRST_MAX_SECS > CARRY_READ_MAX_SECS) };
        assert_eq!(CARRY_FROM_WORDS, 6);
        // More words than a device is shown by, and within the hash.
        const { assert!(CARRY_FROM_WORDS > FINGERPRINT_WORDS_SHOWN) };
        const { assert!(CARRY_FROM_WORDS * 11 <= 256) };
        assert_eq!(LABEL_CARRY_WORD, b"cordelia v2 carry word");
        assert!(LABELS.contains(&LABEL_CARRY_WORD));
        assert_eq!(CARRY_WORD_SECS, 600);
        assert_eq!(LET_GO_READ_STANDS_SECS, 600);
        assert_eq!(LABEL_CARRY_BATCH, b"cordelia v2 carry batch");
        assert_eq!(CARRY_PROOFS_MADE_AGAIN, 2);
        assert!(LABELS.contains(&LABEL_CARRY_BATCH));
        assert_eq!(CARRY_PART_MAX_BYTES, 512 * 1024);
        assert_eq!(LOCAL_API_BODY_MAX_BYTES, 2 * 1024 * 1024);
        assert_eq!(CARRY_HANDED_MAX_BYTES, 512 * 1024);
        // A batch at its bound fits a body. So does one version alone of
        // the largest size, with every byte of its name and its text
        // written as six, which is the most that JSON makes of one, and
        // every byte of its chain as four: two of hex, and what goes
        // between two links.
        const {
            assert!(
                CARRY_HANDED_MAX_BYTES
                    + 6 * MAX_ENTRY_NAME_AND_VALUE_BYTES
                    + 4 * MAX_ENTRY_CHAIN_BYTES
                    < LOCAL_API_BODY_MAX_BYTES
            )
        };
        // A part holds an entry of any size that a channel carries.
        const { assert!(CARRY_PART_MAX_BYTES >= MAX_ITEM_BYTES) };
        assert_eq!(RECOVERY_MAX_NAMES, 512);
        assert_eq!(RECOVERY_MAX_DEVICES_SHOWN, 256);
        assert_eq!(RECOVERY_MAX_LEFT_SECRETS, 9);
        // A turn is half a page, so a channel of one page has one turn or
        // two. The largest that a page counts as is a page of so many
        // bytes in so many entries: a relay hands at least 17 turns in a
        // reading.
        assert_eq!(CARRY_TURN_BYTES, 64 * 1024);
        let page =
            (SMALL_PAGE_BYTES + ENTRY_PAGE_MAX_ENTRIES as usize * ENTRY_OVERHEAD_BYTES) as u64;
        let read = (PUSH_BYTES_PER_PEER_PER_MINUTE - SHOW_ANSWER_ROOM_BYTES) * 2;
        assert_eq!(read / page, 17);
        // A recovery shows every device that a reader may count, and
        // every record that it may keep as not counted beside them.
        const { assert!(RECOVERY_MAX_DEVICES_SHOWN >= MAX_COUNTED_DEVICES) };
    }

    /// How long a recovery reads its personal channel on (decision
    /// 2026-10-17 §3.2): what a channel at its cap takes at what a device
    /// takes from one relay in a minute, less a show's room, and a round
    /// more.
    #[test]
    fn test_a_recovery_reads_on_for_what_a_channel_at_its_cap_takes_decision_2026_10_17_3() {
        assert_eq!(RECOVERY_READ_ON_MAX_SECS, 615);
        assert_eq!(
            16 * 1024 * 1024 * 60 / (2 * 1024 * 1024 - (65_536 + 1024)),
            495
        );
        assert_eq!(
            RECOVERY_READ_ON_MAX_SECS,
            60 * MAX_ENTRY_CHANNEL_BYTES_AT_RELAY
                / (PUSH_BYTES_PER_PEER_PER_MINUTE - SHOW_ANSWER_ROOM_BYTES)
                + CARRY_READ_MAX_SECS
        );
        // Five whole readings fit in it, and a sixth does not: five reach
        // a channel at its cap.
        assert_eq!(RECOVERY_READ_ON_READS, 5);
        const { assert!(RECOVERY_READ_ON_READS * CARRY_READ_MAX_SECS <= RECOVERY_READ_ON_MAX_SECS) };
        const { assert!((RECOVERY_READ_ON_READS + 1) * CARRY_READ_MAX_SECS > RECOVERY_READ_ON_MAX_SECS) };
        let per_round =
            CARRY_READ_MAX_SECS * (PUSH_BYTES_PER_PEER_PER_MINUTE - SHOW_ANSWER_ROOM_BYTES) / 60;
        assert!(RECOVERY_READ_ON_READS * per_round >= MAX_ENTRY_CHANNEL_BYTES_AT_RELAY);
        // A relay is read on where it hands a quarter of that at least: one
        // that hands less is far from the end of a channel at its cap.
        assert_eq!(RECOVERY_READ_ON_MIN_BYTES, 1024 * 1024);
        assert!(RECOVERY_READ_ON_MIN_BYTES < per_round / 3);
        const {
            assert!(
                RECOVERY_READ_ON_READS * RECOVERY_READ_ON_MIN_BYTES
                    < MAX_ENTRY_CHANNEL_BYTES_AT_RELAY / 3
            )
        };
        assert_eq!(RECOVERY_PHRASE_READ_SECS, 30);
    }

    /// What the sync adapter goes by in a channel from its secret: how
    /// long a folder's first cycle waits for the relays after the first
    /// has handed its channel, what a device adds to its word once it has
    /// sent what it carried, and the spans over which a removal says what
    /// was received.
    #[test]
    fn test_the_adapter_in_a_channel_from_its_secret_decision_2026_10_04_6_to_8() {
        assert_eq!(FIRST_FETCH_WAIT_SECS, 30);
        assert_eq!(FIRST_FETCH_WAIT_SECS, WAKE_WAIT_SECS);
        assert_eq!(SHARES_ASK_MAX_SECS, 30);
        assert_eq!(SHARES_ASK_MAX_SECS, WAKE_WAIT_SECS);
        assert_eq!(PERSONAL_APPLIED_SENT, " sent");
        // A statement's number is digits alone: what follows it in the
        // word is told from it.
        assert!(!PERSONAL_APPLIED_SENT.starts_with(|c: char| c.is_ascii_digit()));
        assert_eq!(RECEIVED_LAST_DAY_SECS, 86_400);
        assert_eq!(RECEIVED_LAST_WEEK_SECS, 604_800);
        // A file's text and its name are bounded by the one constant.
        assert_eq!(MAX_ENTRY_NAME_AND_VALUE_BYTES, 61_440);
    }

    /// What the status line goes by for its level (decision 2026-10-04
    /// §8, §10.1): the five minutes that a passing thing has lasted
    /// before it is amber, the seven days for which a removal that some
    /// device has not applied is, and for how long a relay's refusal for
    /// room is taken to stand.
    #[test]
    fn test_the_level_of_the_status_line_decision_2026_10_04_10_1() {
        assert_eq!(STATUS_AMBER_WAIT_SECS, 300);
        assert_eq!(REMOVAL_NOT_APPLIED_SHOWN_DAYS, 7);
        assert_eq!(NO_ROOM_STANDS_SECS, 1_200);
        assert_eq!(NO_ROOM_STANDS_SECS, 2 * OUTBOX_REFUSED_RETRY_MAX_SECS);
        // A device that wakes has heard from its relays, or given them
        // up, well within the wait.
        const { assert!(WAKE_WAIT_SECS * 2 < STATUS_AMBER_WAIT_SECS) };
        // A removal is shown for less long than the secret it left is
        // kept, so the time that it was applied is still known.
        const { assert!(REMOVAL_NOT_APPLIED_SHOWN_DAYS < LEFT_SECRET_KEPT_DAYS) };
    }

    /// The carried word (decision 2026-10-19 §4, rules 4 and 5; §10): its
    /// prefix is no prefix of another name in a channel of the person's,
    /// and none is of it; it names at most eight keys; and at its bound it
    /// is one content of 512 bytes.
    #[test]
    fn test_the_carried_word_decision_2026_10_19_10() {
        assert_eq!(PERSONAL_REACHED_PREFIX, "reached/");
        for other in [
            PERSONAL_APPLIED_PREFIX,
            PERSONAL_ADDED_PREFIX,
            PERSONAL_NAME_PREFIX,
            PERSONAL_LEFT_PREFIX,
            AGENT_MESSAGE_PREFIX,
            AGENT_MESSAGE_READ_PREFIX,
            AGENT_MESSAGE_PERSON_PREFIX,
            AGENT_MESSAGE_PAIR_BOUNDS_PREFIX,
        ] {
            assert!(!PERSONAL_REACHED_PREFIX.starts_with(other), "{other}");
            assert!(!other.starts_with(PERSONAL_REACHED_PREFIX), "{other}");
        }
        assert_eq!(REACHED_WORD_MAX_RELAYS, 8);
        assert_eq!(REACHED_WORD_MAX_COUNT, 256);
        // At its bound the word seals in 512 bytes, and one key fewer is
        // still more than 256: every word of eight keys is one size.
        let said = |keys: usize| {
            ITEM_SEAL_OVERHEAD_BYTES
                + 7
                + PERSONAL_REACHED_PREFIX.len()
                + 70
                + 8
                + 1
                + 32 * keys
                + 4
        };
        assert_eq!(said(REACHED_WORD_MAX_RELAYS).next_power_of_two(), 512);
        assert!(said(REACHED_WORD_MAX_RELAYS) > MIN_ENTRY_CONTENT_BYTES);
        const { assert!(REACHED_WORD_MAX_COUNT <= u16::MAX as u64) };
    }

    /// How long a relay has failed before it is out of reach (decision
    /// 2026-10-19 §1, §10): the five minutes of the status line, which a
    /// wake, a lookup that does not resolve and a dial of a relay that
    /// lacks the change each fit within.
    #[test]
    fn test_out_of_reach_is_the_five_minutes_of_the_status_line_decision_2026_10_19_10() {
        assert_eq!(OUT_OF_REACH_SECS, STATUS_AMBER_WAIT_SECS);
        assert_eq!(OUT_OF_REACH_SECS, 300);
        const { assert!(OUT_OF_REACH_SECS > 2 * WAKE_WAIT_SECS) };
        const { assert!(OUT_OF_REACH_SECS > BOOTNODE_RESOLVE_RETRY_SECS) };
        const { assert!(OUT_OF_REACH_SECS > BACKOFF_BASE_SECS) };
    }

    /// The wait for the lock on a data directory (decision 2026-10-04
    /// §10.1): half a second.
    #[test]
    fn test_the_wait_for_the_lock_on_a_data_directory_decision_2026_10_04_10_1() {
        assert_eq!(NODE_LOCK_WAIT_MS, 500);
    }

    /// The size at which a node cuts its log on macOS (issue #394): 10 MiB.
    #[test]
    fn test_the_log_is_cut_at_10_mib_issue_394() {
        assert_eq!(LOG_CUT_BYTES, 10_485_760);
    }

    /// The value that a proof is made over is exported from a TLS session
    /// under a label of its own, which begins as an exporter's does and
    /// is none of the labels that anything is signed or derived under.
    #[test]
    fn test_the_sessions_value_has_a_label_of_its_own_decision_2026_10_04_16() {
        assert_eq!(LABEL_SESSION_VALUE, b"EXPORTER-cordelia v2 session");
        assert!(LABEL_SESSION_VALUE.starts_with(b"EXPORTER"));
        assert_eq!(
            LABELS
                .iter()
                .filter(|label| **label == LABEL_SESSION_VALUE)
                .count(),
            1
        );
        // A connection remembers only so many channels as proved.
        assert_eq!(MAX_CHANNELS_PROVED_ON_A_CONNECTION, 1024);
    }

    /// What a read of a generation that was left keeps back of a
    /// connection's places (decision 2026-10-04 §16): one for each
    /// channel of the device's own that is not yet proved there, and a
    /// margin of one place in sixty-four; and never more than half.
    #[test]
    fn test_what_a_read_of_a_generation_that_was_left_keeps_back_decision_2026_10_04_16() {
        const MOST: usize = MAX_CHANNELS_PROVED_ON_A_CONNECTION;
        assert_eq!(LEFT_PROOFS_MARGIN_SHARE, 64);
        assert_eq!(PLACES_LET_GO_SHARE, 8);
        assert_eq!(left_proofs_kept_back(0, MOST), 16);
        assert_eq!(left_proofs_kept_back(1, MOST), 17);
        assert_eq!(left_proofs_kept_back(30, MOST), 46);
        // A device with tens of channels leaves a read nearly all of a
        // connection, and has a place for each of its own.
        assert_eq!(MOST - left_proofs_kept_back(30, MOST), 978);
        // Never more than half: a read always has half a connection.
        assert_eq!(left_proofs_kept_back(496, MOST), 512);
        assert_eq!(left_proofs_kept_back(497, MOST), 512);
        assert_eq!(left_proofs_kept_back(1_025, MOST), 512);
        assert_eq!(left_proofs_kept_back(usize::MAX, MOST), 512);
        // Where a relay remembers fewer, as a test has one do.
        assert_eq!(left_proofs_kept_back(6, 16), 6);
        assert_eq!(left_proofs_kept_back(9, 16), 8);
        assert_eq!(left_proofs_kept_back(0, 16), 0);
        // A recovery's look of 512 names in nine generations reads 4,608
        // channels: half a connection at a time, in nine connections.
        let read = RECOVERY_MAX_NAMES * RECOVERY_MAX_LEFT_SECRETS;
        assert_eq!(read, 4_608);
        let on_one = MOST - left_proofs_kept_back(RECOVERY_MAX_NAMES + 1, MOST);
        assert_eq!(read.div_ceil(on_one), 9);
    }

    /// The stream between relays that work together has a byte of its
    /// own, after the four of entries, and none of the older kind's. A
    /// holding of a channel is marked with 8 bytes.
    #[test]
    fn test_a_devices_sweep_of_old_deletes_decision_2026_10_04_16() {
        // Once a day: a channel that a delete went from is read again
        // from its start at every relay, once a day at most.
        assert_eq!(DEVICE_DELETE_SWEEP_INTERVAL_SECS, 86_400);
        // The node's hourly timer asks: a day is a whole number of its
        // turns, and a delete that is held for 90 days is late by no
        // more than a day.
        assert_eq!(
            DEVICE_DELETE_SWEEP_INTERVAL_SECS % TOMBSTONE_GC_INTERVAL_SECS,
            0
        );
        let held_secs = u64::from(KEYED_TOMBSTONE_RETENTION_DAYS) * 24 * 60 * 60;
        assert_eq!(held_secs / DEVICE_DELETE_SWEEP_INTERVAL_SECS, 90);
    }

    #[test]
    fn test_relays_that_work_together_decision_2026_10_04_2_4() {
        assert_eq!(PROTOCOL_RELAY_ENTRIES, 0x14);
        for byte in [
            PROTOCOL_ENTRY_SHOW,
            PROTOCOL_CHANNEL_PROVE,
            PROTOCOL_ENTRY_PULL,
            PROTOCOL_ENTRY_PUSH,
        ] {
            assert_ne!(PROTOCOL_RELAY_ENTRIES, byte);
        }
        assert!(!(0x01..=0x08).contains(&PROTOCOL_RELAY_ENTRIES));
        assert_eq!(CHANNEL_MARK_BYTES, 8);
        assert_eq!(RELAY_CHANNELS_PAGE_MAX, 1000);
        // A full answer is well within one message: each channel told is
        // under 200 bytes as it travels.
        assert!(RELAY_CHANNELS_PAGE_MAX as usize * 200 < MAX_MESSAGE_BYTES as usize / 2);
        // What nobody uses is swept hourly, as expired deletes are, and
        // entries pass between relays as items of the older kind do.
        assert_eq!(ENTRY_CHANNEL_SWEEP_INTERVAL_SECS, 3_600);
        assert_eq!(
            ENTRY_CHANNEL_SWEEP_INTERVAL_SECS,
            TOMBSTONE_GC_INTERVAL_SECS
        );
        assert_eq!(ENTRY_OFFER_INTERVAL_SECS, REPUSH_INTERVAL_SECS);
        assert_eq!(RELAY_ENTRY_PULL_INTERVAL_SECS, REALTIME_SYNC_INTERVAL_SECS);
        assert_eq!(RELAY_ENTRY_PULL_PAGES, 10);
        assert_eq!(RELAY_CHANNEL_PAGES_PER_PASS, 10);
    }

    /// What a device with 256 names asks of a relay in a minute, against
    /// the pace it keeps (decision 2026-10-04 §16, decision 2026-10-17
    /// §3): a pull of each name, of its personal channel and of its
    /// messages channel (decision 2026-10-09 §12) every ten seconds, and a
    /// push every two seconds, are 1,608, within its own 2,250. In the
    /// minute of its day's proofs it would ask 1,024 more: 2,632, which is
    /// 382 over. The device holds those back, and its pass at that relay
    /// stops where it is held: no place moves, and nothing is lost. The
    /// next minute has room for them beside its pulls and pushes (642),
    /// so they are asked within it. A relay is asked at the device's pace
    /// and the shows beside it, within its 3,000.
    ///
    /// And for the shared pass beside a device's own (decision 2026-10-10
    /// §8.4): its first pages, proofs and share pair channels of a minute
    /// are within its own counter of 600, and that counter, the device's
    /// own 2,250 and its shows of a minute together are within the 3,000.
    #[test]
    fn test_requests_on_the_streams_of_entries_decision_2026_10_04_16() {
        assert_eq!(ENTRY_REQUESTS_PER_PEER_PER_MINUTE, 3_000);
        let passes = 60 / REALTIME_SYNC_INTERVAL_SECS;
        let pulls = passes * (NEW_ENTRY_CHANNELS_PER_ADDRESS_PER_HOUR as u64 + 1 + 1);
        assert_eq!(pulls, 1_548);
        let proofs = MAX_CHANNELS_PROVED_ON_A_CONNECTION as u64;
        let sends = 2 * (60 / OUTBOX_FLUSH_INTERVAL_SECS);
        let pace = u64::from(OWN_ENTRY_REQUESTS_PER_MINUTE);
        // A minute with no proofs is within the device's own pace.
        assert_eq!(pulls + sends, 1_608);
        assert!(pulls + sends <= pace);
        // The minute of the day's proofs is over it: what is over is
        // held back.
        assert_eq!(pulls + proofs + sends, 2_632);
        let held_back = (pulls + proofs + sends).saturating_sub(pace);
        assert_eq!(held_back, 382);
        // And asked in the minute that follows, beside its pulls and
        // pushes.
        assert!(held_back <= pace - (pulls + sends));
        // A relay never sees more than the device's pace on these
        // streams.
        assert!(pace < u64::from(ENTRY_REQUESTS_PER_PEER_PER_MINUTE));

        // A first page of each shared channel at each whole pass, a proof
        // of each, and a proof and a pull of a share pair channel for each
        // key typed for a channel at each whole pass: 208.
        let channels = SHARED_MAX_CHANNELS as u64;
        let typed = MAX_TYPED_KEYS as u64;
        let shared = passes * channels + channels + passes * 2 * typed;
        assert_eq!(shared, 208);
        assert!(shared <= u64::from(SHARED_REQUESTS_PER_MINUTE));
        // And the keys the node types at reads of repositories' lists
        // (decision 2026-11-06 (joining), rule 4.4): a proof and a pull of
        // the share pair channel of each, at most MEMBERS_ASKED_PER_PASS at
        // each whole pass across every follow, since nothing bounds how
        // many a device has: 384 more, within the 600.
        let listed = passes * 2 * MEMBERS_ASKED_PER_PASS as u64;
        assert_eq!(listed, 384);
        assert_eq!(shared + listed, 592);
        assert!(shared + listed <= u64::from(SHARED_REQUESTS_PER_MINUTE));
        // A list's 64 keys are asked for in two passes.
        assert_eq!(SHARED_MAX_KEYS.div_ceil(MEMBERS_ASKED_PER_PASS), 2);
        // The shows of a minute, as a device's side of a relay counts
        // them: one for each whole pass and each pass that sends, and as
        // many again.
        let shows = 2 * (passes + 60 / OUTBOX_FLUSH_INTERVAL_SECS);
        assert_eq!(shows, 72);
        let asked = u64::from(SHARED_REQUESTS_PER_MINUTE)
            + u64::from(OWN_ENTRY_REQUESTS_PER_MINUTE)
            + shows;
        assert_eq!(asked, 2_922);
        assert!(asked <= u64::from(ENTRY_REQUESTS_PER_PEER_PER_MINUTE));
        // 678 would fit, and 600 leaves room.
        assert_eq!(
            u64::from(ENTRY_REQUESTS_PER_PEER_PER_MINUTE)
                - u64::from(OWN_ENTRY_REQUESTS_PER_MINUTE)
                - shows,
            678
        );
    }

    /// A device's side of a relay: the leave that an answer to a show
    /// gives lasts as long as the time between two passes, a device that
    /// wakes waits half a minute for its relays, a relay remembers 8
    /// slots as shown whole for a connection, and a proof is made again
    /// once a day, which is well within the 90 days that a channel
    /// nobody uses is kept.
    #[test]
    fn test_a_devices_side_of_a_relay_decision_2026_10_04_4_6() {
        // A device paces what it asks of a relay as it paces what it
        // pushes: at three quarters of what the relay allows.
        assert_eq!(OWN_ENTRY_REQUESTS_PER_MINUTE, 2_250);
        assert_eq!(
            u64::from(OWN_ENTRY_REQUESTS_PER_MINUTE) * PUSH_BYTES_PER_PEER_PER_MINUTE,
            u64::from(ENTRY_REQUESTS_PER_PEER_PER_MINUTE) * OUTBOX_BYTES_PER_MINUTE
        );
        // Its shows are beside that, and with them it is still within
        // what a relay allows: one for each whole pass and each pass that
        // sends, and as many again where an answer has it show whole.
        let passes = 60 / REALTIME_SYNC_INTERVAL_SECS + 60 / OUTBOX_FLUSH_INTERVAL_SECS;
        assert!(
            u64::from(OWN_ENTRY_REQUESTS_PER_MINUTE) + 2 * passes
                < u64::from(ENTRY_REQUESTS_PER_PEER_PER_MINUTE)
        );
        assert_eq!(SHOW_LEAVE_SECS, 10);
        assert_eq!(SHOW_LEAVE_SECS, REALTIME_SYNC_INTERVAL_SECS);
        // What a device sends on its own timer goes several times within
        // one leave.
        const { assert!(OUTBOX_FLUSH_INTERVAL_SECS < SHOW_LEAVE_SECS) };
        assert_eq!(WAKE_WAIT_SECS, 30);
        const { assert!(WAKE_WAIT_SECS > SHOW_LEAVE_SECS) };
        assert_eq!(MAX_SLOTS_SHOWN_ON_A_CONNECTION, 8);
        assert_eq!(CHANNEL_PROOF_AGAIN_SECS, 86_400);
        const { assert!(CHANNEL_PROOF_AGAIN_SECS < ENTRY_CHANNEL_UNUSED_DAYS as u64 * 86_400) };
        assert_eq!(PERSONAL_NAME_PREFIX, "name/");
        for other in [PERSONAL_APPLIED_PREFIX, PERSONAL_ADDED_PREFIX] {
            assert!(!PERSONAL_NAME_PREFIX.starts_with(other));
            assert!(!other.starts_with(PERSONAL_NAME_PREFIX));
        }
    }

    /// Four of the five streams of entries (the fifth, between relays
    /// that work together, has a test of its own): each has a byte of its
    /// own, and none of them is one of the eight that the older kind has.
    #[test]
    fn test_the_streams_of_entries_decision_2026_10_04_2_4() {
        assert_eq!(PROTOCOL_ENTRY_SHOW, 0x10);
        assert_eq!(PROTOCOL_CHANNEL_PROVE, 0x11);
        assert_eq!(PROTOCOL_ENTRY_PULL, 0x12);
        assert_eq!(PROTOCOL_ENTRY_PUSH, 0x13);
        for byte in [
            PROTOCOL_ENTRY_SHOW,
            PROTOCOL_CHANNEL_PROVE,
            PROTOCOL_ENTRY_PULL,
            PROTOCOL_ENTRY_PUSH,
        ] {
            assert!(!(0x01..=0x08).contains(&byte), "{byte:#04x}");
        }
    }

    /// A page of a channel's entries: at most 100 of them, and at most
    /// 917,504 bytes as they travel, which is 13 of the largest.
    #[test]
    fn test_a_page_of_entries_decision_2026_10_04_2_4() {
        assert_eq!(ENTRY_PAGE_MAX_ENTRIES, 100);
        assert_eq!(ENTRY_PAGE_MAX_BYTES, 917_504);
        assert_eq!(ENTRY_PAGE_MAX_BYTES / MAX_ENTRY_WIRE_BYTES, 13);
        assert!(ENTRY_PAGE_MAX_BYTES < MAX_MESSAGE_BYTES as usize);
    }

    /// A relay's room for channels from their secrets: a channel's cap is
    /// the older kind's, the allowance of new channels is 256 an hour,
    /// and what nobody uses goes after 90 days.
    #[test]
    fn test_a_relays_room_decision_2026_10_04_2_5() {
        assert_eq!(MAX_ENTRY_CHANNEL_BYTES_AT_RELAY, 16 * 1024 * 1024);
        assert_eq!(MAX_ENTRY_CHANNEL_BYTES_AT_RELAY, MAX_CHANNEL_BYTES_AT_RELAY);
        assert_eq!(NEW_ENTRY_CHANNELS_PER_ADDRESS_PER_HOUR, 256);
        assert_eq!(ENTRY_CHANNEL_UNUSED_DAYS, 90);
        // When a channel was last used is written down at most once an
        // hour: against 90 days, the hour is under a tenth of a percent.
        assert_eq!(ENTRY_CHANNEL_USED_STEP_SECS, 3_600);
        assert!(
            ENTRY_CHANNEL_USED_STEP_SECS * 1000 < u64::from(ENTRY_CHANNEL_UNUSED_DAYS) * 86_400
        );
        // The uses kept in memory are written well within the step, and
        // so within the sweep's hour.
        assert_eq!(RELAY_USES_WRITE_INTERVAL_SECS, 60);
        const { assert!(RELAY_USES_WRITE_INTERVAL_SECS < ENTRY_CHANNEL_USED_STEP_SECS) };
        const { assert!(RELAY_USES_WRITE_INTERVAL_SECS < ENTRY_CHANNEL_SWEEP_INTERVAL_SECS) };
        // A relay that refuses for room says so at most once an hour
        // (decision 2026-12-22 (what a relay keeps), rule 6).
        assert_eq!(RELAY_NO_ROOM_WARN_INTERVAL_SECS, 3_600);
        // One entry of the largest size is within what a channel may hold.
        assert!(entry_cost(MAX_ITEM_BYTES) <= MAX_ENTRY_CHANNEL_BYTES_AT_RELAY);
        // And is what a pull leaves room for, in what a key may be handed
        // in a minute, for the answer to a show (§16).
        assert_eq!(SHOW_ANSWER_ROOM_BYTES, 65_536 + 1024);
        assert_eq!(SHOW_ANSWER_ROOM_BYTES, entry_cost(MAX_ITEM_BYTES));
    }

    /// The line past which the status warns of the personal channel, and
    /// the room below the cap after it (decision 2026-10-19 §2, §6): 12
    /// MiB and 4 MiB, the headroom no less than what can arrive before a
    /// person acts, 1,835,008 bytes with 32 devices that count (decision
    /// 2026-12-16 (post-quantum seals), rule 15), and 1,843 words more.
    #[test]
    fn test_the_line_of_the_personal_channel_decision_2026_10_19_6() {
        assert_eq!(PERSONAL_CHANNEL_HEADROOM_BYTES, 4 * 1024 * 1024);
        assert_eq!(PERSONAL_CHANNEL_WARN_BYTES, 12 * 1024 * 1024);
        assert_eq!(
            PERSONAL_CHANNEL_WARN_BYTES + PERSONAL_CHANNEL_HEADROOM_BYTES,
            MAX_ENTRY_CHANNEL_BYTES_AT_RELAY
        );
        let word = entry_cost(MIN_ENTRY_CONTENT_BYTES);
        assert_eq!(word, 1_280);
        let whatever = 2 * MAX_COUNTED_DEVICES as u64 * word
            + (MAX_COUNTED_DEVICES + MAX_NOT_COUNTED_RECORDS) as u64
                * entry_cost(2 * MIN_ENTRY_CONTENT_BYTES);
        assert_eq!(whatever, 512 * 1024);
        let before_a_read = 2 * RECOVERY_MAX_NAMES as u64 * word;
        assert_eq!(whatever + before_a_read, 1_835_008);
        assert_eq!(
            (PERSONAL_CHANNEL_HEADROOM_BYTES - whatever - before_a_read) / word,
            1_843
        );
    }

    // ── Messages between your own agents (decision 2026-10-09) ───────

    /// The messages channel's label, the labels of an ID and of a mark,
    /// and the two prefixes of its names (decision 2026-10-09 §2.1, §2.2).
    #[test]
    fn test_the_messages_channel_and_its_names_decision_2026_10_09_2() {
        assert_eq!(LABEL_AGENT_MESSAGES, b"cordelia v2 messages");
        assert_eq!(LABEL_AGENT_MESSAGE_ID, b"cordelia v2 message id");
        assert_eq!(LABEL_AGENT_MESSAGE_READ, b"cordelia v2 message read");
        for label in [
            LABEL_AGENT_MESSAGES,
            LABEL_AGENT_MESSAGE_ID,
            LABEL_AGENT_MESSAGE_READ,
        ] {
            assert_eq!(LABELS.iter().filter(|one| **one == label).count(), 1);
        }
        assert_eq!(AGENT_MESSAGE_PREFIX, "msg/");
        assert_eq!(AGENT_MESSAGE_READ_PREFIX, "read/");
        // And the lists of a person's reads and of the bounds (decision
        // 2026-10-25, section 4): no prefix of the channel begins another.
        assert_eq!(AGENT_MESSAGE_PERSON_PREFIX, "person/");
        assert_eq!(AGENT_MESSAGE_PAIR_BOUNDS_PREFIX, "hold/");
        let prefixes = [
            AGENT_MESSAGE_PREFIX,
            AGENT_MESSAGE_READ_PREFIX,
            AGENT_MESSAGE_PERSON_PREFIX,
            AGENT_MESSAGE_PAIR_BOUNDS_PREFIX,
        ];
        for one in prefixes {
            for other in prefixes {
                if one != other {
                    assert!(!one.starts_with(other), "{one} {other}");
                }
            }
        }
        // With a key: 77 and 75 bytes, at most the longest name.
        assert_eq!(AGENT_MESSAGE_PERSON_PREFIX.len() + 70, 77);
        assert_eq!(AGENT_MESSAGE_PAIR_BOUNDS_PREFIX.len() + 70, 75);
    }

    /// The bounds a person sets for a pair (decision 2026-10-25, section
    /// 4): 8 hours where `--for` gives none, a minute to 7 days, and listed
    /// 7 days and 10 minutes after their `at`. Four bounds at the longest
    /// names are 1,706 bytes, and five would be 2,132; at names of 30
    /// bytes, 22 fit. A full list of a person's reads is 1,923 bytes. With
    /// the three lists a device has 67 slots: 205,824 bytes, and 64
    /// devices' 13,172,736.
    #[test]
    fn test_the_bounds_and_the_lists_of_a_person_decision_2026_10_25_4() {
        assert_eq!(AGENT_MESSAGE_PAIR_BOUND_SECS, 28_800);
        assert_eq!(AGENT_MESSAGE_PAIR_BOUND_MAX_SECS, 604_800);
        assert_eq!(AGENT_MESSAGE_PAIR_BOUND_MIN_SECS, 60);
        assert_eq!(AGENT_MESSAGE_PAIR_BOUND_LISTED_SECS, 605_400);
        assert_eq!(
            AGENT_MESSAGE_PAIR_BOUND_LISTED_SECS,
            AGENT_MESSAGE_PAIR_BOUND_MAX_SECS as u64 + AGENT_MESSAGE_AHEAD_MAX_SECS
        );
        let bound = |a: usize, b: usize| 2 + a + 1 + (2 + b) + 1 + 8 + 8 + 4;
        assert_eq!(2 + 4 * bound(200, 200), 1_706);
        assert_eq!(2 + 5 * bound(200, 200), 2_132);
        assert!(2 + 4 * bound(200, 200) <= AGENT_MESSAGE_VALUE_BYTES);
        assert!(2 + 5 * bound(200, 200) > AGENT_MESSAGE_VALUE_BYTES);
        assert_eq!((AGENT_MESSAGE_VALUE_BYTES - 2) / bound(30, 30), 22);
        assert_eq!(
            1 + 2 + AGENT_MESSAGE_READ_MARKS_MAX * AGENT_MESSAGE_ID_BYTES,
            1_923
        );
        let room = (AGENT_MESSAGE_RING as u64 + 3) * entry_cost(AGENT_MESSAGE_CONTENT_BYTES);
        assert_eq!(room, 205_824);
        assert_eq!(room * MAX_COUNTED_DEVICES as u64, 6_586_368);
        assert!(room * MAX_COUNTED_DEVICES as u64 <= MAX_ENTRY_CHANNEL_BYTES_AT_RELAY);
        // The highest bound is one lap of a device's ring, and the usual
        // hold is below it.
        assert_eq!(AGENT_MESSAGE_RING, 64);
        const { assert!(AGENT_MESSAGE_PAIR_UNREAD_MAX < AGENT_MESSAGE_RING) };
    }

    /// Every entry of the messages channel is 2,048 bytes, and its value
    /// 1,936 (decision 2026-10-09 §2.2): the value with the longest name
    /// is 2,020 bytes said, and with the seal 2,048. A message at every
    /// bound is 1,641 bytes, the smallest 68, and a full list of 120
    /// marks 1,923.
    #[test]
    fn test_the_one_size_of_an_entry_of_messages_decision_2026_10_09_2_2() {
        assert_eq!(AGENT_MESSAGE_CONTENT_BYTES, 2_048);
        assert_eq!(AGENT_MESSAGE_VALUE_BYTES, 1_936);
        assert_eq!(AGENT_MESSAGE_VALUE_BYTES, 2_048 - 28 - 7 - 77);
        assert_eq!(AGENT_MESSAGE_BODY_MAX_BYTES, 1_024);
        assert_eq!(AGENT_MESSAGE_NAME_MAX_BYTES, 200);
        assert_eq!(AGENT_MESSAGE_LINK_OWNER_MAX_BYTES, 39);
        assert_eq!(AGENT_MESSAGE_LINK_REPO_MAX_BYTES, 100);
        assert_eq!(AGENT_MESSAGE_LINK_NUMBER_MAX_DIGITS, 10);
        assert_eq!(AGENT_MESSAGE_LINK_MAX_BYTES, 151);
        // Ten digits hold every number below 2^32, which has ten.
        assert_eq!(
            u32::MAX.to_string().len(),
            AGENT_MESSAGE_LINK_NUMBER_MAX_DIGITS
        );
        assert_eq!(AGENT_MESSAGE_ID_BYTES, 16);
        assert_eq!(AGENT_MESSAGE_ID_SHOWN_CHARS, 8);
        const { assert!(AGENT_MESSAGE_ID_SHOWN_CHARS <= 2 * AGENT_MESSAGE_ID_BYTES) };
        assert_eq!(AGENT_MESSAGE_READ_MARK_BYTES, 16);
        assert_eq!(AGENT_MESSAGE_READ_MARKS_MAX, 120);
        let full_list = 1 + 2 + AGENT_MESSAGE_READ_MARKS_MAX * AGENT_MESSAGE_READ_MARK_BYTES;
        assert_eq!(full_list, 1_923);
        assert!(full_list + AGENT_MESSAGE_READ_MARK_BYTES > AGENT_MESSAGE_VALUE_BYTES);
        let fixed = 1 + 1 + 8 + 16 + 16 + 16;
        let largest = fixed
            + (2 + AGENT_MESSAGE_NAME_MAX_BYTES)
            + 1
            + (2 + AGENT_MESSAGE_NAME_MAX_BYTES)
            + (1 + AGENT_MESSAGE_LINK_MAX_BYTES)
            + (2 + AGENT_MESSAGE_BODY_MAX_BYTES);
        assert_eq!(largest, 1_641);
        assert_eq!(AGENT_MESSAGE_VALUE_BYTES - largest, 295);
        let smallest = fixed + (2 + 1) + 1 + 2 + 1 + (2 + 1);
        assert_eq!(smallest, 68);
        // The names: `read/` and a key, `msg/`, a key and one digit, and
        // two; each entry says 2,018 to 2,020 bytes, and seals at 2,048.
        for (name, said) in [(5 + 70, 2_018), (4 + 70 + 2, 2_019), (4 + 70 + 3, 2_020)] {
            assert_eq!(7 + name + AGENT_MESSAGE_VALUE_BYTES, said);
            assert_eq!(
                (said + ITEM_SEAL_OVERHEAD_BYTES).next_power_of_two(),
                AGENT_MESSAGE_CONTENT_BYTES
            );
        }
        // 67 slots of 3,072 bytes for each device, with its three lists
        // (decision 2026-10-25), and 32 devices'.
        assert_eq!(AGENT_MESSAGE_RING, 64);
        assert_eq!(entry_cost(AGENT_MESSAGE_CONTENT_BYTES), 3_072);
        let room = (AGENT_MESSAGE_RING as u64 + 3) * entry_cost(AGENT_MESSAGE_CONTENT_BYTES);
        assert_eq!(room, 205_824);
        assert_eq!(room * MAX_COUNTED_DEVICES as u64, 6_586_368);
        assert!(room * MAX_COUNTED_DEVICES as u64 <= MAX_ENTRY_CHANNEL_BYTES_AT_RELAY);
        // The highest number, whose clearing is the last revision in the
        // bottom half of band 0.
        assert_eq!(AGENT_MESSAGE_NUMBER_MAX, (1 << 42) - 1);
        assert_eq!(2 * AGENT_MESSAGE_NUMBER_MAX + 1, REV_BAND_HALF - 1);
    }

    /// The guards and limits of messages (decision 2026-10-09 §6).
    #[test]
    fn test_the_guards_and_limits_of_messages_decision_2026_10_09_6() {
        assert_eq!(AGENT_MESSAGE_KEPT_DAYS, 30);
        assert_eq!(AGENT_MESSAGE_AHEAD_MAX_SECS, 600);
        assert_eq!(AGENT_MESSAGE_SENDS_MAX, 4);
        assert_eq!(AGENT_MESSAGES_PER_FOLDER_PER_HOUR, 20);
        assert_eq!(AGENT_MESSAGES_PER_DEVICE_PER_HOUR, 60);
        // A device's hour is below one lap of its ring, and a folder's
        // below a device's.
        const { assert!(AGENT_MESSAGES_PER_DEVICE_PER_HOUR < AGENT_MESSAGE_RING) };
        const { assert!(AGENT_MESSAGES_PER_FOLDER_PER_HOUR < AGENT_MESSAGES_PER_DEVICE_PER_HOUR) };
        assert_eq!(AGENT_MESSAGE_PAIR_UNREAD_MAX, 10);
        assert_eq!(AGENT_MESSAGE_SUMMARY_LINES, 5);
        assert_eq!(AGENT_MESSAGE_SUBJECT_CHARS, 80);
        assert_eq!(AGENT_MESSAGE_AGENT_NAME_CHARS, 48);
        assert_eq!(AGENT_MESSAGE_SUMMARY_WAIT_MS, 100);
        assert_eq!(AGENT_MESSAGE_DISPLAY_SCHEMA, 1);
        assert_eq!(AGENT_MESSAGE_HOOK_INPUT_WAIT_MS, 20);
        assert_eq!(AGENT_MESSAGE_HOOK_INPUT_MAX_BYTES, 65_536);
        // The wait for a hook's input is within the summary's time.
        const { assert!(AGENT_MESSAGE_HOOK_INPUT_WAIT_MS < AGENT_MESSAGE_SUMMARY_WAIT_MS) };
        assert_eq!(AGENT_MESSAGE_MARKER_BYTES, 6);
        assert_eq!(AGENT_MESSAGE_CLEAR_INTERVAL_SECS, 3_600);
        assert_eq!(
            AGENT_MESSAGE_CLEAR_INTERVAL_SECS,
            ENTRY_CHANNEL_SWEEP_INTERVAL_SECS
        );
    }

    /// The checks that passed, remembered (parameter-rationale.md §16): each
    /// bound fills a table of a power of two to seven eighths, past which
    /// the table would grow to twice its size.
    #[test]
    fn test_the_checks_that_are_remembered() {
        assert_eq!(SIGNATURES_REMEMBERED, 14_336);
        assert_eq!(KEYS_REMEMBERED, 3_584);
        assert_eq!(CHANNEL_IDS_REMEMBERED, 896);
        assert_eq!(ENTRY_IDS_REMEMBERED, 14);
        assert_eq!(CONTENTS_REMEMBERED * CHANGE_ENTRY_BYTES, 1 << 20);
        assert_eq!(LONG_CONTENT_BYTES, 32 * 1024);
        assert_eq!(STATEMENTS_KEPT_PREPARED, 128);
        assert_eq!(STATUS_ANSWER_KEPT_SECS, 2);
        assert_eq!(STATUS_PARTS_STAND_SECS, 60);
        assert_eq!(SYNC_REPORT_WRITE_SECS, 60);
        for label in [
            LABEL_REMEMBERED_SIGNATURE,
            LABEL_REMEMBERED_KEY,
            LABEL_REMEMBERED_CHANNEL,
            LABEL_REMEMBERED_ENTRY,
        ] {
            assert_eq!(LABELS.iter().filter(|one| **one == label).count(), 1);
        }
    }

    /// The counters of the scale test (decision 2026-10-22 §1.1, §1.2):
    /// histograms from 1 µs to 16 s by powers of two; the waits and holds
    /// counted past 1, 5, 10, 50, 100 and 250 ms; the relays counted apart;
    /// and the bar on what timing a take costs, 1% of the median hold.
    #[test]
    fn test_the_counters_of_the_scale_test_decision_2026_10_22_1_2() {
        assert_eq!(LOAD_HISTOGRAM_BUCKETS, 25);
        assert_eq!(LOCK_COUNTED_OVER_MS, [1, 5, 10, 50, 100, 250]);
        assert_eq!(LOAD_RELAYS_COUNTED, 16);
        assert_eq!(LOCK_HOLD_MEDIAN_NANOS, 12_000);
        assert_eq!(LOCK_TIMING_COST_MAX_NANOS, 120);
        // Each length counted apart is within the histogram, and they
        // rise.
        for ms in LOCK_COUNTED_OVER_MS {
            assert!(ms * 1000 < 1 << (LOAD_HISTOGRAM_BUCKETS - 1));
        }
        assert!(LOCK_COUNTED_OVER_MS.windows(2).all(|w| w[0] < w[1]));
        // Bar 4 (a)'s 10 ms and (b)'s 1 ms are counted, and lie inside
        // buckets (from 8,193 to 16,384 µs, and from 513 to 1,024 µs) that
        // cannot be read against them.
        for (ms, bucket) in [(10u64, 8_193..16_384), (1, 513..1_024)] {
            assert!(LOCK_COUNTED_OVER_MS.contains(&ms));
            assert!(bucket.contains(&(ms * 1000)));
        }
        // A device's relays by default, and those a word names, are
        // counted apart.
        const { assert!(REACHED_WORD_MAX_RELAYS < LOAD_RELAYS_COUNTED) };
    }

    // ── A shared channel, for messages between people (decision 2026-10-10)

    /// The six labels of a shared channel are each in `LABELS` once, which
    /// then has 34; none begins another, which
    /// `test_no_label_begins_another_decision_2026_10_04_2_2` holds.
    #[test]
    fn test_the_labels_of_a_shared_channel_decision_2026_10_10_14() {
        for label in [
            LABEL_SHARED,
            LABEL_SHARED_RELAYS,
            LABEL_SHARE_PAIR,
            LABEL_ANEW_SEAL,
            LABEL_SHARED_SENT,
            LABEL_SHARED_ACT,
        ] {
            assert_eq!(
                LABELS.iter().filter(|one| **one == label).count(),
                1,
                "{:?}",
                String::from_utf8_lossy(label)
            );
        }
        assert_eq!(LABELS.len(), 51);
    }

    /// The five labels of the hybrid seal and a device's ML-KEM key are
    /// spelled as decision 2026-12-16 (post-quantum seals) spells them
    /// (rules 1, 2, 5 and 6), and each is in `LABELS` once; none begins
    /// another, which `test_no_label_begins_another_decision_2026_10_04_2_2`
    /// holds.
    #[test]
    fn test_the_labels_of_the_hybrid_seal_decision_2026_12_16() {
        for (label, spelled) in [
            (LABEL_HYBRID_SEAL, &b"cordelia v2 hybrid seal"[..]),
            (LABEL_HAND_OVER_SEAL, b"cordelia v2 hand-over seal"),
            (LABEL_SHARE_SEAL, b"cordelia v2 share seal"),
            (LABEL_KEM_SEED, b"cordelia v2 kem seed"),
            (LABEL_KEM_KEY, b"cordelia v2 kem key"),
            (LABEL_KEY_CHANNEL, b"cordelia v2 key channel"),
        ] {
            assert_eq!(label, spelled);
            assert_eq!(LABELS.iter().filter(|one| **one == label).count(), 1);
        }
    }

    /// A card and a share (decision 2026-10-10 §2.1, §3.1): a seed of 32
    /// bytes and one or two relays by key, 65 or 97 bytes; a share of 1,943
    /// bytes, which seals at 2,048, and whose fields, with the card sealed
    /// to the taker at its largest, are 1,286 (decision 2026-12-16
    /// (post-quantum seals), rule 15).
    #[test]
    fn test_a_card_and_a_share_decision_2026_10_10_2_1_and_3_1() {
        assert_eq!(SHARED_SEED_BYTES, 32);
        assert_eq!(SHARED_MAX_RELAYS, 2);
        let card = |relays: usize| SHARED_SEED_BYTES + 1 + relays * 32;
        assert_eq!(card(1), 65);
        assert_eq!(card(SHARED_MAX_RELAYS), 97);
        assert_eq!(SHARE_PREFIX, "share/");
        assert_eq!(SHARE_PREFIX.len() + 64, 70);
        assert_eq!(SHARED_CARD_MAX_BYTES, card(SHARED_MAX_RELAYS));
        assert_eq!(SHARE_VALUE_BYTES, 1_943);
        assert_eq!(SHARE_VALUE_BYTES, 2_048 - 28 - 7 - 70);
        assert_eq!(SHARE_SEALED_CARD_BYTES, 1_148 + 97);
        let fields = 1 + 8 + 32 + SHARE_SEALED_CARD_BYTES;
        assert_eq!(fields, 1_286);
        assert!(fields <= SHARE_VALUE_BYTES);
        assert_eq!(
            (7 + 70 + SHARE_VALUE_BYTES + ITEM_SEAL_OVERHEAD_BYTES).next_power_of_two(),
            SHARE_CONTENT_BYTES
        );
        // The words of another person's key: six, 66 bits, within the
        // hash, and as many as name a removed key at a carry.
        assert_eq!(SHARED_KEY_WORDS_SHOWN, 6);
        assert_eq!(SHARED_KEY_WORDS_SHOWN, CARRY_FROM_WORDS);
        const { assert!(SHARED_KEY_WORDS_SHOWN > FINGERPRINT_WORDS_SHOWN) };
        assert_eq!(SHARED_KEY_WORDS_SHOWN * 11, 66);
        const { assert!(SHARED_KEY_WORDS_SHOWN * 11 <= 256) };
        // 66 bits against the 40 of eight characters of a key: 2^26.
        assert_eq!(SHARED_KEY_WORDS_SHOWN * 11 - 8 * 5, 26);
    }

    /// The two sizes of an entry of a shared channel (decision 2026-10-10
    /// §2.3, §6.3): a message or a clearing of 2,048 bytes, whose value is
    /// 1,936, and an anew record of 65,536, whose value is 61,365 (decision
    /// 2026-12-16 (post-quantum seals), rule 15). A device's room is
    /// 263,168 bytes as counted, 48 keys take 12,632,064, and 15 more fit;
    /// a full offer's fields are 58,283 bytes.
    #[test]
    fn test_the_entries_of_a_shared_channel_decision_2026_10_10_2_3() {
        assert_eq!(AGENT_MESSAGE_CONTENT_BYTES, 2_048);
        assert_eq!(AGENT_MESSAGE_VALUE_BYTES, 1_936);
        assert_eq!(SHARED_ANEW_CONTENT_BYTES, 65_536);
        assert_eq!(SHARED_ANEW_PREFIX, "anew/");
        assert_eq!(SHARED_ANEW_PREFIX.len() + 70, 75);
        assert_eq!(SHARED_ANEW_VALUE_BYTES, 61_365);
        assert_eq!(SHARED_ANEW_VALUE_BYTES, MAX_ENTRY_NAME_AND_VALUE_BYTES - 75);
        assert_eq!(
            (7 + 75 + SHARED_ANEW_VALUE_BYTES + ITEM_SEAL_OVERHEAD_BYTES).next_power_of_two(),
            SHARED_ANEW_CONTENT_BYTES
        );
        assert!(!AGENT_MESSAGE_PREFIX.starts_with(SHARED_ANEW_PREFIX));
        assert!(!SHARED_ANEW_PREFIX.starts_with(AGENT_MESSAGE_PREFIX));

        let offer = 1 + 8 + 32 + (1 + SHARED_MAX_RELAYS * 32) + 1;
        let seals = SHARED_MAX_KEYS * (32 + SEALED_SECRET_BYTES);
        assert_eq!(SHARED_MAX_KEYS, 48);
        assert_eq!(seals, 58_176);
        assert_eq!(offer + seals, 58_283);
        assert!(offer + seals <= SHARED_ANEW_VALUE_BYTES);
        // 50 keys' seals fit, with the name; 51 do not.
        assert!(offer + 50 * (32 + SEALED_SECRET_BYTES) <= SHARED_ANEW_VALUE_BYTES);
        assert!(offer + 51 * (32 + SEALED_SECRET_BYTES) > SHARED_ANEW_VALUE_BYTES);

        let device = AGENT_MESSAGE_RING as u64 * entry_cost(AGENT_MESSAGE_CONTENT_BYTES)
            + entry_cost(SHARED_ANEW_CONTENT_BYTES);
        assert_eq!(entry_cost(SHARED_ANEW_CONTENT_BYTES), 66_560);
        assert_eq!(device, 263_168);
        assert_eq!(device * SHARED_MAX_KEYS as u64, 12_632_064);
        assert!(device * SHARED_MAX_KEYS as u64 <= MAX_ENTRY_CHANNEL_BYTES_AT_RELAY);
        assert!(device * 64 > MAX_ENTRY_CHANNEL_BYTES_AT_RELAY);
        let more = (MAX_ENTRY_CHANNEL_BYTES_AT_RELAY - device * SHARED_MAX_KEYS as u64) / device;
        assert_eq!(more, 15);
    }

    /// A device's list in the personal channel (decision 2026-10-10 §3.4):
    /// a filing of 475 bytes, a drop of 144, a subscription of 346 and a
    /// label of 210, each with its act of 112; at every bound, with 48
    /// labels, 37,973 bytes, which seal at 65,536 and are counted at
    /// 66,560; 32 lists are 2,129,920 bytes as counted.
    #[test]
    fn test_the_persons_list_decision_2026_10_10_3_4() {
        assert_eq!(SHARED_MAX_CHANNELS, 16);
        assert_eq!(SHARED_MAX_DROPPED, 64);
        assert_eq!(SHARED_MAX_DROPPED, 4 * SHARED_MAX_CHANNELS);
        assert_eq!(SHARED_MAX_SUBSCRIPTIONS, 32);
        assert_eq!(SHARED_MAX_LABELS, 48);
        assert_eq!(SHARED_MAX_LABELS, SHARED_MAX_KEYS);
        assert_eq!(SHARED_LABEL_MAX_BYTES, 64);
        assert_eq!(SHARED_LABEL_MAX_BYTES, MAX_DEVICE_LABEL_BYTES);
        // Every part's count is one byte.
        for most in [
            SHARED_MAX_CHANNELS,
            SHARED_MAX_DROPPED,
            SHARED_MAX_SUBSCRIPTIONS,
            SHARED_MAX_LABELS,
        ] {
            assert!(most <= u8::MAX as usize, "{most}");
        }
        assert_eq!(SHARED_ACT_BYTES, 112);
        let filing = 32 + 97 + (1 + AGENT_MESSAGE_NAME_MAX_BYTES) + (1 + 32) + SHARED_ACT_BYTES;
        let drop = 32 + SHARED_ACT_BYTES;
        let subscription = 32 + (1 + AGENT_MESSAGE_NAME_MAX_BYTES) + 1 + SHARED_ACT_BYTES;
        let label = 32 + (2 + SHARED_LABEL_MAX_BYTES) + SHARED_ACT_BYTES;
        assert_eq!((filing, drop, subscription, label), (475, 144, 346, 210));
        let parts = [
            1,
            1 + SHARED_MAX_CHANNELS * filing,
            1 + SHARED_MAX_DROPPED * drop,
            1 + SHARED_MAX_SUBSCRIPTIONS * subscription,
            1 + SHARED_MAX_LABELS * label,
        ];
        assert_eq!(parts, [1, 7_601, 9_217, 11_073, 10_081]);
        assert_eq!(parts.iter().sum::<usize>(), SHARED_LIST_MAX_VALUE_BYTES);
        assert_eq!(SHARED_LIST_MAX_VALUE_BYTES, 37_973);

        assert_eq!(PERSONAL_SHARED_PREFIX, "shared/");
        let name = PERSONAL_SHARED_PREFIX.len() + 70;
        assert_eq!(name, 77);
        assert!(name + SHARED_LIST_MAX_VALUE_BYTES <= MAX_ENTRY_NAME_AND_VALUE_BYTES);
        let content =
            (7 + name + SHARED_LIST_MAX_VALUE_BYTES + ITEM_SEAL_OVERHEAD_BYTES).next_power_of_two();
        assert_eq!(content, 65_536);
        assert_eq!(content, MAX_ITEM_BYTES);
        assert_eq!(entry_cost(content), 66_560);
        let lists = MAX_COUNTED_DEVICES as u64 * entry_cost(content);
        assert_eq!(lists, 2_129_920);
        assert!(lists <= MAX_ENTRY_CHANNEL_BYTES_AT_RELAY);
        // Its prefix begins no other of the personal channel, and none
        // begins it.
        for other in [
            PERSONAL_NAME_PREFIX,
            PERSONAL_ADDED_PREFIX,
            PERSONAL_APPLIED_PREFIX,
            PERSONAL_LEFT_PREFIX,
        ] {
            assert!(!PERSONAL_SHARED_PREFIX.starts_with(other), "{other}");
            assert!(!other.starts_with(PERSONAL_SHARED_PREFIX), "{other}");
        }

        // The time bound: 2^40 seconds, some 34,000 years from 1970, and
        // above the last second that RFC 3339 writes.
        assert_eq!(SHARED_ACT_TIME_MAX, 1_099_511_627_776);
        assert_eq!(SHARED_ACT_TIME_MAX / (36_525 * 864), 34_841);
        let last_rfc_3339_second: u64 = 253_402_300_799;
        assert!(SHARED_ACT_TIME_MAX > last_rfc_3339_second);
        // A time or a count at the bound is eight bytes as an act writes it.
        const { assert!(SHARED_ACT_TIME_MAX < u64::MAX) };
    }

    /// The entry that a channel made after a removal is written with
    /// (decision 2026-10-24 (removal), rule 25, amended 13 November): its
    /// prefix begins no other of the personal channel, and none begins it;
    /// its value is a change's number and hash; and it seals at the
    /// smallest content, as a word does, counted at 1,280 bytes.
    #[test]
    fn test_the_entry_of_a_channel_made_decision_2026_10_24_25() {
        assert_eq!(PERSONAL_MADE_PREFIX, "made/");
        for other in [
            PERSONAL_NAME_PREFIX,
            PERSONAL_ADDED_PREFIX,
            PERSONAL_APPLIED_PREFIX,
            PERSONAL_LEFT_PREFIX,
            PERSONAL_REACHED_PREFIX,
            PERSONAL_SHARED_PREFIX,
        ] {
            assert!(!PERSONAL_MADE_PREFIX.starts_with(other), "{other}");
            assert!(!other.starts_with(PERSONAL_MADE_PREFIX), "{other}");
        }
        assert_eq!(PERSONAL_MADE_VALUE_BYTES, 24);
        let said = 2 + PERSONAL_MADE_PREFIX.len() + 64 + 1 + 2 + PERSONAL_MADE_VALUE_BYTES + 2;
        assert_eq!(said + ITEM_SEAL_OVERHEAD_BYTES, 128);
        assert!(said + ITEM_SEAL_OVERHEAD_BYTES <= MIN_ENTRY_CONTENT_BYTES);
        assert_eq!(entry_cost(MIN_ENTRY_CONTENT_BYTES), 1_280);
    }

    /// The messages channel with a `sread/` list for each device (decision
    /// 2026-10-10 §6.1), beside the `person/` and `hold/` lists of decision
    /// 2026-10-25: 68 slots of 3,072 bytes, 208,896 a device and 13,369,344
    /// at 64 devices, under a channel's 16 MiB. No prefix of the channel
    /// begins another.
    #[test]
    fn test_the_messages_channel_with_its_sread_lists_decision_2026_10_10_6_1() {
        assert_eq!(SHARED_READ_PREFIX, "sread/");
        assert_eq!(SHARED_READ_PREFIX.len() + 70, 76);
        let prefixes = [
            SHARED_READ_PREFIX,
            AGENT_MESSAGE_PREFIX,
            AGENT_MESSAGE_READ_PREFIX,
            AGENT_MESSAGE_PERSON_PREFIX,
            AGENT_MESSAGE_PAIR_BOUNDS_PREFIX,
        ];
        for one in prefixes {
            for other in prefixes {
                if one != other {
                    assert!(!one.starts_with(other), "{one} {other}");
                }
            }
        }
        // Its name is in the class of the channel's one size.
        assert_eq!(
            (7 + 76 + AGENT_MESSAGE_VALUE_BYTES + ITEM_SEAL_OVERHEAD_BYTES).next_power_of_two(),
            AGENT_MESSAGE_CONTENT_BYTES
        );
        let device = (AGENT_MESSAGE_RING as u64 + 4) * entry_cost(AGENT_MESSAGE_CONTENT_BYTES);
        assert_eq!(device, 208_896);
        assert_eq!(device * MAX_COUNTED_DEVICES as u64, 6_684_672);
        assert!(device * MAX_COUNTED_DEVICES as u64 <= MAX_ENTRY_CHANNEL_BYTES_AT_RELAY);
    }

    /// A device's store of one shared channel (decision 2026-10-10 §6.3):
    /// 48 keys shown, 1,024 rows kept of keys that store nothing, 5,461
    /// keys of one message each in the room for keys the person does not
    /// know, and 42,041,344 bytes of one channel at worst, 672,661,504 of
    /// a person's 16. The tie of the keys shown to a person's devices that
    /// count is broken: 48 and 32 (decision 2026-12-16 (post-quantum
    /// seals), rule 15).
    #[test]
    fn test_a_devices_store_of_a_shared_channel_decision_2026_10_10_6_3() {
        assert_eq!(SHARED_MAX_KEYS, 48);
        assert_eq!((SHARED_MAX_KEYS, MAX_COUNTED_DEVICES), (48, 32));
        assert_eq!(SHARED_KEYS_KEPT, 1_024);
        // A take-out's step is one key's entries: 65, and 263,168 bytes as
        // a relay counts them at most.
        assert_eq!(SHARED_TAKE_OUT_STEP_ENTRIES, 65);
        assert_eq!(
            AGENT_MESSAGE_RING as u64 * entry_cost(AGENT_MESSAGE_CONTENT_BYTES)
                + entry_cost(SHARED_ANEW_CONTENT_BYTES),
            263_168
        );
        let message = entry_cost(AGENT_MESSAGE_CONTENT_BYTES);
        let keys = MAX_ENTRY_CHANNEL_BYTES_AT_RELAY / message;
        assert_eq!(keys, 5_461);
        assert_eq!(keys * message, 16_776_192);
        let device = AGENT_MESSAGE_RING as u64 * message + entry_cost(SHARED_ANEW_CONTENT_BYTES);
        let one = MAX_ENTRY_CHANNEL_BYTES_AT_RELAY + 2 * SHARED_MAX_KEYS as u64 * device;
        assert_eq!(one, 42_041_344);
        assert_eq!(SHARED_MAX_CHANNELS as u64 * one, 672_661_504);
    }

    /// The shared pass's own counters at each relay (decision 2026-10-10
    /// §8.4): 512 KiB handed and 384 KiB pushed in a minute, a quarter of
    /// each; room in each for its largest entry; 16 channels of 16 MiB read
    /// again once a day are 256 MiB, within the 720 MiB the share hands in
    /// a day.
    #[test]
    fn test_the_shared_pass_decision_2026_10_10_8_4() {
        assert_eq!(SHARED_BYTES_PER_MINUTE, 524_288);
        assert_eq!(4 * SHARED_BYTES_PER_MINUTE, PUSH_BYTES_PER_PEER_PER_MINUTE);
        assert_eq!(SHARED_PUSH_BYTES_PER_MINUTE, 393_216);
        assert_eq!(4 * SHARED_PUSH_BYTES_PER_MINUTE, OUTBOX_BYTES_PER_MINUTE);
        assert_eq!(SHARED_REQUESTS_PER_MINUTE, 600);
        assert!(entry_cost(MAX_ITEM_BYTES) <= SHARED_BYTES_PER_MINUTE);
        assert!(entry_cost(SHARED_ANEW_CONTENT_BYTES) <= SHARED_PUSH_BYTES_PER_MINUTE);
        assert_eq!(SHARED_READ_AGAIN_SECS, 86_400);
        // An offer waits for its relays at most 30 days, as a quiet key.
        assert_eq!(SHARED_OFFER_DELIVERED_SECS, 30 * 86_400);
        let read_again = SHARED_MAX_CHANNELS as u64 * MAX_ENTRY_CHANNEL_BYTES_AT_RELAY;
        assert_eq!(read_again, 256 * 1024 * 1024);
        let a_day = SHARED_BYTES_PER_MINUTE * (SHARED_READ_AGAIN_SECS / 60);
        assert_eq!(a_day, 720 * 1024 * 1024);
        assert!(read_again <= a_day);
    }

    /// The constants of secrets, slice 1 (decision 2026-12-22 (secrets),
    /// section 3), and how they stand to each other.
    #[test]
    fn test_the_constants_of_secrets_decision_2026_12_22_3() {
        assert_eq!(SECRET_FORM_VAULT, 1);
        assert_eq!(SECRET_NAME_MAX_BYTES, 64);
        assert_eq!(SECRETS_MAX, 128);
        assert_eq!(SECRETS_CHANNEL_NAME, ":secrets");
        assert_eq!(SECRETS_ASK_AGAIN_SECS, 600);
        assert_eq!(SECRETS_HELD_MAX, 1408);
        assert_eq!(SECRETS_LOCKED_MAX, 384);
        assert_eq!(SECRETS_OTHERS_CARRIED_MAX, 512);
        assert_eq!(SECRET_VAULT_NAME_MAX_BYTES, 32);
        assert_eq!(SECRET_SEGMENT_MAX_BYTES, 64);
        assert_eq!(SECRET_REFERENCE_MAX_BYTES, 512);
        assert_eq!(SECRET_ACCESSOR_MAX_BYTES, 64);
        assert_eq!(SECRET_LOGINS_SEEN_MAX, 64);
        assert_eq!(SECRET_PLACES_SEEN_MAX, 1408);
        assert_eq!(SECRET_VAULTS_SHOWN_MAX, 16);
        assert_eq!(SECRET_FORM_DEVICE, 1);
        assert_eq!(SECRET_DEVICE_ACCESSORS_MAX, 16);
        assert_eq!(SECRET_DEVICE_VAULTS_MAX, 8);
        assert_eq!(SECRET_ANSWER_MAX_BYTES, 256 * 1024);
        assert_eq!(SECRET_VALUE_MAX_BYTES, 64 * 1024);
        assert_eq!(SECRET_BAO_TIMEOUT_SECS, 10);
        assert_eq!(SECRET_CLEAN_MIN_BYTES, 8);
        assert_eq!(SECRET_CLEAN_LINE_MIN_BYTES, 16);
        assert_eq!(SECRET_CLEAN_WRAP_HELD_MIN_BYTES, 4);
        assert_eq!(SECRET_SESSION_NAMES_MAX, 20);
        // The parts of the usual reference fit with room to spare: a vault's
        // name, a mount and a field of one segment, and four segments of
        // path.
        const {
            let each_newline = SECRET_SEGMENT_MAX_BYTES + 1;
            assert!(SECRET_VAULT_NAME_MAX_BYTES + 6 * each_newline < SECRET_REFERENCE_MAX_BYTES);
            // A value fits in the answer that holds it, with each byte
            // written as two (a line end is), and room beside it.
            assert!(3 * SECRET_VALUE_MAX_BYTES <= SECRET_ANSWER_MAX_BYTES);
            // A device's word fits in an entry at every bound, with a time of
            // 19 digits for each login: nothing is ever left out for room.
            let login = "login ".len() + SECRET_ACCESSOR_MAX_BYTES + 1 + 19 + 1;
            let vault = "vault ".len()
                + SECRET_VAULT_NAME_MAX_BYTES
                + 1
                + SECRET_DEVICE_ACCESSORS_MAX * login;
            let names = SECRETS_MAX * ("ran ".len() + SECRET_NAME_MAX_BYTES + 1);
            let word = 1 + SECRET_DEVICE_VAULTS_MAX * vault + names;
            assert!(word == 20_793 && 2 * word < MAX_ENTRY_NAME_AND_VALUE_BYTES);
            // After a change there is room again, whatever a device that was
            // taken over wrote before it: for as many names as there can be.
            let carried = 2 * SECRETS_MAX + SECRETS_OTHERS_CARRIED_MAX + SECRETS_LOCKED_MAX;
            assert!(carried + SECRETS_MAX < SECRETS_HELD_MAX);
            // The names of a session are among those a device reads.
            assert!(SECRET_SESSION_NAMES_MAX <= SECRETS_MAX);
        }
    }

    /// The constants of the native lock's records (decision 2026-12-22 (native
    /// lock), section 2).
    #[test]
    fn test_the_constants_of_the_native_lock_decision_2026_12_22_native_lock_2() {
        assert_eq!(SECRET_VALUE_PREFIX, "value/");
        assert_eq!(SECRET_OPENER_PREFIX, "opener/");
        assert_eq!(SECRET_PHRASE_OPENER_NAME, "opener/phrase");
        assert!(SECRET_PHRASE_OPENER_NAME.starts_with(SECRET_OPENER_PREFIX));
        assert_eq!((SECRET_FORM_NATIVE, SECRET_FORM_OPENER), (1, 1));
        assert_eq!(SECRET_NATIVE_VALUE_MAX_BYTES, 4096);
        assert_eq!((SECRET_OPENERS_MAX, SECRET_COPIES_READ_MAX), (8, 40));
        assert_eq!(SECRET_OPENERS_CARRIED_MAX, 120);
        assert_eq!((SECRET_ASKS_NOTHING, SECRET_ASKS_THE_PHRASE), (1, u8::MAX));
        assert_eq!(SECRET_DATE_AHEAD_MAX_SECS, 24 * 60 * 60);
        assert_eq!(
            [
                SECRET_OPENER_GONE,
                SECRET_OPENER_OF_A_DEVICE,
                SECRET_OPENER_OF_THE_PERSON
            ],
            [0, 1, 2]
        );
        assert_eq!(SECRET_GONE_RECORD_BYTES, 140);
        assert_eq!(
            [
                SECRET_KEEPER_TPM,
                SECRET_KEEPER_ENCLAVE,
                SECRET_KEEPER_PHRASE
            ],
            [1, 2, 3]
        );
        assert_eq!(SECRET_CHIP_SOCKET, "/run/systemd/io.systemd.Credentials");
        assert_eq!(SECRET_CHIP_NAME, "cordelia-secrets");
        let kinds = SECRET_CHIP_KINDS.map(|kind| format!("{:032x}", u128::from_be_bytes(kind)));
        assert_eq!(
            kinds,
            [
                "ef4ac13679a9480ea7db68897f9f165d",
                "adbc4ca3efb64201ba881b6f2e4095ea",
                "2a1f877a4275431ab3f9ed1f5d8f6601",
                "16e492949f94400286758f94b7c52bc7",
            ]
        );
        let on_the_disk = u128::from_be_bytes(SECRET_CHIP_KIND_ON_THE_DISK);
        assert_eq!(on_the_disk, 0x55b9ed1d38594d43a8319d2ebb332ac6);
        assert_eq!(SECRET_CHIP_TIMEOUT_SECS, 20);
        assert_eq!(SECRET_CHIP_TURN_MAX_SECS, 90);
        assert_eq!(SECRET_CHIP_AGAIN_MS, 250);
        const { assert!(20 * SECRET_CHIP_AGAIN_MS < 1000 * SECRET_CHIP_TIMEOUT_SECS) };
        assert_eq!(SECRET_TYPED_VALUE_MAX_BYTES, 4_000);
        // Under what a system hands on of a line, and within a value.
        const { assert!(SECRET_TYPED_VALUE_MAX_BYTES < 4_095) };
        const { assert!(SECRET_TYPED_VALUE_MAX_BYTES <= SECRET_NATIVE_VALUE_MAX_BYTES) };
        assert_eq!(SECRET_CHIP_BLOCK_MAX_BYTES, 8192);
        // A removed name's record is 246 bytes. A value adds 60 and itself, and
        // each copy 1,212.
        assert_eq!(SECRET_COPY_BYTES, 1212);
        assert_eq!(
            SECRET_NATIVE_RECORD_MAX_BYTES,
            246 + 60 + SECRET_NATIVE_VALUE_MAX_BYTES + 40 * SECRET_COPY_BYTES
        );
        assert_eq!(SECRET_SETUP_BODY_MAX_BYTES, 2_437_796);
        assert_eq!(SECRET_SETUP_WAIT_SECS, 30);
        // Two honest clocks are far closer than a day (rule 4).
        const { assert!(SECRET_DATE_AHEAD_MAX_SECS > 100 * MAX_CLOCK_SKEW_SECS) };
    }
}
