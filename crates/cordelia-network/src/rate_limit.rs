//! Rate limiting and backpressure (§9).
//!
//! Implements connection limits, message rate limits, and size limits.
//! Uses a sliding window counter for per-peer rate tracking.
//!
//! Spec: seed-drill/specs/network-protocol.md §9

use cordelia_core::load::TurnedAway;
use cordelia_core::protocol;
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::time::{Duration, Instant};

// ── Connection limits (§9.1, sourced from protocol.rs) ─────────────

pub const MAX_INBOUND_CONNECTIONS: usize = protocol::MAX_INBOUND_CONNECTIONS;
pub const MAX_CONNECTIONS_PER_IP: usize = protocol::MAX_CONNECTIONS_PER_IP;
pub const MAX_CONNECTIONS_PER_SUBNET: usize = protocol::MAX_CONNECTIONS_PER_SUBNET;
pub const MAX_CONCURRENT_STREAMS: usize = protocol::MAX_CONCURRENT_STREAMS;

/// QUIC application error code for capacity rejection.
pub const ERR_CAPACITY: u32 = protocol::ERR_CAPACITY;

// ── Message rate limits (§9.2, sourced from protocol.rs) ───────────

pub const WRITES_PER_PEER_PER_MINUTE: u32 = protocol::WRITES_PER_PEER_PER_MINUTE;
pub const WRITES_PER_CHANNEL_PER_MINUTE: u32 = protocol::WRITES_PER_CHANNEL_PER_MINUTE;
pub const SYNCS_PER_PEER_PER_MINUTE: u32 = protocol::SYNCS_PER_PEER_PER_MINUTE;
pub const PEER_SHARES_PER_PEER_PER_MINUTE: u32 = protocol::PEER_SHARES_PER_PEER_PER_MINUTE;
pub const ENTRY_REQUESTS_PER_PEER_PER_MINUTE: u32 = protocol::ENTRY_REQUESTS_PER_PEER_PER_MINUTE;

/// Number of rate limit breaches before ban.
pub const BAN_THRESHOLD: u32 = protocol::BAN_THRESHOLD;
/// Window for counting breaches.
pub const BAN_WINDOW: Duration = Duration::from_secs(protocol::BAN_WINDOW_SECS);

// ── Size limits (§9.3, sourced from protocol.rs) ───────────────────

/// Max encrypted item size: 64 KB (parameter-rationale.md §4).
pub const MAX_ITEM_BYTES: usize = protocol::MAX_ITEM_BYTES;
/// Max batch fetch size: 100 items per request (demand-model.md §3.1).
pub const MAX_BATCH_SIZE: usize = protocol::MAX_BATCH_SIZE;
// Note: MAX_MESSAGE_BYTES lives in codec.rs (1MB, the wire frame limit).

// ── Backpressure queue capacities (§9.4, sourced from protocol.rs) ──

pub const QUEUE_HANDSHAKE: usize = protocol::QUEUE_HANDSHAKE;
pub const QUEUE_KEEPALIVE: usize = protocol::QUEUE_KEEPALIVE;
pub const QUEUE_PEER_SHARING: usize = protocol::QUEUE_PEER_SHARING;
pub const QUEUE_CHANNEL_ANNOUNCE: usize = protocol::QUEUE_CHANNEL_ANNOUNCE;
pub const QUEUE_ITEM_SYNC: usize = protocol::QUEUE_ITEM_SYNC;
pub const QUEUE_ITEM_PUSH: usize = protocol::QUEUE_ITEM_PUSH;

// ── Sliding window rate counter ────────────────────────────────────

/// Sliding window counter for rate limiting.
///
/// Tracks event timestamps in a sliding window. O(1) amortized check: the
/// times are kept oldest first, so those that have left the window are
/// dropped from the front (issue #40). An address's counter holds up to
/// 48,000 times, and a scan of them all at each request would cost the
/// square of that in a minute.
#[derive(Debug, Clone)]
pub struct RateCounter {
    window: Duration,
    max_count: u32,
    timestamps: VecDeque<Instant>,
}

impl RateCounter {
    pub fn new(window: Duration, max_count: u32) -> Self {
        Self {
            window,
            max_count,
            timestamps: VecDeque::new(),
        }
    }

    /// The times at or before which an event has left the window, if any
    /// time is so early.
    fn cutoff(&self) -> Option<Instant> {
        Instant::now().checked_sub(self.window)
    }

    /// Record an event. Returns true if within limit, false if exceeded.
    pub fn check_and_record(&mut self) -> bool {
        if let Some(cutoff) = self.cutoff() {
            while self.timestamps.front().is_some_and(|t| *t <= cutoff) {
                self.timestamps.pop_front();
            }
        }
        if self.timestamps.len() >= self.max_count as usize {
            false
        } else {
            self.timestamps.push_back(Instant::now());
            true
        }
    }

    /// Check without recording.
    pub fn would_exceed(&self) -> bool {
        self.count() >= self.max_count as usize
    }

    /// Current count within window: those after the cutoff, found by a
    /// binary search of the times, which are in order.
    pub fn count(&self) -> usize {
        let gone = self.cutoff().map_or(0, |cutoff| {
            self.timestamps.partition_point(|t| *t <= cutoff)
        });
        self.timestamps.len() - gone
    }
}

/// Sliding window counter for bytes. It keeps the sum of what is in the
/// window, so that a look at it is O(1) amortized, as for [`RateCounter`]
/// (issue #40).
#[derive(Debug, Clone)]
pub struct ByteCounter {
    window: Duration,
    max_bytes: u64,
    events: VecDeque<(Instant, u64)>,
    /// The bytes of `events`.
    sum: u64,
}

impl ByteCounter {
    pub fn new(window: Duration, max_bytes: u64) -> Self {
        Self {
            window,
            max_bytes,
            events: VecDeque::new(),
            sum: 0,
        }
    }

    /// The bytes recorded within the window.
    pub fn total(&mut self) -> u64 {
        let now = Instant::now();
        while let Some((at, bytes)) = self.events.front().copied() {
            if now.duration_since(at) < self.window {
                break;
            }
            self.events.pop_front();
            self.sum -= bytes;
        }
        self.sum
    }

    /// How many more bytes fit in the window now.
    pub fn room(&mut self) -> u64 {
        self.max_bytes.saturating_sub(self.total())
    }

    /// Record `bytes`, whether or not they fit.
    pub fn record(&mut self, bytes: u64) {
        self.events.push_back((Instant::now(), bytes));
        self.sum += bytes;
    }

    /// Record `bytes`. Returns false, recording nothing, if that would take
    /// the window over its limit.
    pub fn check_and_record(&mut self, bytes: u64) -> bool {
        if bytes > self.room() {
            return false;
        }
        self.record(bytes);
        true
    }
}

// ── Per-peer rate tracker ──────────────────────────────────────────

/// Tracks rate limits for a single peer.
#[derive(Debug)]
pub struct PeerRateLimiter {
    pub writes: RateCounter,
    /// Bytes of entries pushed.
    pub write_bytes: ByteCounter,
    /// Bytes of entries a relay fetched from the peer: the same allowance
    /// as for what the peer pushes, counted apart, so that what a relay
    /// asks for is never held against what the peer sends.
    pub fetch_bytes: ByteCounter,
    pub syncs: RateCounter,
    pub peer_shares: RateCounter,
    /// Requests on the streams of entries of channels from their secrets
    /// (decision 2026-10-04 §16): show, prove, pull, push and the stream
    /// between relays, all counted together.
    pub entry_requests: RateCounter,
    pub breach_count: u32,
    pub first_breach: Option<Instant>,
}

impl Default for PeerRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl PeerRateLimiter {
    pub fn new() -> Self {
        Self::for_connections(1)
    }

    /// The limits for `connections` connections together. Used for one
    /// address: its connections share MAX_CONNECTIONS_PER_IP times what one
    /// may send. Without it the limits on a connection mean little, since
    /// a peer that reconnects, or connects under another key, starts again
    /// from nothing; keys cost nothing, and addresses do.
    pub fn for_connections(connections: u32) -> Self {
        let minute = Duration::from_secs(protocol::RATE_WINDOW_SECS);
        Self {
            writes: RateCounter::new(minute, WRITES_PER_PEER_PER_MINUTE * connections),
            write_bytes: ByteCounter::new(
                minute,
                protocol::PUSH_BYTES_PER_PEER_PER_MINUTE * u64::from(connections),
            ),
            fetch_bytes: ByteCounter::new(
                minute,
                protocol::PUSH_BYTES_PER_PEER_PER_MINUTE * u64::from(connections),
            ),
            syncs: RateCounter::new(minute, SYNCS_PER_PEER_PER_MINUTE * connections),
            peer_shares: RateCounter::new(minute, PEER_SHARES_PER_PEER_PER_MINUTE * connections),
            entry_requests: RateCounter::new(
                minute,
                ENTRY_REQUESTS_PER_PEER_PER_MINUTE * connections,
            ),
            breach_count: 0,
            first_breach: None,
        }
    }

    /// Whether nothing is counted in any window: no request, and no bytes.
    pub fn is_idle(&mut self) -> bool {
        self.writes.count() == 0
            && self.syncs.count() == 0
            && self.peer_shares.count() == 0
            && self.entry_requests.count() == 0
            && self.write_bytes.total() == 0
            && self.fetch_bytes.total() == 0
    }

    /// Whether a breach was recorded within the window for counting them.
    pub fn has_recent_breach(&self) -> bool {
        self.first_breach
            .is_some_and(|first| first.elapsed() <= BAN_WINDOW)
    }

    /// Record a rate limit breach. Returns true if peer should be banned.
    pub fn record_breach(&mut self) -> bool {
        let now = Instant::now();
        match self.first_breach {
            Some(first) if now.duration_since(first) > BAN_WINDOW => {
                // Reset window
                self.breach_count = 1;
                self.first_breach = Some(now);
                false
            }
            Some(_) => {
                self.breach_count += 1;
                self.breach_count >= BAN_THRESHOLD
            }
            None => {
                self.breach_count = 1;
                self.first_breach = Some(now);
                false
            }
        }
    }
}

// ── Connection tracker ─────────────────────────────────────────────

/// Tracks inbound connections for rate limiting.
#[derive(Debug, Default)]
pub struct ConnectionTracker {
    /// Count per IP address.
    per_ip: HashMap<IpAddr, usize>,
    /// Count per /24 subnet (IPv4) or /48 subnet (IPv6).
    per_subnet: HashMap<String, usize>,
    /// Total inbound count.
    total: usize,
}

impl ConnectionTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// A tracker counting these connections. Build it from the connections
    /// that are open now, rather than adding and removing as they come and
    /// go: a count that is never decremented locks an address out for good.
    pub fn from_ips(ips: impl IntoIterator<Item = IpAddr>) -> Self {
        let mut tracker = Self::default();
        for ip in ips {
            tracker.add(ip);
        }
        tracker
    }

    /// Check if a new inbound connection from `addr` would be allowed.
    pub fn would_allow(&self, addr: IpAddr) -> bool {
        self.turns_away(addr).is_none()
    }

    /// Why a new inbound connection from `addr` would be turned away: the
    /// bound on connections, the bound for an address, or the bound for a
    /// subnet, in that order; `None` where it would be allowed. Each is
    /// counted apart (decision 2026-10-22 §1.2).
    pub fn turns_away(&self, addr: IpAddr) -> Option<TurnedAway> {
        if self.total >= MAX_INBOUND_CONNECTIONS {
            return Some(TurnedAway::Bound);
        }
        let ip_count = self.per_ip.get(&addr).copied().unwrap_or(0);
        if ip_count >= MAX_CONNECTIONS_PER_IP {
            return Some(TurnedAway::Address);
        }
        let subnet = subnet_key(addr);
        let subnet_count = self.per_subnet.get(&subnet).copied().unwrap_or(0);
        if subnet_count >= MAX_CONNECTIONS_PER_SUBNET {
            return Some(TurnedAway::Subnet);
        }
        None
    }

    /// Record a new inbound connection.
    pub fn add(&mut self, addr: IpAddr) {
        *self.per_ip.entry(addr).or_insert(0) += 1;
        *self.per_subnet.entry(subnet_key(addr)).or_insert(0) += 1;
        self.total += 1;
    }

    /// Remove a disconnected connection.
    pub fn remove(&mut self, addr: IpAddr) {
        if let Some(count) = self.per_ip.get_mut(&addr) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.per_ip.remove(&addr);
            }
        }
        let subnet = subnet_key(addr);
        if let Some(count) = self.per_subnet.get_mut(&subnet) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.per_subnet.remove(&subnet);
            }
        }
        self.total = self.total.saturating_sub(1);
    }

    pub fn total(&self) -> usize {
        self.total
    }
}

/// The address that a peer at `addr` is counted under, by every limit for
/// an address: how many connections it may have, what it may ask, push and
/// be handed, the new channels it may make a relay take, and how long it is
/// refused for (decision 2026-10-22 (memory), rule 16). An IPv4 address is
/// counted whole, one shown mapped into IPv6 as the same address. An IPv6
/// address is counted by its /64: a network gives a host one as a rule, and
/// the host may take any address in it.
pub fn counted_under(addr: IpAddr) -> IpAddr {
    match addr.to_canonical() {
        IpAddr::V6(ip) => {
            let [a, b, c, d, ..] = ip.segments();
            std::net::Ipv6Addr::new(a, b, c, d, 0, 0, 0, 0).into()
        }
        four => four,
    }
}

/// Compute subnet key: /24 for IPv4, /48 for IPv6. This is how the large
/// permits group peers' addresses too (decision 2026-10-22 (memory), rule
/// 2): at most one permit is held for each subnet.
///
/// An IPv4-mapped IPv6 address (`::ffff:a.b.c.d`), as a dual-stack socket
/// hands every IPv4 peer, is canonicalised to its IPv4 form first, so
/// that such peers are grouped by their /24 and not all lumped into one
/// /48. This is right for the connection tracker that also calls this.
pub fn subnet_key(addr: IpAddr) -> String {
    match addr.to_canonical() {
        IpAddr::V4(ip) => {
            let octets = ip.octets();
            format!("{}.{}.{}.0/24", octets[0], octets[1], octets[2])
        }
        IpAddr::V6(ip) => {
            let segments = ip.segments();
            format!("{:x}:{:x}:{:x}::/48", segments[0], segments[1], segments[2])
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An IPv4-mapped IPv6 address is grouped by its IPv4 /24, the same as
    /// the bare IPv4 address, not lumped into one IPv6 /48 (decision
    /// 2026-10-22 (memory), rule 2).
    #[test]
    fn an_ipv4_mapped_address_is_grouped_by_its_ipv4_subnet() {
        let four: IpAddr = "203.0.113.7".parse().unwrap();
        let mapped: IpAddr = "::ffff:203.0.113.7".parse().unwrap();
        assert_eq!(subnet_key(mapped), subnet_key(four));
        assert_eq!(subnet_key(four), "203.0.113.0/24");
        // Two IPv4-mapped addresses in different /24s do not share a key.
        let other: IpAddr = "::ffff:198.51.100.7".parse().unwrap();
        assert_ne!(subnet_key(mapped), subnet_key(other));
    }

    /// Every address of one /64 is counted as one, and an IPv4 address by
    /// itself, however it is shown (decision 2026-10-22 (memory), rule 16).
    #[test]
    fn an_ipv6_address_is_counted_by_its_64() {
        let under = |addr: &str| counted_under(addr.parse().unwrap()).to_string();
        assert_eq!(under("2001:db8:1:2:3:4:5:6"), "2001:db8:1:2::");
        assert_eq!(under("2001:db8:1:2:ffff::1"), "2001:db8:1:2::");
        assert_eq!(under("2001:db8:1:3::1"), "2001:db8:1:3::");
        assert_eq!(under("203.0.113.7"), "203.0.113.7");
        assert_eq!(under("::ffff:203.0.113.7"), "203.0.113.7");
        // Its subnet is the one that the address itself is in.
        for addr in ["2001:db8:1:2:3:4:5:6", "203.0.113.7", "::ffff:203.0.113.7"] {
            let addr: IpAddr = addr.parse().unwrap();
            assert_eq!(subnet_key(counted_under(addr)), subnet_key(addr));
        }
    }

    #[test]
    fn test_rate_counter_allows_within_limit() {
        let mut counter = RateCounter::new(Duration::from_secs(60), 3);
        assert!(counter.check_and_record());
        assert!(counter.check_and_record());
        assert!(counter.check_and_record());
        assert!(!counter.check_and_record()); // 4th exceeds limit
    }

    #[test]
    fn bytes_are_counted_within_a_window() {
        let mut bytes = ByteCounter::new(Duration::from_millis(80), 100);
        assert_eq!(bytes.room(), 100);
        assert!(bytes.check_and_record(60));
        assert_eq!((bytes.total(), bytes.room()), (60, 40));
        // Over the limit: refused, and nothing recorded.
        assert!(!bytes.check_and_record(41));
        assert_eq!(bytes.total(), 60);
        assert!(bytes.check_and_record(40));
        assert!(!bytes.check_and_record(1));
        // What was recorded leaves the window in time.
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(bytes.room(), 100);
    }

    #[test]
    fn an_address_shares_the_allowance_of_its_connections() {
        let one = PeerRateLimiter::new();
        let mut five = PeerRateLimiter::for_connections(5);
        assert!(!one.has_recent_breach());
        for _ in 0..WRITES_PER_PEER_PER_MINUTE * 5 {
            assert!(five.writes.check_and_record());
        }
        assert!(!five.writes.check_and_record());
        assert_eq!(
            five.write_bytes.room(),
            5 * protocol::PUSH_BYTES_PER_PEER_PER_MINUTE
        );
        five.record_breach();
        assert!(five.has_recent_breach());
    }

    /// A counter's look at its window costs no more as the window fills
    /// (issue #40): an address's whole allowance of entry requests, 16
    /// connections' worth, is counted well within its window, and what
    /// leaves the window is no longer counted. A scan of every time at
    /// each request took longer than the window here.
    #[test]
    fn a_full_window_is_counted_well_within_it() {
        let most = protocol::ENTRY_REQUESTS_PER_PEER_PER_MINUTE * MAX_CONNECTIONS_PER_IP as u32;
        let began = Instant::now();
        let mut counter = RateCounter::new(Duration::from_secs(60), most);
        for _ in 0..most {
            assert!(counter.check_and_record());
        }
        assert!(!counter.check_and_record());
        assert!(counter.would_exceed());
        assert_eq!(counter.count(), most as usize);
        let mut bytes = ByteCounter::new(Duration::from_secs(60), u64::from(most));
        for _ in 0..most {
            assert!(bytes.check_and_record(1));
        }
        assert!(!bytes.check_and_record(1));
        assert_eq!(bytes.total(), u64::from(most));
        let took = began.elapsed();
        assert!(took < Duration::from_secs(2), "{most} took {took:?}");

        let mut counter = RateCounter::new(Duration::from_millis(200), 3);
        assert!(counter.check_and_record());
        assert!(counter.check_and_record());
        assert!(counter.check_and_record());
        assert!(counter.would_exceed());
        std::thread::sleep(Duration::from_millis(250));
        assert_eq!(counter.count(), 0, "what left the window is not counted");
        assert!(!counter.would_exceed());
        assert!(counter.check_and_record());
        assert_eq!(counter.count(), 1);
    }

    #[test]
    fn test_rate_counter_count() {
        let mut counter = RateCounter::new(Duration::from_secs(60), 10);
        counter.check_and_record();
        counter.check_and_record();
        assert_eq!(counter.count(), 2);
    }

    #[test]
    fn test_peer_rate_limiter_breach_tracking() {
        let mut limiter = PeerRateLimiter::new();
        assert!(!limiter.record_breach()); // 1st breach
        assert!(!limiter.record_breach()); // 2nd breach
        assert!(limiter.record_breach()); // 3rd breach -> ban
    }

    #[test]
    fn test_connection_tracker_ip_limit() {
        let mut tracker = ConnectionTracker::new();
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        for _ in 0..MAX_CONNECTIONS_PER_IP {
            assert!(tracker.would_allow(ip));
            tracker.add(ip);
        }
        assert!(!tracker.would_allow(ip));
    }

    #[test]
    fn test_connection_tracker_subnet_limit() {
        let mut tracker = ConnectionTracker::new();
        for i in 1..=MAX_CONNECTIONS_PER_SUBNET {
            let ip: IpAddr = format!("10.0.0.{}", i).parse().unwrap();
            assert!(tracker.would_allow(ip));
            tracker.add(ip);
        }
        let ip: IpAddr = "10.0.0.254".parse().unwrap();
        assert!(!tracker.would_allow(ip));
    }

    #[test]
    fn test_connection_tracker_remove() {
        let mut tracker = ConnectionTracker::new();
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        tracker.add(ip);
        tracker.add(ip);
        assert_eq!(tracker.total(), 2);
        tracker.remove(ip);
        assert_eq!(tracker.total(), 1);
        tracker.remove(ip);
        assert_eq!(tracker.total(), 0);
    }

    #[test]
    fn test_connection_tracker_global_limit() {
        let mut tracker = ConnectionTracker::new();
        // Fill up to global limit using different IPs
        for i in 0..MAX_INBOUND_CONNECTIONS {
            let ip: IpAddr = format!("100.{}.{}.{}", i / 65536, (i / 256) % 256, i % 256)
                .parse()
                .unwrap();
            tracker.add(ip);
        }
        assert_eq!(tracker.total(), MAX_INBOUND_CONNECTIONS);
        let ip: IpAddr = "200.0.0.1".parse().unwrap();
        assert!(!tracker.would_allow(ip));
    }

    #[test]
    fn test_subnet_key_ipv4() {
        let ip: IpAddr = "192.168.1.42".parse().unwrap();
        assert_eq!(subnet_key(ip), "192.168.1.0/24");
    }

    #[test]
    fn test_subnet_key_ipv6() {
        let ip: IpAddr = "2001:db8:1234:5678::1".parse().unwrap();
        assert_eq!(subnet_key(ip), "2001:db8:1234::/48");
    }

    #[test]
    fn test_different_subnets_independent() {
        let mut tracker = ConnectionTracker::new();
        let ip1: IpAddr = "10.0.0.1".parse().unwrap();
        let ip2: IpAddr = "10.0.1.1".parse().unwrap(); // Different /24
        for _ in 0..MAX_CONNECTIONS_PER_SUBNET {
            tracker.add(ip1);
        }
        assert!(!tracker.would_allow(ip1));
        assert!(tracker.would_allow(ip2)); // Different subnet, still allowed
    }

    // T5-01 (HIGH): Test at actual production limit values
    #[test]
    fn test_writes_rate_at_production_limit() {
        let mut counter = RateCounter::new(Duration::from_secs(60), WRITES_PER_PEER_PER_MINUTE);
        for _ in 0..WRITES_PER_PEER_PER_MINUTE {
            assert!(counter.check_and_record());
        }
        assert!(!counter.check_and_record()); // 11th should fail
    }

    #[test]
    fn test_syncs_rate_at_production_limit() {
        let mut counter = RateCounter::new(Duration::from_secs(60), SYNCS_PER_PEER_PER_MINUTE);
        for _ in 0..SYNCS_PER_PEER_PER_MINUTE {
            assert!(counter.check_and_record());
        }
        assert!(!counter.check_and_record()); // 7th should fail
    }

    #[test]
    fn test_peer_shares_rate_at_production_limit() {
        let mut counter =
            RateCounter::new(Duration::from_secs(60), PEER_SHARES_PER_PEER_PER_MINUTE);
        for _ in 0..PEER_SHARES_PER_PEER_PER_MINUTE {
            assert!(counter.check_and_record());
        }
        assert!(!counter.check_and_record()); // 3rd should fail
    }

    // PeerRateLimiter: breach window resets
    #[test]
    fn test_peer_rate_limiter_uses_production_limits() {
        let limiter = PeerRateLimiter::new();
        // Verify limits match spec §9.2
        assert_eq!(limiter.writes.max_count, WRITES_PER_PEER_PER_MINUTE);
        assert_eq!(limiter.syncs.max_count, SYNCS_PER_PEER_PER_MINUTE);
        assert_eq!(
            limiter.peer_shares.max_count,
            PEER_SHARES_PER_PEER_PER_MINUTE
        );
    }

    // T5-02: Connection tracker at zero
    #[test]
    fn test_connection_tracker_empty() {
        let tracker = ConnectionTracker::new();
        assert_eq!(tracker.total(), 0);
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        assert!(tracker.would_allow(ip));
    }

    // Remove more than added (underflow protection)
    #[test]
    fn test_connection_tracker_remove_underflow() {
        let mut tracker = ConnectionTracker::new();
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        tracker.remove(ip); // Remove without adding
        assert_eq!(tracker.total(), 0);
    }

    #[test]
    fn test_tracker_counts_only_the_connections_given() {
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        // At the per-address limit, another connection is refused...
        let full = ConnectionTracker::from_ips(vec![ip; MAX_CONNECTIONS_PER_IP]);
        assert!(!full.would_allow(ip));
        // ...and allowed again once one of them has closed, because the
        // tracker is rebuilt from the connections that are open.
        let one_closed = ConnectionTracker::from_ips(vec![ip; MAX_CONNECTIONS_PER_IP - 1]);
        assert!(one_closed.would_allow(ip));
        assert!(ConnectionTracker::from_ips(Vec::new()).would_allow(ip));
    }
    /// A connection turned away is turned away for one reason, the first
    /// of the bound on connections, the address's and the subnet's, so
    /// that each is counted apart (decision 2026-10-22 §1.2); one that is
    /// allowed has none.
    #[test]
    fn a_connection_is_turned_away_for_the_bound_the_address_or_the_subnet() {
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let neighbour: IpAddr = "203.0.113.8".parse().unwrap();
        let elsewhere: IpAddr = "198.51.100.1".parse().unwrap();
        let at_address = ConnectionTracker::from_ips(vec![ip; MAX_CONNECTIONS_PER_IP]);
        assert_eq!(at_address.turns_away(ip), Some(TurnedAway::Address));
        assert_eq!(at_address.turns_away(neighbour), None);
        let subnet: Vec<IpAddr> = (1..=MAX_CONNECTIONS_PER_SUBNET as u8)
            .map(|n| IpAddr::from([203, 0, 113, n.wrapping_add(100)]))
            .collect();
        let at_subnet = ConnectionTracker::from_ips(subnet);
        assert_eq!(at_subnet.turns_away(neighbour), Some(TurnedAway::Subnet));
        assert_eq!(at_subnet.turns_away(elsewhere), None);
        let all: Vec<IpAddr> = (0..MAX_INBOUND_CONNECTIONS)
            .map(|n| IpAddr::from([10, (n / 256) as u8, (n % 256) as u8, 1]))
            .collect();
        let at_bound = ConnectionTracker::from_ips(all);
        assert_eq!(at_bound.turns_away(elsewhere), Some(TurnedAway::Bound));
        // The bound comes first: an address at its own bound as well is
        // counted for the bound.
        let mut both: Vec<IpAddr> = vec![ip; MAX_CONNECTIONS_PER_IP];
        both.extend(
            (both.len()..MAX_INBOUND_CONNECTIONS)
                .map(|n| IpAddr::from([10, (n / 256) as u8, (n % 256) as u8, 1])),
        );
        assert_eq!(
            ConnectionTracker::from_ips(both).turns_away(ip),
            Some(TurnedAway::Bound)
        );
        assert!(!at_bound.would_allow(elsewhere) && at_address.would_allow(neighbour));
    }
}
