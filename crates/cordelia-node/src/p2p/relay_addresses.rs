//! The addresses of a node's relays, and the dials of them (decision
//! 2026-12-31).
//!
//! A relay has two addresses at most, an IPv4 and an IPv6 one. This is where
//! the node keeps which of them is tried first, which are tried in a dial,
//! and how each one ended. A dial of a relay is one dial, whichever of its
//! addresses it tries: what counts dials (`RelayTry`, `WakeDials`, `Reach`)
//! is in [`super`], and knows nothing of this.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use cordelia_core::protocol::BOOTNODE_RESOLVE_RETRY_SECS;
use cordelia_network::bootstrap::RelayAddr;
use cordelia_network::connection::{ConnectionError, ConnectionManager};

use super::{DialEnd, TriedRelay, keyed_relay_beside, listed_as, tried_relay};

/// The relays a node was configured with, resolved to addresses. The P2P
/// loop dials each one that is not connected;
/// [`keep_relays_resolved`](super::keep_relays_resolved) keeps the addresses
/// current. The two write it, each under its one lock.
pub type RelayAddrs = std::sync::Arc<std::sync::RwLock<Addresses>>;

/// The addresses of the relays whose names resolve, as everything reads them
/// (it is the list itself, by `Deref`), and what they are worked out from:
///
/// - `found`: what the last lookup that found any relay found;
/// - `first`: the address of each relay that is tried first, by the relay's
///   name and key. It is the one that the relay last connected at, or the
///   other one where that connection did not last (rule 1). A lookup that
///   fails does not lose it;
/// - `connected`: the relays that are connected, each at its `first`. A
///   lookup leaves that address alone (rule 8). Each of them is in the list,
///   also one whose name never resolved.
///
/// Whoever changes one of the three has the list worked out again, so a
/// lookup merges what it found before it compares. **A relay stays in the list
/// where a lookup of its name fails** (rule 8), at the addresses that it had.
#[derive(Debug, Default)]
pub struct Addresses {
    list: Vec<RelayAddr>,
    found: Vec<RelayAddr>,
    first: HashMap<TriedRelay, SocketAddr>,
    connected: HashSet<TriedRelay>,
    /// When the names were last looked up.
    looked_up: Option<Instant>,
}

impl std::ops::Deref for Addresses {
    type Target = [RelayAddr];

    fn deref(&self) -> &[RelayAddr] {
        &self.list
    }
}

impl From<Vec<RelayAddr>> for Addresses {
    fn from(found: Vec<RelayAddr>) -> Self {
        let mut addresses = Self::default();
        addresses.found(found);
        addresses
    }
}

impl Addresses {
    /// A lookup found `resolved`. Returns whether the list changed.
    pub(super) fn found(&mut self, resolved: Vec<RelayAddr>) -> bool {
        self.found = resolved;
        self.work_out()
    }

    /// Work the list out again. Returns whether it changed.
    fn work_out(&mut self) -> bool {
        // A relay keeps its addresses where a lookup of its name failed. Names
        // are looked up as a network comes back, when one can fail that
        // resolves a moment later. Dropped, the relay would be dialled by
        // nobody until the next lookup, five minutes on, and no wake would have
        // it dialled. So the relays of the list stay, in their order, and
        // those found for the first time come after them.
        let mut list: Vec<RelayAddr> = Vec::with_capacity(self.list.len());
        for relay in self.list.iter().chain(&self.found) {
            let id = tried_relay(relay);
            if !list.iter().any(|kept| tried_relay(kept) == id) {
                let found = self.found.iter().find(|found| tried_relay(found) == id);
                list.push(self.in_order(found.unwrap_or(relay)));
            }
        }
        let changed = list != self.list;
        self.list = list;
        changed
    }

    /// `relay`, as a lookup found it, with the address first that is to be
    /// tried first. Where it is connected at an address that the lookup did
    /// not find, it keeps that one, beside the one found of the other kind.
    fn in_order(&self, relay: &RelayAddr) -> RelayAddr {
        let id = tried_relay(relay);
        let first = match self.first.get(&id) {
            Some(first) if relay.is_at(*first) || self.connected.contains(&id) => *first,
            _ => relay.addr,
        };
        let other = relay.addresses().find(|at| at.is_ipv4() != first.is_ipv4());
        RelayAddr {
            addr: first,
            other,
            ..relay.clone()
        }
    }

    /// The connections of a device `now`: where each relay is connected, where
    /// it is. That address goes first, and is left alone for as long as the
    /// connection lasts.
    ///
    /// **A relay that is connected and is not in the list is put there,** at
    /// that address: its name never resolved, and its key answered a dial of
    /// another entry for the same relay. So whatever reads the list knows whose
    /// connection is open there.
    pub(super) fn connected(
        &mut self,
        now: impl IntoIterator<Item = (TriedRelay, Option<SocketAddr>)>,
    ) {
        for (relay, at) in now {
            match at {
                Some(at) => {
                    if !self.list.iter().any(|listed| tried_relay(listed) == relay) {
                        self.list.push(RelayAddr {
                            host: relay.0.clone(),
                            addr: at,
                            other: None,
                            key: relay.1,
                        });
                    }
                    self.first.insert(relay.clone(), at);
                    self.connected.insert(relay);
                }
                None => {
                    self.connected.remove(&relay);
                }
            }
        }
        self.work_out();
    }

    /// A connection of `relay` did not last: its other address, where it has
    /// one, is tried first from now on (rule 1). So a relay whose IPv6 path
    /// connects and drops at once is not kept there while its IPv4 works.
    pub(super) fn did_not_last(&mut self, relay: &TriedRelay) {
        let mut list = self.list.iter();
        let other = list
            .find(|listed| tried_relay(listed) == *relay)
            .and_then(|listed| listed.other);
        if let Some(other) = other {
            self.first.insert(relay.clone(), other);
            self.work_out();
        }
    }

    /// The names are looked up at `now`.
    pub(super) fn looks_up(&mut self, now: Instant) {
        self.looked_up = Some(now);
    }

    /// Whether the names may be looked up again at `now`, since a dial failed
    /// and no relay is connected: at the pace of a node that is cut off, once
    /// in BOOTNODE_RESOLVE_RETRY_SECS at most (rule 4). Where they may, that
    /// lookup is counted from now.
    pub(super) fn may_look_up(&mut self, now: Instant) -> bool {
        let pace = Duration::from_secs(BOOTNODE_RESOLVE_RETRY_SECS);
        let last = self.looked_up;
        if last.is_some_and(|last| now.saturating_duration_since(last) < pace) {
            return false;
        }
        self.looks_up(now);
        true
    }
}

/// Tell `relay_addrs` where each relay of `set_up` is connected now
/// ([`Addresses::connected`]): one given a key by that key, and one given none
/// where a connection is open at one of its addresses, but for one that is at
/// a keyed relay's place ([`keyed_relay_beside`]). A device does so at each
/// tick of the dial loop, and when a connection is made.
///
/// Not a relay: it has one address for each name, and a peer that dials it
/// comes from one that no lookup need give.
pub(super) fn note_connections(
    relay_addrs: &RelayAddrs,
    set_up: &[cordelia_network::bootstrap::Relay],
    conn_mgr: &ConnectionManager,
) {
    let mut addresses = relay_addrs.write().unwrap_or_else(|e| e.into_inner());
    // One given no key, among the relays listed.
    let by_address = |relay: &RelayAddr| {
        relay.addresses().find(|at| {
            let peer = conn_mgr.peer_at(*at);
            peer.is_some_and(|peer| {
                keyed_relay_beside(set_up, &addresses, relay, Some(peer.0)).is_none()
            })
        })
    };
    let now = set_up.iter().map(|relay| {
        let at = match relay.key {
            Some(key) => conn_mgr.made_at(&cordelia_core::NodeId(key)),
            None => listed_as(&addresses, relay).and_then(by_address),
        };
        ((relay.host.clone(), relay.key), at)
    });
    let now: Vec<_> = now.collect();
    addresses.connected(now);
}

/// The addresses that a dial of `relay`, which is not connected, tries now,
/// in this order: those of its own **where no other relay's connection is
/// open** (rule 3). Only one key answers at an address. A relay is passed
/// over where none is left.
///
/// **A relay given no key that is beside a connected relay given one
/// ([`is_beside`]) is dialled nowhere:** it is passed over. At the shared
/// address, and mostly at its other one, that relay answers, and a second
/// connection to it would take the place of the first.
pub(super) fn to_dial(
    relays: &[RelayAddr],
    relay: &RelayAddr,
    connected: &dyn Fn(&RelayAddr) -> bool,
) -> Vec<SocketAddr> {
    let connected = || relays.iter().filter(|other| connected(other));
    if connected().any(|other| is_beside(relay, other)) {
        return Vec::new();
    }
    let taken = |at: &SocketAddr| connected().any(|other| other.addr == *at);
    relay.addresses().filter(|at| !taken(at)).collect()
}

/// Whether `relay`, given no key, is at the place of `other`, given one
/// (decision 2026-10-17 §1): **they share any address.** So the dial loop and
/// the status judge it, and the log warns of it by the same.
pub(super) fn is_beside(relay: &RelayAddr, other: &RelayAddr) -> bool {
    relay.key.is_none() && other.key.is_some() && relay.shares_an_address(other)
}

/// How a dial at one address ended with no connection: the address, why as an
/// error says it, and the kind of end.
pub(super) type Ended = (SocketAddr, String, DialEnd);

/// How the dial at `at` ended, by `error`.
pub(super) fn ended_by(at: SocketAddr, error: &ConnectionError) -> Ended {
    // Why alone: an error of QUIC's says "QUIC connection error" first.
    let why = match error {
        ConnectionError::Quinn(why) => why.clone(),
        error => error.to_string(),
    };
    (at, why, DialEnd::of(error))
}

/// A dial of a configured relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Dial {
    /// The relays that it was begun for ([`dialled_with`]): the key of any of
    /// them may answer.
    pub(super) relays: Vec<TriedRelay>,
    /// The addresses that the relay had as the dial began.
    pub(super) addresses: Vec<SocketAddr>,
    /// Those of them that are tried, in this order. The others were left out
    /// ([`to_dial`]).
    pub(super) tried: Vec<SocketAddr>,
}

impl Dial {
    /// The dial of `relay`, one of `relays`, of which those that `connected`
    /// says are, at the addresses that it may try ([`to_dial`]).
    pub(super) fn of(
        relays: &[RelayAddr],
        relay: &RelayAddr,
        connected: &dyn Fn(&RelayAddr) -> bool,
    ) -> Self {
        let with = dialled_with(relays, relay, connected);
        Self {
            relays: with.map(tried_relay).collect(),
            addresses: relay.addresses().collect(),
            tried: to_dial(relays, relay, connected),
        }
    }

    /// The keys that may answer it: those of the relays that it is made for,
    /// where each has one. `None` where one was given none, which any key may
    /// answer for (decision 2026-10-17 §1).
    pub(super) fn keys_to_answer(&self) -> Option<Vec<[u8; 32]>> {
        self.relays.iter().map(|(_, key)| *key).collect()
    }

    /// Whether it ended at `at` with an address left that it did not try.
    pub(super) fn ended_early_at(&self, at: SocketAddr) -> bool {
        self.tried.last() != Some(&at)
    }

    /// A dial at `at` that no relay began: one of the governor's.
    pub(super) fn at(at: SocketAddr) -> Self {
        Self {
            relays: Vec::new(),
            addresses: vec![at],
            tried: vec![at],
        }
    }

    /// Whether the dial's end is one of `relay`, as its name resolves now. A
    /// relay with one address: where it is the one dialled, also one that
    /// came there since. One with two that it was begun for: where it has no
    /// address now that it did not have then. One whose address changed had a
    /// dial that failed, and is credited no timeout.
    pub(super) fn ends_for(&self, relay: &RelayAddr) -> bool {
        match self.addresses.as_slice() {
            [at] => relay.other.is_none() && relay.addr == *at,
            _ => {
                self.relays.contains(&tried_relay(relay))
                    && relay.addresses().all(|at| self.addresses.contains(&at))
            }
        }
    }
}

/// The relays of `relays` that a dial of `relay` is made for: **those with
/// the same addresses** (decision 2026-12-31, rule 2), itself among them. An
/// end at one address of two says nothing of a relay that has another beside.
///
/// - With one address, each relay that has that one alone (decision 2026-10-17
///   §1).
/// - With two, where it was given a key, each other that was given one and is
///   not connected. In a key's rotation the entry with the old key and the one
///   with the new are so, and share each dial: neither waits for the other. A
///   connected relay's key must not answer: a second connection to it would
///   take the place of the first. Nor is one given no key among them, for
///   which any key may answer.
fn dialled_with<'a>(
    relays: &'a [RelayAddr],
    relay: &'a RelayAddr,
    connected: &'a dyn Fn(&RelayAddr) -> bool,
) -> impl Iterator<Item = &'a RelayAddr> {
    relays.iter().filter(move |other| match relay.other {
        None => other.other.is_none() && other.addr == relay.addr,
        Some(_) => {
            let keyed = relay.key.is_some() && other.key.is_some();
            let same = other.other.is_some() && relay.addresses().all(|at| other.is_at(at));
            tried_relay(other) == tried_relay(relay) || keyed && same && !connected(other)
        }
    })
}

/// The dials of configured relays that are in flight, and how each address of
/// the last dial of each relay ended.
#[derive(Debug, Default)]
pub(super) struct Dialling {
    pub(super) dials: Vec<Dial>,
    ended: HashMap<TriedRelay, Vec<(SocketAddr, String)>>,
}

impl Dialling {
    /// The dial that tries `at`, taken out: it ended.
    pub(super) fn ends(&mut self, at: SocketAddr) -> Option<Dial> {
        let dial = self.dials.iter().position(|dial| dial.tried.contains(&at));
        dial.map(|dial| self.dials.swap_remove(dial))
    }

    /// The addresses of the dial that tries `at`, or `at` alone.
    pub(super) fn tried_with(&self, at: SocketAddr) -> Vec<SocketAddr> {
        let dial = self.dials.iter().find(|dial| dial.tried.contains(&at));
        dial.map_or(vec![at], |dial| dial.tried.clone())
    }

    /// How many addresses in flight are second ones: a dial counts once
    /// against how many may be in flight.
    pub(super) fn second_addresses(&self) -> usize {
        let second = |dial: &Dial| dial.tried.len().saturating_sub(1);
        self.dials.iter().map(second).sum()
    }

    /// Each address of the last dial of `relay` ended as `ends` says, or none
    /// is known to have (`ends` empty): why it failed is then no end of an
    /// address.
    pub(super) fn ended(&mut self, relay: &TriedRelay, ends: Vec<(SocketAddr, String)>) {
        match ends.is_empty() {
            true => self.ended.remove(relay),
            false => self.ended.insert(relay.clone(), ends),
        };
    }

    /// What is said of a relay whose last dial failed: each address and its
    /// end (rule 9). `None` where the failure was not an address's.
    pub(super) fn says_of(&self, relay: &TriedRelay) -> Option<String> {
        self.ended.get(relay).map(|ends| each_address_says(ends))
    }
}

/// Each address and how its dial ended, for a person: "203.0.113.7:9474 timed
/// out, [2001:db8::7]:9474 timed out".
pub(super) fn each_address_says(ends: &[(SocketAddr, String)]) -> String {
    let says = ends.iter().map(|(at, how)| format!("{at} {how}"));
    says.collect::<Vec<_>>().join(", ")
}

/// What is said after an address where another key answered.
pub(super) const ANOTHER_KEY_THERE: &str = "another key answered";

/// What is said after an address where a dial timed out.
pub(super) const TIMED_OUT_THERE: &str = "timed out";

/// What is said after an address where the relay's connection did not last.
pub(super) const CLOSED_THERE: &str = "closed the connection at once";

#[cfg(test)]
mod tests {
    use super::*;

    const FOUR: &str = "203.0.113.7:9474";
    const SIX: &str = "[2001:db8::7]:9474";

    /// A relay as a lookup finds it, at `at`: IPv4 first.
    fn found(host: &str, at: &[&str]) -> RelayAddr {
        let mut at = at.iter().map(|at| at.parse().unwrap());
        RelayAddr {
            host: host.into(),
            addr: at.next().unwrap(),
            other: at.next(),
            key: Some([1; 32]),
        }
    }

    /// Its addresses in the order they are tried.
    fn order(addresses: &Addresses, host: &str) -> Vec<String> {
        let relay = addresses.iter().find(|relay| relay.host == host);
        let at = relay.into_iter().flat_map(RelayAddr::addresses);
        at.map(|at| at.to_string()).collect()
    }

    /// **The address where a relay last connected is tried first** (decision
    /// 2026-12-31, rule 1). IPv4 is until then. A connection that did not last
    /// puts the other one first. Neither the end of the connection loses it
    /// nor a lookup in which the name fails: **the relay keeps its addresses
    /// then** (rule 8), and a connection that did not last turns them still.
    #[test]
    fn the_address_where_a_relay_last_connected_is_first() {
        let both = found("a.example", &[FOUR, SIX]);
        let another = found("b.example", &["192.0.2.1:9474"]);
        let mut addresses = Addresses::from(vec![both.clone(), another.clone()]);
        let id = tried_relay(&both);
        assert_eq!(order(&addresses, "a.example"), [FOUR, SIX]);
        let connects = |addresses: &mut Addresses, at: Option<&str>| {
            let at = at.map(|at| at.parse().unwrap());
            addresses.connected([(id.clone(), at), (tried_relay(&another), None)]);
        };
        connects(&mut addresses, Some(SIX));
        assert_eq!(order(&addresses, "a.example"), [SIX, FOUR]);
        assert_eq!(order(&addresses, "b.example"), ["192.0.2.1:9474"]);
        // The connection ends, and the name fails once.
        connects(&mut addresses, None);
        assert_eq!(order(&addresses, "a.example"), [SIX, FOUR]);
        addresses.found(vec![another.clone()]);
        assert_eq!(order(&addresses, "a.example"), [SIX, FOUR]);
        addresses.did_not_last(&id);
        assert_eq!(order(&addresses, "a.example"), [FOUR, SIX]);
        connects(&mut addresses, Some(SIX));
        connects(&mut addresses, None);
        addresses.found(vec![both.clone(), another.clone()]);
        assert_eq!(order(&addresses, "a.example"), [SIX, FOUR]);
        // One that did not last, and then one that did.
        addresses.did_not_last(&id);
        assert_eq!(order(&addresses, "a.example"), [FOUR, SIX]);
        connects(&mut addresses, Some(FOUR));
        connects(&mut addresses, None);
        assert_eq!(order(&addresses, "a.example"), [FOUR, SIX]);
        // A relay with one address keeps it.
        addresses.did_not_last(&tried_relay(&another));
        assert_eq!(order(&addresses, "b.example"), ["192.0.2.1:9474"]);
        // Where the name gives other addresses now, IPv4 is first again.
        connects(&mut addresses, Some(SIX));
        connects(&mut addresses, None);
        let elsewhere = found("a.example", &["192.0.2.7:9474", "[2001:db8::9]:9474"]);
        assert!(addresses.found(vec![elsewhere]));
        assert_eq!(
            order(&addresses, "a.example"),
            ["192.0.2.7:9474", "[2001:db8::9]:9474"]
        );
    }
    /// **A relay that is connected is in the list,** also where its name never
    /// resolved (decision 2026-12-31, rule 3): another entry for the same relay
    /// was dialled, and its key answered there. An entry given no key that has
    /// that address is then beside it, whichever of its two that is. Once the
    /// connection ends it keeps the address, as one whose name fails does.
    #[test]
    fn a_connected_relay_is_listed_though_its_name_never_resolved() {
        let keyless = RelayAddr {
            key: None,
            ..found("keyless.example", &[FOUR, SIX])
        };
        let keyed = ("keyed.example".to_string(), Some([1; 32]));
        for at in [FOUR, SIX] {
            let mut addresses = Addresses::from(vec![keyless.clone()]);
            let (id, here) = (tried_relay(&keyless), Some(at.parse().unwrap()));
            addresses.connected([(keyed.clone(), None), (id.clone(), None)]);
            assert_eq!(addresses.len(), 1);
            addresses.connected([(keyed.clone(), here), (id.clone(), None)]);
            assert_eq!(order(&addresses, "keyed.example"), [at]);
            assert!(is_beside(&keyless, &addresses[1]));
            let connected = |relay: &RelayAddr| relay.key.is_some();
            assert!(to_dial(&addresses, &keyless, &connected).is_empty());
            addresses.connected([(keyed.clone(), None), (id, None)]);
            assert!(!addresses.found(vec![keyless.clone()]));
            assert_eq!(order(&addresses, "keyed.example"), [at]);
        }
    }
}
