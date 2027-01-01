//! The relays a node was configured with, and their addresses.
//!
//! A relay is a name and a key: the name says where to dial, and the key is
//! what must answer there. A node dials only the relays it was configured
//! with (the two default relays, for a personal node that names none), and
//! refuses any other key at a relay's address. It learns of no relay from
//! DNS or from another peer.

use std::net::{SocketAddr, ToSocketAddrs};

use cordelia_core::protocol;
use tracing::{debug, warn};

use crate::connection::plain;

/// The default relays' names (compiled into the binary).
pub const FALLBACK_PEERS: &[&str] = protocol::FALLBACK_PEERS;

/// A relay this node was configured with: the `host:port` it is dialled at
/// and the key that must answer there. A relay configured without a key is
/// accepted with whichever key answers, as before keys could be configured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Relay {
    pub host: String,
    pub key: Option<[u8; 32]>,
}

/// A configured relay with its name resolved: **two addresses at most, the
/// first IPv4 and the first IPv6 that the system gives for the name** (decision
/// 2026-12-31, rule 1), each in its plain form ([`plain`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayAddr {
    pub host: String,
    /// The address that is tried first: where the relay is connected, while
    /// it is.
    pub addr: SocketAddr,
    /// The address that is tried where the first does not connect.
    pub other: Option<SocketAddr>,
    pub key: Option<[u8; 32]>,
}

impl RelayAddr {
    /// Its addresses, in the order they are tried.
    pub fn addresses(&self) -> impl Iterator<Item = SocketAddr> + use<> {
        std::iter::once(self.addr).chain(self.other)
    }

    /// Whether `addr` is one of its addresses.
    pub fn is_at(&self, addr: SocketAddr) -> bool {
        self.addresses().any(|at| at == addr)
    }

    /// Whether any address of its own is one of `other`'s.
    pub fn shares_an_address(&self, other: &RelayAddr) -> bool {
        self.addresses().any(|at| other.is_at(at))
    }
}

/// The key of a default relay, by the name it is dialled at.
pub fn default_relay_key(host: &str) -> Option<[u8; 32]> {
    let at = protocol::FALLBACK_PEERS.iter().position(|h| *h == host)?;
    cordelia_crypto::bech32::decode_public_key(protocol::FALLBACK_PEER_KEYS[at]).ok()
}

/// The relays a node of `role` dials, given the relays its configuration
/// names (`host:port` and an optional `cordelia_pk1...` key each). This
/// is the one place that says so: the node asks it when it starts, and so
/// does whatever needs to know beforehand where a node will dial.
///
/// - A bootnode dials no relay, whatever it names. (It dials the addresses
///   its peers share.)
/// - A personal node dials the relays it names, or the default ones where
///   it names none. Only a personal node uses the defaults: a relay given
///   none stands alone, and never dials relays it was not told about.
/// - Any other node dials the relays it names, and none where it names
///   none.
pub fn relays_dialled(
    role: &str,
    configured: &[(String, Option<String>)],
) -> Result<Vec<Relay>, String> {
    if role == "bootnode" {
        return Ok(Vec::new());
    }
    relays_from(configured, role == "personal")
}

/// The relays in a configuration or, with `use_defaults` and none
/// configured, the default relays.
///
/// - A default relay named without a key gets the key compiled into the
///   binary, so configurations written before keys existed are covered.
/// - A key that does not parse is an error. Dialling without the check the
///   operator asked for would be worse than not starting.
fn relays_from(
    configured: &[(String, Option<String>)],
    use_defaults: bool,
) -> Result<Vec<Relay>, String> {
    if configured.is_empty() {
        if !use_defaults {
            return Ok(Vec::new());
        }
        return Ok(protocol::FALLBACK_PEERS
            .iter()
            .map(|host| Relay {
                host: (*host).to_string(),
                key: default_relay_key(host),
            })
            .collect());
    }
    configured
        .iter()
        .map(|(host, key)| {
            let key = match key {
                Some(text) => Some(cordelia_crypto::bech32::decode_public_key(text).map_err(
                    |e| format!("the key given for relay {host} is not a public key: {e}"),
                )?),
                None => default_relay_key(host),
            };
            Ok(Relay {
                host: host.clone(),
                key,
            })
        })
        .collect()
}

/// Resolve the relays' names now, with the system resolver, as
/// [`resolve_relays`] does. Names that do not resolve are skipped with a
/// warning. Blocks; for startup.
///
/// **Every relay whose name resolves is kept** (decision 2026-10-17 §1),
/// also one whose address is another's: only one key can answer at an
/// address, so a relay there that was given another key fails its own
/// handshake, and its status says so.
pub fn resolve_relays_now(relays: &[Relay], both: bool) -> Vec<RelayAddr> {
    let mut resolved: Vec<RelayAddr> = Vec::new();
    for relay in relays {
        match relay.host.to_socket_addrs() {
            Ok(addrs) => {
                if let Some(relay) = at_addresses(relay, addrs, both) {
                    debug!(host = %relay.host, addr = %relay.addr, other = ?relay.other, "resolved relay");
                    resolved.push(relay);
                }
            }
            Err(e) => warn!(host = %relay.host, error = %e, "relay name did not resolve"),
        }
    }
    resolved
}

/// Resolve the relays' names with the system resolver (so `/etc/hosts`
/// applies). Names that do not resolve are skipped; that is expected while
/// offline. Every relay whose name resolves is kept, as
/// [`resolve_relays_now`] keeps it.
///
/// `both`: with an IPv4 and an IPv6 address each, where the name gives them
/// ([`at_addresses`]). That is for a device whose socket takes both. Any
/// other node has one address for each name.
pub async fn resolve_relays(relays: &[Relay], both: bool) -> Vec<RelayAddr> {
    let timeout = std::time::Duration::from_secs(protocol::STREAM_TIMEOUT_SECS);
    let mut resolved: Vec<RelayAddr> = Vec::new();
    for relay in relays {
        match tokio::time::timeout(timeout, tokio::net::lookup_host(relay.host.as_str())).await {
            Ok(Ok(addrs)) => {
                resolved.extend(at_addresses(relay, addrs, both));
            }
            Ok(Err(e)) => debug!(host = %relay.host, error = %e, "relay name did not resolve"),
            Err(_) => debug!(host = %relay.host, "relay lookup timed out"),
        }
    }
    resolved
}

/// `relay` with the addresses that are kept of `found`, those that the system
/// gave for its name; `None` where it gave none. Each is in its plain form: a
/// hosts file can give an IPv4 address written into IPv6.
///
/// - With `both`, the first IPv4 address, and the first IPv6 one (decision
///   2026-12-31, rule 1).
/// - Without, the first IPv4 address alone, and the first IPv6 one only where
///   the name gives no IPv4 one (rule 6): with none left, the status would
///   say that the name does not resolve.
fn at_addresses(
    relay: &Relay,
    found: impl Iterator<Item = SocketAddr>,
    both: bool,
) -> Option<RelayAddr> {
    let found: Vec<SocketAddr> = found.map(plain).collect();
    let four = found.iter().find(|at| at.is_ipv4()).copied();
    let six = found.iter().find(|at| at.is_ipv6()).copied();
    Some(RelayAddr {
        host: relay.host.clone(),
        addr: four.or(six)?,
        other: four.and(six).filter(|_| both),
        key: relay.key,
    })
}

/// The relays among `resolved` with an address that is another's before
/// them, each with the name of the first relay at such an address: what the
/// node says in its log when the addresses change (decision 2026-10-17 §1).
pub fn sharing_an_address(resolved: &[RelayAddr]) -> Vec<(&str, &str)> {
    resolved
        .iter()
        .enumerate()
        .filter_map(|(at, relay)| {
            let first = resolved[..at].iter().find(|r| r.shares_an_address(relay))?;
            Some((relay.host.as_str(), first.host.as_str()))
        })
        .collect()
}

/// The relays among `resolved` given no key with an address that is that of a
/// relay given a key, each with the name of the first such relay: what the
/// node warns of in its log when the addresses change. Such a relay is
/// never taken for that one, and is not reached (decision 2026-10-17 §1).
pub fn keyless_at_keyed(resolved: &[RelayAddr]) -> Vec<(&str, &str)> {
    resolved
        .iter()
        .filter(|relay| relay.key.is_none())
        .filter_map(|relay| {
            let keyed = resolved
                .iter()
                .find(|r| r.key.is_some() && r.shares_an_address(relay))?;
            Some((relay.host.as_str(), keyed.host.as_str()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A relay given no key at the address of one given a key is named with
    /// it, for the warning; one given no key beside another given none, or
    /// at an address of its own, is not.
    #[test]
    fn a_relay_given_no_key_at_a_keyed_relays_address_is_warned_of() {
        let at = |host: &str, addr: &str, key: Option<[u8; 32]>| RelayAddr {
            host: host.into(),
            addr: addr.parse().unwrap(),
            other: None,
            key,
        };
        let resolved = [
            at("keyless.example:9474", "127.0.0.1:9474", None),
            at("keyed.example:9474", "127.0.0.1:9474", Some([7; 32])),
            at("one.example:9474", "127.0.0.2:9474", None),
            at("two.example:9474", "127.0.0.2:9474", None),
            at("alone.example:9474", "127.0.0.3:9474", None),
        ];
        assert_eq!(
            keyless_at_keyed(&resolved),
            [("keyless.example:9474", "keyed.example:9474")]
        );
    }

    /// **A relay has two addresses at most** (decision 2026-12-31, rule 1): the
    /// first IPv4 and the first IPv6 that the system gives, whatever their
    /// order, IPv4 first, each in its plain form. A node that is to have one
    /// has the IPv4 one, and the IPv6 one only where there is no other (rule
    /// 6). So a name never comes to have none.
    #[test]
    fn a_relay_has_the_first_ipv4_and_the_first_ipv6_address_of_its_name() {
        let relay = Relay {
            host: "relay.example:9474".into(),
            key: None,
        };
        let of = |found: &[&str], both: bool| -> Vec<String> {
            let found = found.iter().map(|at| at.parse().unwrap());
            let relay = at_addresses(&relay, found, both);
            let at = relay.iter().flat_map(|relay| relay.addresses());
            at.map(|at| at.to_string()).collect()
        };
        let (four, six) = ("203.0.113.7:9474", "[2001:db8::7]:9474");
        let found = [six, "[2001:db8::8]:9474", four, "203.0.113.8:9474"];
        assert_eq!(of(&found, true), [four, six]);
        assert_eq!(of(&found, false), [four]);
        assert_eq!(of(&["[::ffff:203.0.113.7]:9474", six], true), [four, six]);
        assert_eq!(of(&[four], true), [four]);
        for both in [true, false] {
            assert_eq!(of(&[six], both), [six], "{both}");
            assert!(of(&[], both).is_empty());
        }
    }

    /// Two relays that have one of two addresses in common share it, for the
    /// warnings (decision 2026-10-17 §1), whichever of theirs it is.
    #[test]
    fn relays_with_one_address_in_common_are_warned_of() {
        let at = |host: &str, of: [&str; 2], key: Option<[u8; 32]>| RelayAddr {
            host: host.into(),
            addr: of[0].parse().unwrap(),
            other: Some(of[1].parse().unwrap()),
            key,
        };
        let resolved = [
            at("keyed.example", ["127.0.0.1:1", "[::1]:1"], Some([7; 32])),
            at("keyless.example", ["127.0.0.2:1", "[::1]:1"], None),
            at("alone.example", ["127.0.0.3:1", "[::1]:3"], None),
        ];
        let pair = [("keyless.example", "keyed.example")];
        assert_eq!(sharing_an_address(&resolved), pair);
        assert_eq!(keyless_at_keyed(&resolved), pair);
    }

    fn key(n: u8) -> ([u8; 32], String) {
        let id = cordelia_crypto::identity::NodeIdentity::from_seed([n; 32]).unwrap();
        let pk = id.public_key();
        (pk, cordelia_crypto::bech32::encode_public_key(&pk).unwrap())
    }

    /// The keys compiled in for the default relays are public keys, one for
    /// each name.
    #[test]
    fn the_default_relays_have_keys() {
        assert_eq!(
            protocol::FALLBACK_PEERS.len(),
            protocol::FALLBACK_PEER_KEYS.len()
        );
        for host in protocol::FALLBACK_PEERS {
            assert!(
                default_relay_key(host).is_some(),
                "{host} has no usable key"
            );
        }
        assert_eq!(default_relay_key("relay.example.org:9474"), None);
    }

    #[test]
    fn a_personal_node_that_names_no_relays_gets_the_defaults_with_their_keys() {
        let relays = relays_from(&[], true).unwrap();
        assert_eq!(relays.len(), protocol::FALLBACK_PEERS.len());
        for (relay, host) in relays.iter().zip(protocol::FALLBACK_PEERS) {
            assert_eq!(relay.host, *host);
            assert!(relay.key.is_some());
        }
        // A relay given none stands alone.
        assert!(relays_from(&[], false).unwrap().is_empty());
    }

    /// Which relays a node dials goes by its role: a personal node that
    /// names none dials the default ones, and is the only one that does; a
    /// bootnode dials none, whatever it names; any other node dials the
    /// ones it names.
    #[test]
    fn the_relays_a_node_dials_go_by_its_role() {
        let hosts = |role: &str, named: &[&str]| -> Vec<String> {
            let named: Vec<(String, Option<String>)> =
                named.iter().map(|host| (host.to_string(), None)).collect();
            let relays = relays_dialled(role, &named).unwrap();
            relays.into_iter().map(|relay| relay.host).collect()
        };
        let one = ["relay.example.org:9474"];
        assert_eq!(hosts("personal", &[]), protocol::FALLBACK_PEERS);
        assert_eq!(hosts("personal", &one), one);
        for role in ["relay", "keeper", ""] {
            assert!(hosts(role, &[]).is_empty(), "{role}");
            assert_eq!(hosts(role, &one), one, "{role}");
        }
        assert!(hosts("bootnode", &[]).is_empty());
        assert!(hosts("bootnode", &one).is_empty());
        // A key that does not parse is an error for a node that would
        // dial the relay it is given for.
        let bad = [(one[0].to_string(), Some("not a key".to_string()))];
        assert!(relays_dialled("relay", &bad).is_err());
    }

    /// T19. A configured relay keeps the key it was given; a default relay
    /// named without one gets the compiled-in key; any other relay named
    /// without one has none.
    #[test]
    fn a_configured_relay_has_the_key_it_was_given_or_the_default_one() {
        let (pk, text) = key(7);
        let own = "relay.example.org:9474".to_string();
        let default = protocol::FALLBACK_PEERS[0].to_string();
        let relays = relays_from(
            &[
                (own.clone(), Some(text.clone())),
                (default.clone(), None),
                ("other.example.org:9474".into(), None),
                // A key given for a default relay's name wins over the
                // compiled-in one: the operator said what they expect.
                (protocol::FALLBACK_PEERS[1].to_string(), Some(text)),
            ],
            true,
        )
        .unwrap();
        assert_eq!(
            relays[0],
            Relay {
                host: own,
                key: Some(pk)
            }
        );
        assert_eq!(relays[1].key, default_relay_key(&default));
        assert!(relays[1].key.is_some());
        assert_eq!(relays[2].key, None);
        assert_eq!(relays[3].key, Some(pk));
    }

    #[test]
    fn a_key_that_does_not_parse_is_an_error() {
        let err = relays_from(
            &[("relay.example.org:9474".into(), Some("not-a-key".into()))],
            true,
        )
        .unwrap_err();
        assert!(err.contains("relay.example.org:9474"), "{err}");
        assert!(err.contains("not a public key"), "{err}");
    }

    #[test]
    fn names_resolve_to_one_address_each_and_bad_names_are_skipped() {
        let (pk, _) = key(9);
        let relays = vec![
            Relay {
                host: "127.0.0.1:9474".into(),
                key: Some(pk),
            },
            Relay {
                host: "not-a-valid-address".into(),
                key: None,
            },
            Relay {
                host: "127.0.0.2:9475".into(),
                key: None,
            },
        ];
        let resolved = resolve_relays_now(&relays, true);
        assert_eq!(resolved.len(), 2);
        assert_eq!(resolved[0].addr, "127.0.0.1:9474".parse().unwrap());
        assert_eq!(resolved[0].key, Some(pk));
        assert_eq!(resolved[1].addr, "127.0.0.2:9475".parse().unwrap());
        assert_eq!(resolved[1].key, None);
    }

    /// Two configured relays whose names resolve to one address, each
    /// with a key of its own, are both kept, each with its own name and
    /// key: whichever key answers there, the other relay fails its own
    /// handshake (decision 2026-10-17 §1). So is a third there with no
    /// key. Each way of resolving keeps them alike, and the second and
    /// the third are named as sharing the first one's address.
    #[tokio::test]
    async fn two_relays_that_resolve_to_one_address_are_both_kept() {
        let ((one, _), (two, _)) = (key(1), key(2));
        let at = |host: &str, key| Relay {
            host: host.into(),
            key,
        };
        let relays = vec![
            at("127.0.0.1:9474", Some(one)),
            at("127.0.0.1:9475", None),
            at("127.0.0.1:9474", Some(two)),
            at("127.0.0.1:9474", None),
        ];
        for resolved in [
            resolve_relays_now(&relays, true),
            resolve_relays(&relays, true).await,
        ] {
            assert_eq!(resolved.len(), 4, "{resolved:?}");
            let keys: Vec<Option<[u8; 32]>> = resolved.iter().map(|r| r.key).collect();
            assert_eq!(keys, [Some(one), None, Some(two), None]);
            let shared: SocketAddr = "127.0.0.1:9474".parse().unwrap();
            for at in [0, 2, 3] {
                assert_eq!(resolved[at].addr, shared);
            }
            assert_eq!(
                sharing_an_address(&resolved),
                [("127.0.0.1:9474", "127.0.0.1:9474"); 2]
            );
        }
        assert!(sharing_an_address(&resolve_relays_now(&relays[..2], true)).is_empty());
    }

    #[tokio::test]
    async fn names_resolve_without_blocking() {
        let relays = vec![
            Relay {
                host: "127.0.0.1:9474".into(),
                key: None,
            },
            Relay {
                host: "no-such-host.invalid:9474".into(),
                key: None,
            },
        ];
        let resolved = resolve_relays(&relays, true).await;
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].host, "127.0.0.1:9474");
        assert_eq!(resolved[0].addr, "127.0.0.1:9474".parse().unwrap());
    }
}
