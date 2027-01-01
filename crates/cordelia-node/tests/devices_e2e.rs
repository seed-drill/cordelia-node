//! End to end, with real processes: relays and personal nodes on
//! localhost, talking QUIC. One device makes a recovery phrase and runs
//! `add-device` for another, which runs `accept`: the two are then one
//! person's devices, and what one publishes under a name that both hold
//! reaches the other through the relay, in the name's channel, which comes
//! from the person's secret (decision 2026-10-04 §2.2, §5.2, §6, and
//! decision 2026-09-30-agent-memory-sync §4.3 to §4.6).
//!
//! A device is driven only through the CLI and the local API, as a
//! person would drive it. No node carries the older kind of channel
//! (decision 2026-11-10 (older kind), rule 7): a relay and a device answer
//! what is asked of it with nothing, and beside a relay and a device of
//! alpha.19 the two kinds of node carry on.

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;

/// What a node writes to its log on the way to running: that it is
/// starting, its endpoint, and the relays it worked out. The test of a
/// node that stops before all that looks for none of them, and a test of
/// a node that starts looks for each: a line that is reworded is then
/// missed there, where it shows, and not only here, where it would pass.
const A_STARTED_NODE_LOGS: [&str; 3] = ["node starting", "P2P endpoint", "relays configured"];

fn path(p: &Path) -> String {
    p.to_str().unwrap().to_string()
}

fn read(p: &Path) -> Option<String> {
    std::fs::read_to_string(p).ok()
}

/// What `cordelia status --json` says of a node.
fn state(n: &Node) -> serde_json::Value {
    serde_json::from_str(&n.cli(&["status", "--json"])).unwrap()
}

/// Turn memory sync on for `n`, for the Claude Code directory in its home.
/// Returns what the command said.
fn sync_on(n: &Node) -> String {
    n.cli(&["sync", "claude", "--dir", &path(&n.home().join(".claude"))])
}

/// The name that the tests of what a device holds and sends publish
/// under.
const NAME: &str = "lab";

/// `n` comes to hold the name [`NAME`]: its folder `notes` is mapped to
/// the name, with sync on, as a mapping is made. A device holds a name for
/// as long as a folder of its own is mapped to it, and its local API then
/// publishes and lists under that name (decision 2026-10-04 §2.2, §16).
/// Nothing is made or joined: the name's channel is from the person's
/// secret.
///
/// Sync is then turned off again. The folder stays mapped and the name
/// held, and the device goes on sending and fetching the name's channel.
/// What is turned off is the adapter, which takes no part in what these
/// tests show: they publish through the local API, and what they publish
/// there is no memory file.
fn holds_the_name(n: &Node) {
    let notes = n.home().join("notes");
    std::fs::create_dir_all(&notes).unwrap();
    let out = sync_on(n);
    assert!(out.starts_with("Sync turned on.\n"), "{out}");
    let out = n.cli(&["sync", "map", &path(&notes), NAME]);
    assert!(out.contains(&format!("Mapped ~/notes to {NAME}.")), "{out}");
    n.cli(&["sync", "off"]);
}

/// Publish `content` under `key` in the name [`NAME`], through the local
/// API of `n`. Returns the answer.
fn publishes(n: &Node, key: &str, content: serde_json::Value) -> serde_json::Value {
    n.post(
        "/api/v1/channels/publish",
        serde_json::json!({ "channel": NAME, "key": key, "content": content }),
    )
}

/// What `n` holds under the name [`NAME`]: the current version under each
/// key, as its local API lists them.
fn held(n: &Node) -> Vec<serde_json::Value> {
    let answer = n.post(
        "/api/v1/channels/entries",
        serde_json::json!({ "channel": NAME }),
    );
    answer["entries"].as_array().cloned().unwrap_or_default()
}

/// Whether `n` holds `text` under `key` in the name [`NAME`].
fn reads(n: &Node, key: &str, text: &str) -> Option<()> {
    held(n)
        .iter()
        .any(|e| e["key"] == key && e["content"]["text"] == text)
        .then_some(())
}

/// A node's database, opened for reading while the node runs.
fn store_of(node: &Node) -> rusqlite::Connection {
    let db = rusqlite::Connection::open_with_flags(
        node.data_dir().join("cordelia.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    db.busy_timeout(Duration::from_secs(10)).unwrap();
    db
}

/// How many entries of channels from their secrets a relay holds, read
/// from its database.
fn entries_at(relay: &Node) -> u64 {
    let held: i64 = store_of(relay)
        .query_row("SELECT COUNT(*) FROM entries", [], |row| row.get(0))
        .unwrap();
    held as u64
}

/// Two of a person's devices and the relay between them, end to end
/// (decision 2026-10-04 §5.2, §6, §16): what a running node says of its
/// connections; the relay's counts of who it has seen; the documented
/// flow that makes the second device one of the person's; and then what
/// one device publishes under a name that both hold reaches the other,
/// with an edit back, a delete, and more entries than one page of a
/// channel's list holds.
#[test]
fn add_device_accept_and_sync_through_a_relay() {
    let mut relay = node("relay", "relay", None);
    relay.start();
    wait_for("relay healthy", &[&relay], 30, || healthy(&relay));

    let mut a = node("a", "personal", Some(relay.p2p));
    let mut b = node("b", "personal", Some(relay.p2p));
    a.start();
    b.start();
    let all = [&relay, &a, &b];
    wait_for("a healthy", &all, 30, || healthy(&a));
    wait_for("b healthy", &all, 30, || healthy(&b));
    wait_for("a connected to the relay", &all, 60, || has_hot_peer(&a));
    wait_for("b connected to the relay", &all, 60, || has_hot_peer(&b));

    // `cordelia status -v` reports the running node's connections; the
    // plain status says no peers where all is well (issue #338).
    let status = a.cli(&["status", "-v"]);
    assert!(status.contains("Running:   yes"), "{status}");
    assert!(!a.cli(&["status"]).contains("Peers:"));
    let hot: u64 = status
        .lines()
        .find_map(|l| l.trim().strip_prefix("Peers:"))
        .and_then(|rest| rest.split_whitespace().next()?.parse().ok())
        .unwrap_or_else(|| panic!("status lacks a Peers line:\n{status}"));
    assert!(hot >= 1, "{status}");

    // `cordelia peers` lists who each node is connected to: the devices
    // see the relay, and the relay sees both devices, by key.
    let peers_of = |n: &Node| -> Vec<serde_json::Value> {
        let v: serde_json::Value = serde_json::from_str(&n.cli(&["peers", "--json"])).unwrap();
        v["peers"].as_array().cloned().unwrap_or_default()
    };
    let relay_key = relay.cli(&["id"]).trim().to_string();
    let a_peers = wait_for("a lists the relay", &all, 30, || {
        let p = peers_of(&a);
        (!p.is_empty()).then_some(p)
    });
    assert_eq!(a_peers[0]["key"], relay_key.as_str(), "{a_peers:?}");
    assert_eq!(a_peers[0]["role"], "relay");
    assert!(a.cli(&["peers"]).contains(&relay_key));
    let device_keys = [
        a.cli(&["id"]).trim().to_string(),
        b.cli(&["id"]).trim().to_string(),
    ];
    wait_for("the relay lists both devices", &all, 30, || {
        let p = peers_of(&relay);
        device_keys
            .iter()
            .all(|k| {
                p.iter()
                    .any(|x| x["key"] == k.as_str() && x["role"] == "node")
            })
            .then_some(())
    });

    // The relay's usage counts: two devices seen, as counts only. Both
    // are new this week, and neither returning (issue #39).
    wait_for("the relay counts two peers", &all, 30, || {
        let v: serde_json::Value = serde_json::from_str(&relay.cli(&["stats", "--json"])).ok()?;
        (v["peers_seen"]["1d"]["node"] == 2 && v["peers_seen"]["7d"]["relay"] == 0).then_some(())
    });
    let v: serde_json::Value = serde_json::from_str(&relay.cli(&["stats", "--json"])).unwrap();
    assert_eq!(v["peers_new"]["7d"]["node"], 2, "{v}");
    assert_eq!(v["peers_returning"]["7d"]["node"], 0, "{v}");
    assert!(
        relay.cli(&["stats"]).contains(
            "Returning:        0 of this week's 2 peers came before this week. 2 are new."
        ),
        "{}",
        relay.cli(&["stats"])
    );
    // A device's peers are its relays, which the count leaves out: it
    // says nothing of returning peers.
    let said = a.cli(&["stats"]);
    assert!(said.contains("Peers seen:"), "{said}");
    assert!(!said.contains("Returning:"), "{said}");
    let metrics = relay.get_text("/api/v1/metrics");
    assert!(
        metrics.contains("cordelia_peers_seen{window=\"1d\",role=\"node\"} 2"),
        "{metrics}"
    );
    for line in [
        "cordelia_peers_new{window=\"7d\",role=\"node\"} 2",
        "cordelia_peers_returning{window=\"7d\",role=\"node\"} 0",
    ] {
        assert!(metrics.contains(line), "{line}\n{metrics}");
    }
    assert!(
        !metrics.contains(&device_keys[0]),
        "metrics carry counts, not keys"
    );

    // The documented flow: a recovery phrase is made on the first device,
    // and then one key is copied in each direction, `add-device` on the
    // device that is in and `accept` on the new one, each at a terminal
    // with its yes.
    let [a_key, b_key] = &device_keys;
    makes_a_phrase(&a, "desktop");
    let (added, _) = adds(&a, &b, "laptop");
    let accept = format!("cordelia accept {a_key}");
    assert!(
        added.lines().any(|line| line.trim() == accept),
        "add-device output lacks the accept line:\n{added}"
    );
    has_applied(&b, 1, &all);

    // The new device lists the first as a device of the change, and
    // itself as added since, by the first.
    let seen = person_of(&b);
    assert_eq!(seen["among"], "several", "{seen}");
    assert!(
        seen["devices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["key"] == a_key.as_str() && d["maker"] == true),
        "b lists a as a device: {seen}"
    );
    assert!(
        seen["added"].as_array().unwrap().iter().any(|d| {
            d["key"] == b_key.as_str()
                && d["this_device"] == true
                && d["counted"] == true
                && d["by"]["key"] == a_key.as_str()
        }),
        "b lists itself as added by a: {seen}"
    );
    // Nothing is waiting: what the key typed at `accept` was to bring was
    // taken, and the node asks for it no more.
    let typed = seen["accepting"].as_array().unwrap();
    assert_eq!(typed.len(), 1, "{seen}");
    assert_eq!(
        (&typed[0]["key"], &typed[0]["taken"], &typed[0]["asking"]),
        (
            &serde_json::json!(a_key),
            &serde_json::json!(true),
            &serde_json::json!(false)
        ),
        "{seen}"
    );

    // Both hold a name: its channel is from the secret that the second
    // device was handed. Data now flows: A publishes, B reads it, as an
    // entry that A signed.
    holds_the_name(&a);
    holds_the_name(&b);
    publishes(&a, "hello", serde_json::json!({ "text": "hello from a" }));
    wait_for("b receives a's entry", &all, 90, || {
        held(&b)
            .iter()
            .any(|e| {
                e["content"]["text"] == "hello from a" && e["authors"] == serde_json::json!([a_key])
            })
            .then_some(())
    });

    // Keyed entries (§4.3): A writes a key, B reads it; B edits, A sees it.
    let entry = |n: &Node, key: &str| -> Option<(String, u64)> {
        held(n).iter().find(|e| e["key"] == key).map(|e| {
            (
                e["content"]["text"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string(),
                e["rev"].as_u64().unwrap_or(0),
            )
        })
    };
    let written = publishes(&a, "notes.md", serde_json::json!({ "text": "v1" }));
    assert_eq!(written["rev"], 1, "{written}");
    // It was published over no version.
    assert!(written["over"].is_null(), "{written}");
    wait_for("b reads a's key", &all, 90, || {
        (entry(&b, "notes.md")? == ("v1".to_string(), 1)).then_some(())
    });
    let edited = publishes(&b, "notes.md", serde_json::json!({ "text": "v2 from b" }));
    // And the edit over the version that B had read: A's entry.
    assert_eq!(edited["over"]["rev"], 1, "{edited}");
    assert_eq!(
        edited["over"]["entries"],
        serde_json::json!([written["entry"]]),
        "{edited}"
    );
    wait_for("a reads b's edit", &all, 90, || {
        (entry(&a, "notes.md")? == ("v2 from b".to_string(), 2)).then_some(())
    });

    // Deleting a key replicates as a delete at the next revision (§4.4).
    let deleted = a.post(
        "/api/v1/channels/delete-key",
        serde_json::json!({ "channel": NAME, "key": "notes.md" }),
    );
    assert_eq!(deleted["rev"], 3, "{deleted}");
    wait_for("b sees the key deleted", &all, 90, || {
        held(&b)
            .iter()
            .any(|e| e["key"] == "notes.md" && e["deleted"] == true && e["rev"] == 3)
            .then_some(())
    });

    // Paging (§4.4a): more entries than one page of a channel's list, all
    // arrive.
    const BULK: usize = 150;
    for i in 0..BULK {
        publishes(
            &a,
            &format!("bulk-{i:03}"),
            serde_json::json!({ "text": format!("bulk {i}") }),
        );
    }
    wait_for("b receives every bulk entry", &all, 120, || {
        let got = held(&b)
            .iter()
            .filter(|e| {
                e["content"]["text"]
                    .as_str()
                    .is_some_and(|t| t.starts_with("bulk "))
            })
            .count();
        (got == BULK).then_some(())
    });
}

#[test]
fn a_node_started_before_its_relay_reaches_it_by_name_once_it_is_up() {
    // The relay is given by name, as the default relays are, and does not
    // exist yet when the node starts: its first dial fails, and it must
    // keep resolving and retrying the name rather than give up.
    let mut relay = node("relay", "relay", None);
    let mut a = node_with_bootnode(
        "early",
        "personal",
        Some(format!("localhost:{}", relay.p2p)),
    );
    a.start();
    wait_for("a healthy", &[&a], 30, || healthy(&a));
    wait_for("a's first dial to fail", &[&a], 60, || {
        let relays = relays_of(&a);
        (relays.len() == 1 && relays[0]["state"] == "unreachable").then_some(())
    });
    assert!(has_hot_peer(&a).is_none(), "no relay yet, so no peer");
    // The node says for how long no relay has been connected, by its
    // own clock (decision 2026-10-04 §10.1): the status line goes by it.
    let no_relay_secs = |n: &Node| n.get("/api/v1/status").unwrap()["no_relay_secs"].clone();
    let first = wait_for("a says since when it has no relay", &[&a], 30, || {
        no_relay_secs(&a).as_u64()
    });
    std::thread::sleep(Duration::from_secs(2));
    let later = no_relay_secs(&a).as_u64().unwrap();
    assert!(later > first && later < 120, "{first} then {later}");
    // `cordelia status --json` carries it as the node says it.
    assert!(state(&a)["no_relay_secs"].as_u64() >= Some(later));

    relay.start();
    wait_for("relay healthy", &[&relay, &a], 30, || healthy(&relay));
    wait_for("a reaches the relay by name", &[&relay, &a], 60, || {
        has_hot_peer(&a)
    });
    // With a relay connected, it says none.
    wait_for(
        "a says that a relay is connected",
        &[&relay, &a],
        30,
        || no_relay_secs(&a).is_null().then_some(()),
    );
    let said = state(&a);
    assert!(said["no_relay_secs"].is_null(), "{said}");
    assert!(said.as_object().unwrap().contains_key("no_relay_secs"));
}

/// A node that runs P2P has a network (decision 2026-11-10 (older kind),
/// rule 3): asked for the sessions of its relays, it names the one it is
/// connected to, with the session of that connection. A node with no
/// network, as a test builds one that runs no P2P, names none at once
/// (`commands_api.rs`, `test_a_carry_by_command_holds_the_name_and_reads_
/// each_generation_that_was_left`).
#[test]
fn a_node_that_runs_p2p_has_a_network() {
    let relay = relay_started();
    let laptop = device_started("laptop", &relay);
    let session = wait_for(
        "the laptop names its relay's session",
        &[&relay, &laptop],
        60,
        || {
            let said = laptop.post("/api/v1/carry/sessions", serde_json::json!({}));
            said["sessions"][0]["session"].as_str().map(str::to_string)
        },
    );
    assert_eq!(session.len(), 64, "{session}");
}

/// The peers `n` is connected to, by key.
fn peer_keys(n: &Node) -> Vec<String> {
    let Some(v) = n.get("/api/v1/peers") else {
        return Vec::new();
    };
    v["peers"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|p| p["key"].as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn two_relays_and_two_devices_keep_delivering_through_restarts() {
    // The topology we run: two relays that list each other, a device that
    // reaches both, and a device that reaches only one. Everything is
    // judged by entries arriving, not by what the nodes say about themselves.
    let mut r1 = node("relay1", "relay", None);
    let mut r2 = node_with_relays(
        "relay2",
        "relay",
        &[(format!("localhost:{}", r1.p2p), Some(key_of(&r1)))],
    );
    r1.add_relay(&format!("localhost:{}", r2.p2p), Some(&key_of(&r2)));
    r1.start();
    wait_for("relay1 healthy", &[&r1], 30, || healthy(&r1));
    r2.start();
    wait_for("relay2 healthy", &[&r1, &r2], 30, || healthy(&r2));
    let (r1_key, r2_key) = (key_of(&r1), key_of(&r2));
    wait_for("the relays mesh", &[&r1, &r2], 60, || {
        (peer_keys(&r1).contains(&r2_key) && peer_keys(&r2).contains(&r1_key)).then_some(())
    });

    let both = [
        format!("localhost:{}", r1.p2p),
        format!("localhost:{}", r2.p2p),
    ];
    let mut a = node_with_bootnodes("a", "personal", &both);
    let mut b = node_with_bootnodes("b", "personal", &both[1..]);
    a.start();
    b.start();
    {
        let all = [&r1, &r2, &a, &b];
        wait_for("a healthy", &all, 30, || healthy(&a));
        wait_for("b healthy", &all, 30, || healthy(&b));
        wait_for("a reaches both relays", &all, 60, || {
            (peer_keys(&a).len() == 2).then_some(())
        });
        wait_for("b reaches relay2", &all, 60, || {
            peer_keys(&b).contains(&r2_key).then_some(())
        });
    }

    // The two are one person's devices, and both hold a name.
    pair(&a, &b, "b", &[&r1, &r2, &a, &b]);
    holds_the_name(&a);
    holds_the_name(&b);

    // `from` publishes `text`, under a key of its own; it must arrive at
    // `to`.
    let sent = std::cell::Cell::new(0);
    let deliver = |from: &Node, to: &Node, text: &str, all: &[&Node]| {
        let key = format!("sent-{:02}", sent.replace(sent.get() + 1));
        publishes(from, &key, serde_json::json!({ "text": text }));
        wait_for(
            &format!("{} receives {text:?} from {}", to.name, from.name),
            all,
            150,
            || reads(to, &key, text),
        );
    };
    deliver(&a, &b, "first", &[&r1, &r2, &a, &b]);
    deliver(&b, &a, "second", &[&r1, &r2, &a, &b]);

    // A relay is upgraded: stopped cleanly and started again.
    r2.stop();
    r2.start();
    wait_for("relay2 healthy again", &[&r1, &r2], 30, || healthy(&r2));
    deliver(&a, &b, "after relay2 restarts", &[&r1, &r2, &a, &b]);
    deliver(&b, &a, "and back", &[&r1, &r2, &a, &b]);
    wait_for("the relays mesh again", &[&r1, &r2], 120, || {
        (peer_keys(&r1).contains(&r2_key) && peer_keys(&r2).contains(&r1_key)).then_some(())
    });

    // The other relay crashes: nobody is told.
    r1.crash();
    r1.start();
    wait_for("relay1 healthy again", &[&r1, &r2], 30, || healthy(&r1));
    deliver(&a, &b, "after relay1 crashes", &[&r1, &r2, &a, &b]);
    wait_for("a is back on both relays", &[&r1, &r2, &a, &b], 180, || {
        let keys = peer_keys(&a);
        (keys.contains(&r1_key) && keys.contains(&r2_key)).then_some(())
    });

    // A laptop sleeps and wakes more often than the per-address connection
    // limit: every reconnect must still be accepted, and still deliver.
    for round in 0..7 {
        if round % 2 == 0 {
            b.stop();
        } else {
            b.crash();
        }
        b.start();
        wait_for("b healthy again", &[&r1, &r2, &a, &b], 30, || healthy(&b));
        deliver(
            &b,
            &a,
            &format!("b after restart {round}"),
            &[&r1, &r2, &a, &b],
        );
    }
    deliver(&a, &b, "last", &[&r1, &r2, &a, &b]);
}

/// A node stops on each signal that tells it to: SIGINT, as at a terminal,
/// and SIGQUIT, which would otherwise end it with a core holding its keys.
/// (SIGTERM is how every other test stops a node.) Each time it exits with
/// success, in time, and with every part of it stopped.
#[test]
fn a_node_stops_on_each_signal_that_tells_it_to() {
    for signal in ["INT", "QUIT"] {
        let mut n = node("relay", "relay", None);
        n.start();
        wait_for("node healthy", &[&n], 30, || healthy(&n));
        n.stop_with(signal);
    }
}

/// A node that is told to stop gives a request it is answering one stream
/// timeout to finish, and no more, whichever signal tells it. A client has
/// sent a request's head and not all its body, to a route that reads the
/// body, so the server waits for the rest for as long as the client keeps
/// the connection open. The node waits for it (it does not end in the
/// middle of a request) and then closes it, where actix's own default would
/// wait half a minute. (Left to handle SIGINT itself, actix would not wait
/// at all.)
#[test]
fn a_node_told_to_stop_gives_an_open_request_one_stream_timeout() {
    use cordelia_core::protocol::STREAM_TIMEOUT_SECS;
    use std::io::Write;

    for signal in ["TERM", "INT"] {
        let mut n = node("relay", "relay", None);
        n.start();
        wait_for("node healthy", &[&n], 30, || healthy(&n));

        let socket = cordelia_node::api_socket::path_of(&n.data_dir());
        let mut held = std::os::unix::net::UnixStream::connect(socket).unwrap();
        let head = "POST /api/v1/sync/map HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 64\r\n\r\n{\"channel\":";
        held.write_all(head.as_bytes()).unwrap();
        held.flush().unwrap();
        std::thread::sleep(Duration::from_millis(500));

        let told = Instant::now();
        n.stop_with(signal);
        let took = told.elapsed();
        assert!(
            took >= Duration::from_secs(STREAM_TIMEOUT_SECS - 1),
            "SIG{signal}: the node did not wait for the request it was answering: it exited after {took:?}"
        );
        assert!(
            took < Duration::from_secs(STREAM_TIMEOUT_SECS + 5),
            "SIG{signal}: the node took {took:?} to exit"
        );
        drop(held);
    }
}

/// A device with two relays, one of them down. It says so, with the reason,
/// and goes on trying at a slowing pace; when the relay comes up it is
/// connected again without a restart.
#[test]
fn a_relay_that_is_down_is_shown_and_found_when_it_comes_up() {
    let mut up = node("up", "relay", None);
    let mut down = node("down", "relay", None);
    up.start();
    wait_for("the first relay healthy", &[&up], 30, || healthy(&up));
    let key_of = |n: &Node| n.cli(&["id"]).trim().to_string();
    let relays = [
        (format!("127.0.0.1:{}", up.p2p), Some(key_of(&up))),
        (format!("127.0.0.1:{}", down.p2p), Some(key_of(&down))),
    ];
    let mut a = node_with_relays("a", "personal", &relays);
    a.start();
    let all = [&up, &a];
    wait_for("a healthy", &all, 30, || healthy(&a));
    wait_for("a connected to the relay that is up", &all, 60, || {
        has_hot_peer(&a)
    });

    let state_of = |host: &str| -> Option<serde_json::Value> {
        relays_of(&a).into_iter().find(|r| r["host"] == host)
    };
    let missing = wait_for("a reports the other relay unreachable", &all, 60, || {
        state_of(&relays[1].0).filter(|r| r["state"] == "unreachable")
    });
    assert_eq!(
        missing["key"],
        relays[1].1.clone().unwrap().as_str(),
        "{missing}"
    );
    assert!(missing["error"].is_string(), "{missing}");
    assert!(missing["unreachable_secs"].is_u64(), "{missing}");
    assert_eq!(state_of(&relays[0].0).unwrap()["state"], "connected");

    // The same, as a person reads it.
    let said = a.cli(&["peers"]);
    assert!(
        said.contains("Configured relays that are not connected:"),
        "{said}"
    );
    assert!(
        said.lines()
            .any(|l| l.contains(&relays[1].0) && l.contains("unreachable")),
        "{said}"
    );
    let status: serde_json::Value = serde_json::from_str(&a.cli(&["status", "--json"])).unwrap();
    assert_eq!(
        status["peers"]["relays"].as_array().unwrap().len(),
        2,
        "{status}"
    );

    // The relay comes up, and is found without a restart.
    down.start();
    let all = [&up, &down, &a];
    wait_for("the second relay healthy", &all, 30, || healthy(&down));
    wait_for("a reaches the relay that was down", &all, 120, || {
        state_of(&relays[1].0)
            .filter(|r| r["state"] == "connected")
            .map(|_| ())
    });
    let said = a.cli(&["peers"]);
    assert!(!said.contains("not connected"), "{said}");
}

/// A relay loses its database (it was rebuilt) while two devices stay up.
///
/// - What a device writes afterwards still reaches the other one through
///   that relay. A device keeps its place in each channel's list at a
///   relay; the rebuilt relay starts its list again, so a place kept from
///   before would skip everything it stores from then on. The place is
///   kept with the mark that the relay gives its holding of the channel,
///   and a new holding is read from the start.
/// - What was written before is put back. A relay is a cache, and its
///   devices are where the entries are: a device that proves a channel of
///   its own to a relay which holds nothing of it sends that relay what it
///   holds (decision 2026-10-04 §2.4, §4.6). So a device added afterwards,
///   which has only the relay to fetch from, gets all of it.
#[test]
fn a_relay_that_lost_its_database_carries_on_and_is_filled_again() {
    let mut relay = node("relay", "relay", None);
    relay.start();
    wait_for("relay healthy", &[&relay], 30, || healthy(&relay));
    let mut a = node("a", "personal", Some(relay.p2p));
    let mut b = node("b", "personal", Some(relay.p2p));
    a.start();
    b.start();
    for n in [&a, &b] {
        wait_for("node healthy", &[&relay, &a, &b], 30, || healthy(n));
        wait_for("connected to the relay", &[&relay, &a, &b], 60, || {
            has_hot_peer(n)
        });
    }
    pair(&a, &b, "b", &[&relay, &a, &b]);
    holds_the_name(&a);
    holds_the_name(&b);
    let publish =
        |n: &Node, key: &str, text: &str| publishes(n, key, serde_json::json!({ "text": text }));

    // Enough goes through the relay for B's place in the channel's list to
    // be well past where the rebuilt relay will start again.
    for n in 0..5 {
        publish(&a, &format!("before-{n}.md"), "before");
    }
    wait_for("b reads what a wrote", &[&relay, &a, &b], 90, || {
        reads(&b, "before-4.md", "before")
    });

    // The relay comes back with nothing. Both devices find it again.
    relay.stop();
    for file in ["cordelia.db", "cordelia.db-wal", "cordelia.db-shm"] {
        let _ = std::fs::remove_file(relay.data_dir().join(file));
    }
    relay.start();
    let all = [&relay, &a, &b];
    wait_for("relay healthy again", &all, 30, || healthy(&relay));
    for n in [&a, &b] {
        wait_for("connected to the relay again", &all, 90, || has_hot_peer(n));
    }

    publish(&a, "after.md", "after");
    wait_for(
        "b reads what a wrote after the relay lost its database",
        &all,
        90,
        || reads(&b, "after.md", "after"),
    );

    // A relay is a cache. Its devices send it again what it lost: a
    // device added now, which has only the relay to fetch from, gets all
    // of it.
    let mut d = node("d", "personal", Some(relay.p2p));
    d.start();
    let all = [&relay, &a, &b, &d];
    wait_for("d healthy", &all, 30, || healthy(&d));
    wait_for("d connected to the relay", &all, 60, || has_hot_peer(&d));
    pair(&a, &d, "d", &all);
    holds_the_name(&d);
    wait_for(
        "the new device reads what was written before the relay lost its database",
        &all,
        120,
        || {
            (0..5)
                .all(|n| reads(&d, &format!("before-{n}.md"), "before").is_some())
                .then_some(())
        },
    );
}

/// The bar's form of `cordelia status` counts every relay that the device
/// is connected to: here three of the test's own, while the node holds
/// fewer of its peers hot, and never more than `HOT_MAX`. A relay's bar
/// counts its hot peers.
#[test]
fn the_bar_counts_every_relay_the_device_is_connected_to() {
    use cordelia_core::protocol::HOT_MAX;
    let relays: Vec<Node> = (0..3).map(|_| relay_started()).collect();
    let dialled: Vec<String> = relays
        .iter()
        .map(|relay| format!("127.0.0.1:{}", relay.p2p))
        .collect();
    let mut device = node_with_bootnodes("laptop", "personal", &dialled);
    device.start();
    let mut all: Vec<&Node> = relays.iter().collect();
    all.push(&device);
    wait_for("device healthy", &all, 30, || healthy(&device));
    wait_for(
        "three relays connected, and fewer peers hot",
        &all,
        90,
        || {
            let connected = relays_of(&device)
                .iter()
                .filter(|relay| relay["state"] == "connected")
                .count();
            let hot = device.get("/api/v1/status")?["peers_hot"].as_u64()?;
            (connected == 3 && (1..=u64::from(HOT_MAX)).contains(&hot)).then_some(())
        },
    );
    let bar: serde_json::Value =
        serde_json::from_str(&device.cli(&["status", "--waybar"])).unwrap();
    let tooltip = bar["tooltip"].as_str().unwrap();
    assert!(tooltip.contains("\nRelays: 3 connected"), "{tooltip}");
    // A relay node is set up with no relay: its line counts its hot
    // peers, as it did, as its level does.
    let relay = &relays[0];
    let hot = wait_for("a relay with a hot peer", &all, 30, || {
        relay.get("/api/v1/status")?["peers_hot"]
            .as_u64()
            .filter(|hot| *hot > 0)
    });
    let bar: serde_json::Value = serde_json::from_str(&relay.cli(&["status", "--waybar"])).unwrap();
    let tooltip = bar["tooltip"].as_str().unwrap();
    assert!(
        tooltip.contains(&format!("Relays: {hot} connected")),
        "{tooltip}"
    );
}

/// IDLE in `cordelia peers` is the time since a packet last came in on the
/// connection (#41), so a peer that goes silent shows before QUIC's idle
/// timeout closes it. The device is stopped (SIGSTOP), so it sends
/// nothing, not even QUIC's acknowledgements. Its relay then shows it
/// idle for longer than any live peer is: QUIC_KEEPALIVE_INTERVAL_SECS
/// and a tick, and still connected. Before, IDLE was set again at each
/// tick of the governor, and stayed under a tick. When the device goes
/// on (SIGCONT), its packets come in, and IDLE falls back.
#[test]
fn a_silent_peer_shows_idle_before_its_connection_is_closed() {
    use cordelia_core::protocol::{QUIC_KEEPALIVE_INTERVAL_SECS, QUIC_MAX_IDLE_TIMEOUT_SECS};
    let relay = relay_started();
    let mut laptop = device_started("laptop", &relay);
    let key = key_of(&laptop);
    let idle_of = |relay: &Node| -> Option<u64> {
        let peers = relay.get("/api/v1/peers")?;
        peers["peers"]
            .as_array()?
            .iter()
            .find(|peer| peer["key"] == key.as_str())?["idle_secs"]
            .as_u64()
    };
    wait_for("the relay lists the laptop", &[&relay, &laptop], 30, || {
        idle_of(&relay)
    });
    // Longer than a live peer is ever idle: its keep-alive, and two of the
    // harness's ticks (2 s) for the look.
    let silent = QUIC_KEEPALIVE_INTERVAL_SECS + 5;
    let signal = |name: &str| {
        let pid = laptop.child.as_ref().unwrap().id().to_string();
        let done = Command::new("kill")
            .args([&format!("-{name}"), &pid])
            .status()
            .unwrap();
        assert!(done.success(), "kill -{name}");
    };
    signal("STOP");
    let stopped = Instant::now();
    let seen = wait_for(
        "the relay shows the stopped laptop idle",
        &[&relay],
        QUIC_MAX_IDLE_TIMEOUT_SECS - 5,
        || idle_of(&relay).filter(|idle| *idle >= silent),
    );
    // Seen while QUIC still holds the connection, and so before the idle
    // timeout could close it.
    assert!(
        stopped.elapsed() < Duration::from_secs(QUIC_MAX_IDLE_TIMEOUT_SECS),
        "seen {seen} s idle after {:?}",
        stopped.elapsed()
    );
    signal("CONT");
    wait_for(
        "the laptop's packets come in again",
        &[&relay, &laptop],
        30,
        || idle_of(&relay).filter(|idle| *idle < silent),
    );
    laptop.stop();
}

/// Where a show is not answered, the device's log says why its connection was
/// closed: how long the show waited, and how many packets the relay sent
/// meanwhile. So a person who reads it can tell a way that was gone from one
/// stream that was held up. The relay stands still here (SIGSTOP), and sends
/// none. Once it goes on, the device reaches it again.
#[test]
fn a_show_that_is_not_answered_says_why_in_the_log() {
    use cordelia_core::protocol::{QUIC_MAX_IDLE_TIMEOUT_SECS, STREAM_TIMEOUT_SECS};
    let relay = relay_started();
    let laptop = device_started("laptop", &relay);
    makes_a_phrase(&laptop, "laptop");
    wait_for("it has sent all it has", &[&relay, &laptop], 60, || {
        (laptop.get("/api/v1/status")?["outbox_waiting"] == 0).then_some(())
    });
    let signal = |name: &str| {
        let pid = relay.child.as_ref().unwrap().id().to_string();
        let done = Command::new("kill")
            .args([&format!("-{name}"), &pid])
            .status()
            .unwrap();
        assert!(done.success(), "kill -{name}");
    };
    signal("STOP");
    // Before QUIC would close the connection by itself.
    let line = wait_for(
        "the log says that a show failed",
        &[&laptop],
        QUIC_MAX_IDLE_TIMEOUT_SECS - 5,
        || {
            let log = std::fs::read_to_string(laptop.log()).unwrap();
            let mut lines = log.lines();
            let line = lines.find(|line| line.contains("a show failed, and its connection"))?;
            Some(line.to_string())
        },
    );
    signal("CONT");
    let of = |field: &str| -> u64 {
        let value = line.split_once(&format!("{field}=")).expect(field).1;
        value.split(' ').next().unwrap().parse().unwrap()
    };
    assert_eq!(of("packets_in"), 0, "{line}");
    let waited = of("waited_ms") / 1000;
    assert!(
        (STREAM_TIMEOUT_SECS..STREAM_TIMEOUT_SECS + 5).contains(&waited),
        "{line}"
    );
    assert!(line.contains(" INFO "), "{line}");
    wait_for("the relay is reached again", &[&relay, &laptop], 90, || {
        has_hot_peer(&laptop)
    });
}

/// `cordelia channels` names no command that does not exist: a relay that
/// holds no channel says how many it holds, and nothing more (decision
/// 2026-11-10 (older kind), rule 3).
#[test]
fn channels_names_no_command_that_does_not_exist() {
    let relay = node("relay", "relay", None);
    let said = relay.cli(&["channels"]);
    let lines: Vec<&str> = said.lines().collect();
    assert_eq!(lines, ["Channels:  0 stored"], "{said}");
    assert!(!said.contains("subscribe"), "{said}");
}

/// A device with a great many small entries to send is never the one its
/// relay refuses. A relay counts each entry as its content and what an
/// entry takes beyond it, and a device paces itself by the same count: if
/// it counted content alone, it would send several times what the relay
/// allows a connection, and be refused and then cut off.
#[test]
fn a_device_with_many_small_entries_is_never_refused_by_its_relay() {
    const ENTRIES: u64 = 1100;
    let mut relay = node("relay", "relay", None);
    relay.start();
    wait_for("relay healthy", &[&relay], 30, || healthy(&relay));
    let mut a = node("a", "personal", Some(relay.p2p));
    let mut b = node("b", "personal", Some(relay.p2p));
    a.start();
    b.start();
    for n in [&a, &b] {
        wait_for("node healthy", &[&relay, &a, &b], 30, || healthy(n));
        wait_for("connected to the relay", &[&relay, &a, &b], 60, || {
            has_hot_peer(n)
        });
    }
    pair(&a, &b, "b", &[&relay, &a, &b]);
    holds_the_name(&a);
    wait_for("a has sent what it holds so far", &[&relay, &a], 90, || {
        (a.get("/api/v1/status")?["outbox_waiting"] == 0).then_some(())
    });
    let before = entries_at(&relay);

    // About a kilobyte each as an entry holds it: a megabyte of content,
    // which costs two.
    let text = "x".repeat(900);
    for n in 0..ENTRIES {
        publishes(
            &a,
            &format!("small-{n:04}"),
            serde_json::json!({ "n": n, "text": text }),
        );
    }
    wait_for("the relay holds every entry", &[&relay, &a], 240, || {
        (entries_at(&relay) >= before + ENTRIES).then_some(())
    });
    // Each is held as what was meant: a kilobyte of content.
    let of_a_kilobyte: i64 = store_of(&relay)
        .query_row(
            "SELECT COUNT(*) FROM entries WHERE length(content) = 1024",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(of_a_kilobyte as u64, ENTRIES);
    let log = std::fs::read_to_string(relay.log()).unwrap_or_default();
    for refusal in [
        "over the byte allowance",
        "rate limit exceeded",
        "over its rate limits",
    ] {
        assert!(
            !log.contains(refusal),
            "the relay refused its device: {refusal}"
        );
    }
}

/// The topology we run: two relays that list each other. Each keeps the
/// other as its hot peer, so the devices are warm at both. Both relays lose
/// their databases while the devices are away.
///
/// A relay is a cache, and its devices are where the entries are: each
/// device that connects sends a relay which holds nothing of a channel of
/// its own what it holds, whether or not the relay counts that device
/// among its hot peers. A device added afterwards, which has only the
/// relays to fetch from, gets what was written before.
#[test]
fn relays_that_list_each_other_are_filled_again_by_their_devices() {
    let mut r1 = node("relay1", "relay", None);
    let mut r2 = node_with_relays(
        "relay2",
        "relay",
        &[(format!("localhost:{}", r1.p2p), Some(key_of(&r1)))],
    );
    r1.add_relay(&format!("localhost:{}", r2.p2p), Some(&key_of(&r2)));
    let (r1_key, r2_key) = (key_of(&r1), key_of(&r2));
    let meshed = |r1: &Node, r2: &Node| {
        (peer_keys(r1).contains(&r2_key) && peer_keys(r2).contains(&r1_key)).then_some(())
    };
    r1.start();
    wait_for("relay1 healthy", &[&r1], 30, || healthy(&r1));
    r2.start();
    wait_for("relay2 healthy", &[&r1, &r2], 30, || healthy(&r2));
    wait_for("the relays mesh", &[&r1, &r2], 60, || meshed(&r1, &r2));

    let both = [
        format!("localhost:{}", r1.p2p),
        format!("localhost:{}", r2.p2p),
    ];
    let mut a = node_with_bootnodes("a", "personal", &both);
    let mut b = node_with_bootnodes("b", "personal", &both);
    a.start();
    b.start();
    for n in [&a, &b] {
        let all = [&r1, &r2, &a, &b];
        wait_for("device healthy", &all, 30, || healthy(n));
        wait_for("device reaches both relays", &all, 60, || {
            (peer_keys(n).len() == 2).then_some(())
        });
    }
    pair(&a, &b, "b", &[&r1, &r2, &a, &b]);
    holds_the_name(&a);
    holds_the_name(&b);
    for n in 0..5 {
        publishes(
            &a,
            &format!("before-{n}.md"),
            serde_json::json!({ "text": "before" }),
        );
    }
    wait_for("b reads what a wrote", &[&r1, &r2, &a, &b], 90, || {
        reads(&b, "before-4.md", "before")
    });

    // The devices are away, and both relays come back with nothing. They
    // find each other first, so each has its hot peer before a device
    // connects.
    a.stop();
    b.stop();
    r1.stop();
    r2.stop();
    for relay in [&r1, &r2] {
        for file in ["cordelia.db", "cordelia.db-wal", "cordelia.db-shm"] {
            let _ = std::fs::remove_file(relay.data_dir().join(file));
        }
    }
    r1.start();
    wait_for("relay1 healthy again", &[&r1], 30, || healthy(&r1));
    r2.start();
    wait_for("relay2 healthy again", &[&r1, &r2], 30, || healthy(&r2));
    wait_for("the relays mesh again", &[&r1, &r2], 120, || {
        meshed(&r1, &r2)
    });

    a.start();
    b.start();
    for n in [&a, &b] {
        let all = [&r1, &r2, &a, &b];
        wait_for("device healthy again", &all, 30, || healthy(n));
        wait_for("device reaches both relays again", &all, 120, || {
            (peer_keys(n).len() == 2).then_some(())
        });
    }
    // What this test is about: each relay's hot peer is the other relay,
    // and no device is a hot peer of either.
    for relay in [&r1, &r2] {
        // A relay's own list is a moment behind its devices'.
        let peers = wait_for(
            "the relay lists both devices",
            &[&r1, &r2, &a, &b],
            30,
            || {
                let listed = relay.get("/api/v1/peers")?;
                let peers = listed["peers"].as_array()?.clone();
                (peers.len() == 3).then_some(peers)
            },
        );
        for peer in &peers {
            assert_eq!(peer["state"] == "hot", peer["role"] == "relay", "{peer}");
        }
    }

    // A device added now has only the relays to fetch from.
    let mut d = node_with_bootnodes("d", "personal", &both);
    d.start();
    let all = [&r1, &r2, &a, &b, &d];
    wait_for("d healthy", &all, 30, || healthy(&d));
    wait_for("d reaches both relays", &all, 60, || {
        (peer_keys(&d).len() == 2).then_some(())
    });
    pair(&a, &d, "d", &all);
    holds_the_name(&d);
    wait_for(
        "the new device reads what was written before the relays lost their databases",
        &all,
        120,
        || {
            (0..5)
                .all(|n| reads(&d, &format!("before-{n}.md"), "before").is_some())
                .then_some(())
        },
    );
}

/// A channel holds more than fits in one message. A device that fetches it
/// still gets all of it: a relay answers a request for a page of entries
/// with as many as one message holds, and the device asks on from there.
#[test]
fn a_channel_larger_than_one_message_still_syncs() {
    let mut relay = node("relay", "relay", None);
    relay.start();
    wait_for("relay healthy", &[&relay], 30, || healthy(&relay));
    let mut a = node("a", "personal", Some(relay.p2p));
    let mut b = node("b", "personal", Some(relay.p2p));
    a.start();
    b.start();
    for n in [&a, &b] {
        wait_for("node healthy", &[&relay, &a, &b], 30, || healthy(n));
        wait_for("connected to the relay", &[&relay, &a, &b], 60, || {
            has_hot_peer(n)
        });
    }
    pair(&a, &b, "b", &[&relay, &a, &b]);
    holds_the_name(&a);
    holds_the_name(&b);

    // B is away while A writes twenty entries of 60 KB: 1.2 MB, more than
    // one message holds, and all within one page of the channel's list.
    b.stop();
    let text = "x".repeat(60_000);
    for n in 0..20 {
        publishes(
            &a,
            &format!("big-{n:02}.md"),
            serde_json::json!({ "text": text }),
        );
    }
    wait_for("a's entries reached the relay", &[&relay, &a], 120, || {
        (a.get("/api/v1/status")?["outbox_waiting"] == 0).then_some(())
    });

    b.start();
    let all = [&relay, &a, &b];
    wait_for("b healthy again", &all, 30, || healthy(&b));
    wait_for("b holds all twenty entries", &all, 180, || {
        let held = held(&b)
            .iter()
            .filter(|e| e["key"].as_str().is_some_and(|k| k.starts_with("big-")))
            .count();
        (held == 20).then_some(())
    });
}

/// **A relay whose packets the system holds back costs a device that relay
/// alone** (decision 2027-01-01, rule 1, #495). What is held stays charged
/// to the socket that sent it, until that socket can send nothing to any
/// address. With one socket for all, both good relays were gone after half
/// a minute.
///
/// It runs in a network namespace of its own, where twelve loopback
/// addresses lead to a network that nobody is on: the system keeps what
/// goes to them for as long as it asks who has the address. Nothing outside
/// the namespace changes, and outside it those addresses are this machine.
/// It needs no root, but on Ubuntu the one setting that TESTING.md names.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "it watches the two good relays for 75 seconds"]
fn a_relay_whose_packets_are_held_costs_a_device_that_relay_alone() {
    const NAME: &str = "a_relay_whose_packets_are_held_costs_a_device_that_relay_alone";
    const INSIDE: &str = "TEST_IS_IN_A_NETWORK_OF_ITS_OWN";
    const NETWORK: &str = "ip link set lo up \
        && ip link add held type veth peer name nobody \
        && ip addr add 10.77.0.1/24 dev held \
        && ip link set held up && ip link set nobody up \
        && ip ntable change name arp_cache dev held mcast_probes 100000 \
        && ip route del local 127.0.0.0/8 dev lo table local \
        && ip route add 127.77.0.0/24 dev held src 10.77.0.1 \
        && exec \"$@\"";
    if std::env::var_os(INSIDE).is_none() {
        let ran = Command::new("unshare")
            .args(["--user", "--map-root-user", "--net"])
            .args(["/bin/sh", "-c", NETWORK, "sh"])
            .arg(std::env::current_exe().unwrap())
            .args([NAME, "--exact", "--ignored", "--nocapture"])
            .env(INSIDE, "1")
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&ran.stdout);
        assert!(
            ran.status.success() && said.contains("1 passed"),
            "It failed in a network namespace of its own, or this machine forbids one. On \
             Ubuntu, run\n  sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0\n\
             {said}{}",
            String::from_utf8_lossy(&ran.stderr)
        );
        return;
    }

    let (one, two) = (relay_started(), relay_started());
    let good = [&one, &two].map(|relay| format!("127.0.0.1:{}", relay.p2p));
    let held = (10..22).map(|host| format!("127.77.0.{host}:9474"));
    let relays: Vec<String> = good.into_iter().chain(held).collect();
    let mut device = node_with_bootnodes("device", "personal", &relays);
    device.start();
    let logged = |words: &str| {
        let log = std::fs::read_to_string(device.log()).unwrap();
        log.lines().filter(|line| line.contains(words)).count()
    };
    wait_for("both good relays", &[&one, &two, &device], 30, || {
        (logged("handshake complete (outbound)") == 2).then_some(())
    });
    // With a phrase, the device asks something of each relay every few
    // seconds, and closes the connection of one that does not answer.
    makes_a_phrase(&device, "device");
    let until = Instant::now() + Duration::from_secs(75);
    while Instant::now() < until {
        let closed = logged("peer connection closed");
        assert_eq!(closed, 0, "a good relay was lost: {}", device.log_tail());
        std::thread::sleep(Duration::from_secs(1));
    }
    let now = state(&device);
    let relays = now["peers"]["relays"].as_array().unwrap();
    let connected = relays.iter().filter(|relay| relay["state"] == "connected");
    assert_eq!((relays.len(), connected.count()), (14, 2), "{now}");
}

/// A personal node only dials out. It starts and reaches its relay while
/// something else holds its configured P2P port, so it cannot be listening
/// there; told to listen, the same node needs the port and cannot start.
#[test]
fn a_personal_node_listens_on_nothing() {
    let mut relay = node("relay", "relay", None);
    relay.start();
    wait_for("relay healthy", &[&relay], 30, || healthy(&relay));

    let mut a = node("a", "personal", Some(relay.p2p));
    let _held = std::net::UdpSocket::bind(("0.0.0.0", a.p2p)).expect("the port is free");
    a.start();
    wait_for("node healthy", &[&relay, &a], 30, || healthy(&a));
    wait_for("connected to the relay", &[&relay, &a], 60, || {
        has_hot_peer(&a)
    });
    let status = a.cli(&["status", "-v"]);
    assert!(status.contains("outbound only"), "{status}");
    let log = std::fs::read_to_string(a.log()).unwrap();
    assert!(log.contains("dials out only"), "{}", a.log_tail());
    // And what a node with no identity is checked not to have reached.
    for line in A_STARTED_NODE_LOGS {
        assert!(log.contains(line), "{line}: {}", a.log_tail());
    }

    a.stop();
    let config = std::fs::read_to_string(a.config()).unwrap();
    assert!(config.contains("role = \"personal\"\n"));
    std::fs::write(
        a.config(),
        config.replace(
            "role = \"personal\"\n",
            "role = \"personal\"\nlisten = true\n",
        ),
    )
    .unwrap();
    a.start();
    let deadline = Instant::now() + Duration::from_secs(30);
    let exit = loop {
        if let Some(status) = a.child.as_mut().unwrap().try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "the node kept running:\n{}",
            a.log_tail()
        );
        std::thread::sleep(Duration::from_millis(200));
    };
    assert!(!exit.success());
    assert!(a.log_tail().contains("P2P transport"), "{}", a.log_tail());
}

/// No test node dials the default relays, which are real and public: a
/// node that reached them from a test would be counted there as
/// somebody's device, and would leave its channels behind. A personal node
/// that is configured with no relay does dial them, so the harness never
/// leaves one with none: a test that gives a node no relay gets a node
/// whose one relay is an address on this machine where nothing listens.
#[test]
fn a_test_node_that_is_given_no_relay_dials_none_of_the_public_ones() {
    let mut n = node("alone", "personal", None);
    // Looked at before the node is started: one that did have the default
    // relays is not to be run to show it.
    let config = std::fs::read_to_string(n.config()).unwrap();
    let dialled = format!("[[network.bootnodes]]\naddr = \"{NOWHERE}\"");
    assert_eq!(
        config.matches("[[network.bootnodes]]").count(),
        1,
        "{config}"
    );
    assert!(config.contains(&dialled), "{config}");
    for public in cordelia_core::protocol::FALLBACK_PEERS {
        let host = public.rsplit_once(':').unwrap().0;
        assert!(!config.contains(host), "{config}");
    }

    // And the node says the same of itself: its one relay is that address.
    n.start();
    wait_for("node healthy", &[&n], 30, || healthy(&n));
    // (It lists its relays once its network loop has begun.)
    let hosts = wait_for("the node lists its relays", &[&n], 30, || {
        let hosts: Vec<String> = relays_of(&n)
            .iter()
            .filter_map(|relay| relay["host"].as_str().map(String::from))
            .collect();
        (!hosts.is_empty()).then_some(hosts)
    });
    assert_eq!(hosts, [NOWHERE]);
    // Which is what the harness read from its configuration before it
    // started the node.
    assert_eq!(hosts, n.will_dial());
    n.stop();

    // A relay that is given none dials nothing, and is left with none.
    let relay = node("relay", "relay", None);
    let config = std::fs::read_to_string(relay.config()).unwrap();
    assert!(!config.contains("[[network.bootnodes]]"), "{config}");
    assert!(relay.will_dial().is_empty());

    // And of a relay that is given one, the harness reads what the relay
    // then says of itself.
    let mut second = node_with_bootnode("second", "relay", Some(NOWHERE.into()));
    assert_eq!(second.will_dial(), [NOWHERE]);
    second.start();
    wait_for("relay healthy", &[&second], 30, || healthy(&second));
    let hosts = wait_for("the relay lists its relays", &[&second], 30, || {
        let hosts: Vec<String> = relays_of(&second)
            .iter()
            .filter_map(|relay| relay["host"].as_str().map(String::from))
            .collect();
        (!hosts.is_empty()).then_some(hosts)
    });
    assert_eq!(hosts, second.will_dial());
}

/// A loopback address passes in each form the node reads as one, and so
/// does `localhost`.
#[test]
fn the_harness_takes_an_address_of_this_machine() {
    for addr in [
        "127.0.0.1:9",
        "127.0.0.2:9474",
        "[::1]:9474",
        "[::ffff:127.0.0.1]:9474",
        "localhost:9",
    ] {
        assert_on_this_machine("here", addr);
    }
}

/// One name passes that is no address of this machine: the one under
/// which nothing can be looked up, since it has no port. The same name
/// with a port could be looked up, and does not pass.
#[test]
fn the_harness_takes_the_name_under_which_nothing_is_looked_up() {
    use std::net::ToSocketAddrs;
    assert!(!NO_SUCH_NAME.contains(':'));
    assert!(NO_SUCH_NAME.ends_with(".invalid"));
    let read = NO_SUCH_NAME.to_socket_addrs().map(|_| ());
    assert_eq!(
        read.map_err(|e| e.kind()),
        Err(std::io::ErrorKind::InvalidInput)
    );
    assert_on_this_machine("here", NO_SUCH_NAME);
    let with_a_port = format!("{NO_SUCH_NAME}:9474");
    let refused = std::panic::catch_unwind(|| assert_on_this_machine("odd", &with_a_port));
    assert!(refused.is_err(), "{with_a_port} passed");
}

/// What the node would not read as an address it takes for a name, and
/// looks up: such a form does not pass, though the address inside it is
/// this machine's.
#[test]
#[should_panic(expected = "not on this machine")]
fn the_harness_refuses_what_the_node_would_take_for_a_name() {
    assert_on_this_machine("odd", "[127.0.0.1]:9");
}

/// A node, and each command that the harness runs, is run without these
/// things of the caller's: any `CORDELIA_` variable, `RUST_LOG` and any
/// proxy; none of git's own variables, which would point the `git` that
/// a node runs, and the one a test runs, at the caller's repository; not
/// `STY`, which would tell a command that it runs inside GNU `screen`
/// because the tests do; and neither `RUST_BACKTRACE` nor
/// `RUST_LIB_BACKTRACE`, with which a command that fails prints a
/// backtrace after what it says (issue #354). It is given its own data
/// directory and home, and the rest is left.
///
/// This is a test of the function that removes them, given the names: no
/// node is spawned here with such a variable set, and that the harness
/// gives the function the real environment's names is not under test.
#[test]
fn a_node_is_given_none_of_the_callers_settings() {
    let n = node("alone", "personal", None);
    let inherited = [
        "CORDELIA_BOOTNODES",
        "CORDELIA_DATA_DIR",
        "HTTP_PROXY",
        "all_proxy",
        "no_proxy",
        "PATH",
        "RUST_LOG",
        "RUST_BACKTRACE",
        "RUST_LIB_BACKTRACE",
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GITHUB_SHA",
        "STY",
        "STYLE",
    ];
    let command = n.binary_given(inherited.iter().map(std::ffi::OsString::from));
    let set = |name: &str| -> Option<Option<PathBuf>> {
        let found = command.get_envs().find(|(key, _)| *key == name)?;
        Some(found.1.map(PathBuf::from))
    };
    // Removed.
    for name in [
        "CORDELIA_BOOTNODES",
        "HTTP_PROXY",
        "all_proxy",
        "no_proxy",
        "RUST_LOG",
        "RUST_BACKTRACE",
        "RUST_LIB_BACKTRACE",
        "GIT_DIR",
        "GIT_WORK_TREE",
        "STY",
    ] {
        assert_eq!(set(name), Some(None), "{name}");
    }
    // Its own.
    assert_eq!(set("CORDELIA_DATA_DIR"), Some(Some(n.data_dir())));
    assert_eq!(set("HOME"), Some(Some(n.home())));
    // Left as it is: what is not git's own is not taken for it, nor what
    // only begins as the variable of `screen` does.
    assert_eq!(set("PATH"), None);
    assert_eq!(set("GITHUB_SHA"), None);
    assert_eq!(set("STYLE"), None);
}

/// A command that fails says only its error where `RUST_BACKTRACE` or
/// `RUST_LIB_BACKTRACE` asks for a backtrace: what it says, and how it
/// ends, are as without them (issue #354). The harness takes both out of
/// each command's environment, so this test sets them itself.
#[test]
fn a_command_that_fails_says_its_error_and_no_backtrace() {
    let idle = node("idle", "personal", None);
    let plain = idle.command(&["phrase"]);
    let said = String::from_utf8_lossy(&plain.stderr).into_owned();
    assert_eq!(plain.status.code(), Some(1), "{said}");
    assert!(
        said.starts_with("Error: ")
            && said.ends_with("Its input is not a terminal. Nothing was done.\n"),
        "{said}"
    );
    for asked in [
        ("RUST_BACKTRACE", "1"),
        ("RUST_BACKTRACE", "full"),
        ("RUST_LIB_BACKTRACE", "1"),
    ] {
        let out = idle.command_given(&[asked], &["phrase"]);
        assert_eq!(String::from_utf8_lossy(&out.stderr), said, "{asked:?}");
        assert_eq!(out.status.code(), Some(1), "{asked:?}");
    }
}

/// A node with no identity does not start: it stops before it opens a
/// socket or looks a name up. Four of the tests below rest on that. Each
/// of them starts a node that the harness should have refused, with its
/// identity taken away, so that even with the refusal gone nothing
/// reaches a relay.
#[test]
fn a_node_with_no_identity_stops_before_it_dials() {
    let mut n = node("bare", "personal", None);
    std::fs::remove_file(n.data_dir().join("identity.key")).unwrap();
    n.start();
    let mut child = n.child.take().unwrap();
    let told = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if told.elapsed() > Duration::from_secs(30) {
            let _ = child.kill();
            panic!(
                "a node with no identity is still running:\n{}",
                n.log_tail()
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(!status.success());
    let log = std::fs::read_to_string(n.log()).unwrap();
    assert!(
        log.contains("The node is not initialised. Run cordelia init first."),
        "{log}"
    );
    // It got no further: not to the line that says it is starting, once
    // it has its identity, not to its endpoint, and not to the relays it
    // would then have worked out. (The harness's configuration logs at
    // debug, and the node is given no `RUST_LOG` to say otherwise.)
    for later in A_STARTED_NODE_LOGS {
        assert!(!log.contains(later), "{later}: {log}");
    }
}

/// The harness refuses to give a node a relay that is not on this machine,
/// when the node is made. Nothing is started, and nothing is asked of the
/// network to find out. (The address is one kept for documentation, which
/// no machine has.)
#[test]
#[should_panic(expected = "not on this machine")]
fn the_harness_refuses_a_relay_that_is_not_on_this_machine() {
    node_with_bootnode("far", "personal", Some("192.0.2.1:9474".into()));
}

/// And when a relay is added to a node that is already made, and when it
/// is given by a name other than `localhost`.
#[test]
#[should_panic(expected = "not on this machine")]
fn the_harness_refuses_to_add_a_relay_that_is_not_on_this_machine() {
    let relay = node("relay", "relay", None);
    relay.add_relay("relay.example:9474", None);
}

/// Nor does it add a relay to a configuration that names its address
/// twice already, whatever wrote it: which of the two entries it would
/// replace cannot be told.
#[test]
#[should_panic(expected = "names 127.0.0.1:9474 twice")]
fn the_harness_refuses_to_add_a_relay_that_a_configuration_names_twice() {
    let n = node("laptop", "personal", Some(9474));
    let mut config = std::fs::read_to_string(n.config()).unwrap();
    config.push_str("\n[[network.bootnodes]]\naddr = \"127.0.0.1:9474\"\n");
    std::fs::write(n.config(), config).unwrap();
    n.add_relay("127.0.0.1:9474", None);
}

/// The relays a node is configured with, each with its key where it has
/// one, as the node's own reader reads its configuration.
fn configured_relays(n: &Node) -> Vec<(String, Option<String>)> {
    let config = cordelia_core::config::Config::load(&n.config()).unwrap();
    let relays = config.network.bootnodes.into_iter();
    relays.map(|relay| (relay.addr, relay.key)).collect()
}

/// A relay that is added to a node whose configuration names its address
/// already takes the place of the entry there, key and all: the address
/// is never named twice (decision 2026-10-10 §13). One that it does not
/// name is added after the others.
#[test]
fn adding_a_relay_that_a_node_names_replaces_its_entry_in_its_place() {
    let n = node("laptop", "personal", Some(9474));
    let at = "127.0.0.1:9474".to_string();
    let key = || {
        let identity = cordelia_crypto::identity::NodeIdentity::generate().unwrap();
        cordelia_crypto::bech32::encode_public_key(&identity.public_key()).unwrap()
    };
    let (first, second) = (key(), key());
    assert_eq!(configured_relays(&n), [(at.clone(), None)]);

    n.add_relay(&at, Some(&first));
    assert_eq!(configured_relays(&n), [(at.clone(), Some(first.clone()))]);

    n.add_relay(NOWHERE, None);
    let both = [
        (at.clone(), Some(first.clone())),
        (NOWHERE.to_string(), None),
    ];
    assert_eq!(configured_relays(&n), both);

    // A key in place of a key, and then none: the old key's line goes
    // with its entry.
    n.add_relay(&at, Some(&second));
    let config = std::fs::read_to_string(n.config()).unwrap();
    assert!(!config.contains(&first), "{config}");
    let both = [(at.clone(), Some(second)), (NOWHERE.to_string(), None)];
    assert_eq!(configured_relays(&n), both);
    n.add_relay(&at, None);
    assert_eq!(
        configured_relays(&n),
        [(at, None), (NOWHERE.to_string(), None)]
    );
    let config = std::fs::read_to_string(n.config()).unwrap();
    assert_eq!(
        config.matches("[[network.bootnodes]]").count(),
        2,
        "{config}"
    );
}

/// A device set up with its relay's key names that relay once, with its
/// key, and reaches it: the key it was given is the one that answers.
#[test]
fn a_device_set_up_with_its_relays_key_names_its_relay_once_and_reaches_it() {
    let relay = relay_started();
    let device = device_started_with_its_relays_key("laptop", &relay);
    let at = format!("127.0.0.1:{}", relay.p2p);
    assert_eq!(
        configured_relays(&device),
        [(at.clone(), Some(key_of(&relay)))]
    );
    assert_eq!(device.will_dial(), [at]);
    assert!(has_hot_peer(&device).is_some());
}

/// A node is not started if a relay it would dial is not on this machine,
/// whatever wrote its configuration. Here a test has taken the stand-in
/// relay out of a personal node's configuration, so that the node would
/// dial the default relays: the harness reads the configuration as the
/// node will, and stops before the node is started.
///
/// (In each of these tests the node's identity is taken away first. A
/// node that finds none stops before it opens a socket, so that even with
/// the check gone, and the node started, nothing would reach a relay.)
#[test]
#[should_panic(expected = "not on this machine")]
fn a_node_that_would_dial_a_public_relay_is_not_started() {
    let mut n = node("bare", "personal", None);
    let config = std::fs::read_to_string(n.config()).unwrap();
    let stand_in = format!("[[network.bootnodes]]\naddr = \"{NOWHERE}\"\n");
    assert!(config.contains(&stand_in), "{config}");
    std::fs::write(n.config(), config.replace(&stand_in, "")).unwrap();
    assert_eq!(
        n.will_dial(),
        cordelia_core::protocol::FALLBACK_PEERS.to_vec(),
        "a personal node that names no relay dials the default ones"
    );
    std::fs::remove_file(n.data_dir().join("identity.key")).unwrap();
    n.start();
}

/// The same for a node whose configuration is not there at all: the node
/// would run on its defaults, which name the public relays.
#[test]
#[should_panic(expected = "not on this machine")]
fn a_node_with_no_configuration_is_not_started() {
    let mut n = node("unconfigured", "personal", None);
    std::fs::remove_file(n.config()).unwrap();
    std::fs::remove_file(n.data_dir().join("identity.key")).unwrap();
    n.start();
}

/// And for a relay whose configuration has come to name a relay on
/// another machine. (The address is one kept for documentation.)
#[test]
#[should_panic(expected = "not on this machine")]
fn a_relay_that_would_dial_another_machine_is_not_started() {
    let mut relay = node("relay", "relay", None);
    let mut config = std::fs::read_to_string(relay.config()).unwrap();
    config.push_str("\n[[network.bootnodes]]\naddr = \"192.0.2.1:9474\"\n");
    std::fs::write(relay.config(), config).unwrap();
    assert_eq!(relay.will_dial(), ["192.0.2.1:9474"]);
    std::fs::remove_file(relay.data_dir().join("identity.key")).unwrap();
    relay.start();
}

/// The harness starts a node with no variable but one it knows not to
/// change where the node dials: its look at that is at the file, and a
/// variable could stand in place of what the file says.
#[test]
#[should_panic(expected = "may not be started with")]
fn the_harness_starts_a_node_with_no_variable_it_does_not_know() {
    let mut n = node("alone", "personal", None);
    n.start_given(&[("CORDELIA_BOOTNODES", "relay.example:9474")]);
}

/// The harness reads what a command left at its terminal: what was typed
/// there and not read, which whoever reads the terminal next is handed,
/// as a shell is once a command has ended. Here a command asks one yes.
/// Two lines are typed at once: the first answers it, and the second is
/// left. So a test that finds nothing left has looked where something
/// would be. And keys that are sent at once are sent with no moment
/// before them.
///
/// Not on macOS: it drops what is typed and unread once the program that
/// leads the terminal's session ends. A plain program of ten lines shows the
/// same. So there a test that finds nothing left has proved nothing.
#[test]
#[cfg_attr(target_os = "macos", ignore = "it drops what was typed and not read")]
fn the_harness_reads_what_a_command_left_typed_at_its_terminal() {
    let mut n = node("alone", "personal", None);
    n.start();
    wait_for("the node is up", &[&n], 30, || healthy(&n));
    let other = cordelia_crypto::identity::NodeIdentity::generate().unwrap();
    let other = cordelia_crypto::bech32::encode_public_key(&other.public_key()).unwrap();

    let mut at = n.at_terminal(&["accept", &other]);
    at.says("Type yes to go on");
    let asked = std::time::Instant::now();
    let sent = at.sends(b"no\nleft behind\n");
    assert!(sent >= asked && sent.elapsed() < std::time::Duration::from_secs(1));
    let (success, said, left) = at.ends_and_leaves();
    assert!(success, "{said}");
    assert!(
        said.contains("That was not a yes. Nothing was done."),
        "{said}"
    );
    assert_eq!(left, "left behind\n");

    // With one line typed, nothing is left.
    let mut at = n.at_terminal(&["accept", &other]);
    at.says("Type yes to go on").types("no");
    let (_, said, left) = at.ends_and_leaves();
    assert!(
        said.contains("That was not a yes. Nothing was done."),
        "{said}"
    );
    assert_eq!(left, "");
}

/// What a command says at its terminal arrives in pieces, and a piece can
/// end in the middle of a character of several bytes, as a mark is. The
/// harness keeps the bytes that begin one until the rest has come: they
/// are never read as two characters that are none.
#[test]
fn the_harness_keeps_a_character_that_arrived_in_part_for_its_rest() {
    let tick = "\u{2713}".as_bytes();
    assert_eq!(tick.len(), 3);
    let said = [b"   1. ", tick, b"\r\n"].concat();
    // Whole: nothing is kept back, after plain text or after a mark.
    for whole in [&b""[..], &said[..6], &said[..9], &said[..]] {
        assert_eq!(begun_at_the_end(whole), 0, "{whole:?}");
    }
    // Cut in the mark: its one byte, or its two, wait for the rest.
    assert_eq!(begun_at_the_end(&said[..7]), 1);
    assert_eq!(begun_at_the_end(&said[..8]), 2);
    // A character of two bytes, and one of four.
    let (two, four) = ("\u{e9}".as_bytes(), "\u{1f511}".as_bytes());
    assert_eq!((two.len(), four.len()), (2, 4));
    assert_eq!(begun_at_the_end(&two[..1]), 1);
    assert_eq!(begun_at_the_end(two), 0);
    for cut in 1..4 {
        assert_eq!(begun_at_the_end(&four[..cut]), cut);
    }
    assert_eq!(begun_at_the_end(four), 0);
    // Bytes that are the middle of nothing are kept back by nothing.
    assert_eq!(begun_at_the_end(&[b'a', 0x80, 0x80]), 0);
    assert_eq!(begun_at_the_end(&[0x80, 0x80, 0x80, 0x80]), 0);
}

/// The harness makes personal nodes and relays: what those will dial can
/// be known before they are started. A node of another role dials the
/// addresses its peers hand it, which nothing read beforehand can show,
/// so the harness makes none.
#[test]
#[should_panic(expected = "does not run one")]
fn the_harness_makes_no_node_whose_dialling_it_cannot_check() {
    node("boot", "bootnode", None);
}

/// And it starts none, where a configuration has come to name such a
/// role.
#[test]
#[should_panic(expected = "does not run one")]
fn a_node_whose_dialling_cannot_be_checked_is_not_started() {
    let mut n = node("turned", "relay", None);
    let config = std::fs::read_to_string(n.config()).unwrap();
    assert!(config.contains("role = \"relay\""), "{config}");
    let turned = config.replace("role = \"relay\"", "role = \"bootnode\"");
    std::fs::write(n.config(), turned).unwrap();
    std::fs::remove_file(n.data_dir().join("identity.key")).unwrap();
    n.start();
}

/// A command that cannot reach the node, and `cordelia status` where it
/// is not running, say how it is started in one sentence: the command
/// that starts the service on this system, and `cordelia start` only for
/// a node that does not run as that service. None says the older words,
/// which named `cordelia start` alone.
#[test]
fn cli_reports_when_the_node_is_not_running() {
    let n = node("idle", "personal", None);
    let start = cordelia_api::commands::start_says(std::env::consts::OS);
    let service = cordelia_api::commands::start_command(std::env::consts::OS);
    for args in [&["devices"][..], &["peers"], &["sync", "status"]] {
        let stderr = n.refused(args);
        assert!(
            stderr.contains("cannot reach the local node at"),
            "{args:?}: {stderr}"
        );
        assert!(stderr.contains(&start), "{args:?}: {stderr}");
        assert!(
            stderr.contains(&format!("Start it with {service}.")),
            "{args:?}: {stderr}"
        );
        assert!(
            !stderr.contains("Start it with cordelia start"),
            "{args:?}: {stderr}"
        );
    }

    // `status` still works, and says the node is not running, and how it
    // is started.
    let status = n.cli(&["status"]);
    assert!(
        status.contains(&format!("Running:   no. {start}\n")),
        "{status}"
    );
    assert!(
        !status.contains("start it with `cordelia start`"),
        "{status}"
    );
    let line = n.cli(&["status", "--line"]);
    assert!(line.contains("memory: node stopped"), "{line}");
    let json: serde_json::Value = serde_json::from_str(&n.cli(&["status", "--json"])).unwrap();
    assert_eq!(json["state"], "stopped", "{json}");

    // On a machine without Cordelia (an empty home directory), the status
    // line prints nothing. (Built by hand: the harness would give it this
    // node's configuration and home. It finds no identity, so it asks
    // nothing of any node, whatever else the caller's environment says.)
    let empty_home = tempfile::tempdir().unwrap();
    let none = Command::new(BIN)
        .args(["status", "--line"])
        .env("HOME", empty_home.path())
        .env_remove("CORDELIA_CONFIG")
        .env_remove("CORDELIA_DATA_DIR")
        .output()
        .unwrap();
    assert!(none.status.success());
    assert!(
        none.stdout.is_empty(),
        "{:?}",
        String::from_utf8_lossy(&none.stdout)
    );
}

/// `cordelia init` says nothing where a script runs it
/// (`--non-interactive`), as the install script does: the script names
/// the command that starts the node as the service. Run by a person, it
/// says in one line what it made and how the node is started, or that
/// nothing changed.
#[test]
fn init_run_by_a_script_does_not_say_how_to_start_the_node() {
    let n = node("fresh", "personal", None);
    std::fs::create_dir_all(n.home()).unwrap();
    let home = n.home().canonicalize().unwrap();
    let init_in = |dir: &Path, args: &[&str]| {
        let out = n.command_given(&[("CORDELIA_DATA_DIR", &path(dir))], args);
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout).unwrap()
    };
    let by_a_script = home.join("by-a-script");
    assert_eq!(init_in(&by_a_script, &["init", "--non-interactive"]), "");
    assert!(by_a_script.join("identity.key").exists());
    let by_a_person = home.join("by-a-person");
    assert_eq!(
        init_in(&by_a_person, &["init"]),
        "Made the ID and database of this device in ~/by-a-person. Run cordelia start to begin.\n"
    );
    assert_eq!(
        init_in(&by_a_person, &["init"]),
        "This device has its ID and database already. Nothing changed.\n"
    );
    assert_eq!(init_in(&by_a_person, &["init", "--non-interactive"]), "");
}

/// A clone of this repository at `rel` under `home`: a git repository
/// whose remote is this project's. Returns where it is.
fn clone_at(home: &std::path::Path, rel: &str) -> PathBuf {
    let repo = home.join(rel);
    std::fs::create_dir_all(&repo).unwrap();
    for args in [
        vec!["init", "-q"],
        vec![
            "remote",
            "add",
            "origin",
            "https://github.com/seed-drill/cordelia-node.git",
        ],
    ] {
        // Without git's own variables: `GIT_DIR`, where the caller has
        // it set, would make these act on the caller's repository.
        let mut git = Command::new("git");
        for (name, _) in std::env::vars_os() {
            if name.to_str().is_some_and(|name| name.starts_with("GIT_")) {
                git.env_remove(&name);
            }
        }
        assert!(
            git.arg("-C")
                .arg(&repo)
                .args(&args)
                .output()
                .unwrap()
                .status
                .success()
        );
    }
    repo
}

/// What never syncs on a device (cordelia-node#50, point 5), with the
/// commands a person types and with the request that a menu or an agent
/// sends: a folder with what is in it, a name, and home memory are mapped
/// by nobody. A project whose own name is on the list is not mapped under
/// another. What is found and on the list is offered to no menu. A folder
/// that is mapped and is put on the list is named, held and red until it is
/// unmapped, which works with sync off too. The list outlives a restart.
/// Taken off it, a folder maps again.
#[test]
fn what_is_on_the_never_sync_list_is_mapped_by_nobody() {
    let mut laptop = node("laptop", "personal", None);
    laptop.start();
    wait_for("laptop healthy", &[&laptop], 30, || healthy(&laptop));
    let home = laptop.home();
    let folder = |rel: &str| {
        let folder = home.join(rel);
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(claude_folder(&home, &folder).join("a.md"), "a\n").unwrap();
        folder
    };
    let (client, notes) = (folder("client/app"), folder("notes"));
    let tools = clone_at(&home, "work/tools");
    std::fs::write(claude_folder(&home, &tools).join("a.md"), "a\n").unwrap();

    // With sync off, as a bar hands its own list over: all at once, and
    // again with nothing changed. One that cannot stand changes nothing.
    let handed = [
        "sync",
        "never",
        "--",
        "~",
        "github.com/Seed-Drill/*",
        "~/client",
    ];
    let said = laptop.refused(&["sync", "never", "~", "My Folder"]);
    assert!(said.contains("Nothing changed."), "{said}");
    let said = laptop.cli(&["sync", "never"]);
    assert!(said.contains("is empty"), "{said}");
    let said = laptop.cli(&handed);
    assert!(
        said.contains("from now on: ~/client, with every folder in it."),
        "{said}"
    );
    let said = laptop.cli(&handed);
    assert_eq!(
        said.matches("Already on your never-sync list").count(),
        3,
        "{said}"
    );
    let said = laptop.cli(&["sync", "status"]);
    assert!(
        said.contains("Never synced on this device:\n  home memory\n"),
        "{said}"
    );
    sync_on(&laptop);

    // The commands, and the request itself.
    for args in [
        vec!["sync", "map", &path(&client), "app"],
        vec!["sync", "map", &path(&tools)],
        // Under another name than the one its remote gives it.
        vec!["sync", "map", &path(&tools), "tools"],
        vec!["sync", "home", "on"],
        vec!["sync", "map", &path(&home), "--home"],
    ] {
        let said = laptop.refused(&args);
        assert!(
            said.contains("does not sync on this device: your never-sync list has"),
            "{args:?}: {said}"
        );
    }
    for (folder, name, is_home) in [
        (&client, "app", false),
        (&tools, "tools", false),
        (&home, "work-home", true),
    ] {
        let asked = serde_json::json!({ "folder": path(folder), "name": name, "home": is_home });
        let (status, said) = laptop.post_told("/api/v1/sync/map", &asked);
        assert_eq!(status, 400, "{said}");
        assert!(said.to_string().contains("never-sync list"), "{said}");
    }

    // The request itself may name a folder by a link to it.
    std::os::unix::fs::symlink(&client, home.join("link")).unwrap();
    let asked = serde_json::json!({ "folder": path(&home.join("link")), "name": "x" });
    let (status, said) = laptop.post_told("/api/v1/sync/map", &asked);
    assert_eq!(status, 400, "{said}");
    std::fs::remove_file(home.join("link")).unwrap();

    // Nothing on the list is offered: each found folder that is on it is
    // carried with no directory to map.
    let found = wait_for("what was found", &[&laptop], 30, || {
        let s = state(&laptop);
        let found = s["sync"]["unmapped"].as_array().cloned()?;
        (found.len() == 3).then_some(found)
    });
    for entry in &found {
        let is_notes = entry["cwd"].as_str() == Some(&path(&notes));
        assert_eq!(entry["mappable"], is_notes, "{entry}");
        assert_eq!(entry["cwd"].is_string(), is_notes, "{entry}");
        assert_eq!(entry["why_not"] == "never", !is_notes, "{entry}");
    }

    // A folder that is mapped is held when it is put on the list, and the
    // command names it. The status is red, also after a restart, until it is
    // unmapped: that needs no sync to be on.
    laptop.cli(&["sync", "map", &path(&notes), "lab"]);
    let said = laptop.cli(&["sync", "never", "lab"]);
    let named = "~/notes does not sync from now on: your never-sync list has lab. It stays mapped.";
    assert!(said.contains(named), "{said}");
    assert!(said.contains("What it sent before stays"), "{said}");
    laptop.stop();
    laptop.start();
    wait_for("laptop healthy again", &[&laptop], 30, || healthy(&laptop));
    let red = |s: &serde_json::Value| {
        let holds = s["holds"].as_array().cloned().unwrap_or_default();
        holds.iter().any(|hold| {
            hold["what"] == "never_held"
                && hold["level"] == "red"
                && hold["command"] == "cordelia sync unmap ~/notes"
        })
    };
    let s = state(&laptop);
    assert!(red(&s), "{s}");
    assert_eq!(s["state"], "attention", "{s}");
    assert_eq!(s["sync"]["mappings"].as_array().unwrap().len(), 1, "{s}");
    laptop.cli(&["sync", "off"]);
    let said = laptop.cli(&["sync", "never"]);
    let named = "~/notes is mapped, and does not sync: your never-sync list has lab.";
    assert!(said.contains(named), "{said}");
    let said = laptop.cli(&["sync", "unmap", "lab"]);
    assert!(said.contains("What it sent before stays"), "{said}");
    sync_on(&laptop);
    assert!(!red(&state(&laptop)));
    let said = laptop.refused(&["sync", "map", &path(&notes), "lab"]);
    assert!(said.contains("cordelia sync never --not lab"), "{said}");

    // What takes something off the list asks a person for a yes at a
    // terminal. Without one it is refused with the command to run at one, and
    // changes nothing.
    let list = || laptop.cli(&["sync", "never"]);
    let had = list();
    for args in [
        &["sync", "never", "--not", "lab", "~/client"][..],
        &["sync", "never", "--clear"],
    ] {
        let said = laptop.refused(args);
        let command = format!("Run this at one: cordelia {}\n", args.join(" "));
        assert!(said.contains(&command), "{said}");
    }
    assert_eq!(list(), had);
    // Nor does another answer than yes, nor what is no entry.
    let mut at = laptop.at_terminal(&["sync", "never", "--not", "lab", "~/client/"]);
    at.says("  lab, with every name under it");
    at.says("  ~/client, with every folder in it");
    at.says("Type yes to go on");
    at.types("y");
    let said = at.refused();
    assert!(said.contains("stays as it is"), "{said}");
    let at = laptop.at_terminal(&["sync", "never", "--not", "lab", "~/client/app"]);
    let said = at.refused();
    assert!(said.contains("~/client/app is not an entry"), "{said}");
    assert_eq!(list(), had);
    // Taken off, they map.
    let mut at = laptop.at_terminal(&["sync", "never", "--not", "lab", "~/client/"]);
    at.says("Type yes to go on").types("yes");
    let said = at.done();
    assert!(said.contains("Taken off your never-sync list."), "{said}");
    assert!(!list().contains("lab"), "{}", list());
    laptop.cli(&["sync", "map", &path(&notes), "lab"]);
    laptop.cli(&["sync", "map", &path(&client), "app"]);
    assert!(!red(&state(&laptop)));

    // Emptied, what was shown goes. What came to the list while the person
    // read stays.
    let mut at = laptop.at_terminal(&["sync", "never", "--clear"]);
    at.says("  home memory").says("Type yes to go on");
    laptop.cli(&["sync", "never", "late"]);
    at.types("yes");
    at.done();
    assert_eq!(
        list(),
        "Never synced on this device:\n  late, with every name under it\n"
    );
}

/// A never-sync list that cannot be read, as one that a later version wrote
/// may be (cordelia-node#50): no folder syncs or can be mapped, the status is
/// red, and each command says so. A person is shown what it has, empties it
/// at a terminal, and then folders map again.
#[test]
fn a_never_sync_list_that_cannot_be_read_is_emptied_by_a_person() {
    let mut laptop = node("laptop", "personal", None);
    laptop.start();
    wait_for("laptop healthy", &[&laptop], 30, || healthy(&laptop));
    sync_on(&laptop);
    laptop.stop();
    let conn = rusqlite::Connection::open(laptop.data_dir().join("cordelia.db")).unwrap();
    let later = r#"{"entries":["lab"]}"#;
    cordelia_storage::meta::set(&conn, cordelia_storage::meta::SYNC_NEVER, later).unwrap();
    drop(conn);
    laptop.start();
    wait_for("laptop healthy again", &[&laptop], 30, || healthy(&laptop));

    let notes = laptop.home().join("notes");
    std::fs::create_dir_all(&notes).unwrap();
    let not_read = "This version cannot read your never-sync list";
    for args in [
        &["sync", "map", &path(&notes), "notes"][..],
        &["sync", "never", "lab"],
    ] {
        let said = laptop.refused(args);
        assert!(said.contains(not_read), "{args:?}: {said}");
    }
    for args in [&["sync", "never"][..], &["sync", "status"]] {
        let said = laptop.cli(args);
        assert!(said.contains(not_read), "{args:?}: {said}");
    }
    let s = state(&laptop);
    assert_eq!(s["level"], "red", "{s}");
    assert_eq!(s["holds"][0]["what"], "never_not_read", "{s}");
    let said = laptop
        .at_terminal(&["sync", "never", "--not", "lab"])
        .refused();
    assert!(said.contains(not_read), "{said}");

    let mut at = laptop.at_terminal(&["sync", "never", "--clear"]);
    at.says("This is what it has:");
    at.says(later).says("Type yes to go on");
    at.types("yes");
    at.done();
    assert_eq!(state(&laptop)["level"], serde_json::Value::Null);
    laptop.cli(&["sync", "map", &path(&notes), "notes"]);
}

/// A project that is mapped under another name is held from the moment that
/// its own name goes on the never-sync list (the review of #473, its finding
/// 1): `sync never` names it, the status is red, and what it is refused with
/// when it is mapped again is what it is held for. Taken off the list it is
/// no longer held.
#[test]
fn a_project_mapped_under_another_name_is_held_by_its_own() {
    let mut laptop = node("laptop", "personal", None);
    laptop.start();
    wait_for("laptop healthy", &[&laptop], 30, || healthy(&laptop));
    let tools = clone_at(&laptop.home(), "work/tools");
    sync_on(&laptop);
    laptop.cli(&["sync", "map", &path(&tools), "work-tools"]);
    let said = laptop.cli(&["sync", "never", "github.com/seed-drill"]);
    let why = "your never-sync list has github.com/seed-drill, and a remote of it is \
               github.com/seed-drill/cordelia-node";
    let named = format!("~/work/tools does not sync from now on: {why}");
    assert!(said.contains(&named), "{said}");
    let held = |s: &serde_json::Value| -> Option<serde_json::Value> {
        let mut holds = s["holds"].as_array().unwrap().iter();
        holds.find(|hold| hold["what"] == "never_held").cloned()
    };
    let hold = held(&state(&laptop)).expect("a hold");
    assert_eq!(hold["level"], "red", "{hold}");
    assert!(hold["says"].as_str().unwrap().contains(why), "{hold}");
    let said = laptop.cli(&["sync", "status"]);
    assert!(
        said.contains("~/work/tools is mapped, and does not sync"),
        "{said}"
    );
    laptop.cli(&["sync", "unmap", "work-tools"]);
    let said = laptop.refused(&["sync", "map", &path(&tools), "work-tools"]);
    assert!(said.contains(why), "{said}");
    let mut at = laptop.at_terminal(&["sync", "never", "--not", "github.com/seed-drill"]);
    at.says("Type yes to go on").types("yes");
    at.done();
    laptop.cli(&["sync", "map", &path(&tools), "work-tools"]);
    assert_eq!(held(&state(&laptop)), None);
}

/// A path in which `git` runs the shell lines `first`, and then the real one.
#[cfg(unix)]
fn git_in_the_path(home: &std::path::Path, first: &str) -> String {
    use std::os::unix::fs::PermissionsExt;
    let real = Command::new("sh").args(["-c", "command -v git"]).output();
    let real = String::from_utf8(real.unwrap().stdout).unwrap();
    let script = format!("#!/bin/sh\n{first}\nexec {} \"$@\"\n", real.trim());
    let bin = home.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::write(bin.join("git"), script).unwrap();
    std::fs::set_permissions(bin.join("git"), std::fs::Permissions::from_mode(0o755)).unwrap();
    format!("{}:{}", path(&bin), std::env::var("PATH").unwrap())
}

/// A node whose `git` does not work, as on a Mac with no developer tools
/// (cordelia-node#50): with a project on the never-sync list, a repository
/// that is mapped is held at once and says why, and no other can be mapped.
/// A plain folder maps and syncs all the same. The status turns red only
/// once that has lasted. Once git works again, the folder goes on. Before
/// anything is on the list, git is never run for it.
#[cfg(unix)]
#[test]
fn a_repository_is_held_while_git_does_not_tell_of_it() {
    let mut laptop = node("laptop", "personal", None);
    let home = laptop.home();
    // It fails while `broken` is there, and says what it was run with.
    let (broken, ran) = (home.join("broken"), home.join("ran"));
    let first = format!(
        "echo \"$@\" >> {}\n[ -e {} ] && {{ echo 'no developer tools' >&2; exit 1; }}",
        path(&ran),
        path(&broken)
    );
    let in_path = git_in_the_path(&home, &first);
    laptop.start_given(&[("PATH", &in_path)]);
    wait_for("laptop healthy", &[&laptop], 30, || healthy(&laptop));
    sync_on(&laptop);
    let tools = clone_at(&home, "work/tools");
    let other = clone_at(&home, "work/other");
    let plain = home.join("notes");
    std::fs::create_dir_all(&plain).unwrap();
    laptop.cli(&["sync", "map", &path(&tools), "tools"]);
    laptop.cli(&["sync", "status"]);
    let asked_of_remotes = || {
        let ran = std::fs::read_to_string(&ran).unwrap_or_default();
        ran.lines()
            .filter(|line| line.contains("remote -v"))
            .count()
    };
    assert_eq!(asked_of_remotes(), 0);

    std::fs::write(&broken, "").unwrap();
    let said = laptop.cli(&["sync", "never", "github.com/client-co"]);
    let why = "git does not say which project ~/work/tools is (git said: no developer tools)";
    assert!(said.contains(why), "{said}");
    // Not red for what may be a git that is slow at a start.
    let s = state(&laptop);
    let holds = s["holds"].as_array().unwrap();
    assert!(holds.iter().all(|hold| hold["what"] != "never_held"), "{s}");
    assert!(asked_of_remotes() > 0);
    let said = laptop.refused(&["sync", "map", &path(&other), "other"]);
    assert!(said.contains("Nothing was mapped."), "{said}");
    assert!(said.contains("git said: no developer tools"), "{said}");
    laptop.cli(&["sync", "map", &path(&plain), "notes"]);
    let held = || -> Vec<String> {
        let status = laptop.post("/api/v1/sync/status", serde_json::json!({}));
        let held = status["never"]["held"].as_array().cloned().unwrap();
        let names = held
            .iter()
            .map(|held| held["name"].as_str().unwrap().into());
        names.collect()
    };
    assert_eq!(held(), ["tools"]);

    std::fs::remove_file(&broken).unwrap();
    wait_for("git is asked again", &[&laptop], 60, || {
        held().is_empty().then_some(())
    });
}

/// A `git` that hangs, for four repositories, holds those four and no other
/// (cordelia-node#50): they use up the time that git is given for all of
/// them, and a fifth is asked all the same, and stays free while they are
/// asked again. It is not red meanwhile, and a plain folder syncs from the
/// start.
#[cfg(unix)]
#[test]
fn a_git_that_hangs_holds_its_own_repositories_alone() {
    let mut laptop = node("laptop", "personal", None);
    let home = laptop.home();
    let in_path = git_in_the_path(&home, "case \"$*\" in *slow*remote\\ -v*) sleep 100;; esac");
    laptop.start_given(&[("PATH", &in_path)]);
    wait_for("laptop healthy", &[&laptop], 30, || healthy(&laptop));
    sync_on(&laptop);
    let slow = ["a-slow", "b-slow", "c-slow", "d-slow"];
    for name in slow.iter().chain(&["fine"]) {
        let at = clone_at(&home, name);
        laptop.cli(&["sync", "map", &path(&at), name]);
    }
    let notes = home.join("notes");
    std::fs::create_dir_all(&notes).unwrap();
    laptop.cli(&["sync", "map", &path(&notes), "notes"]);
    let began = Instant::now();
    laptop.cli(&["sync", "never", "github.com/client-co"]);
    let held = || -> Vec<(String, bool)> {
        let status = laptop.post("/api/v1/sync/status", serde_json::json!({}));
        let held = status["never"]["held"].as_array().cloned().unwrap();
        let each = held.iter().map(|held| {
            let name = held["name"].as_str().unwrap();
            (name.to_string(), held["why"]["not_told"].is_array())
        });
        each.collect()
    };
    let only_the_slow = || held() == slow.map(|name| (name.to_string(), true));
    assert!(held().iter().all(|(name, _)| name != "notes"));
    wait_for("the fifth is asked", &[&laptop], 90, || {
        only_the_slow().then_some(())
    });
    // Each of the four is asked again meanwhile.
    while began.elapsed() < Duration::from_secs(150) {
        std::thread::sleep(Duration::from_secs(1));
        assert!(only_the_slow(), "{:?} after {:?}", held(), began.elapsed());
    }
}

/// A `git` that answers nothing, first in the path: `cordelia sync map`
/// gives it as long as a stream is given and no more, kills it, and
/// refuses. No other folder is taken in the place of the repository's:
/// nothing is mapped. With a git that answers, the same command maps the
/// repository.
#[cfg(unix)]
#[test]
fn a_map_whose_git_does_not_answer_is_refused_in_time_and_maps_nothing() {
    use cordelia_core::protocol::STREAM_TIMEOUT_SECS;
    use std::os::unix::fs::PermissionsExt;
    let mut laptop = node("laptop", "personal", None);
    laptop.start();
    wait_for("laptop healthy", &[&laptop], 30, || healthy(&laptop));
    sync_on(&laptop);
    let repo = clone_at(&laptop.home(), "work/tools");
    let deep = repo.join("src");
    std::fs::create_dir_all(&deep).unwrap();

    let bin = laptop.dir.path().join("hanging-bin");
    std::fs::create_dir_all(&bin).unwrap();
    let git = bin.join("git");
    std::fs::write(&git, "#!/bin/sh\nexec sleep 60\n").unwrap();
    std::fs::set_permissions(&git, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path_var = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let began = Instant::now();
    let said = laptop.command_given(
        &[("PATH", path_var.as_str())],
        &["sync", "map", &path(&deep), "tools"],
    );
    let took = began.elapsed();
    assert!(!said.status.success(), "{said:?}");
    let refused = String::from_utf8_lossy(&said.stderr);
    assert!(
        refused.contains(
            "git did not answer in time, so Cordelia cannot find the folder with the memory of \
             ~/work/tools/src. Nothing was mapped."
        ),
        "{refused}"
    );
    assert!(
        took < Duration::from_secs(STREAM_TIMEOUT_SECS + 15),
        "{took:?}"
    );
    assert!(mapped_names(&state(&laptop)).is_empty());

    let said = laptop.cli(&["sync", "map", &path(&deep), "tools"]);
    assert!(
        said.contains("Mapped ~/work/tools (the repository of ~/work/tools/src) to tools."),
        "{said}"
    );
    assert_eq!(mapped_names(&state(&laptop)), ["tools"]);
}

/// A `git`, first in the path that is returned, that answers nothing when
/// it is asked for a remote (`git remote get-url`), and is the real git
/// for everything else.
#[cfg(unix)]
fn git_that_hangs_for_get_url(dir: &Path) -> String {
    use std::os::unix::fs::PermissionsExt;
    let path_now = std::env::var("PATH").unwrap_or_default();
    let real = std::env::split_paths(&path_now)
        .map(|dir| dir.join("git"))
        .find(|git| git.is_file())
        .expect("git is in the path");
    let bin = dir.join("hanging-get-url-bin");
    std::fs::create_dir_all(&bin).unwrap();
    let git = bin.join("git");
    std::fs::write(
        &git,
        format!(
            "#!/bin/sh\ncase \" $* \" in *\" get-url \"*) exec sleep 600;; esac\nexec {} \"$@\"\n",
            real.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&git, std::fs::Permissions::from_mode(0o755)).unwrap();
    format!("{}:{path_now}", bin.display())
}

/// `cordelia sync map` with no name asks git for the repository's remote.
/// A git that does not answer that is given as long as a stream is given
/// and no more, is killed, and the map is refused: the folder is not taken
/// to have no remote, and nothing is mapped.
#[cfg(unix)]
#[test]
fn a_map_with_no_name_whose_git_does_not_give_the_remote_is_refused_in_time() {
    use cordelia_core::protocol::STREAM_TIMEOUT_SECS;
    let mut laptop = node("laptop", "personal", None);
    laptop.start();
    wait_for("laptop healthy", &[&laptop], 30, || healthy(&laptop));
    // Nothing is mapped, and nothing was found: turning sync on says how
    // a folder comes to sync.
    let on = sync_on(&laptop);
    assert!(!on.contains("Found on this machine"), "{on}");
    assert!(
        on.contains("Nothing syncs yet.")
            && on.contains("Only mapped folders sync. Run cordelia sync map <folder> to sync one."),
        "{on}"
    );
    let repo = clone_at(&laptop.home(), "work/tools");
    let path_var = git_that_hangs_for_get_url(laptop.dir.path());

    let began = Instant::now();
    let said = laptop.command_given(
        &[("PATH", path_var.as_str())],
        &["sync", "map", &path(&repo)],
    );
    let took = began.elapsed();
    assert!(!said.status.success(), "{said:?}");
    let refused = String::from_utf8_lossy(&said.stderr);
    assert!(
        refused.contains(
            "git did not answer in time, so Cordelia cannot find the folder with the memory of \
             ~/work/tools. Nothing was mapped."
        ),
        "{refused}"
    );
    assert!(
        took < Duration::from_secs(STREAM_TIMEOUT_SECS + 15),
        "{took:?}"
    );
    assert!(mapped_names(&state(&laptop)).is_empty());
}

/// A sync cycle asks git for the remote of each folder it finds. A git
/// that does not answer that is killed at the deadline, the folder is
/// taken to have no project, and the cycle goes on: it reports the mapped
/// folder, where it would otherwise wait on git.
#[cfg(unix)]
#[test]
fn a_sync_cycle_goes_on_when_git_does_not_give_a_remote() {
    use cordelia_core::protocol::STREAM_TIMEOUT_SECS;
    let mut laptop = node("laptop", "personal", None);
    let path_var = git_that_hangs_for_get_url(laptop.dir.path());
    laptop.start_given(&[("PATH", path_var.as_str())]);
    wait_for("laptop healthy", &[&laptop], 30, || healthy(&laptop));
    let repo = clone_at(&laptop.home(), "work/tools");
    let memory = claude_folder(&laptop.home(), &repo);
    std::fs::write(memory.join("note.md"), "a note\n").unwrap();
    sync_on(&laptop);
    laptop.cli(&["sync", "map", &path(&repo), "tools"]);

    wait_for(
        "a cycle that reports the mapped folder",
        &[&laptop],
        STREAM_TIMEOUT_SECS + 30,
        || {
            let s = state(&laptop);
            s["sync"]["projects"]
                .as_array()?
                .iter()
                .any(|p| p["project"] == "tools" && p["mapped"] == true)
                .then_some(())
        },
    );
}

/// The names a device has mapped, from its status snapshot.
fn mapped_names(snapshot: &serde_json::Value) -> Vec<String> {
    let mut names: Vec<String> = snapshot["sync"]["mappings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|m| m["name"].as_str().map(String::from))
        .collect();
    names.sort();
    names
}

/// The product, end to end: two machines, each with its own home, Claude
/// Code folder, and clone of the same repository at a different path.
/// Once the two are one person's devices, with `cordelia sync claude` and
/// the same names mapped on both, memory Claude writes on one machine
/// appears on the other. Until a folder is mapped, nothing of it leaves
/// the machine.
#[test]
fn claude_memory_syncs_between_two_machines() {
    const PROJECT: &str = "github.com/seed-drill/cordelia-node";

    let mut relay = node("relay", "relay", None);
    relay.start();
    wait_for("relay healthy", &[&relay], 30, || healthy(&relay));
    let mut a = node("a", "personal", Some(relay.p2p));
    let mut b = node("b", "personal", Some(relay.p2p));
    a.start();
    b.start();
    let all = [&relay, &a, &b];
    for n in [&a, &b] {
        wait_for("node healthy", &all, 30, || healthy(n));
        wait_for("connected to the relay", &all, 60, || has_hot_peer(n));
    }

    // Each machine: home memory and a clone at a different path. A also has
    // a folder that is not a repository.
    let a_home_mem = claude_folder(&a.home(), &a.home());
    let b_home_mem = claude_folder(&b.home(), &b.home());
    let a_repo = clone_at(&a.home(), "Work/cordelia-node");
    let b_repo = clone_at(&b.home(), "code/cn");
    let a_proj_mem = claude_folder(&a.home(), &a_repo);
    let b_proj_mem = claude_folder(&b.home(), &b_repo);
    let a_notes = a.home().join("notes");
    std::fs::create_dir_all(&a_notes).unwrap();
    let a_notes_mem = claude_folder(&a.home(), &a_notes);

    // The two become one person's devices, and then sync is switched on.
    pair(&a, &b, "b", &all);
    for n in [&a, &b] {
        let out = sync_on(n);
        assert!(out.starts_with("Sync turned on.\n"), "{out}");
    }

    // Claude writes memories on A.
    std::fs::write(a_home_mem.join("user_role.md"), "Prefers short answers.\n").unwrap();
    std::fs::write(
        a_proj_mem.join("decision.md"),
        "Invite-only channels only.\n",
    )
    .unwrap();
    std::fs::write(a_notes_mem.join("idea.md"), "A thought.\n").unwrap();

    // Nothing syncs until a folder is mapped. What was found is listed
    // with the command that maps it: the notes folder once a cycle has
    // seen the note written there.
    let found = wait_for("a lists what it found", &all, 60, || {
        let out = a.cli(&["sync", "status"]);
        out.contains("cordelia sync map ~/notes <name>")
            .then_some(out)
    });
    for expected in [
        "Nothing syncs yet.",
        "cordelia sync map ~ --home",
        "cordelia sync map ~/Work/cordelia-node",
        "cordelia sync map ~/notes <name>",
        "Only mapped folders sync.",
    ] {
        assert!(
            found.contains(expected),
            "missing {expected:?} in:\n{found}"
        );
    }
    // Nothing is mapped: the state is off. What is about a person's
    // devices holds all the same (decision 2026-10-04 §10.1): the device
    // that was added, and that nobody has cleared, is amber on each of
    // the two, and the line says it.
    let b_named = named_in_a_line(&b, "b");
    for (n, added) in [(&a, Some(b_named.as_str())), (&b, None)] {
        let s = state(n);
        assert_eq!(s["state"], "off", "{s}");
        assert_eq!(s["level"], "amber", "{s}");
        assert_eq!(s["summary"], added_says(added), "{s}");
        assert_eq!(s["holds"].as_array().unwrap().len(), 1, "{s}");
    }
    let s = state(&a);
    assert_eq!(s["sync"]["all"], false, "{s}");
    // Each is carried with whether `cordelia sync map` would sync it:
    // all three would, and so each has its directory under `cwd`.
    let unmapped = s["sync"]["unmapped"].as_array().unwrap();
    assert_eq!(unmapped.len(), 3, "{s}");
    for found in unmapped {
        assert_eq!(found["mappable"], true, "{found}");
        assert!(found["cwd"].is_string(), "{found}");
    }

    // What cannot be mapped by accident, or by a slip.
    let said = a.refused(&["sync", "map", &path(&a.home())]);
    assert!(said.contains("cordelia sync home on"), "{said}");
    let said = a.refused(&["sync", "map", &path(&a.home()), "team"]);
    assert!(said.contains("cordelia sync map ~ team --home"), "{said}");
    // The name `~` is offered as the command that maps home as `~`, and a
    // name that cannot be used is said to be one, with nothing offered
    // that would map home under another.
    let said = a.refused(&["sync", "map", &path(&a.home()), "~"]);
    assert!(said.contains("cordelia sync map ~ --home"), "{said}");
    let said = a.refused(&["sync", "map", &path(&a.home()), "not a name"]);
    assert!(said.contains("it cannot sync under the name"), "{said}");
    assert!(!said.contains("home on"), "{said}");
    let said = a.refused(&["sync", "map", &path(&a_repo), "--home"]);
    assert!(said.contains("--home is for the home directory"), "{said}");
    let said = a.refused(&["sync", "map", &path(&a_notes), "~"]);
    assert!(said.contains("the name of home memory"), "{said}");
    let said = a.refused(&["sync", "map", &path(&a_notes)]);
    assert!(said.contains("needs a name"), "{said}");
    let said = a.refused(&["sync", "map", &path(&a_notes), "Lab Notes"]);
    assert!(said.contains("not a usable name"), "{said}");
    let said = a.refused(&["sync", "map", &path(&a.home().join("missing"))]);
    assert!(said.contains("No such file"), "{said}");
    let outside = a.home().parent().unwrap().to_path_buf();
    let said = a.refused(&["sync", "map", &path(&outside), "outside"]);
    assert!(said.contains("outside the home directory"), "{said}");

    // A maps the project (from one of its subdirectories: the repository is
    // what gets mapped, under its remote), the folder under a name, and home.
    // `map` says what it did, and nothing more: what syncs is for `sync
    // status` to list.
    let sub = a_repo.join("crates/x");
    std::fs::create_dir_all(&sub).unwrap();
    let out = a.cli(&["sync", "map", &path(&sub)]);
    assert_eq!(
        out,
        format!(
            "Mapped ~/Work/cordelia-node (the repository of ~/Work/cordelia-node/crates/x) to \
             {PROJECT}.\n"
        )
    );
    a.cli(&["sync", "map", &path(&a_notes), "lab-notes"]);
    let out = a.cli(&["sync", "map", &path(&a.home()), "--home"]);
    assert!(out.contains("Mapped ~ to home memory."), "{out}");
    // Mapping what is mapped, with no name, changes nothing and says the
    // name it has: for home without the flag, and for a folder whose name
    // is not the one it would get by default.
    let out = a.cli(&["sync", "map", &path(&a.home())]);
    assert!(
        out.contains("~ is already mapped to home memory. Nothing changed."),
        "{out}"
    );
    let out = a.cli(&["sync", "map", &path(&a_notes)]);
    assert!(
        out.contains("~/notes is already mapped to lab-notes. Nothing changed."),
        "{out}"
    );
    // A shell hands an unquoted `~` over as the home directory's path:
    // as a name, that is `~`, the name home has here.
    let out = a.cli(&["sync", "map", &path(&a.home()), &path(&a.home()), "--home"]);
    assert!(
        out.contains("~ is already mapped to home memory. Nothing changed."),
        "{out}"
    );
    let said = a.refused(&["sync", "map", &path(&a_notes), "other"]);
    assert!(
        said.contains(
            "~/notes is already mapped to lab-notes. To sync it under another name, unmap \
             it first: cordelia sync unmap ~/notes"
        ),
        "{said}"
    );
    assert_eq!(mapped_names(&state(&a)), [PROJECT, "lab-notes", "~"]);

    // B is offered all three and has none of them: what it found itself is
    // marked, and the name it has no folder for is listed on its own.
    let offered = wait_for("b sees what a syncs", &all, 120, || {
        let out = b.cli(&["sync", "status"]);
        (out.matches("(your other devices sync it)").count() == 2 && out.contains("lab-notes"))
            .then_some(out)
    });
    assert!(
        offered.contains("cordelia sync map <folder> lab-notes"),
        "{offered}"
    );
    let s = state(&b);
    assert_eq!(
        s["sync"]["available"],
        serde_json::json!([PROJECT, "lab-notes", "~"]),
        "{s}"
    );
    assert_eq!(s["sync"]["folders"], 0, "{s}");
    assert_eq!(read(&b_proj_mem.join("decision.md")), None);
    assert_eq!(read(&b_home_mem.join("user_role.md")), None);

    // B maps the same names: its clone (named by its remote), a folder
    // Claude Code has never run in, and home.
    b.cli(&["sync", "map", &path(&b_repo)]);
    let b_notes = b.home().join("Documents/lab");
    std::fs::create_dir_all(&b_notes).unwrap();
    let b_notes_mem = claude_project(&b.home(), &b_notes).join("memory");
    b.cli(&["sync", "map", &path(&b_notes), "lab-notes"]);
    b.cli(&["sync", "home", "on"]);
    assert_eq!(mapped_names(&state(&b)), [PROJECT, "lab-notes", "~"]);

    wait_for("b gets a's home memory", &all, 120, || {
        (read(&b_home_mem.join("user_role.md"))?.as_str() == "Prefers short answers.\n")
            .then_some(())
    });
    wait_for(
        "b gets a's project memory, at a different path",
        &all,
        120,
        || {
            (read(&b_proj_mem.join("decision.md"))?.as_str() == "Invite-only channels only.\n")
                .then_some(())
        },
    );
    wait_for(
        "b gets the named folder's memory, where Claude Code will look",
        &all,
        120,
        || (read(&b_notes_mem.join("idea.md"))?.as_str() == "A thought.\n").then_some(()),
    );

    // And back: B edits, A sees it.
    std::fs::write(
        b_proj_mem.join("decision.md"),
        "Invite-only channels only. No keepers.\n",
    )
    .unwrap();
    wait_for("a gets b's edit", &all, 120, || {
        (read(&a_proj_mem.join("decision.md"))?.as_str()
            == "Invite-only channels only. No keepers.\n")
            .then_some(())
    });

    // Status says, for each folder, when it last received and sent.
    let status = b.cli(&["sync", "status"]);
    let line = status
        .lines()
        .find(|l| l.contains(PROJECT))
        .unwrap_or_else(|| panic!("{status}"));
    assert!(
        line.contains("syncs") && line.contains("received ") && line.contains("sent "),
        "{status}"
    );
    assert!(!status.contains("Found on this machine"), "{status}");
    // Nothing was found that does not sync: there is nothing to map, and
    // so no word of mapping.
    assert!(!status.contains("Only mapped folders sync"), "{status}");

    // The status indicator: once everything has reached the relay, both
    // devices say so.
    for n in [&a, &b] {
        let s = wait_for("the device reports synced", &all, 60, || {
            let s = state(n);
            (s["state"] == "synced").then_some(s)
        });
        assert_eq!(s["sync"]["enabled"], true, "{s}");
        assert!(s["sync"]["last_change_at"].is_string(), "{s}");
        assert_eq!(s["outbox_waiting"], 0, "{s}");
    }
    // The level (decision 2026-10-04 §10.1). A device was added since
    // the last change, and nobody has cleared it: that is amber on each
    // device, with a mark of its own in the line and a class of its own
    // in the bar, and the state is as it was.
    let b_named = named_in_a_line(&b, "b");
    for (n, added) in [(&a, Some(b_named.as_str())), (&b, None)] {
        let s = state(n);
        assert_eq!(
            (&s["state"], &s["level"]),
            (&serde_json::json!("synced"), &serde_json::json!("amber"))
        );
        assert_eq!(s["summary"], added_says(added), "{s}");
        assert_eq!(s["holds"][0]["what"], "added", "{s}");
        assert_eq!(s["holds"].as_array().unwrap().len(), 1, "{s}");
    }
    let line = a.cli(&["status", "--line"]);
    assert!(
        line.contains(&format!("◆ memory: {b_named} was added")),
        "{line}"
    );
    let bar: serde_json::Value = serde_json::from_str(&a.cli(&["status", "--waybar"])).unwrap();
    assert_eq!(
        bar["class"],
        serde_json::json!(["synced", "amber"]),
        "{bar}"
    );
    // Cleared on a device, nothing holds there: no level.
    for n in [&a, &b] {
        clears_what_it_tells(n);
        let s = state(n);
        assert!(s["level"].is_null(), "{s}");
        assert_eq!(s["holds"], serde_json::json!([]), "{s}");
        assert_eq!(s["summary"], "memory synced", "{s}");
    }
    let line = a.cli(&["status", "--line"]);
    assert!(line.contains("● memory synced"), "{line}");
    let bar: serde_json::Value = serde_json::from_str(&a.cli(&["status", "--waybar"])).unwrap();
    assert_eq!(bar["class"], "synced", "{bar}");
    assert!(
        bar["tooltip"]
            .as_str()
            .unwrap()
            .contains("Relays: 1 connected"),
        "{bar}"
    );

    // The full snapshot a panel reads: relays, this person's devices, and
    // each synced folder with its name and where it is.
    let snapshot = state(&a);
    assert_eq!(snapshot["peers"]["list"][0]["role"], "relay", "{snapshot}");
    let person = &snapshot["person"];
    let listed = |which: &str| person[which].as_array().map_or(0, Vec::len);
    assert_eq!(listed("devices") + listed("added"), 2, "{snapshot}");
    let project = snapshot["sync"]["projects"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["project"] == PROJECT)
        .unwrap_or_else(|| panic!("{snapshot}"));
    assert_eq!(project["mapped"], true, "{snapshot}");
    assert_eq!(project["cwd"], path(&a_repo), "{snapshot}");
    assert!(
        project["channel"]
            .as_str()
            .unwrap()
            .starts_with("cordelia_ch1"),
        "{snapshot}"
    );
    assert!(project["last_published_at"].is_string(), "{snapshot}");
    assert!(project["last_pulled_at"].is_string(), "{snapshot}");
    assert!(project["error"].is_null(), "{snapshot}");
    // Always there, for a panel to read: no file failed, and none more.
    assert_eq!(project["failed"], serde_json::json!([]), "{snapshot}");
    assert_eq!(project["failed_more"], 0, "{snapshot}");

    // One setting changes at a time; the others stay as they were. Turning
    // home memory off unmaps it.
    a.cli(&["sync", "home", "off"]);
    let s = state(&a);
    assert_eq!(s["sync"]["home"], false, "{s}");
    assert_eq!(mapped_names(&s), [PROJECT, "lab-notes"], "{s}");
    assert_eq!(s["sync"]["enabled"], true);

    // What is no more is refused, with what to do instead, and changes
    // nothing: everything found does not sync, and there is nothing left
    // to exclude (decision 2026-10-04 §10.1).
    let generation = a.post("/api/v1/sync/status", serde_json::json!({}))["generation"].clone();
    let dir = path(&a.home().join(".claude"));
    for everything in [
        &["sync", "claude", "--all"][..],
        &["sync", "claude", "--all", "--dir", &dir],
        &["sync", "claude", "--all", "--reset"],
        &["sync", "claude", "--all", "--no-home"],
    ] {
        let said = a.refused(everything);
        assert!(said.contains("Only mapped folders sync"), "{said}");
        assert!(said.contains("cordelia sync map <folder>"), "{said}");
    }
    for exclusion in [
        &["sync", "exclude", "github.com/Client-Co/App.git"][..],
        &["sync", "exclude", "lab-notes"],
        &["sync", "include", "github.com/client-co/app"],
        &["sync", "claude", "--exclude", "Client-Co/App.GIT"],
    ] {
        let said = a.refused(exclusion);
        assert!(said.contains("there is nothing to exclude"), "{said}");
        assert!(said.contains("cordelia sync unmap <folder>"), "{said}");
    }
    let s = state(&a);
    assert_eq!(s["sync"]["all"], false, "{s}");
    assert_eq!(s["sync"]["exclude"], serde_json::json!([]), "{s}");
    assert_eq!(s["sync"]["home"], false, "{s}");
    assert_eq!(mapped_names(&s), [PROJECT, "lab-notes"], "{s}");
    let after = a.post("/api/v1/sync/status", serde_json::json!({}));
    assert_eq!(after["generation"], generation, "nothing was sent: {after}");
    // The node refuses the same, from whoever asks it: a panel that is
    // not yet brought up to date. Nothing is changed, and no change is
    // counted.
    let (status, asked) = a.post_told(
        "/api/v1/sync/claude",
        &serde_json::json!({ "enabled": true, "all": true, "home": true }),
    );
    assert_eq!(status, 400);
    let refused = asked["error"]["message"].as_str().unwrap_or_default();
    assert!(refused.contains("Only mapped folders sync"), "{asked}");
    let after = a.post("/api/v1/sync/status", serde_json::json!({}));
    assert_eq!(after["generation"], generation, "{after}");
    assert_eq!(after["home"], false, "{after}");
    // `--mapped-only` is taken, and says that it is the only scope.
    let out = a.cli(&["sync", "claude", "--mapped-only"]);
    assert!(out.starts_with("No settings changed.\n"), "{out}");
    assert!(
        out.contains("Only mapped folders sync. There is no other scope."),
        "{out}"
    );
    a.cli(&["sync", "home", "on"]);
    let s = state(&a);
    assert_eq!(s["sync"]["home"], true, "{s}");
    assert_eq!(mapped_names(&s), [PROJECT, "lab-notes", "~"], "{s}");

    // Turning sync on again changes nothing: not the directory (which is
    // not the default here), not the scope, not the mappings.
    let out = a.cli(&["sync", "claude"]);
    assert!(out.starts_with("No settings changed.\n"), "{out}");
    let s = state(&a);
    assert_eq!(s["sync"]["dir"], path(&a.home().join(".claude")), "{s}");
    assert_eq!(s["sync"]["all"], false, "{s}");
    assert_eq!(mapped_names(&s), [PROJECT, "lab-notes", "~"], "{s}");

    // Nor does turning it off and on again.
    a.cli(&["sync", "off"]);
    assert_eq!(state(&a)["state"], "off");
    let out = a.cli(&["sync", "claude"]);
    assert!(out.starts_with("Sync turned on.\n"), "{out}");
    let s = state(&a);
    assert_eq!(s["sync"]["dir"], path(&a.home().join(".claude")), "{s}");
    assert_eq!(mapped_names(&s), [PROJECT, "lab-notes", "~"], "{s}");

    // Unmapping, by name or by folder, stops the sync from this device and
    // leaves the files. `unmap` says that, and nothing more. The folder is
    // back among those found.
    let out = a.cli(&["sync", "unmap", "lab-notes"]);
    assert_eq!(
        out,
        "This device no longer syncs ~/notes (lab-notes). Its files stay where they are.\n"
    );
    let found = a.cli(&["sync", "status"]);
    assert!(
        found.contains("cordelia sync map ~/notes <name>"),
        "{found}"
    );
    assert!(
        found.contains("cordelia sync map <folder> lab-notes"),
        "B still syncs it:\n{found}"
    );
    assert_eq!(
        read(&a_notes_mem.join("idea.md")).as_deref(),
        Some("A thought.\n")
    );
    let said = a.refused(&["sync", "unmap", "lab-notes"]);
    assert!(said.contains("not mapped on this device"), "{said}");
    // An unmapped folder does not sync, and needs no exclusion to stay
    // out: nothing is written of it.
    assert_eq!(state(&a)["sync"]["exclude"], serde_json::json!([]));
    a.cli(&["sync", "unmap", &path(&sub)]);
    assert_eq!(mapped_names(&state(&a)), ["~"]);
    a.cli(&["sync", "map", &path(&a_repo)]);
    wait_for("a settles after the settings changes", &all, 60, || {
        (state(&a)["state"] == "synced").then_some(())
    });

    // A conflict file shows until someone merges it and deletes it.
    let conflict = a_proj_mem.join("decision.conflict-0123abcd.md");
    std::fs::write(&conflict, "the other version\n").unwrap();
    wait_for("a reports the conflict", &all, 60, || {
        let s = state(&a);
        (s["summary"] == "memory: 1 conflict" && s["state"] == "attention").then_some(())
    });
    std::fs::remove_file(&conflict).unwrap();
    wait_for("a is synced again", &all, 60, || {
        (state(&a)["state"] == "synced").then_some(())
    });
}

/// The home directory maps under any name. So one machine's home memory and
/// another machine's folder can be one agent's memory: the agent starts in
/// `~` on one and in a project folder on the other. "Stop syncing home
/// memory" stops it whatever it is called, and turning it on again puts it
/// back under the name it had.
#[test]
fn home_memory_syncs_under_any_name() {
    let mut relay = node("relay", "relay", None);
    relay.start();
    wait_for("relay healthy", &[&relay], 30, || healthy(&relay));
    let mut a = node("a", "personal", Some(relay.p2p));
    let mut b = node("b", "personal", Some(relay.p2p));
    a.start();
    b.start();
    let all = [&relay, &a, &b];
    for n in [&a, &b] {
        wait_for("node healthy", &all, 30, || healthy(n));
        wait_for("connected to the relay", &all, 60, || has_hot_peer(n));
    }

    // A's agent starts in its home directory, B's in a folder. Beside
    // them, a second folder on each, which syncs throughout: without it,
    // "nothing arrived" would also be true of a sync that had stopped.
    // (Made before sync is on: a cycle that saw a folder before its
    // transcript was written would not look at it again for minutes.)
    let a_mem = claude_folder(&a.home(), &a.home());
    let b_dir = b.home().join("seeddrill");
    std::fs::create_dir_all(&b_dir).unwrap();
    let b_mem = claude_folder(&b.home(), &b_dir);
    let a_other = a.home().join("notes");
    let b_other = b.home().join("notes");
    std::fs::create_dir_all(&a_other).unwrap();
    std::fs::create_dir_all(&b_other).unwrap();
    let a_other_mem = claude_folder(&a.home(), &a_other);
    let b_other_mem = claude_folder(&b.home(), &b_other);

    pair(&a, &b, "b", &all);
    for n in [&a, &b] {
        sync_on(n);
    }
    // The node says what version it is, beside the command's own.
    let s = state(&a);
    assert_eq!(s["node_version"], s["version"], "{s}");

    let out = a.cli(&["sync", "map", &path(&a.home()), "team", "--home"]);
    assert!(out.contains("Mapped ~ to team."), "{out}");
    // Declared again under the name it has, with or without the flag:
    // nothing to change, and nothing refused.
    let home_path = path(&a.home());
    for again in [&["team", "--home"][..], &["team"], &["Team"], &[]] {
        let args = [&["sync", "map", home_path.as_str()], again].concat();
        let out = a.cli(&args);
        assert!(
            out.contains("is already mapped to team. Nothing changed."),
            "{again:?}: {out}"
        );
    }
    // Under another name, with the flag, it is told to unmap first, and
    // nothing is offered that the node would refuse.
    let said = a.refused(&["sync", "map", home_path.as_str(), "other", "--home"]);
    assert!(
        said.contains(
            "~ is already mapped to team. To sync it under another name, unmap it \
             first: cordelia sync unmap ~"
        ),
        "{said}"
    );
    assert!(!said.contains("other --home"), "{said}");
    // Without the flag the command as typed would be refused again once
    // home was unmapped. So it is told that this is the home directory,
    // and both steps, in order.
    let said = a.refused(&["sync", "map", home_path.as_str(), "other"]);
    assert!(
        said.contains("that is your home directory, and it is already mapped to team."),
        "{said}"
    );
    let (unmap, map) = (
        said.find("cordelia sync unmap ~\n").expect(&said),
        said.find("cordelia sync map ~ other --home").expect(&said),
    );
    assert!(unmap < map, "{said}");
    b.cli(&["sync", "map", &path(&b_dir), "team"]);
    a.cli(&["sync", "map", &path(&a_other), "lab"]);
    b.cli(&["sync", "map", &path(&b_other), "lab"]);
    // Unmapping is advised only when it would help. A request that would
    // be refused once the folder was unmapped is refused for its own
    // reason, and no unmap is offered: for home, and for a folder.
    let notes = path(&a_other);
    let refusals: [(&[&str], &str); 9] = [
        // The home directory's path as a name is `~`, for any folder.
        (&[&notes, &home_path], "is the name of home memory"),
        (&[&home_path, "my team", "--home"], "is not a usable name"),
        (&[&home_path, "my team"], "it cannot sync under the name"),
        (&[&home_path, "lab", "--home"], "is already mapped from"),
        (&[&home_path, "lab"], "it cannot sync under that name"),
        (&[&notes, "Lab Notes"], "is not a usable name"),
        (&[&notes, "~"], "is the name of home memory"),
        (
            &[&notes, "other", "--home"],
            "--home is for the home directory itself",
        ),
        (&[&notes, "team"], "is already mapped from"),
    ];
    for (asked, why) in refusals {
        let args = [&["sync", "map"], asked].concat();
        let said = a.refused(&args);
        assert!(said.contains(why), "{asked:?}: {said}");
        assert!(!said.contains("unmap"), "{asked:?}: {said}");
    }
    // The flag given for another folder: what is said about home memory
    // is said in full.
    let said = a.refused(&["sync", "map", &notes, "other", "--home"]);
    assert!(
        said.contains(
            "--home is for the home directory itself. To sync home memory: \
             cordelia sync home on"
        ),
        "{said}"
    );
    let s = state(&a);
    assert_eq!(mapped_names(&s), ["lab", "team"], "{s}");
    assert_eq!(s["sync"]["home"], true, "{s}");
    assert_eq!(s["sync"]["home_name"], "team", "{s}");

    // Memory written on each arrives on the other.
    std::fs::write(a_mem.join("from_a.md"), "Written in A's home.\n").unwrap();
    wait_for("b's folder gets a's home memory", &all, 120, || {
        (read(&b_mem.join("from_a.md"))?.as_str() == "Written in A's home.\n").then_some(())
    });
    std::fs::write(b_mem.join("from_b.md"), "Written in B's folder.\n").unwrap();
    wait_for("a's home gets b's folder's memory", &all, 120, || {
        (read(&a_mem.join("from_b.md"))?.as_str() == "Written in B's folder.\n").then_some(())
    });

    // Home has one name on a device. Mapping it again with no name changes
    // nothing; another name is refused.
    let out = a.cli(&["sync", "map", &path(&a.home())]);
    assert!(
        out.contains("~ is already mapped to team. Nothing changed."),
        "{out}"
    );
    let said = a.refused(&["sync", "map", &path(&a.home()), "other", "--home"]);
    assert!(said.contains("~ is already mapped to team."), "{said}");
    assert_eq!(mapped_names(&state(&a)), ["lab", "team"]);

    // One word that is a name and also a folder is not unmapped: `lab` is
    // what `~/notes` syncs under, and in the home directory it is also a
    // folder, mapped as something else.
    let a_lab = a.home().join("lab");
    std::fs::create_dir_all(&a_lab).unwrap();
    a.cli(&["sync", "map", &path(&a_lab), "elsewhere"]);
    let out = a.command_in(&a.home(), &["sync", "unmap", "lab"]);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{said}");
    assert!(
        said.contains("cordelia sync unmap ~/lab") && said.contains("cordelia sync unmap ~/notes"),
        "{said}"
    );
    assert_eq!(mapped_names(&state(&a)), ["elsewhere", "lab", "team"]);
    // With a `/` at its end, as a shell completes it, the word is the
    // folder and not the name: the folder is unmapped, and what syncs as
    // `lab` is left alone.
    let out = a.command_in(&a.home(), &["sync", "unmap", "lab/"]);
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{said}");
    assert!(
        said.contains("This device no longer syncs ~/lab (elsewhere)."),
        "{said}"
    );
    assert_eq!(mapped_names(&state(&a)), ["lab", "team"]);
    // And where the folder is not a mapped one, the word names nothing:
    // it says so, with the command for the name.
    let out = a.command_in(&a.home(), &["sync", "unmap", "lab/"]);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{said}");
    assert!(
        said.contains("ends with /, so it names a folder")
            && said.contains("cordelia sync unmap lab"),
        "{said}"
    );
    assert_eq!(mapped_names(&state(&a)), ["lab", "team"]);

    // B syncs its own home as `~`. A is not offered it: its home has a
    // name already, and mapping it as `~` would take it out of `team`.
    b.cli(&["sync", "map", &path(&b.home()), "--home"]);
    let offered = wait_for("a sees that b syncs home memory", &all, 120, || {
        let out = a.cli(&["sync", "status"]);
        out.contains("home memory on this device syncs as team")
            .then_some(out)
    });
    assert!(!offered.contains("cordelia sync map ~ --home"), "{offered}");

    // Turning home memory off stops it, under whatever name it synced, and
    // leaves the other folder syncing.
    let out = a.cli(&["sync", "home", "off"]);
    assert!(out.contains("is not synced on this device"), "{out}");
    let s = state(&a);
    assert_eq!(mapped_names(&s), ["lab"], "{s}");
    assert_eq!(s["sync"]["home"], false, "{s}");
    assert_eq!(s["sync"]["home_name"], "team", "{s}");
    std::fs::write(
        a_mem.join("later.md"),
        "Written after home was turned off.\n",
    )
    .unwrap();
    std::fs::write(
        a_other_mem.join("control.md"),
        "Written at the same time.\n",
    )
    .unwrap();
    wait_for("the other folder still syncs", &all, 120, || {
        read(&b_other_mem.join("control.md")).map(|_| ())
    });
    std::thread::sleep(Duration::from_secs(2 * cordelia_sync::claude::CYCLE_SECS));
    assert_eq!(read(&b_mem.join("later.md")), None);
    // What was found is offered under the name it had, not as `~`, and
    // B's `~` is still not offered.
    let status = a.cli(&["sync", "status"]);
    assert!(
        status
            .lines()
            .any(|l| l.contains("last synced as team") && l.contains("cordelia sync home on")),
        "{status}"
    );
    assert!(!status.contains("cordelia sync map ~ --home"), "{status}");
    assert!(!status.contains("(your other devices sync it)"), "{status}");

    // The name home memory last had can be another folder's by now. A
    // refusal of `map` then does not offer `home on`, which the node
    // would refuse: it says why, and how to map home under a name.
    a.cli(&["sync", "map", &path(&a_lab), "team"]);
    let said = a.refused(&["sync", "map", &path(&a.home())]);
    assert!(
        said.contains("Home memory cannot be put back as team")
            && said.contains("cordelia sync map ~ <name> --home"),
        "{said}"
    );
    assert!(!said.contains("home on"), "{said}");
    a.cli(&["sync", "unmap", &path(&a_lab)]);
    let said = a.refused(&["sync", "map", &path(&a.home())]);
    assert!(said.contains("cordelia sync home on"), "{said}");

    // On again: under the name it had, so into the channel it was in.
    let out = a.cli(&["sync", "home", "on"]);
    assert!(
        out.contains("Home-folder memory syncs on this device, as team."),
        "{out}"
    );
    let s = state(&a);
    assert_eq!(mapped_names(&s), ["lab", "team"], "{s}");
    assert_eq!(s["sync"]["home"], true, "{s}");
    wait_for("b gets what a wrote while home was off", &all, 120, || {
        read(&b_mem.join("later.md")).map(|_| ())
    });

    // `unmap` remembers the name as `home off` does: mapped under another
    // name and unmapped, home comes back under that one. Turning on what
    // is on changes nothing.
    a.cli(&["sync", "unmap", "team"]);
    a.cli(&["sync", "map", &path(&a.home()), "crew", "--home"]);
    a.cli(&["sync", "unmap", "crew"]);
    assert_eq!(state(&a)["sync"]["home_name"], "crew");
    a.cli(&["sync", "home", "on"]);
    let out = a.cli(&["sync", "home", "on"]);
    assert!(out.contains("as crew."), "{out}");
    assert_eq!(mapped_names(&state(&a)), ["crew", "lab"]);

    // Home is unmapped by its folder, as the two steps that `map` gives
    // for a home mapped under another name spell it, and mapped again
    // under the name it had before.
    let out = a.cli(&["sync", "unmap", "~"]);
    assert!(
        out.contains("This device no longer syncs ~ (crew)."),
        "{out}"
    );
    a.cli(&["sync", "map", &path(&a.home()), "team", "--home"]);

    // A home directory that is itself a git repository: Claude Code keeps
    // the memory of every folder in it with home's. Naming one of those
    // folders must not sync home memory; naming home does.
    a.cli(&["sync", "unmap", "team"]);
    assert!(
        Command::new("git")
            .arg("-C")
            .arg(a.home())
            .args(["init", "-q"])
            .output()
            .unwrap()
            .status
            .success()
    );
    let inside = a.home().join("scratch");
    std::fs::create_dir_all(&inside).unwrap();
    let inside = path(&inside);
    let said = a.refused(&["sync", "map", &inside, "scratch"]);
    assert!(
        said.contains("your home directory is a git repository")
            && said.contains("cordelia sync home on"),
        "{said}"
    );
    let said = a.refused(&["sync", "map", &inside, "scratch", "--home"]);
    assert!(said.contains("--home is for the home directory"), "{said}");
    assert_eq!(mapped_names(&state(&a)), ["lab"]);
    let out = a.cli(&["sync", "map", &path(&a.home()), "team", "--home"]);
    assert!(out.contains("Mapped ~ to team."), "{out}");

    // The home directory is now the repository that `~/notes` is in, and
    // both are mapped. Unmapping the folder, by a path that is not the
    // one stored, unmaps the folder and not the repository above it.
    let out = a.command_in(&a.home(), &["sync", "unmap", "notes"]);
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{said}");
    assert!(
        said.contains("This device no longer syncs ~/notes (lab)."),
        "{said}"
    );
    assert_eq!(mapped_names(&state(&a)), ["team"]);
}

/// One edit on one machine against two on the other, made while the two
/// cannot reach each other. The second of the two is at a higher revision
/// than the one, and its chain does not hold the one: it descends from
/// the first of the two, and from the text that both machines had
/// (decision 2026-10-04 §7.3). Both machines end with the later text in
/// the file, and with the one edit in a conflict file beside it.
#[test]
fn an_edit_overtaken_while_apart_is_kept_on_both_machines() {
    let mut relay = node("relay", "relay", None);
    relay.start();
    wait_for("relay healthy", &[&relay], 30, || healthy(&relay));
    let mut a = node("a", "personal", Some(relay.p2p));
    let mut b = node("b", "personal", Some(relay.p2p));
    a.start();
    b.start();
    for n in [&a, &b] {
        wait_for("node healthy", &[&relay, &a, &b], 30, || healthy(n));
        wait_for("connected to the relay", &[&relay, &a, &b], 60, || {
            has_hot_peer(n)
        });
    }
    let a_mem = claude_folder(&a.home(), &a.home());
    let b_mem = claude_folder(&b.home(), &b.home());

    pair(&a, &b, "b", &[&relay, &a, &b]);
    for n in [&a, &b] {
        sync_on(n);
        n.cli(&["sync", "map", &path(&n.home()), "--home"]);
    }
    std::fs::write(a_mem.join("notes.md"), "base\n").unwrap();
    wait_for("b has the file", &[&relay, &a, &b], 120, || {
        (read(&b_mem.join("notes.md")).as_deref() == Some("base\n")).then_some(())
    });

    // The machines are apart: the relay, which is how they meet, is down.
    relay.stop();
    // When home memory was last published from a machine: `Some(None)` if
    // it never was, and `None` if this reading says nothing (a status
    // that could not ask the node has no folders in it). Each edit is
    // waited for, so that two edits are two revisions; and a reading that
    // says nothing is not taken for a change, or the wait would end before
    // the edit was published and two edits could be one revision.
    let published = |n: &Node| -> Option<Option<String>> {
        let state: serde_json::Value = serde_json::from_str(&n.cli(&["status", "--json"])).ok()?;
        let projects = state["sync"]["projects"].as_array()?.clone();
        let home = projects.into_iter().find(|p| p["project"] == "~")?;
        Some(home["last_published_at"].as_str().map(String::from))
    };
    let edit = |n: &Node, mem: &std::path::Path, text: &str| {
        let before = wait_for("when it last published", &[&a, &b], 60, || published(n));
        std::fs::write(mem.join("notes.md"), text).unwrap();
        wait_for("the edit is published", &[&a, &b], 60, || {
            published(n)
                .filter(|now| now.is_some() && *now != before)
                .map(|_| ())
        });
    };
    edit(&b, &b_mem, "from b\n");
    edit(&a, &a_mem, "from a, one\n");
    edit(&a, &a_mem, "from a, two\n");

    // They meet again.
    relay.start();
    wait_for("relay healthy", &[&relay], 30, || healthy(&relay));
    let copies = |mem: &std::path::Path| -> Vec<String> {
        let mut texts: Vec<String> = std::fs::read_dir(mem)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with("notes.conflict-"))
            .filter_map(|name| read(&mem.join(name)))
            .collect();
        texts.sort();
        texts
    };
    wait_for(
        "both have the later text, and the edit it overtook beside it",
        &[&relay, &a, &b],
        180,
        || {
            [&a_mem, &b_mem]
                .iter()
                .all(|mem| {
                    read(&mem.join("notes.md")).as_deref() == Some("from a, two\n")
                        && copies(mem) == ["from b\n"]
                })
                .then_some(())
        },
    );
}

/// What sync replaces or removes on a machine can be put back from that
/// machine (decision 2026-09-30 §4.5b). One machine edits a memory and then
/// deletes it. Each keeps the text that each change replaced there. A
/// restore of the text the edit replaced goes to the other machine as an
/// ordinary edit, and so does its undo; a restore on the machine that did
/// not make the delete brings the memory back on both. Then one machine
/// empties the folder: the other lists what was removed, and restoring
/// those brings every file back on both, with the index that points at
/// them. Records dropped on one machine are gone from it and from no other.
#[test]
fn what_sync_replaced_or_removed_is_put_back_from_either_machine() {
    let mut relay = node("relay", "relay", None);
    relay.start();
    wait_for("relay healthy", &[&relay], 30, || healthy(&relay));
    let mut a = node("a", "personal", Some(relay.p2p));
    let mut b = node("b", "personal", Some(relay.p2p));
    a.start();
    b.start();
    for n in [&a, &b] {
        wait_for("node healthy", &[&relay, &a, &b], 30, || healthy(n));
        wait_for("connected to the relay", &[&relay, &a, &b], 60, || {
            has_hot_peer(n)
        });
    }
    let a_mem = claude_folder(&a.home(), &a.home());
    let b_mem = claude_folder(&b.home(), &b.home());

    pair(&a, &b, "b", &[&relay, &a, &b]);
    for n in [&a, &b] {
        sync_on(n);
        n.cli(&["sync", "map", &path(&n.home()), "--home"]);
    }
    // Both machines hold `name` with `text`, or neither holds it.
    let both = |what: &str, name: &str, text: Option<&str>| {
        wait_for(what, &[&relay, &a, &b], 180, || {
            [&a_mem, &b_mem]
                .iter()
                .all(|mem| read(&mem.join(name)).as_deref() == text)
                .then_some(())
        });
    };
    // What a machine has kept for home memory: the file, the change and the
    // text of each record, sorted.
    let kept = |n: &Node| -> Vec<(String, String, Option<String>)> {
        let listed = n.post("/api/v1/history/list", serde_json::json!({ "of": "~" }));
        let mut records: Vec<(String, String, Option<String>)> = listed["records"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .map(|record| {
                let shown = n.post(
                    "/api/v1/history/show",
                    serde_json::json!({ "id": record["id"] }),
                );
                (
                    record["file"].as_str().unwrap().to_string(),
                    record["change"].as_str().unwrap().to_string(),
                    shown["text"].as_str().map(String::from),
                )
            })
            .collect();
        records.sort();
        records
    };
    let record = |file: &str, change: &str, text: Option<&str>| {
        (file.to_string(), change.to_string(), text.map(String::from))
    };
    // The id of the record a machine has of `change`, keeping `text`.
    let id_of = |n: &Node, change: &str, text: &str| -> Option<String> {
        let listed = n.post("/api/v1/history/list", serde_json::json!({ "of": "~" }));
        listed["records"].as_array()?.iter().find_map(|record| {
            let id = record["id"].as_str()?;
            let shown = n.post("/api/v1/history/show", serde_json::json!({ "id": id }));
            (record["change"] == change && shown["text"] == text).then(|| id.to_string())
        })
    };
    // The ids that `--removed` offers to put back, as a person would copy
    // them from its last line.
    let removed = |n: &Node| -> Vec<String> {
        let listed = n.cli(&["history", "~", "--removed"]);
        listed
            .lines()
            .find_map(|line| line.strip_prefix("To put them all back: cordelia restore "))
            .map(|ids| ids.split_whitespace().map(String::from).collect())
            .unwrap_or_default()
    };

    // One machine writes a memory and then edits it.
    std::fs::write(a_mem.join("notes.md"), "one\n").unwrap();
    both("both have the memory", "notes.md", Some("one\n"));
    std::fs::write(a_mem.join("notes.md"), "two\n").unwrap();
    both("both have the edit", "notes.md", Some("two\n"));
    // Each has the text that the edit replaced: where it was made, as the
    // channel's version, and on the other, as the file it replaced there.
    // (A record is made final a moment after the file is replaced.)
    wait_for(
        "each has kept what the edit replaced",
        &[&relay, &a, &b],
        60,
        || {
            let on_a = [record("notes.md", "edited_here", Some("one\n"))];
            let on_b = [
                record("notes.md", "arrived", None),
                record("notes.md", "pulled", Some("one\n")),
            ];
            (kept(&a) == on_a && kept(&b) == on_b).then_some(())
        },
    );

    // The other machine puts back the text that the edit replaced there.
    // Its folder syncs, and the command says so: the restored file goes to
    // the first machine as an ordinary edit.
    let before = id_of(&b, "pulled", "one\n").expect("the record of what was pulled over");
    let said = b.cli(&["restore", &before]);
    assert!(said.contains("It goes to your other devices"), "{said}");
    both("the restored text is on both", "notes.md", Some("one\n"));
    // And undoes it, by the id the restore gave: the record of what the
    // restore replaced.
    let undo = said
        .lines()
        .find_map(|line| line.trim().strip_prefix("To undo: cordelia restore "))
        .expect("the restore says how to undo it")
        .to_string();
    assert_eq!(id_of(&b, "restored", "two\n"), Some(undo.clone()));
    b.cli(&["restore", &undo]);
    both("the edit is back on both", "notes.md", Some("two\n"));

    // It deletes the memory, and the other machine's file goes.
    std::fs::remove_file(a_mem.join("notes.md")).unwrap();
    both("the memory is gone from both", "notes.md", None);
    wait_for(
        "each has kept what the delete removed",
        &[&relay, &a, &b],
        60,
        || {
            (kept(&a).contains(&record("notes.md", "deleted_here", Some("two\n")))
                && kept(&b).contains(&record("notes.md", "removed", Some("two\n"))))
            .then_some(())
        },
    );
    // A restore on the machine that did not make the delete brings it back
    // on both.
    let ids = removed(&b);
    assert_eq!(ids.len(), 1, "{ids:?}");
    b.cli(&["restore", &ids[0]]);
    both("the memory is back on both", "notes.md", Some("two\n"));

    // An index that points at the memory, and then the folder is emptied
    // on one machine.
    let index = "- [Notes](notes.md) what was noted\n";
    std::fs::write(a_mem.join("MEMORY.md"), index).unwrap();
    both("both have the index", "MEMORY.md", Some(index));
    for name in ["notes.md", "MEMORY.md"] {
        std::fs::remove_file(a_mem.join(name)).unwrap();
    }
    both("the memory is gone from both", "notes.md", None);
    both("the index is gone from both", "MEMORY.md", None);
    // The other machine lists what was removed, and puts it all back.
    let ids = wait_for("both removals are listed", &[&relay, &a, &b], 60, || {
        Some(removed(&b)).filter(|ids| ids.len() == 2)
    });
    let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
    b.cli(&[&["restore"], ids.as_slice()].concat());
    both("the memory is back on both", "notes.md", Some("two\n"));
    both("the index is back on both", "MEMORY.md", Some(index));

    // Records dropped on one machine are gone from it, and stay on the
    // other. Those of another file stay too.
    let of = |n: &Node, file: &str| kept(n).iter().filter(|r| r.0 == file).count();
    // (A record is made final a moment after its file is written, so a
    // machine may come to list one more than it did: none fewer.)
    let (notes_on_a, index_on_b) = (of(&a, "notes.md"), of(&b, "MEMORY.md"));
    assert!(of(&b, "notes.md") > 0 && notes_on_a > 0 && index_on_b > 0);
    let said = b.cli(&["history", "drop", "~", "notes.md"]);
    assert!(said.contains("records from this device"), "{said}");
    assert_eq!(of(&b, "notes.md"), 0);
    assert!(of(&b, "MEMORY.md") >= index_on_b);
    assert!(of(&a, "notes.md") >= notes_on_a);
    assert_eq!(read(&b_mem.join("notes.md")).as_deref(), Some("two\n"));
}

/// Local history is set up as the configuration says: how long a record
/// is kept, how much is kept, and whether anything is. A node told to
/// keep nothing removes what it had kept.
#[test]
fn local_history_is_kept_as_the_configuration_says() {
    let mut n = node("alone", "personal", None);
    let path = n.config();
    let config = std::fs::read_to_string(&path).unwrap();
    let with = |history: &str| std::fs::write(&path, format!("{config}\n{history}")).unwrap();
    with("[history]\ndays = 7\nmax_bytes = 123456\n");
    n.start();
    wait_for("node healthy", &[&n], 30, || healthy(&n));
    let listed = n.post("/api/v1/history/list", serde_json::json!({}));
    assert_eq!(listed["on"], true, "{listed}");
    assert_eq!(
        (&listed["days"], &listed["max_bytes"]),
        (&serde_json::json!(7), &serde_json::json!(123456))
    );
    let kept = n.data_dir().join("history");
    assert!(kept.is_dir());
    // A drop that leaves something behind says so, and fails. (A
    // directory under a record's name cannot be removed as a file.)
    let stuck = kept.join("00000000000abc");
    std::fs::create_dir(&stuck).unwrap();
    let said = n.refused(&["history", "drop", "--all"]);
    assert!(said.contains("1 records could not be removed"), "{said}");
    assert!(stuck.is_dir());
    std::fs::remove_dir(&stuck).unwrap();
    assert!(
        n.cli(&["history", "drop", "--all"])
            .contains("Dropped all history")
    );
    n.stop();

    with("[history]\ndays = 0\n");
    n.start();
    wait_for("node healthy", &[&n], 30, || healthy(&n));
    let listed = n.post("/api/v1/history/list", serde_json::json!({}));
    assert_eq!(listed["on"], false, "{listed}");
    assert!(!kept.exists());
    assert!(n.cli(&["history"]).contains("History is off"));
}

/// One machine deletes a memory and its line in the index while the other,
/// apart, edits the memory. An edit beats a delete, so the file comes back
/// on both. A minute of looks later the machine that deleted it puts its
/// line back, and both end with the file and its line (decision 2026-09-30
/// §4.5). With `restart`, the node that deleted is stopped and started
/// between the delete and the reunion: what it wrote down is in its
/// database, and the minute starts when it is up.
///
/// It waits the real minute: nothing sets a node's clock from outside.
fn a_memory_deleted_with_its_line_comes_back_listed(restart: bool) {
    let mut relay = node("relay", "relay", None);
    relay.start();
    wait_for("relay healthy", &[&relay], 30, || healthy(&relay));
    let mut a = node("a", "personal", Some(relay.p2p));
    let mut b = node("b", "personal", Some(relay.p2p));
    a.start();
    b.start();
    for n in [&a, &b] {
        wait_for("node healthy", &[&relay, &a, &b], 30, || healthy(n));
        wait_for("connected to the relay", &[&relay, &a, &b], 60, || {
            has_hot_peer(n)
        });
    }
    let a_mem = claude_folder(&a.home(), &a.home());
    let b_mem = claude_folder(&b.home(), &b.home());

    pair(&a, &b, "b", &[&relay, &a, &b]);
    for n in [&a, &b] {
        sync_on(n);
        n.cli(&["sync", "map", &path(&n.home()), "--home"]);
    }
    let line = "- [Notes](notes.md) what was noted\n";
    let other = "- [Other](other.md) the other one\n";
    std::fs::write(a_mem.join("notes.md"), "base\n").unwrap();
    std::fs::write(a_mem.join("other.md"), "x\n").unwrap();
    std::fs::write(a_mem.join("MEMORY.md"), format!("{line}{other}")).unwrap();
    wait_for(
        "b has the memory and the index",
        &[&relay, &a, &b],
        120,
        || {
            let index = read(&b_mem.join("MEMORY.md"));
            let listed = index.is_some_and(|index| index.contains(line.trim_end()));
            (listed && read(&b_mem.join("notes.md")).is_some()).then_some(())
        },
    );

    // The machines are apart: the relay, which is how they meet, is down.
    relay.stop();
    let published = |n: &Node| -> Option<Option<String>> {
        let state: serde_json::Value = serde_json::from_str(&n.cli(&["status", "--json"])).ok()?;
        let projects = state["sync"]["projects"].as_array()?.clone();
        let home = projects.into_iter().find(|p| p["project"] == "~")?;
        Some(home["last_published_at"].as_str().map(String::from))
    };
    let publishes = |n: &Node, change: &dyn Fn()| {
        let before = wait_for("when it last published", &[&a, &b], 60, || published(n));
        change();
        wait_for("the change is published", &[&a, &b], 60, || {
            published(n)
                .filter(|now| now.is_some() && *now != before)
                .map(|_| ())
        });
    };
    // One machine deletes the memory, and then its line: two publishes,
    // well inside the hour.
    publishes(&a, &|| {
        std::fs::remove_file(a_mem.join("notes.md")).unwrap()
    });
    publishes(&a, &|| {
        std::fs::write(a_mem.join("MEMORY.md"), other).unwrap()
    });
    // The other, which has heard of neither, edits the memory.
    publishes(&b, &|| {
        std::fs::write(b_mem.join("notes.md"), "from b\n").unwrap()
    });

    if restart {
        a.stop();
        a.start();
        wait_for("a is up again", &[&a], 30, || healthy(&a));
    }

    // They meet again.
    relay.start();
    wait_for("relay healthy", &[&relay], 30, || healthy(&relay));
    let listed_once = |mem: &std::path::Path| {
        let index = read(&mem.join("MEMORY.md")).unwrap_or_default();
        index.lines().filter(|l| *l == line.trim_end()).count() == 1
            && index.contains(other.trim_end())
    };
    wait_for(
        "both have the memory, and its line once",
        &[&relay, &a, &b],
        300,
        || {
            [&a_mem, &b_mem]
                .iter()
                .all(|mem| {
                    read(&mem.join("notes.md")).as_deref() == Some("from b\n") && listed_once(mem)
                })
                .then_some(())
        },
    );
    // The line went back at the end of the index, on the machine that
    // had removed it.
    assert_eq!(
        read(&a_mem.join("MEMORY.md")).as_deref(),
        Some(format!("{other}{line}").as_str())
    );
}

#[test]
fn the_line_of_a_memory_that_comes_back_is_put_back_on_both_machines() {
    a_memory_deleted_with_its_line_comes_back_listed(false);
}

#[test]
fn the_line_of_a_memory_that_comes_back_is_put_back_after_a_restart() {
    a_memory_deleted_with_its_line_comes_back_listed(true);
}

/// Connect to `relay` as any node may, under `key`. The connection lasts
/// as long as what is returned is kept.
async fn client_of(
    relay: &Node,
    key: Arc<cordelia_crypto::identity::NodeIdentity>,
) -> (
    cordelia_network::connection::ConnectionManager,
    quinn::Connection,
) {
    use cordelia_network::{connection, transport};
    let endpoint = transport::create_endpoint(&key, "127.0.0.1:0".parse().unwrap()).unwrap();
    let port = endpoint.local_addr().unwrap().port();
    let mut manager =
        connection::ConnectionManager::new(key, endpoint, vec!["personal".into()], port);
    let relay_id = manager
        .connect_to(format!("127.0.0.1:{}", relay.p2p).parse().unwrap())
        .await
        .expect("the client connects, as any node may");
    let conn = manager.get_connection(&relay_id).unwrap().clone();
    (manager, conn)
}

/// A stand-in for a relay that asks. It answers a device's handshake as a
/// relay does, and hands the test each connection a device makes to it, so
/// that the test can ask the device what a relay asks. Whatever the device
/// sends it is dropped unanswered.
fn relay_that_asks() -> (u16, std::sync::mpsc::Receiver<quinn::Connection>) {
    use cordelia_network::{connection, transport};
    let identity = Arc::new(cordelia_crypto::identity::NodeIdentity::generate().unwrap());
    let endpoint = transport::create_endpoint(&identity, "127.0.0.1:0".parse().unwrap()).unwrap();
    let port = endpoint.local_addr().unwrap().port();
    let manager =
        connection::ConnectionManager::new(identity, endpoint.clone(), vec!["relay".into()], port);
    let ctx = manager.connect_context();
    let (made, connections) = std::sync::mpsc::channel();
    tokio::spawn(async move {
        let _manager = manager; // keeps the endpoint's context alive
        while let Some(incoming) = endpoint.accept().await {
            let (ctx, made) = (ctx.clone(), made.clone());
            tokio::spawn(async move {
                let Ok(outcome) = connection::inbound_accept(&ctx, incoming).await else {
                    return;
                };
                let _ = made.send(outcome.conn.clone());
                while let Ok(streams) = outcome.conn.accept_bi().await {
                    drop(streams);
                }
            });
        }
    });
    (port, connections)
}

/// A stand-in for a relay that speaks only a later version of the protocol: it
/// answers each handshake as a relay of this version answers a version that it
/// does not have, and closes once the refusal is there. Its port, and its key.
fn relay_of_a_later_version() -> (u16, String) {
    use cordelia_network::messages::{HandshakeAccept, WireMessage};
    use cordelia_network::{codec, transport};
    let identity = cordelia_crypto::identity::NodeIdentity::generate().unwrap();
    let endpoint = transport::create_endpoint(&identity, "127.0.0.1:0".parse().unwrap()).unwrap();
    let port = endpoint.local_addr().unwrap().port();
    let refusal = WireMessage::HandshakeAccept(HandshakeAccept {
        version: 0,
        node_id: identity.public_key().to_vec(),
        timestamp: 0,
        channel_digest: vec![0; 32],
        channel_count: 0,
        roles: vec!["relay".into()],
        reject_reason: Some("incompatible version range".into()),
        p2p_port: port,
    });
    let key = cordelia_crypto::bech32::encode_public_key(&identity.public_key()).unwrap();
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let refusal = refusal.clone();
            tokio::spawn(async move {
                let conn = incoming.await.ok()?;
                let (mut send, mut recv) = conn.accept_bi().await.ok()?;
                codec::read_protocol_byte(&mut recv).await.ok()?;
                codec::read_handshake_frame(&mut recv).await.ok()?;
                codec::write_frame(&mut send, &refusal).await.ok()?;
                send.finish().ok()?;
                send.stopped().await.ok()
            });
        }
    });
    (port, key)
}

/// **Where a relay and a device speak no version that both know, the device
/// says so, and what to do** (decision 2026-12-24 (no clean break), rule 8). A
/// device, which follows no phrase and maps no folder, is set up with a relay
/// that speaks only a later version. `cordelia status` says it, amber, and so
/// does the relay's line in `cordelia peers`. The relay is not one that comes
/// with Cordelia, so the update can be the relay's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_relay_of_a_later_version_is_said_in_the_status_and_in_its_line() {
    let (port, key) = relay_of_a_later_version();
    let mut device = node_with_relays(
        "laptop",
        "personal",
        &[(format!("127.0.0.1:{port}"), Some(key))],
    );
    device.start();
    says_that_its_relay_runs_another_version(&device, port);
}

/// `device`, whose one relay is at `port` and runs a version that it cannot
/// use, says so.
fn says_that_its_relay_runs_another_version(device: &Node, port: u16) {
    wait_for("device healthy", &[device], 30, || healthy(device));
    let apart = "run versions that do not work together. Update Cordelia on this device, or on \
                 the relay.";
    let says = format!("127.0.0.1:{port} and this device {apart}");
    let status = wait_for("the status says it", &[device], 60, || {
        let status: serde_json::Value =
            serde_json::from_str(&device.cli(&["status", "--json"])).unwrap();
        let says = format!("memory: {says}");
        let holds = status["holds"].as_array()?;
        holds
            .iter()
            .any(|holds| holds["what"] == "relay_version" && holds["says"] == says.as_str())
            .then_some(status.clone())
    });
    assert_eq!(status["level"], "amber", "{status}");
    let line = format!("This relay and this device {apart}");
    for (said, says) in [
        (device.cli(&["peers"]), line),
        (device.cli(&["status"]), says),
    ] {
        assert!(said.contains(&says), "{said}");
        assert!(!said.contains("handshake"), "{said}");
    }
}

/// What a node of alpha.19 that carries the older kind of channel asks
/// and sends of it, asked of the node at the other end of `conn` (decision
/// 2026-11-10 (older kind), rule 7): a sync of `channel` (0x05) is answered
/// at once with nothing, no channel and nothing in the one asked for; a
/// push (0x06) and an announcement (0x04), each a frame of raw bytes after
/// the protocol byte, are refused at once. The connection stays, and the
/// node says why in its log, for debugging.
async fn asked_of_the_older_kind_answers_nothing(
    n: &Node,
    conn: &quinn::Connection,
    channel: &str,
) {
    use cordelia_network::messages::Protocol;
    let asked = asks_a_sync_of_the_older_kind(conn, channel).await;
    let nothing = asked
        .as_ref()
        .is_some_and(|(listed, page)| listed.is_empty() && page.items.is_empty() && !page.has_more);
    assert!(
        nothing,
        "{} answered a sync of the older kind: {asked:?}",
        n.name
    );
    for older in [Protocol::ItemPush, Protocol::ChannelAnnounce] {
        assert!(
            refuses_at_once(conn, older).await,
            "{} did not refuse a stream of {older:?} at once",
            n.name
        );
    }
    assert!(
        conn.close_reason().is_none(),
        "{} closed the connection",
        n.name
    );
    wait_for("the node says why", &[n], 30, || {
        let log = without_colour(&std::fs::read_to_string(n.log()).ok()?);
        let refused = |stream: &str| {
            log.lines().any(|line| {
                line.contains("refused: no node carries a channel of the older kind")
                    && line.contains(&format!("protocol=\"{stream}\""))
            })
        };
        let answered = log.contains("answered a sync of the older kind with nothing");
        (answered && refused("item_push") && refused("channel_announce")).then_some(())
    });
}

/// A device answers its relay with nothing of a channel of the older
/// kind: no node of this version carries one (decision 2026-11-10 (older kind), rule 7). The
/// test is the relay: it asks the device which channels it holds, and for
/// that channel's entries by its ID, as a device that holds no such
/// channel would be answered (decision 2026-10-04 §10.1); and it pushes
/// the device a frame, and announces one, of the older kind, each refused
/// at once. On the same connection the device does answer its relay on a
/// stream that it serves.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_answers_its_relay_with_nothing_of_a_swarm_channel() {
    let (port, connections) = relay_that_asks();
    let mut a = node("asked-canary", "personal", Some(port));
    a.start();
    wait_for("node healthy", &[&a], 30, || healthy(&a));
    wait_for("connected to the relay", &[&a], 60, || has_hot_peer(&a));

    // The control: the device answers its relay on a stream that it does
    // serve.
    let mut conn = connections
        .recv_timeout(Duration::from_secs(30))
        .expect("the device connected to its relay");
    wait_for("the device answers its relay", &[&a], 60, || {
        // The latest connection, if the device has made another.
        while let Ok(newer) = connections.try_recv() {
            conn = newer;
        }
        answers_a_request_for_peers(&conn)
    });

    asked_of_the_older_kind_answers_nothing(&a, &conn, OLDER_GROUP).await;
    assert!(answers_a_request_for_peers(&conn).is_some());

    // `cordelia channels` says nothing of it: on a personal node it lists
    // the names that the device holds.
    assert_eq!(older_items_held(&a), 0);
    let channels = a.cli(&["channels"]);
    assert!(!channels.contains(OLDER_GROUP), "{channels}");
}

/// A relay answers what is asked of the older kind with nothing, as a
/// device does (decision 2026-11-10 (older kind), rule 7). A client asks it which channels it holds and for that
/// channel's entries, and is answered with nothing; it pushes a frame of
/// the older kind, and announces one, and each is refused at once. Nothing
/// is stored, and the client is still served on a stream of the relay's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_answers_nothing_of_the_older_kind_and_takes_none_of_it() {
    let mut relay = node("relay", "relay", None);
    relay.start();
    wait_for("relay healthy", &[&relay], 30, || healthy(&relay));
    let key = Arc::new(cordelia_crypto::identity::NodeIdentity::generate().unwrap());
    let (_manager, conn) = client_of(&relay, key).await;
    wait_for("the relay answers the client", &[&relay], 30, || {
        answers_a_request_for_peers(&conn)
    });

    asked_of_the_older_kind_answers_nothing(&relay, &conn, OLDER_GROUP).await;
    assert!(answers_a_request_for_peers(&conn).is_some());
    assert_eq!(older_items_held(&relay), 0);
}

/// Whether the node at the other end of `conn` answers a request for
/// peers, within five seconds: a stream that every node serves.
fn answers_a_request_for_peers(conn: &quinn::Connection) -> Option<()> {
    tokio::task::block_in_place(|| {
        tokio::runtime::Handle::current().block_on(async {
            let asked = async {
                let (mut send, mut recv) = conn.open_bi().await.ok()?;
                let mut stream = tokio::io::join(&mut recv, &mut send);
                cordelia_network::peer_sharing::request_peers(&mut stream, 8)
                    .await
                    .ok()
                    .map(|_| ())
            };
            tokio::time::timeout(Duration::from_secs(5), asked)
                .await
                .ok()
                .flatten()
        })
    })
}

// ── Beside alpha.23 (decision 2026-12-16 (post-quantum seals)) ──────

/// A node of alpha.23 is refused at the handshake, both ways (decision
/// 2026-12-16 (post-quantum seals), rules 9 to 12; alpha.23 as
/// `CORDELIA_TEST_BINARY_BEFORE`). A person's laptop and desktop and a
/// relay run alpha.23, the desktop added by the laptop, with sync on. The
/// relay and the laptop start on this build, and the laptop lists a second
/// relay, of alpha.23; the desktop goes on on alpha.23. The desktop dials
/// the relay of this build, and the laptop the relay of alpha.23: each
/// relay refuses the other version, `incompatible version range`, and
/// closes the connection, so neither connects there, and no hybrid seal is
/// ever handed to the desktop. It reaches no relay: its
/// status is `memory offline`, then amber, `memory: no relay for <n>
/// minutes`. The laptop reaches the relay of this build, is red until its
/// person renews, and names the desktop, which has not updated.
#[test]
fn a_node_of_alpha_23_is_refused_at_the_handshake() {
    let Some(before) = binary_before() else {
        return;
    };
    // Not this build, told by its bytes (TESTING.md).
    assert_ne!(
        std::fs::read(&before).unwrap(),
        std::fs::read(BIN).unwrap(),
        "the version before is this build: {}",
        before.display()
    );
    let mut relay = relay_made_by(before.clone());
    relay.start();
    wait_for("relay healthy", &[&relay], 30, || healthy(&relay));
    let mut laptop = node_run_by(before.clone(), "laptop", relay.p2p);
    let mut desktop = node_run_by(before.clone(), "desktop", relay.p2p);
    laptop.start();
    desktop.start();
    for n in [&laptop, &desktop] {
        wait_for("device healthy", &[&relay, n], 30, || healthy(n));
        wait_for("the device reaches its relay", &[&relay, n], 60, || {
            has_hot_peer(n)
        });
    }
    makes_a_phrase(&laptop, "laptop");
    adds(&laptop, &desktop, "desktop");
    has_applied(&desktop, 1, &[&relay, &laptop, &desktop]);
    // The desktop syncs a folder, so that its status says what it lacks.
    let notes = desktop.home().join("notes");
    std::fs::create_dir_all(&notes).unwrap();
    desktop.cli(&[
        "sync",
        "claude",
        "--dir",
        &path(&desktop.home().join(".claude")),
    ]);
    desktop.cli(&["sync", "map", &path(&notes), NAME]);

    // The relay and the laptop start on this build, and the laptop lists
    // a relay of alpha.23 besides.
    laptop.stop();
    relay.stop();
    let mut older = relay_made_by(before);
    older.start();
    wait_for("the relay of alpha.23 healthy", &[&older], 30, || {
        healthy(&older)
    });
    laptop.add_relay(&format!("127.0.0.1:{}", older.p2p), Some(&key_of(&older)));
    relay.bin = None;
    laptop.bin = None;
    relay.start();
    wait_for("relay healthy on this build", &[&relay], 30, || {
        healthy(&relay)
    });
    laptop.start();
    let all = [&relay, &older, &laptop, &desktop];
    wait_for("laptop healthy on this build", &all, 30, || {
        healthy(&laptop)
    });
    wait_for(
        "the laptop reaches the relay of this build",
        &all,
        60,
        || has_hot_peer(&laptop),
    );

    // Each is refused, both ways, and connects nowhere across: the relay
    // that is dialled refuses the version, and closes the connection.
    let refused = |relay: &Node, by: &Node| {
        let key = cordelia_crypto::bech32::decode_public_key(&key_of(by)).unwrap();
        let begun = hex::encode(key);
        let log = without_colour(&std::fs::read_to_string(relay.log()).unwrap_or_default());
        let mut lines = log.lines();
        lines.find(|line| line.contains("starting app handshake") && line.contains(&begun))?;
        lines
            .any(|line| {
                line.contains("inbound accept failed")
                    && line.contains("incompatible version range")
            })
            .then_some(())
    };
    wait_for(
        "the relay of this build refuses the desktop",
        &all,
        120,
        || refused(&relay, &desktop),
    );
    wait_for(
        "the relay of alpha.23 refuses the laptop",
        &all,
        120,
        || refused(&older, &laptop),
    );
    for n in [&desktop, &laptop] {
        let log = without_colour(&std::fs::read_to_string(n.log()).unwrap());
        assert!(
            log.lines()
                .any(|line| line.contains("outbound connect failed")
                    && line.contains("handshake error")),
            "{}",
            n.name
        );
    }
    let hot_with = |n: &Node, key: &str| {
        let peers = n.get("/api/v1/peers").unwrap_or_default();
        peers["peers"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|peer| peer["key"] == key && peer["state"] == "hot")
    };
    assert!(!has_hot_peer(&desktop).is_some());
    assert!(!hot_with(&laptop, &key_of(&older)));
    assert!(!hot_with(&relay, &key_of(&desktop)));
    assert!(!hot_with(&older, &key_of(&laptop)));

    // The desktop reaches no relay: offline, then amber.
    let status = |n: &Node| -> serde_json::Value {
        serde_json::from_str(&n.cli(&["status", "--json"])).unwrap()
    };
    assert_eq!(status(&desktop)["state"], "offline", "{}", status(&desktop));
    wait_for("the desktop says it has no relay", &all, 420, || {
        let line = desktop.cli(&["status", "--line"]);
        line.contains("memory: no relay for ").then_some(())
    });

    // The desktop reads why it is refused, as the relay of this build closes the
    // connection only once the refusal is there (decision 2026-12-24 (no clean
    // break), rule 8). A relay of alpha.23 closes it at once, so what the
    // laptop reads of its refusal is not asserted.
    wait_for("the desktop reads why it is refused", &all, 120, || {
        let peers = desktop.cli(&["peers"]);
        peers.contains("incompatible version range").then_some(())
    });

    // The laptop is red until its person renews, and names the desktop.
    let holds = |n: &Node| -> Vec<(String, String)> {
        status(n)["holds"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|holds| {
                let text = |key: &str| holds[key].as_str().unwrap_or_default().to_string();
                (text("what"), text("says"))
            })
            .collect()
    };
    let not_updated = format!(
        "memory: {} is not updated yet",
        named_in_a_line(&desktop, "desktop")
    );
    wait_for(
        "the laptop is red, and names the desktop",
        &all,
        120,
        || {
            let holds = holds(&laptop);
            (holds.contains(&(
                "update".to_string(),
                "memory: to finish the update, run cordelia renew".to_string(),
            )) && holds.contains(&("not_updated".to_string(), not_updated.clone())))
            .then_some(())
        },
    );
}

// ── A device's relays and its connections (decision 2026-10-17) ─────

/// How long each relay a device lists in `cordelia peers --json` has been
/// connected, by its key: those it is connected to now.
fn connected_secs(n: &Node) -> std::collections::HashMap<String, u64> {
    let out = n.command(&["peers", "--json"]);
    let said: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_default();
    let peers = said["peers"].as_array().cloned().unwrap_or_default();
    peers
        .iter()
        .filter_map(|peer| {
            Some((
                peer["key"].as_str()?.to_string(),
                peer["connected_secs"].as_u64()?,
            ))
        })
        .collect()
}

/// A device keeps every relay it is set up with through churn (decision
/// 2026-10-17 §2). It is set up with four relays of the test's own, is
/// connected to all four, and churns every two seconds. The fourth stops,
/// so a peer of the device's is cold, which is when churn closes a warm
/// peer. Through six churn intervals the device stays connected to the
/// other three, on the connections it had: each has been connected for
/// about as long as the test waited, or longer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_keeps_every_relay_it_is_set_up_with_through_churn() {
    const CHURN_SECS: u64 = 2;
    const WAITED_SECS: u64 = 6 * CHURN_SECS;
    let mut relays = [
        node("relay-one", "relay", None),
        node("relay-two", "relay", None),
        node("relay-three", "relay", None),
        node("relay-four", "relay", None),
    ];
    for relay in relays.iter_mut() {
        relay.start();
    }
    for relay in &relays {
        wait_for("relay healthy", &[relay], 30, || healthy(relay));
    }
    let set_up: Vec<(String, Option<String>)> = relays
        .iter()
        .map(|relay| (format!("127.0.0.1:{}", relay.p2p), Some(key_of(relay))))
        .collect();
    let mut laptop = node_with_relays("laptop", "personal", &set_up);
    laptop.churn_every_secs(CHURN_SECS);
    laptop.start();
    let connected = |n: &Node| -> Vec<bool> {
        relays_of(n)
            .iter()
            .map(|relay| relay["state"] == "connected")
            .collect()
    };
    wait_for("node healthy", &[&laptop], 30, || healthy(&laptop));
    wait_for(
        "the device is connected to its four relays",
        &[&laptop],
        60,
        || (connected(&laptop) == [true; 4]).then_some(()),
    );

    let four = key_of(&relays[3]);
    relays[3].stop();
    wait_for(
        "the fourth relay is gone from the device's peers",
        &[&laptop],
        60,
        || (!connected_secs(&laptop).contains_key(&four)).then_some(()),
    );
    let since = Instant::now();
    while since.elapsed() < Duration::from_secs(WAITED_SECS) {
        assert_eq!(
            connected(&laptop)[..3],
            [true; 3],
            "a relay the device is set up with is not connected\n{}",
            laptop.log_tail()
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let secs = connected_secs(&laptop);
    for relay in &relays[..3] {
        let for_secs = secs.get(&key_of(relay)).copied().unwrap_or(0);
        assert!(
            for_secs >= WAITED_SECS - CHURN_SECS,
            "{} has been connected for {for_secs}s only: churn closed it\n{}",
            relay.name,
            laptop.log_tail()
        );
    }
}

/// Two relays a device is set up with resolve to one address, each given
/// a key of its own (decision 2026-10-17 §1). Only the relay's own key
/// answers there. The one that was given the other key is kept, and is
/// listed with the wrong key; the other is connected, and stays so on
/// one connection: the device does not dial the address again for the
/// relay whose key is wrong. The relay counts the connections it took
/// from the device: one, where each dial again would have been another,
/// in place of the first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_relays_at_one_address_are_each_kept_and_the_wrong_key_is_its_own() {
    the_wrong_key_is_its_own("localhost").await;
}

/// So it is where the one with the wrong key has an IPv6 address besides,
/// where nothing answers (decision 2026-12-31, rules 3 and 9): it is dialled
/// there, and stays listed with the wrong key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wrong_key_at_a_shared_address_is_said_beside_an_address_of_its_own() {
    the_wrong_key_is_its_own(name_of_both()).await;
}

/// Two relays at one address, the one with the wrong key under the name
/// `named`.
async fn the_wrong_key_is_its_own(named: &str) {
    const WAITED_SECS: u64 = 12;
    let mut relay = node("relay", "relay", None);
    relay.start();
    wait_for("relay healthy", &[&relay], 30, || healthy(&relay));
    let identity = cordelia_crypto::identity::NodeIdentity::generate().unwrap();
    let another = cordelia_crypto::bech32::encode_public_key(&identity.public_key()).unwrap();
    // The one with the wrong key first: it is the one dialled first.
    let wrong = format!("{named}:{}", relay.p2p);
    let right = format!("127.0.0.1:{}", relay.p2p);
    let mut laptop = node_with_relays(
        "laptop",
        "personal",
        &[
            (wrong.clone(), Some(another)),
            (right.clone(), Some(key_of(&relay))),
        ],
    );
    laptop.start();
    let all = [&relay, &laptop];
    wait_for("node healthy", &all, 30, || healthy(&laptop));
    let stands = |n: &Node| -> Vec<(String, String)> {
        relays_of(n)
            .iter()
            .map(|r| {
                let host = r["host"].as_str().unwrap_or_default().to_string();
                (host, r["state"].as_str().unwrap_or_default().to_string())
            })
            .collect()
    };
    let expected = vec![
        (wrong.clone(), "wrong key".to_string()),
        (right.clone(), "connected".to_string()),
    ];
    wait_for("each relay is listed as it stands", &all, 60, || {
        (stands(&laptop) == expected).then_some(())
    });
    tokio::time::sleep(Duration::from_secs(WAITED_SECS)).await;
    assert_eq!(stands(&laptop), expected);
    assert_eq!(
        inbound_connections(&relay),
        1,
        "the device dialled the relay again\n{}",
        laptop.log_tail()
    );
}

/// How many connections a relay has taken from its peers, as its log
/// says.
fn inbound_connections(relay: &Node) -> usize {
    let log = std::fs::read_to_string(relay.log()).unwrap_or_default();
    log.lines()
        .filter(|line| line.contains("accepted inbound connection"))
        .count()
}

/// One relay set up under two names given its key is one relay (decision
/// 2026-10-17 §1). A device is set up with one relay of the test's own,
/// under two names, each given its key. It is listed under the first as
/// connected, and under the second as the same relay. The device counts
/// one relay, and paces and passes it once: the relays that its person's
/// view lists are one, and that one holds the latest change. The relay
/// took one connection from it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_relay_under_two_names_is_counted_and_paced_once() {
    let mut relay = node("relay", "relay", None);
    relay.start();
    wait_for("relay healthy", &[&relay], 30, || healthy(&relay));
    let first = format!("127.0.0.1:{}", relay.p2p);
    let again = format!("localhost:{}", relay.p2p);
    let mut laptop = node_with_relays(
        "laptop",
        "personal",
        &[
            (first.clone(), Some(key_of(&relay))),
            (again.clone(), Some(key_of(&relay))),
        ],
    );
    laptop.start();
    let all = [&relay, &laptop];
    wait_for("node healthy", &all, 30, || healthy(&laptop));
    makes_a_phrase(&laptop, "laptop");
    let expected = vec![
        (first.clone(), "connected".to_string()),
        (again.clone(), "same relay".to_string()),
    ];
    wait_for("each name is listed as it stands", &all, 60, || {
        (listed_relays(&laptop) == expected).then_some(())
    });
    // The device's own list of its relays: what it counts, paces and
    // passes, and says holds the latest change.
    let counted = wait_for("the relay holds the latest change", &all, 60, || {
        let seen = person_of(&laptop);
        let relays = seen["relays"].as_array()?.clone();
        (!relays.is_empty() && relays.iter().all(|relay| relay["holds_latest"] == true))
            .then_some(relays)
    });
    let names: Vec<&str> = counted.iter().filter_map(|r| r["relay"].as_str()).collect();
    assert_eq!(names, [first.as_str()], "{counted:?}");
    assert_eq!(listed_relays(&laptop), expected);
    assert_eq!(inbound_connections(&relay), 1);
}

/// Each relay that `n` lists, by its name, with its state.
fn listed_relays(n: &Node) -> Vec<(String, String)> {
    relays_of(n)
        .iter()
        .map(|r| {
            let host = r["host"].as_str().unwrap_or_default().to_string();
            (host, r["state"].as_str().unwrap_or_default().to_string())
        })
        .collect()
}

/// A relay given no key is never taken for another relay (decision
/// 2026-10-17 §1). A device is set up with one relay of the test's own
/// under a name given its key, and under another name given none that
/// resolves to the same address. The first is connected and holds the
/// latest change. The second is a relay of its own: it is listed as
/// unreachable, never as the same relay or as connected, it stays among
/// the relays that the device counts, and it is never said to hold the
/// latest change, since no connection answers for it by its own name. The
/// relay took one connection from the device.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_given_no_key_at_another_relays_address_is_counted_as_its_own() {
    a_relay_given_no_key_is_its_own("localhost").await;
}

/// So it is where the name of the one given none has an IPv6 address besides,
/// at which the same relay answers (decision 2026-12-31, rule 3). It is passed
/// over there too: a second connection to the relay would have it close the
/// first. The relay still took one connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_given_no_key_is_passed_over_at_each_address_of_a_keyed_one() {
    a_relay_given_no_key_is_its_own(name_of_both()).await;
}

/// A relay given its key, by its IPv4 address, and one given none under the
/// name `named`. The relay answers at every address of this machine.
async fn a_relay_given_no_key_is_its_own(named: &str) {
    let mut relay = node("relay", "relay", None);
    relay.listens_at("[::]");
    relay.start();
    wait_for("relay healthy", &[&relay], 30, || healthy(&relay));
    let keyed = format!("127.0.0.1:{}", relay.p2p);
    let keyless = format!("{named}:{}", relay.p2p);
    let mut laptop = node_with_relays(
        "laptop",
        "personal",
        &[
            (keyed.clone(), Some(key_of(&relay))),
            (keyless.clone(), None),
        ],
    );
    laptop.start();
    let all = [&relay, &laptop];
    wait_for("node healthy", &all, 30, || healthy(&laptop));
    makes_a_phrase(&laptop, "laptop");
    let expected = vec![
        (keyed.clone(), "connected".to_string()),
        (keyless.clone(), "unreachable".to_string()),
    ];
    wait_for("each name is listed as it stands", &all, 60, || {
        (listed_relays(&laptop) == expected).then_some(())
    });
    let said = relays_of(&laptop)
        .iter()
        .find(|r| r["host"] == keyless.as_str())
        .map(|r| r["error"].clone());
    assert_eq!(
        said,
        Some(serde_json::json!(format!(
            "given no key, at the address of {keyed}: give it that relay's key, or remove it \
             from your configuration"
        )))
    );
    // The device's own list of its relays: both, and only the one given
    // the key holds the latest change.
    let holds = |n: &Node| -> Option<Vec<(String, bool)>> {
        let seen = person_of(n);
        let relays = seen["relays"].as_array()?.clone();
        Some(
            relays
                .iter()
                .map(|r| {
                    let name = r["relay"].as_str().unwrap_or_default().to_string();
                    (name, r["holds_latest"] == true)
                })
                .collect(),
        )
    };
    let expected_holds = vec![(keyed.clone(), true), (keyless.clone(), false)];
    wait_for(
        "the relay given its key holds the latest change",
        &all,
        60,
        || (holds(&laptop)? == expected_holds).then_some(()),
    );
    // Ten seconds on, two passes and more: nothing has changed.
    std::thread::sleep(std::time::Duration::from_secs(10));
    assert_eq!(holds(&laptop), Some(expected_holds));
    assert_eq!(listed_relays(&laptop), expected);
    assert_eq!(inbound_connections(&relay), 1);
}

// ── A relay with an IPv4 and an IPv6 address (decision 2026-12-31) ───

/// A relay that answers at `[::1]` alone, started, and the address that a
/// device is given for it: a name that has 127.0.0.1 too, where nothing
/// answers.
fn relay_at_ipv6_alone() -> (Node, String) {
    let mut relay = node("relay", "relay", None);
    relay.listens_at("[::1]");
    relay.start();
    wait_for("relay healthy", &[&relay], 30, || healthy(&relay));
    let named = format!("{}:{}", name_of_both(), relay.p2p);
    (relay, named)
}

/// The addresses of the peers that `node` is connected to, as `cordelia
/// peers` says them.
fn peers_at(node: &Node) -> Vec<String> {
    let said: serde_json::Value =
        serde_json::from_str(&node.cli(&["peers", "--json"])).unwrap_or_default();
    let peers = said["peers"].as_array().cloned().unwrap_or_default();
    let at = |peer: &serde_json::Value| peer["address"].as_str().map(String::from);
    peers.iter().filter_map(at).collect()
}

/// **A device whose IPv4 does not work reaches its relay by IPv6** (decision
/// 2026-12-31, issue #485): with the configuration that `init` writes, so
/// `listen_addr` says `0.0.0.0`, and a relay whose name has both addresses
/// and that answers at the IPv6 one alone. So it is for a relay that it
/// knows by its key, and for one that is given none. The address where it
/// connected is the first that it tries once the relay was away (rule 1).
#[test]
fn a_device_reaches_a_relay_that_answers_by_ipv6_alone() {
    let (mut relay, named) = relay_at_ipv6_alone();
    let (four, six) = (
        format!("127.0.0.1:{}", relay.p2p),
        format!("[::1]:{}", relay.p2p),
    );
    let key = key_of(&relay);
    for (name, key) in [("laptop", Some(key)), ("desktop", None)] {
        let mut device = node_with_relays(name, "personal", &[(named.clone(), key)]);
        device.start();
        let all = [&relay, &device];
        wait_for("the device is healthy", &all, 30, || healthy(&device));
        wait_for("the device reaches its relay by IPv6", &all, 40, || {
            has_hot_peer(&device)
        });
        assert_eq!(peers_at(&device), std::slice::from_ref(&six));

        // The relay is away for a moment: IPv6 is tried first from now on.
        // The connection lasted longer than a tick of the governor, two
        // seconds here: after one that did not, IPv4 would be first.
        std::thread::sleep(Duration::from_secs(4));
        let dialled = |first: &str, second: &str| {
            let at = format!("at=[{first}, {second}]");
            let log = without_colour(&std::fs::read_to_string(device.log()).unwrap());
            log.lines()
                .filter(|line| line.contains("dialling relay") && line.contains(&at))
                .count()
        };
        assert_eq!((dialled(&four, &six), dialled(&six, &four)), (1, 0));
        relay.stop();
        relay.start();
        let all = [&relay, &device];
        wait_for("the relay is healthy again", &all, 30, || healthy(&relay));
        wait_for("IPv6 is tried first", &all, 60, || {
            (dialled(&six, &four) > 0).then_some(())
        });
        wait_for("the device is back at IPv6", &all, 60, || {
            (peers_at(&device) == std::slice::from_ref(&six)).then_some(())
        });
        assert_eq!(dialled(&four, &six), 1);
    }
}

/// **The dial lines of a node's log:** each relay that it dialled, in order.
fn dials_of(node: &Node) -> Vec<String> {
    let log = without_colour(&std::fs::read_to_string(node.log()).unwrap());
    let dials = log
        .lines()
        .filter_map(|line| line.split_once("dialling relay "));
    dials.map(|(_, dial)| dial.to_string()).collect()
}

/// **A relay listed twice, with its old key first, is connected at the first
/// dial** (decision 2026-12-31, rule 2), as in a key's rotation. The two
/// entries have the same addresses, and one dial is for both: with a dial for
/// each, the new key would wait for the old one's, which nothing answers at
/// IPv6. Then the old key is dialled at IPv6, and is said to be wrong. The
/// relay took one connection.
#[test]
fn an_old_key_listed_first_does_not_hold_back_the_new_one_at_a_start() {
    let relay = relay_started();
    let old = cordelia_crypto::identity::NodeIdentity::generate().unwrap();
    let old = cordelia_crypto::bech32::encode_public_key(&old.public_key()).unwrap();
    let named = format!("{}:{}", name_of_both(), relay.p2p);
    let entries = [(named.clone(), Some(old)), (named, Some(key_of(&relay)))];
    let mut device = node_with_relays("laptop", "personal", &entries);
    device.start();
    let all = [&relay, &device];
    wait_for("the device is healthy", &all, 30, || healthy(&device));
    wait_for("the relay is connected", &all, 30, || has_hot_peer(&device));
    let log = without_colour(&std::fs::read_to_string(device.log()).unwrap());
    let before = log.split("connected via peer-sharing").next().unwrap();
    assert_eq!(before.matches("dialling relay").count(), 1, "{before}");
    wait_for("the old key is said to be wrong", &all, 30, || {
        let states = listed_relays(&device).into_iter().map(|(_, state)| state);
        (states.collect::<Vec<_>>() == ["wrong key", "connected"]).then_some(())
    });
    assert_eq!(inbound_connections(&relay), 1);
}

/// **A relay given no key does not break the connection of the same relay given
/// its key, whose name does not resolve** (decision 2026-12-31, rule 3), as a
/// name of a home network on a laptop that started elsewhere. The entry with no
/// key has both addresses of the relay, which answers at both. It is dialled,
/// and the other entry's key answers: that connection is the other entry's.
/// From then on the one with no key is passed over at each of its addresses.
/// Dialled at the one where no connection is open, the relay would close the
/// connection before, and so at each dial.
#[test]
fn a_keyed_relay_whose_name_never_resolved_keeps_its_one_connection() {
    let mut relay = node("relay", "relay", None);
    relay.listens_at("[::]");
    relay.start();
    wait_for("relay healthy", &[&relay], 30, || healthy(&relay));
    let keyless = format!("{}:{}", name_of_both(), relay.p2p);
    let mut device = node_with_relays(
        "laptop",
        "personal",
        &[
            (NO_SUCH_NAME.to_string(), Some(key_of(&relay))),
            (keyless.clone(), None),
        ],
    );
    device.start();
    let all = [&relay, &device];
    wait_for("the device is healthy", &all, 30, || healthy(&device));
    let expected = vec![
        (NO_SUCH_NAME.to_string(), "connected".to_string()),
        (keyless.clone(), "unreachable".to_string()),
    ];
    wait_for("each is listed as it stands", &all, 60, || {
        (listed_relays(&device) == expected).then_some(())
    });
    // It was due again after 2, 4 and 8 seconds.
    std::thread::sleep(Duration::from_secs(20));
    assert_eq!(listed_relays(&device), expected);
    let why = relays_of(&device)[1]["error"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    assert!(why.starts_with("given no key, at the address of "), "{why}");
    assert_eq!(dials_of(&device).len(), 1, "{:?}", dials_of(&device));
    assert_eq!(inbound_connections(&relay), 1);
}

/// **A relay whose name fails in a lookup keeps its addresses** (decision
/// 2026-12-31, rule 8; the review of its build, finding 1). Both relays go
/// away. A dial fails with no relay connected, so the device looks the names up
/// again, and the name of the first fails: a network that is half back. Then
/// both are up, and each is connected within seconds, though that name fails
/// still. Left out of the list, the first would be dialled again only once the
/// names are looked up next, five minutes later.
#[test]
fn a_relay_whose_name_fails_as_the_network_comes_back_is_connected_in_seconds() {
    let Some(alias) = Alias::resolving() else {
        return;
    };
    let (mut first, mut second) = (relay_started(), relay_started());
    let at = |relay: &Node| format!("127.0.0.1:{}", relay.p2p);
    let mut device = node_with_relays(
        "laptop",
        "personal",
        &[
            (at(&first), Some(key_of(&first))),
            (at(&second), Some(key_of(&second))),
        ],
    );
    let named = alias.names(&device, first.p2p);
    alias.start(&mut device);
    let both_up = |device: &Node| {
        let listed = listed_relays(device);
        let up = listed.len() == 2 && listed.iter().all(|(_, state)| state == "connected");
        up.then_some(())
    };
    let all = [&first, &second, &device];
    wait_for("the device is healthy", &all, 30, || healthy(&device));
    wait_for("both relays are connected", &all, 60, || both_up(&device));

    alias.resolves(false);
    first.stop();
    second.stop();
    wait_for("a lookup of the name failed", &[&device], 120, || {
        let log = without_colour(&std::fs::read_to_string(device.log()).unwrap());
        let failed = |line: &str| {
            line.contains("relay name did not resolve") && line.contains(&format!("host={named} "))
        };
        log.lines().any(failed).then_some(())
    });
    first.start();
    second.start();
    let all = [&first, &second, &device];
    wait_for("both relays are connected again", &all, 60, || {
        both_up(&device)
    });
}

/// **A relay's own dials keep one address for each name** (decision
/// 2026-12-31, section 2), also where its socket takes IPv4 and IPv6: a relay
/// that it lists by a name with both is dialled at the IPv4 one.
#[test]
fn a_relays_own_dials_keep_one_address() {
    let first = relay_started();
    let named = format!("{}:{}", name_of_both(), first.p2p);
    let mut second = node_with_relays("relay2", "relay", &[(named.clone(), Some(key_of(&first)))]);
    second.listens_at("[::]");
    second.start();
    let all = [&first, &second];
    wait_for("the second relay is healthy", &all, 30, || healthy(&second));
    wait_for("the relays are connected", &all, 60, || {
        has_hot_peer(&second)
    });
    let log = without_colour(&std::fs::read_to_string(second.log()).unwrap());
    let found: Vec<&str> = log
        .lines()
        .filter_map(|line| line.split_once("relay addresses updated addrs="))
        .map(|(_, addrs)| addrs)
        .collect();
    assert_eq!(found, [format!("[\"{named}=127.0.0.1:{}\"]", first.p2p)]);
}

/// **An address that connects and drops at once is not kept** (decision
/// 2026-12-31, rule 1). At first the relay's IPv6 address alone answers, and
/// each connection there is closed at once after it is made. Then the relay is up
/// at IPv4 too: the device reaches it there, and stays, though IPv6 answers
/// still.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_that_drops_each_connection_at_ipv6_is_reached_at_ipv4() {
    use cordelia_network::{connection, transport};
    let mut relay = node("relay", "relay", None);
    relay.listens_at("127.0.0.1");
    let (four, six) = (
        format!("127.0.0.1:{}", relay.p2p),
        format!("[::1]:{}", relay.p2p),
    );
    let identity = Arc::new(cordelia_crypto::identity::NodeIdentity::generate().unwrap());
    let end = transport::create_endpoint(&identity, six.parse().unwrap()).unwrap();
    let drops = connection::ConnectionManager::new(identity, end, vec!["relay".into()], 0);
    let dropped = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = dropped.clone();
    tokio::spawn(async move {
        while let Some(incoming) = drops.listener().unwrap().accept().await {
            if let Ok(made) = connection::inbound_accept(&drops.connect_context(), incoming).await {
                // Once the device has the connection: before that, its dial
                // would fail, and go on to IPv4 by itself.
                tokio::time::sleep(Duration::from_millis(300)).await;
                made.conn.close(0u32.into(), b"limit");
                counted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
    });
    let named = format!("{}:{}", name_of_both(), relay.p2p);
    let mut device = node_with_relays("laptop", "personal", &[(named, None)]);
    device.start();
    wait_for("the device connects at IPv6", &[&device], 40, || {
        (dropped.load(std::sync::atomic::Ordering::Relaxed) > 0).then_some(())
    });
    relay.start();
    let all = [&relay, &device];
    wait_for("the device is at IPv4", &all, 90, || {
        (peers_at(&device) == std::slice::from_ref(&four)).then_some(())
    });
    // More than two ticks of the governor.
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert_eq!(peers_at(&device), [four]);
}

/// **The status names each address of a relay that is not reached, with its
/// end** (decision 2026-12-31, rule 9), and says of each relay how it stands
/// while none is connected: one where nothing answers at either address, and
/// one where another key answers at IPv4 and nothing at IPv6, which is "wrong
/// key". `cordelia peers` says the same. Meanwhile the node looks the names up
/// again, as no relay is connected (rule 4).
#[test]
fn a_status_names_each_address_of_a_relay_that_is_not_reached() {
    let other = relay_started();
    let nowhere = free_port();
    let another = cordelia_crypto::identity::NodeIdentity::generate().unwrap();
    let another = cordelia_crypto::bech32::encode_public_key(&another.public_key()).unwrap();
    let named = |port: u16| format!("{}:{port}", name_of_both());
    let mut device = node_with_relays(
        "laptop",
        "personal",
        &[
            (named(nowhere), None),
            (named(other.p2p), Some(another.clone())),
        ],
    );
    device.start();
    let all = [&other, &device];
    wait_for("the device is healthy", &all, 30, || healthy(&device));
    let says = |port: u16, four: &str| format!("127.0.0.1:{port} {four}, [::1]:{port} timed out");
    let expected = [
        (named(nowhere), "unreachable", says(nowhere, "timed out")),
        (
            named(other.p2p),
            "wrong key",
            says(other.p2p, "another key answered"),
        ),
    ];
    wait_for("each address is named with its end", &all, 60, || {
        let stands: Vec<_> = relays_of(&device)
            .iter()
            .map(|relay| {
                let of = |field: &str| relay[field].as_str().unwrap_or_default().to_string();
                (of("host"), of("state"), of("error"))
            })
            .collect();
        let expected = expected.each_ref();
        let expected =
            expected.map(|(host, state, why)| (host.clone(), state.to_string(), why.clone()));
        (stands == expected).then_some(())
    });
    for (command, label) in [("status", "  Relay:     "), ("peers", "  ")] {
        let said = device.cli(&[command]);
        for (host, state, why) in &expected {
            let line = said
                .lines()
                .find(|line| line.starts_with(&format!("{label}{host}  {state} for ")));
            let line = line.unwrap_or_else(|| panic!("{host}: {said}"));
            assert!(line.ends_with(&format!(" ago ({why})")), "{said}");
        }
    }
    wait_for("the names are looked up again", &all, 90, || {
        let log = std::fs::read_to_string(device.log()).unwrap_or_default();
        log.contains("the names are looked up again").then_some(())
    });
}

// ── A relay out of reach (decision 2026-10-19) ───────────────────────

/// Whether `cordelia status` at `node` says, among what holds, that a
/// relay is not known to hold the latest change: before it is out of
/// reach, and once it is, when the line says that too (decision
/// 2026-10-24, rule 7).
fn says_a_relay_lacks_the_change(node: &Node) -> bool {
    let status: serde_json::Value =
        serde_json::from_str(&node.cli(&["status", "--json"])).unwrap_or_default();
    let holds = status["holds"].as_array().cloned().unwrap_or_default();
    holds.iter().any(|holds| {
        holds["says"] == "memory: a relay may not have the latest change to your devices"
            || holds["says"]
                == "memory: a relay is out of reach and may not have the latest change to your \
                    devices"
    })
}

/// What `node` knows of the reach of its relay at `host`, as its look
/// says.
fn reach_of(node: &Node, host: &str) -> serde_json::Value {
    let seen = person_of(node);
    let relays = seen["relays"].as_array().cloned().unwrap_or_default();
    let relay = relays.into_iter().find(|relay| relay["relay"] == host);
    relay
        .map(|relay| relay["reach"].clone())
        .unwrap_or_default()
}

/// A relay that cannot be reached from here is dialled as today until a
/// change (decision 2026-10-19 §6, rules 3 and 11). The laptop is set up
/// with relay A and with a relay whose name does not resolve, and is
/// added from the desktop: that relay's mark is the handed change, so it
/// neither holds nor lacks it. For six minutes it stays so, with no amber
/// of a relay not known to hold the change; the node goes on looking its
/// name up as it looks up the names of relays that hold the change
/// (rule 3 holds that pace in `p2p.rs`); and once it is out of reach,
/// `cordelia devices` says D3 of it. Then a change is made on the desktop:
/// within five minutes and a half the laptop shows the amber, with sync
/// off and nothing mapped, and the relay lacks the change.
#[test]
#[ignore = "it waits six minutes, and then a relay's five minutes: about twelve minutes"]
fn a_relay_unreachable_from_here_is_dialled_as_today_until_a_change() {
    let relay = relay_started();
    let reached = format!("127.0.0.1:{}", relay.p2p);
    let desktop = device_started("desktop", &relay);
    let mut laptop = node_with_relays(
        "laptop",
        "personal",
        &[(reached.clone(), None), (NO_SUCH_NAME.to_string(), None)],
    );
    laptop.start();
    let all = [&relay, &desktop, &laptop];
    wait_for("the laptop is healthy", &all, 30, || healthy(&laptop));
    wait_for("the laptop reaches its relay", &all, 60, || {
        has_hot_peer(&laptop)
    });
    let words = makes_a_phrase(&desktop, "desktop");
    adds(&desktop, &laptop, "laptop");
    wait_for("the relay that cannot be found is marked", &all, 60, || {
        (reach_of(&laptop, NO_SUCH_NAME)["holds"] == "neither").then_some(())
    });

    let began = Instant::now();
    while began.elapsed() < Duration::from_secs(360) {
        let reach = reach_of(&laptop, NO_SUCH_NAME);
        assert_eq!(reach["holds"], "neither", "{reach}");
        assert!(
            !says_a_relay_lacks_the_change(&laptop),
            "amber after {:?}",
            began.elapsed()
        );
        std::thread::sleep(Duration::from_secs(10));
    }
    let devices = laptop.cli(&["devices"]);
    assert!(
        devices.lines().any(|line| {
            line.starts_with(&format!(
                "  {NO_SUCH_NAME}: has not answered since this device started or woke at "
            )) && line.contains(", and cannot be reached from here. ")
        }),
        "{devices}"
    );

    let mut at = renews(&desktop, &["stays"], &words);
    at.says("The change is made (change 2).");
    drop(at);
    wait_for("the laptop applies the change", &all, 60, || {
        (person_of(&laptop)["change"] == 2).then_some(())
    });
    wait_for("the laptop shows the amber", &all, 330, || {
        says_a_relay_lacks_the_change(&laptop).then_some(())
    });
    assert_eq!(reach_of(&laptop, NO_SUCH_NAME)["holds"], "lacks");
    let sync: serde_json::Value = serde_json::from_str(&laptop.cli(&["status", "--json"])).unwrap();
    assert_eq!(sync["level"], "amber", "{sync}");
}

/// A laptop and a desktop with home memory in step, and the relay between them.
struct PutBack {
    relay: Node,
    laptop: Node,
    desktop: Node,
    at_laptop: PathBuf,
    at_desktop: PathBuf,
}

impl PutBack {
    /// Both have `files`.
    fn in_step(files: &[(&str, &str)]) -> Self {
        let relay = relay_started();
        let laptop = device_started("laptop", &relay);
        let desktop = device_started("desktop", &relay);
        let at_laptop = claude_folder(&laptop.home(), &laptop.home());
        let at_desktop = claude_folder(&desktop.home(), &desktop.home());
        pair(&laptop, &desktop, "desktop", &[&relay, &laptop, &desktop]);
        for n in [&laptop, &desktop] {
            sync_on(n);
            n.cli(&["sync", "map", &path(&n.home()), "--home"]);
        }
        let all = Self {
            relay,
            laptop,
            desktop,
            at_laptop,
            at_desktop,
        };
        all.laptop_writes(files);
        all.comes_to("the desktop has the files", |all| {
            files_of(&all.at_desktop) == texts(files)
        });
        all
    }

    /// The laptop writes `files`, and the relay has all that the laptop signed.
    fn laptop_writes(&self, files: &[(&str, &str)]) {
        for (file, text) in files {
            std::fs::write(self.at_laptop.join(file), text).unwrap();
        }
        let read = |of: &Node, sql: &str| -> Vec<(Vec<u8>, i64)> {
            let store = store_of(of);
            let mut rows = store.prepare(sql).unwrap();
            let rows = rows.query_map([], |row| Ok((row.get(0)?, row.get(1)?)));
            rows.unwrap().map(Result::unwrap).collect()
        };
        self.comes_to("the relay has what the laptop wrote", |all| {
            let agreed = read(&all.laptop, "SELECT hash, rev FROM sync_files");
            let has = |text: &str| {
                let hash = cordelia_crypto::sha256(text.as_bytes());
                agreed.iter().any(|(agreed, _)| *agreed == hash)
            };
            let signatures = "SELECT author_sig, rev FROM entries";
            let there = read(&all.relay, signatures);
            let held = read(&all.laptop, signatures);
            files.iter().all(|(_, text)| has(text)) && held.iter().all(|it| there.contains(it))
        });
    }

    /// With the laptop's node stopped, its folders `parts` are copied, or put back from that
    /// copy: `data` is `~/.cordelia`, and `home` the home directory with the memory files.
    fn copies(&mut self, parts: &[&str], back: bool) {
        self.laptop.stop();
        // The stopped node's socket is no part of a copy: on macOS a `cp` that is not the
        // system's own fails on one. A node makes its own as it starts.
        let _ = std::fs::remove_file(cordelia_node::api_socket::path_of(&self.laptop.data_dir()));
        let root = self.laptop.data_dir().parent().unwrap().to_path_buf();
        for part in parts {
            let (part, copy) = (root.join(part), root.join(format!("{part}.copy")));
            let (from, to) = if back { (copy, part) } else { (part, copy) };
            let _ = std::fs::remove_dir_all(&to);
            let mut cp = Command::new("cp");
            assert!(cp.arg("-a").args([from, to]).status().unwrap().success());
        }
    }

    fn comes_to(&self, what: &str, is_so: impl Fn(&Self) -> bool) {
        let all = [&self.relay, &self.laptop, &self.desktop];
        wait_for(what, &all, 180, || is_so(self).then_some(()));
    }

    /// Both come to `files`, and no status says that a relay has an entry of the device in
    /// another form.
    fn comes_to_files(&self, files: &[(&str, &str)]) {
        self.comes_to("both have the files", |all| {
            [&all.at_laptop, &all.at_desktop].map(|mem| files_of(mem) == texts(files)) == [true; 2]
        });
        for n in [&self.laptop, &self.desktop] {
            let said = n.cli(&["status"]) + &n.cli(&["devices"]);
            assert!(!said.contains("in another form"), "{said}");
        }
    }
}

/// The files in `mem` with their texts, in order, with `*` for the tag of a conflict file.
fn files_of(mem: &Path) -> Vec<(String, String)> {
    let files = std::fs::read_dir(mem).unwrap().map(|e| e.unwrap().path());
    let mut files: Vec<(String, String)> = files
        .filter_map(|at| {
            let name = at.file_name()?.to_str()?.to_string();
            let name = match name.split_once(".conflict-") {
                Some((of, _)) => format!("{of}.conflict-*.md"),
                None => name,
            };
            Some((name, read(&at)?))
        })
        .collect();
    files.sort();
    files
}

fn texts(files: &[(&str, &str)]) -> Vec<(String, String)> {
    let owned = |(name, text): &(&str, &str)| (name.to_string(), text.to_string());
    files.iter().map(owned).collect()
}

const INDEX_ONE: &str = "- [Notes](notes.md) - one\n";
const INDEX_DAY: &str = "- [Notes](notes.md) - one\n- [Day](day.md) - a day's work\n";
const INDEX_NEW: &str = "- [Notes](notes.md) - one\n- [New](new.md) - three\n";
const INDEX_BOTH: &str =
    "- [Notes](notes.md) - one\n- [Day](day.md) - a day's work\n- [New](new.md) - three\n";

/// **Nothing is lost that a relay alone had** (decision 2026-10-04 §2.3, "Nothing is published
/// before the channel was read"). The desktop is off, and the laptop's last hours of work go to
/// the relay. The laptop is put back from a copy of before that, home and all, and a memory and
/// the index are edited there: before its node runs, and again while it reaches no relay. What
/// the relay has stands, the edit is beside it in a conflict file, and the index is merged: on
/// the laptop, and on the desktop once it is on.
#[test]
fn what_a_relay_alone_had_is_kept_when_a_laptop_is_put_back() {
    let mut all = PutBack::in_step(&[("MEMORY.md", INDEX_ONE), ("notes.md", "one\n")]);
    all.copies(&["data", "home"], false);
    all.desktop.stop();
    all.laptop.start();
    all.laptop_writes(&[("MEMORY.md", INDEX_DAY), ("notes.md", "a day's work\n")]);
    all.copies(&["data", "home"], true);
    all.relay.stop();
    std::fs::write(all.at_laptop.join("notes.md"), "three\n").unwrap();
    all.laptop.start();
    wait_for("healthy", &[&all.laptop], 30, || healthy(&all.laptop));
    // More than two cycles of the folder.
    std::thread::sleep(Duration::from_secs(12));
    std::fs::write(all.at_laptop.join("notes.md"), "three, and more\n").unwrap();
    std::fs::write(all.at_laptop.join("MEMORY.md"), INDEX_NEW).unwrap();
    std::thread::sleep(Duration::from_secs(12));
    let said = all.laptop.cli(&["sync", "status"]);
    assert!(
        said.contains("waits for its channel from a relay"),
        "{said}"
    );
    all.relay.start();
    let files = [
        ("MEMORY.md", INDEX_BOTH),
        ("notes.conflict-*.md", "three, and more\n"),
        ("notes.md", "a day's work\n"),
    ];
    all.comes_to("the laptop has both texts", |all| {
        files_of(&all.at_laptop) == texts(&files)
    });
    all.desktop.start();
    all.comes_to_files(&files);
}

/// The same with the desktop on, where `~/.cordelia` alone is put back, as before an upgrade
/// that a person takes back. One memory was edited once since the copy, one twice, and one is
/// left as it is.
#[test]
fn what_the_desktop_has_stands_when_a_laptop_is_put_back() {
    let mut all = PutBack::in_step(&[
        ("MEMORY.md", INDEX_ONE),
        ("notes.md", "one\n"),
        ("same.md", "one\n"),
        ("twice.md", "one\n"),
    ]);
    all.copies(&["data"], false);
    all.laptop.start();
    all.laptop_writes(&[("twice.md", "two\n")]);
    all.laptop_writes(&[
        ("MEMORY.md", INDEX_DAY),
        ("notes.md", "two\n"),
        ("same.md", "two\n"),
        ("twice.md", "two, and more\n"),
    ]);
    all.comes_to("the desktop has them", |all| {
        files_of(&all.at_desktop) == files_of(&all.at_laptop)
    });
    all.copies(&["data"], true);
    std::fs::write(all.at_laptop.join("MEMORY.md"), INDEX_NEW).unwrap();
    std::fs::write(all.at_laptop.join("notes.md"), "three\n").unwrap();
    std::fs::write(all.at_laptop.join("twice.md"), "three\n").unwrap();
    all.laptop.start();
    all.comes_to_files(&[
        ("MEMORY.md", INDEX_BOTH),
        ("notes.conflict-*.md", "three\n"),
        ("notes.md", "two\n"),
        ("same.md", "two\n"),
        ("twice.conflict-*.md", "three\n"),
        ("twice.md", "two, and more\n"),
    ]);
}
