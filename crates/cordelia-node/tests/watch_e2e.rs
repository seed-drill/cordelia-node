//! A relay that its operator can watch (#105), end to end, with real
//! processes on localhost: its log fit for a log store, and its counts on
//! a listener apart from the API.
//!
//! - `[logging] format = "json"` writes one JSON object a line, with no
//!   colour. Text is in colour only at a terminal.
//! - At info, the periodic lines (the governor's tick and the heartbeat)
//!   are not written: they are at debug.
//! - `[metrics] listen` turns on a listener of its own. Its one route,
//!   `GET /metrics`, serves the counts, with no series labelled by a key.
//!   Beside them, there alone: what a relay holds, counted once a minute,
//!   its cap, and whether each configured relay is connected, by its place.
//!   The API serves nothing new. Four connections that stop are closed after one stream
//!   timeout, and a scrape that waited behind them is then answered.
//! - A node that does not start, with its log in JSON, says why in one
//!   JSON line.

mod common;

use std::time::{Duration, Instant};

use common::*;

/// Set `[logging]` of `n`'s configuration to `with`, in the place of the
/// harness's own, for before the node starts.
fn logging(n: &Node, with: &str) {
    let config = std::fs::read_to_string(n.config()).unwrap();
    let harness = "[logging]\nlevel = \"debug\"\n";
    assert!(config.contains(harness), "{config}");
    std::fs::write(
        n.config(),
        config.replace(harness, &format!("[logging]\n{with}")),
    )
    .unwrap();
}

/// Turn on the metrics listener of `n` at a free port of this machine,
/// for before the node starts. Its port is given back.
fn metrics_on(n: &Node) -> u16 {
    let port = free_port();
    let mut config = std::fs::read_to_string(n.config()).unwrap();
    assert!(!config.contains("[metrics]"), "{config}");
    config.push_str(&format!("\n[metrics]\nlisten = \"127.0.0.1:{port}\"\n"));
    std::fs::write(n.config(), config).unwrap();
    port
}

/// What `GET path` at `port` of this machine answers: its status, its
/// content type, and its body.
fn asked(port: u16, path: &str) -> (u16, String, String) {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .proxy(None)
        .http_status_as_error(false)
        .build()
        .into();
    let mut answer = agent
        .get(&format!("http://127.0.0.1:{port}{path}"))
        .call()
        .unwrap_or_else(|e| panic!("GET {path} at {port}: {e}"));
    let kind = answer
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let body = answer.body_mut().read_to_string().unwrap_or_default();
    (answer.status().as_u16(), kind, body)
}

/// Each series of a text of counts, by its name and labels, with its
/// value. Every line that is not a comment is a series and a number.
fn series(text: &str) -> Vec<(String, f64)> {
    text.lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            let (name, value) = line
                .rsplit_once(' ')
                .unwrap_or_else(|| panic!("no value in {line:?}"));
            let value: f64 = value
                .parse()
                .unwrap_or_else(|_| panic!("not a number in {line:?}"));
            (name.to_string(), value)
        })
        .collect()
}

/// A request for the counts, as a scraper sends it.
const SCRAPE: &[u8] = b"GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: text/plain\r\n\r\n";

/// What the listener at `port` answers [`SCRAPE`] with, read to its close
/// within `within`.
fn scraped(port: u16, within: Duration) -> String {
    use std::io::{Read, Write};
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream.set_read_timeout(Some(within)).unwrap();
    stream.write_all(SCRAPE).unwrap();
    let mut answer = String::new();
    stream
        .read_to_string(&mut answer)
        .unwrap_or_else(|e| panic!("no answer within {within:?}: {e}"));
    answer
}

/// The values of every `relay="..."` label in `text`.
fn relay_labels(text: &str) -> Vec<String> {
    text.split("relay=\"")
        .skip(1)
        .filter_map(|rest| rest.split('"').next())
        .map(str::to_string)
        .collect()
}

/// The value of the series `name` in the counts at `port`, where it is
/// there.
fn value_at(port: u16, name: &str) -> Option<f64> {
    let (status, _, body) = asked(port, "/metrics");
    assert_eq!(status, 200, "{body}");
    let mut all = series(&body).into_iter();
    all.find(|(n, _)| n == name).map(|(_, value)| value)
}

/// What the relay whose listener is at `port` says it holds: the bytes
/// used and the channels, where it has counted.
fn held_at(port: u16) -> Option<(u64, u64)> {
    let used = value_at(port, "cordelia_storage_used_bytes")?;
    let channels = value_at(port, "cordelia_channels_held")?;
    Some((used as u64, channels as u64))
}

/// Every line of `text`, a listener's counts, names no channel, key, host
/// or address (T25): none holds the key of a node of `nodes`, as `cordelia
/// id` prints it or in hex, nor a name or address of this machine, nor the
/// ID of a channel of `channels`. And every label is one of those known
/// here, with a value of a word's letters: `relay` is a place from 1 to
/// `relays`. So a label that is added fails this until it is looked at.
fn names_nobody(text: &str, nodes: &[&Node], channels: &[String], relays: usize) {
    let mut named: Vec<String> = ["cordelia_pk1", "127.0.0.1", "localhost", "[::"]
        .map(str::to_string)
        .to_vec();
    named.extend(channels.iter().cloned());
    for node in nodes {
        let key = key_of(node);
        named.push(hex::encode(
            cordelia_crypto::bech32::decode_public_key(&key).unwrap(),
        ));
        named.push(key);
        named.push(format!(":{}", node.p2p));
    }
    let known = [
        "answer",
        "direction",
        "kind",
        "le",
        "ms",
        "mutex",
        "peer",
        "relay",
        "state",
        "version",
        "why",
    ];
    let mut lines = 0;
    for line in text.lines() {
        lines += 1;
        for named in &named {
            assert!(!line.contains(named.as_str()), "{named} in {line}");
        }
        if line.starts_with('#') {
            continue;
        }
        let Some((_, rest)) = line.split_once('{') else {
            continue;
        };
        let (labels, _) = rest.rsplit_once("} ").unwrap();
        for label in labels.split(',') {
            let (name, value) = label.split_once('=').unwrap();
            assert!(known.contains(&name), "the label {name} in {line}");
            let value = value.strip_prefix('"').and_then(|v| v.strip_suffix('"'));
            let value = value.unwrap_or_else(|| panic!("{line}"));
            assert!(
                value.len() <= 32
                    && value
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || "_.+-".contains(c)),
                "{line}"
            );
            if name == "relay" {
                let place: usize = value.parse().unwrap_or_else(|_| panic!("{line}"));
                assert!((1..=relays).contains(&place), "{line}");
            }
        }
    }
    assert!(lines > 100, "{lines} lines read:\n{text}");
}

/// A relay told to log JSON writes one JSON object a line, and nothing
/// else: each with its time, its level, its message and the part of the
/// node that wrote it, an event's fields beside its message, and no
/// colour anywhere. Without the setting read, the log is text.
#[test]
fn a_relay_told_to_log_json_writes_one_object_a_line_with_no_colour() {
    let mut relay = node("relay", "relay", None);
    logging(&relay, "level = \"info\"\nformat = \"json\"\n");
    relay.start();
    wait_for("relay healthy", &[&relay], 30, || healthy(&relay));
    relay.stop();

    let log = std::fs::read_to_string(relay.log()).unwrap();
    assert!(!log.contains('\u{1b}'), "colour in the log:\n{log}");
    let lines: Vec<serde_json::Value> = log
        .lines()
        .filter(|line| !line.is_empty())
        .map(|line| {
            serde_json::from_str(line).unwrap_or_else(|e| panic!("not JSON ({e}): {line:?}"))
        })
        .collect();
    assert!(lines.len() >= 3, "{log}");
    for line in &lines {
        for field in ["timestamp", "level", "message", "target"] {
            assert!(line[field].is_string(), "no {field}: {line}");
        }
    }
    let started = lines
        .iter()
        .find(|line| line["message"] == "node starting")
        .unwrap_or_else(|| panic!("no start in the log:\n{log}"));
    assert_eq!(started["level"], "INFO", "{started}");
    assert_eq!(started["version"], env!("CARGO_PKG_VERSION"), "{started}");
    assert_eq!(started["role"], "relay", "{started}");
    assert!(
        started["target"]
            .as_str()
            .is_some_and(|t| t.starts_with("cordelia")),
        "{started}"
    );
}

/// A relay at info, with a device connected, writes none of the periodic
/// lines in the time that each is written at least once: the governor's
/// tick (every 2 s in the harness) and the heartbeat (every 30 s). The
/// device, at the harness's debug, writes both in the same time, so the
/// wait was long enough and the lines still run. The relay's text, which
/// is written to a file and not a terminal, has no colour.
#[test]
fn a_relay_at_info_writes_no_periodic_line_and_no_colour() {
    let mut relay = node("relay", "relay", None);
    logging(&relay, "level = \"info\"\n");
    relay.start();
    wait_for("relay healthy", &[&relay], 30, || healthy(&relay));
    let mut laptop = device_started("laptop", &relay);
    let periodic = ["gov: tick complete", "p2p heartbeat"];
    wait_for(
        "the device writes each periodic line at debug",
        &[&relay, &laptop],
        60,
        || {
            let log = std::fs::read_to_string(laptop.log()).ok()?;
            periodic.iter().all(|line| log.contains(line)).then_some(())
        },
    );
    // The relay started before the device, so it has run at least as
    // long, and its own heartbeat is due by now.
    laptop.stop();
    relay.stop();

    let log = std::fs::read_to_string(relay.log()).unwrap();
    assert!(log.contains("node starting"), "{log}");
    for line in periodic {
        assert!(!log.contains(line), "{line} at info:\n{log}");
    }
    assert!(!log.contains('\u{1b}'), "colour in the log:\n{log}");
    let written = log.lines().count();
    eprintln!("the relay at info wrote {written} lines");
}

/// The metrics listener, turned on, serves the node's counts at
/// `GET /metrics` with no token: the version that runs, the connections,
/// the refusals, in Prometheus's text, each family once. It serves nothing
/// else. No series of it is labelled by a key: a device that counts its
/// relay by the relay's key has that label on the API's route, and none of
/// it on the listener. There its relay is a place, and is connected. A
/// device serves no series of storage.
#[test]
fn the_metrics_listener_serves_the_counts_with_no_token_and_nothing_else() {
    let mut relay = node("relay", "relay", None);
    let relay_metrics = metrics_on(&relay);
    relay.start();
    wait_for("relay healthy", &[&relay], 30, || healthy(&relay));
    let mut laptop = node("laptop", "personal", Some(relay.p2p));
    laptop.add_relay(&format!("127.0.0.1:{}", relay.p2p), Some(&key_of(&relay)));
    let laptop_metrics = metrics_on(&laptop);
    laptop.start();
    wait_for("laptop healthy", &[&laptop], 30, || healthy(&laptop));
    wait_for("laptop reaches its relay", &[&relay, &laptop], 60, || {
        has_hot_peer(&laptop)
    });

    let version = format!(
        "cordelia_build_info{{version=\"{}\"}}",
        env!("CARGO_PKG_VERSION")
    );
    let connected = wait_for("the relay counts the connection", &[&relay], 30, || {
        let (status, kind, body) = asked(relay_metrics, "/metrics");
        assert_eq!(status, 200, "{body}");
        assert!(kind.starts_with("text/plain"), "{kind}");
        let open = series(&body)
            .into_iter()
            .find(|(name, _)| name == "cordelia_connections_open")?;
        (open.1 >= 1.0).then_some(body)
    });
    let said = series(&connected);
    assert!(said.contains(&(version.clone(), 1.0)), "{connected}");
    let value = |name: &str| {
        said.iter()
            .find(|(n, _)| n == name)
            .unwrap_or_else(|| panic!("no {name}:\n{connected}"))
            .1
    };
    // When it started: now, less the time it has run, to within 2 s.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs_f64();
    let started = value("cordelia_start_time_seconds");
    let ran = value("cordelia_uptime_seconds");
    assert!((started + ran - now).abs() <= 2.0, "{started} {ran} {now}");
    // The governor ticks, every 2 s in the harness.
    let ticks = value("cordelia_governor_ticks_total");
    assert!(ticks >= 1.0, "{connected}");
    eprintln!(
        "a scrape of a relay with one device is {} bytes",
        connected.len()
    );
    for name in [
        "cordelia_uptime_seconds",
        "cordelia_process_cpu_seconds_total",
        "cordelia_status_answers_total",
        "cordelia_status_answer_microseconds_total",
        "cordelia_connections_closed_total",
        "cordelia_governor_peers{state=\"hot\"}",
        "cordelia_governor_peers{state=\"banned\"}",
        "cordelia_entries_refused_total{kind=\"push\",answer=\"refused_for_room\"}",
        "cordelia_connections_turned_away_total{why=\"refused_for_a_time\"}",
    ] {
        assert!(said.iter().any(|(n, _)| n == name), "{name}:\n{connected}");
    }
    // Each family is said once, as Prometheus reads a text.
    let types: Vec<&str> = connected
        .lines()
        .filter(|line| line.starts_with("# TYPE "))
        .collect();
    let mut once = types.clone();
    once.sort();
    once.dedup();
    assert_eq!(once.len(), types.len(), "{connected}");

    // Nothing else is served there.
    for path in [
        "/api/v1/status",
        "/api/v1/metrics",
        "/api/v1/metrics/load",
        "/api/v1/peers",
        "/",
    ] {
        let (status, _, body) = asked(relay_metrics, path);
        assert_eq!(status, 404, "{path}: {body}");
    }

    // The device counts its relay by the relay's key on the API's route,
    // and the listener has none of it.
    let load = laptop.get_text("/api/v1/metrics/load");
    let keys: Vec<String> = relay_labels(&load)
        .into_iter()
        .filter(|label| label != "rest")
        .collect();
    assert!(!keys.is_empty(), "no relay counted by its key:\n{load}");
    let (status, _, listened) = asked(laptop_metrics, "/metrics");
    assert_eq!(status, 200, "{listened}");
    assert!(listened.contains(&version), "{listened}");
    assert_eq!(relay_labels(&listened), ["1"], "{listened}");
    assert!(
        listened.contains("cordelia_relay_connected{relay=\"1\"} 1\n"),
        "{listened}"
    );
    for key in &keys {
        assert!(!listened.contains(key.as_str()), "{key}:\n{listened}");
    }
    names_nobody(&listened, &[&relay, &laptop], &[], 1);
    for of_a_store in ["cordelia_storage_", "cordelia_channels_held"] {
        assert!(!listened.contains(of_a_store), "{listened}");
    }
    // The relay names no relay: it serves none.
    assert!(relay_labels(&connected).is_empty(), "{connected}");

    laptop.stop();
    relay.stop();
}

/// How long a test waits for a relay's next count: the minute between two
/// (RELAY_USES_WRITE_INTERVAL_SECS), and a margin for a busy machine.
const NEXT_COUNT_SECS: u64 = cordelia_core::protocol::RELAY_USES_WRITE_INTERVAL_SECS + 15;

/// A relay's listener says what it holds, what it may hold and its
/// channels as `cordelia stats --json` does, within a minute of taking the
/// entries (#105). Its first count is made as it starts. No line of the
/// listener names a channel that the relay holds.
#[test]
fn a_relays_listener_says_what_stats_says_it_holds_within_a_minute() {
    const CAP: u64 = 50_000_000;
    let mut relay = node("relay", "relay", None);
    relay.max_storage_bytes(CAP);
    let port = metrics_on(&relay);
    relay.start();
    wait_for("relay healthy", &[&relay], 30, || healthy(&relay));
    let first = wait_for("the first count, as it starts", &[&relay], 20, || {
        held_at(port)
    });
    assert_eq!(first, (0, 0));
    assert_eq!(
        value_at(port, "cordelia_storage_max_bytes"),
        Some(CAP as f64)
    );

    let laptop = device_started("laptop", &relay);
    makes_a_phrase(&laptop, "laptop");
    let stats = || -> (u64, u64) {
        let said: serde_json::Value =
            serde_json::from_str(&relay.cli(&["stats", "--json"])).unwrap();
        assert_eq!(said["storage_max_bytes"], CAP, "{said}");
        let of = |field: &str| said["entries"][field].as_u64().unwrap();
        (of("storage_used_bytes"), of("channels_held"))
    };
    wait_for("the relay takes entries", &[&relay, &laptop], 60, || {
        (stats().1 >= 1).then_some(())
    });
    let taken = Instant::now();
    let (used, channels) = wait_for(
        "the listener says what stats says",
        &[&relay, &laptop],
        NEXT_COUNT_SECS,
        || held_at(port).filter(|held| *held == stats()),
    );
    assert!(
        used > 0 && channels >= 1,
        "{used} bytes, {channels} channels"
    );
    eprintln!(
        "{used} bytes in {channels} channels, counted {:?} after they were taken",
        taken.elapsed()
    );

    let ids: Vec<String> = {
        let db = store_of(&relay);
        let mut rows = db
            .prepare("SELECT lower(hex(channel_id)) FROM relay_channels")
            .unwrap();
        let ids = rows.query_map([], |row| row.get(0)).unwrap();
        ids.collect::<Result<_, _>>().unwrap()
    };
    assert!(!ids.is_empty());
    let (_, _, said) = asked(port, "/metrics");
    names_nobody(&said, &[&relay, &laptop], &ids, 0);
}

/// The database of `node`, opened beside it.
fn store_of(node: &Node) -> rusqlite::Connection {
    let db = rusqlite::Connection::open(node.data_dir().join("cordelia.db")).unwrap();
    db.busy_timeout(Duration::from_secs(10)).unwrap();
    db
}

/// A relay that nobody uses still renews its count each minute (#105): it
/// has no use of a channel to write down, and the count is not skipped
/// with that. What changes in its store, written here beside it, is in the
/// next count.
#[test]
fn a_relay_that_nobody_uses_still_renews_its_count() {
    let mut relay = node("relay", "relay", None);
    let port = metrics_on(&relay);
    relay.start();
    wait_for("relay healthy", &[&relay], 30, || healthy(&relay));
    let first = wait_for("the first count, as it starts", &[&relay], 20, || {
        held_at(port)
    });
    assert_eq!(first, (0, 0));
    let changed = store_of(&relay)
        .execute(
            "INSERT INTO relay_channels (channel_id, mark, held_since, used_at, bytes)
             VALUES (?1, ?2, ?3, ?3, 4321)",
            rusqlite::params![
                [7u8; 32].as_slice(),
                [1u8; 8].as_slice(),
                chrono::Utc::now().timestamp()
            ],
        )
        .unwrap();
    assert_eq!(changed, 1);
    wait_for("the next count", &[&relay], NEXT_COUNT_SECS, || {
        (held_at(port)? == (4321, 1)).then_some(())
    });
    relay.stop();
}

/// A relay with two partners says of each whether it is connected, by its
/// place in the configuration (#105). One stops: its series goes to 0, and
/// the other's stays 1, which the count of hot peers would not tell apart
/// from a device that went. Started again, it is 1 again. No line of the
/// listener names a partner by its key, its host or its address.
#[test]
fn a_partner_that_stops_is_the_one_whose_series_goes_to_0() {
    let mut first = node("first", "relay", None);
    let mut second = node("second", "relay", None);
    let partners = [&first, &second]
        .map(|partner| (format!("127.0.0.1:{}", partner.p2p), Some(key_of(partner))));
    let mut relay = node_with_relays("relay", "relay", &partners);
    let port = metrics_on(&relay);
    for each in [&mut first, &mut second, &mut relay] {
        each.start();
        wait_for("healthy", &[each], 30, || healthy(each));
    }
    let connected = || {
        let of = |place: usize| {
            value_at(
                port,
                &format!("cordelia_relay_connected{{relay=\"{place}\"}}"),
            )
        };
        assert_eq!(of(0), None);
        assert_eq!(of(3), None);
        Some((of(1)?, of(2)?))
    };
    wait_for("both partners connected", &[&relay], 60, || {
        (connected()? == (1.0, 1.0)).then_some(())
    });
    let (_, _, said) = asked(port, "/metrics");
    assert_eq!(relay_labels(&said), ["1", "2"], "{said}");
    names_nobody(&said, &[&relay, &first, &second], &[], 2);

    // The second stops. The first is 1 at every scrape, before and after.
    second.stop();
    let stopped = Instant::now();
    wait_for("the second is lost", &[&relay], 30, || {
        let (one, two) = connected()?;
        assert_eq!(one, 1.0, "the first partner was not connected");
        (two == 0.0).then_some(())
    });
    eprintln!("the lost partner was 0 after {:?}", stopped.elapsed());
    for _ in 0..5 {
        std::thread::sleep(Duration::from_secs(1));
        assert_eq!(connected(), Some((1.0, 0.0)));
    }
    second.start();
    wait_for("the second is back", &[&relay, &second], 90, || {
        (connected()? == (1.0, 1.0)).then_some(())
    });
    for each in [&mut relay, &mut second, &mut first] {
        each.stop();
    }
}

/// While another program holds the database's lock, a scrape is answered
/// at once (#105). A device connects, and the relay writes that down: it
/// waits for the database, with the node's own lock held, so its status,
/// which needs that lock, is late. A scrape is not, and says what the
/// relay last counted.
#[test]
fn a_scrape_is_answered_at_once_while_another_program_holds_the_database() {
    let mut relay = node("relay", "relay", None);
    let port = metrics_on(&relay);
    relay.start();
    wait_for("relay healthy", &[&relay], 30, || healthy(&relay));
    wait_for("the first count, as it starts", &[&relay], 20, || {
        held_at(port)
    });

    let other = store_of(&relay);
    other.execute_batch("BEGIN IMMEDIATE").unwrap();
    let mut laptop = node("laptop", "personal", Some(relay.p2p));
    laptop.start();
    let late = Duration::from_secs(1);
    let (mut scrapes, mut longest) = (0, Duration::ZERO);
    std::thread::scope(|scope| {
        // The control: something of the relay does wait for the database.
        let waited = scope.spawn(|| {
            let until = Instant::now() + Duration::from_secs(40);
            loop {
                let asked_at = Instant::now();
                relay.get_text("/api/v1/metrics");
                if asked_at.elapsed() >= late {
                    return asked_at.elapsed();
                }
                assert!(
                    Instant::now() < until,
                    "nothing of the relay waited for the database"
                );
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        while !waited.is_finished() {
            let asked_at = Instant::now();
            assert_eq!(held_at(port), Some((0, 0)));
            longest = longest.max(asked_at.elapsed());
            scrapes += 1;
            std::thread::sleep(Duration::from_millis(50));
        }
        let waited = waited.join().unwrap();
        eprintln!(
            "the relay's metrics on its socket took {waited:?}, and the longest of {scrapes} \
             pairs of scrapes {longest:?}"
        );
    });
    assert!(scrapes > 5, "{scrapes}");
    assert!(longest < late, "a scrape took {longest:?}");
    other.execute_batch("ROLLBACK").unwrap();
    laptop.stop();
    relay.stop();
}

/// The metrics listener holds at most METRICS_MAX_CONNECTIONS at once,
/// and each for one STREAM_TIMEOUT_SECS at most, whatever its client does
/// (T25). Three that send one byte and stop leave room: a scrape is
/// answered at once. A fourth fills it: the next scrape waits until the
/// time of the first is up, about one timeout, and is answered then. The
/// node closes each of the four. Each answer says `Connection: close`.
#[test]
fn four_connections_that_stop_hold_the_metrics_listener_one_timeout_at_most() {
    use cordelia_core::protocol::{METRICS_MAX_CONNECTIONS, STREAM_TIMEOUT_SECS};
    use std::io::{Read, Write};
    let timeout = Duration::from_secs(STREAM_TIMEOUT_SECS);
    let mut relay = node("relay", "relay", None);
    let port = metrics_on(&relay);
    relay.start();
    wait_for("relay healthy", &[&relay], 30, || healthy(&relay));
    let hold = || {
        let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream.write_all(b"G").unwrap();
        stream
    };
    let mut held: Vec<_> = (1..METRICS_MAX_CONNECTIONS).map(|_| hold()).collect();
    let asked_at = Instant::now();
    let said = scraped(port, timeout);
    assert!(said.starts_with("HTTP/1.1 200 OK\r\n"), "{said}");
    assert!(said.contains("\r\nConnection: close\r\n"), "{said}");
    assert!(said.contains("cordelia_build_info"), "{said}");
    assert!(asked_at.elapsed() < timeout / 2, "{:?}", asked_at.elapsed());
    eprintln!(
        "a scrape of a relay alone: {} bytes asked, {} bytes answered",
        SCRAPE.len(),
        said.len()
    );

    held.push(hold());
    let full_at = Instant::now();
    let said = scraped(port, timeout * 2);
    let waited = full_at.elapsed();
    assert!(said.starts_with("HTTP/1.1 200 OK\r\n"), "{said}");
    assert!(
        waited >= timeout - Duration::from_secs(3),
        "answered while four were held: {waited:?}"
    );
    assert!(waited <= timeout + Duration::from_secs(5), "{waited:?}");
    eprintln!("with four held, a scrape waited {waited:?}");
    for mut stream in held {
        stream.set_read_timeout(Some(timeout)).unwrap();
        let mut rest = Vec::new();
        assert_eq!(stream.read_to_end(&mut rest).unwrap(), 0, "{rest:?}");
    }
    relay.stop();
}

/// Wait for `n`, started, to exit by itself, and give back its status.
fn exited(n: &mut Node) -> std::process::ExitStatus {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(status) = n.child.as_mut().unwrap().try_wait().unwrap() {
            n.child = None;
            return status;
        }
        assert!(
            Instant::now() < deadline,
            "the node kept running:\n{}",
            n.log_tail()
        );
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// A node whose metrics listener cannot listen where it was told does not
/// start, and says why. With its log in JSON, the reason is one JSON line
/// at ERROR, and nothing is written as text. It names where the address
/// was set: the file, or the variable. An empty `CORDELIA_LOG_FORMAT`
/// leaves the file's format. A node told nothing else starts on the same
/// port once it is free, so nothing else stood in its way.
#[test]
fn a_node_whose_metrics_listener_cannot_listen_does_not_start() {
    let mut relay = node("relay", "relay", None);
    logging(&relay, "level = \"info\"\nformat = \"json\"\n");
    let port = metrics_on(&relay);
    let held = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
    let other = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let other_addr = other.local_addr().unwrap().to_string();
    for (vars, at, named) in [
        (
            vec![],
            format!("127.0.0.1:{port}"),
            "Change [metrics] listen. To turn the listener off, remove it.",
        ),
        (
            vec![
                ("CORDELIA_METRICS_LISTEN", other_addr.as_str()),
                ("CORDELIA_LOG_FORMAT", ""),
            ],
            other_addr.clone(),
            "Change CORDELIA_METRICS_LISTEN. To turn the listener off, leave it empty, and \
             remove [metrics] listen from the config file.",
        ),
    ] {
        relay.start_given(&vars);
        assert!(!exited(&mut relay).success());
        let log = std::fs::read_to_string(relay.log()).unwrap();
        let lines: Vec<serde_json::Value> = log
            .lines()
            .filter(|line| !line.is_empty())
            .map(|line| {
                serde_json::from_str(line).unwrap_or_else(|e| panic!("not JSON ({e}): {line:?}"))
            })
            .collect();
        let last = lines.last().unwrap_or_else(|| panic!("no line:\n{log}"));
        assert_eq!(last["level"], "ERROR", "{last}");
        assert_eq!(last["message"], "the node failed", "{last}");
        let why = last["error"].as_str().unwrap_or_default();
        assert!(
            why.starts_with(&format!("The metrics listener cannot listen at {at}: ")),
            "{last}"
        );
        assert!(why.ends_with(named), "{last}");
    }
    drop(held);
    drop(other);
    relay.start();
    wait_for("relay healthy", &[&relay], 30, || healthy(&relay));
    let (status, _, body) = asked(port, "/metrics");
    assert_eq!(status, 200, "{body}");
    relay.stop();
}
