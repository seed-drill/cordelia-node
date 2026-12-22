//! A relay that its operator can watch (#105), end to end, with real
//! processes on localhost: its log fit for a log store, and its counts on
//! a listener apart from the API.
//!
//! - `[logging] format = "json"` writes one JSON object a line, with no
//!   colour. Text is in colour only at a terminal.
//! - At info, the periodic lines (the governor's tick and the heartbeat)
//!   are not written: they are at debug.
//! - `[metrics] listen` turns on a listener of its own. Its one route,
//!   `GET /metrics`, needs no token and serves the counts, with no series
//!   labelled by a key. The API serves nothing new, and still needs its
//!   token.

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

/// What `GET path` at `port` of this machine answers, with `token` if one
/// is given: its status, its content type, and its body.
fn asked(port: u16, path: &str, token: Option<&str>) -> (u16, String, String) {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .proxy(None)
        .http_status_as_error(false)
        .build()
        .into();
    let mut request = agent.get(&format!("http://127.0.0.1:{port}{path}"));
    if let Some(token) = token {
        request = request.header("Authorization", &format!("Bearer {token}"));
    }
    let mut answer = request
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

/// The values of every `relay="..."` label in `text`.
fn relay_labels(text: &str) -> Vec<String> {
    text.split("relay=\"")
        .skip(1)
        .filter_map(|rest| rest.split('"').next())
        .map(str::to_string)
        .collect()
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
/// else, with the token or without it. No series of it is labelled by a
/// key: a device that counts its relay by the relay's key has that label
/// on the API's route, and none of it on the listener. The API's own
/// routes still need the token.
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
        let (status, kind, body) = asked(relay_metrics, "/metrics", None);
        assert_eq!(status, 200, "{body}");
        assert!(kind.starts_with("text/plain"), "{kind}");
        let open = series(&body)
            .into_iter()
            .find(|(name, _)| name == "cordelia_connections_open")?;
        (open.1 >= 1.0).then_some(body)
    });
    let said = series(&connected);
    assert!(said.contains(&(version.clone(), 1.0)), "{connected}");
    for name in [
        "cordelia_uptime_seconds",
        "cordelia_connections_closed_total",
        "cordelia_governor_peers{state=\"hot\"}",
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

    // Nothing else is served there, with the token or without it.
    for (path, token) in [
        ("/api/v1/status", Some(relay.token())),
        ("/api/v1/metrics", Some(relay.token())),
        ("/api/v1/metrics/load", Some(relay.token())),
        ("/api/v1/peers", None),
        ("/", None),
    ] {
        let (status, _, body) = asked(relay_metrics, path, token.as_deref());
        assert_eq!(status, 404, "{path}: {body}");
    }
    // The API still needs its token for its counts.
    let (status, _, _) = asked(relay.http, "/api/v1/metrics", None);
    assert_eq!(status, 401);
    let (status, _, _) = asked(relay.http, "/api/v1/metrics/load", None);
    assert_eq!(status, 401);

    // The device counts its relay by the relay's key on the API's route,
    // and the listener has none of it.
    let token = laptop.token();
    let (status, _, load) = asked(laptop.http, "/api/v1/metrics/load", Some(&token));
    assert_eq!(status, 200, "{load}");
    let keys: Vec<String> = relay_labels(&load)
        .into_iter()
        .filter(|label| label != "rest")
        .collect();
    assert!(!keys.is_empty(), "no relay counted by its key:\n{load}");
    let (status, _, listened) = asked(laptop_metrics, "/metrics", None);
    assert_eq!(status, 200, "{listened}");
    assert!(listened.contains(&version), "{listened}");
    assert!(relay_labels(&listened).is_empty(), "{listened}");
    for key in &keys {
        assert!(!listened.contains(key.as_str()), "{key}:\n{listened}");
    }
    let own = key_of(&laptop);
    assert!(!listened.contains(&own), "{listened}");

    laptop.stop();
    relay.stop();
}

/// A node whose metrics listener cannot listen where it was told does not
/// start: it says why, and names the setting. A node with no `[metrics]`
/// starts on the same port, so nothing else stood in its way.
#[test]
fn a_node_whose_metrics_listener_cannot_listen_does_not_start() {
    let mut relay = node("relay", "relay", None);
    let port = metrics_on(&relay);
    let held = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
    relay.start();
    let deadline = Instant::now() + Duration::from_secs(30);
    let exit = loop {
        if let Some(status) = relay.child.as_mut().unwrap().try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "the node kept running:\n{}",
            relay.log_tail()
        );
        std::thread::sleep(Duration::from_millis(200));
    };
    assert!(!exit.success());
    let said = relay.log_tail();
    assert!(
        said.contains(&format!(
            "The metrics listener cannot listen at 127.0.0.1:{port}"
        )),
        "{said}"
    );
    assert!(said.contains("[metrics] listen"), "{said}");
    drop(held);
    relay.child = None;
    relay.start();
    wait_for("relay healthy", &[&relay], 30, || healthy(&relay));
    let (status, _, body) = asked(port, "/metrics", None);
    assert_eq!(status, 200, "{body}");
    relay.stop();
}
