//! The local API on a socket (decision 2026-12-23 (socket)), end to end,
//! with real processes.
//!
//! - No command, and not the hook, connects to the port that the API had;
//!   and a node listens on no TCP port.
//! - A command beside a node of an earlier version, which has no socket,
//!   says to restart it, and `cordelia status --json` says that it runs.
//! - A command beside a node that is slow to answer says that it runs.
//! - The socket after a crash, in a data directory with a long path, and
//!   with the settings of the port still in the configuration.

mod common;

use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use common::*;

/// What a person, the hook, a bar and the install script run, each of
/// which asks the node something.
const ASK: [&[&str]; 11] = [
    &["status"],
    &["status", "--line"],
    &["status", "--waybar"],
    &["status", "--json"],
    &["peers"],
    &["devices"],
    &["sync", "status"],
    &["sync", "off"],
    &["msg", "summary"],
    &["msg", "log"],
    &["shared", "list"],
];

/// Listen on `port` of this machine, answer whoever connects as a node
/// might, and count them.
fn listens_there(port: u16) -> Arc<AtomicUsize> {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = calls.clone();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            counted.fetch_add(1, Ordering::SeqCst);
            let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
            let _ = stream.read(&mut [0u8; 4096]);
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 2\r\n\
                  connection: close\r\n\r\n{}",
            );
        }
    });
    calls
}

/// Nothing asks at the port that the API had: not a command, not the hook,
/// not a bar, with the port still in the configuration as an earlier
/// version wrote it. And the node starts, with the port taken.
#[test]
fn no_command_sends_anything_to_the_port_that_the_api_had() {
    let mut laptop = node("laptop", "personal", None);
    let config = std::fs::read_to_string(laptop.config()).unwrap();
    assert!(
        config.contains(&format!("http_port = {}\n", laptop.http)),
        "{config}"
    );
    let calls = listens_there(laptop.http);
    // It does count who connects.
    drop(std::net::TcpStream::connect(("127.0.0.1", laptop.http)).unwrap());
    wait_for("the one that connected is counted", &[], 10, || {
        (calls.load(Ordering::SeqCst) == 1).then_some(())
    });
    let none_asks = |laptop: &Node, when: &str| {
        for args in ASK {
            let out = laptop.command(args);
            assert_eq!(calls.load(Ordering::SeqCst), 1, "{when}: cordelia {args:?}");
            let said = [out.stdout, out.stderr].concat();
            let said = String::from_utf8_lossy(&said);
            // Nor is it named to a person.
            let port = format!("127.0.0.1:{}", laptop.http);
            assert!(!said.contains(&port), "{when}: {args:?}: {said}");
        }
    };
    none_asks(&laptop, "before the node starts");
    laptop.start();
    wait_for("laptop healthy", &[&laptop], 30, || healthy(&laptop));
    none_asks(&laptop, "while the node runs");
    let status = laptop.cli(&["status"]);
    assert!(status.contains("Running:   yes"), "{status}");
    laptop.crash();
    none_asks(&laptop, "after a crash");
}

/// The TCP ports that the process `pid` listens on, by the sockets it
/// holds open and the system's list of those that listen.
#[cfg(target_os = "linux")]
fn listens_on(pid: u32) -> Vec<String> {
    let held: Vec<String> = std::fs::read_dir(format!("/proc/{pid}/fd"))
        .unwrap()
        .flatten()
        .filter_map(|fd| std::fs::read_link(fd.path()).ok())
        .filter_map(|to| {
            let to = to.to_str()?.strip_prefix("socket:[")?.strip_suffix(']')?;
            Some(to.to_string())
        })
        .collect();
    assert!(!held.is_empty(), "the process holds no socket");
    ["tcp", "tcp6"]
        .iter()
        .flat_map(|list| {
            let list = std::fs::read_to_string(format!("/proc/{pid}/net/{list}")).unwrap();
            let lines: Vec<String> = list.lines().skip(1).map(str::to_string).collect();
            lines
        })
        .filter_map(|line| {
            let field: Vec<&str> = line.split_whitespace().collect();
            // 0A is a socket that listens; the tenth field is its inode.
            (field[3] == "0A" && held.iter().any(|inode| inode == field[9]))
                .then(|| field[1].to_string())
        })
        .collect()
}

/// A device and a relay listen on no TCP port at all (rule 1).
#[cfg(target_os = "linux")]
#[test]
fn a_node_listens_on_no_tcp_port() {
    for role in ["personal", "relay"] {
        let mut n = node("n", role, None);
        n.start();
        wait_for("node healthy", &[&n], 30, || healthy(&n));
        let ports = listens_on(n.child.as_ref().unwrap().id());
        assert!(ports.is_empty(), "{role}: {ports:?}");
        n.stop();
    }
}

/// What each command says beside a node of an earlier version on `n`'s
/// data directory: that the running node is to be restarted, and how. None
/// says to start one. The hook says nothing. The status says that a node
/// runs, of which no version is known: so the install script restarts it.
fn says_to_restart(n: &Node) {
    let restart = cordelia_api::commands::restart_command(std::env::consts::OS);
    let socket = cordelia_node::api_socket::path_of(&n.data_dir());
    let no_socket = format!(
        "The running node does not listen on its socket, {}. It is probably an earlier version.",
        socket.display()
    );
    for args in [
        &["devices"][..],
        &["peers"],
        &["sync", "status"],
        &["sync", "claude"],
        &["sync", "off"],
        &["shared", "list"],
        &["msg", "log"],
    ] {
        let said = n.refused(args);
        assert!(said.contains(&no_socket), "{args:?}: {said}");
        assert!(
            said.contains(&format!("\n  {restart}\n")),
            "{args:?}: {said}"
        );
        assert!(!said.contains("Start it with"), "{args:?}: {said}");
    }
    let status = n.cli(&["status"]);
    assert!(status.contains(&no_socket), "{status}");
    assert!(!status.contains("Running:   no."), "{status}");
    let line = n.cli(&["status", "--line"]);
    assert!(!line.contains("stopped"), "{line}");
    let json: serde_json::Value = serde_json::from_str(&n.cli(&["status", "--json"])).unwrap();
    assert_eq!(json["running"], true, "{json}");
    assert_eq!(json["state"], "attention", "{json}");
    assert!(json["node_version"].is_null(), "{json}");
    assert!(
        json["not_asked"].as_str().unwrap().contains(&no_socket),
        "{json}"
    );

    let hook = n
        .command_for(&[], &["msg", "summary"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(hook.status.success(), "{hook:?}");
    assert!(hook.stdout.is_empty() && hook.stderr.is_empty(), "{hook:?}");
}

/// A new command beside a node that has no socket: here the test holds the
/// data directory's lock, as every version since alpha.6 does for as long
/// as it runs. First with nothing at the socket's path, and then with a
/// socket that a later version left there before the person went back.
#[test]
fn a_command_beside_a_node_with_no_socket_says_to_restart_it() {
    let n = node("laptop", "personal", None);
    let socket = cordelia_node::api_socket::path_of(&n.data_dir());
    let lock = std::fs::File::create(n.data_dir().join("node.lock")).unwrap();
    lock.try_lock().unwrap();
    says_to_restart(&n);
    drop(cordelia_node::api_socket::listen(&n.data_dir(), true).unwrap());
    assert!(socket.exists());
    says_to_restart(&n);
    // The node has gone: it is to be started.
    drop(lock);
    let said = n.refused(&["devices"]);
    assert!(said.contains("cannot reach the local node at"), "{said}");
    assert!(said.contains("Start it with"), "{said}");
}

/// A node that is slow to answer is not said to be stopped, and nobody is
/// told to start it. Here the test holds its lock and its socket, and
/// answers nothing: a command connects, and its time runs out.
#[test]
fn a_node_that_does_not_answer_in_time_is_said_to_run() {
    let n = node("laptop", "personal", None);
    let lock = std::fs::File::create(n.data_dir().join("node.lock")).unwrap();
    lock.try_lock().unwrap();
    let socket = cordelia_node::api_socket::listen(&n.data_dir(), true).unwrap();
    let status = n.cli(&["status"]);
    let says = "Running:   yes, but it did not answer in time. It can be busy.";
    assert!(status.contains(says), "{status}");
    let said = n.refused(&["peers"]);
    assert!(
        said.contains("The node runs, but it did not answer in time."),
        "{said}"
    );
    for text in [&status, &said] {
        assert!(!text.contains("Start it with"), "{text}");
        assert!(!text.contains("cannot reach"), "{text}");
    }
    // Nobody listens any more: it is to be started.
    drop((socket, lock));
    let status = n.cli(&["status"]);
    assert!(status.contains("Running:   no. Start it with"), "{status}");
}

/// The update of a machine whose node is of the version before, and back
/// again. The node runs on, on its port: the new command says to restart
/// it. Restarted, it is this build's, on the socket, with the same key and
/// the token's file still there. Stopped, the version before goes back as
/// rule 7 says. In the directory that this build ran in it refuses the
/// database, which this build has stepped: it says so, changes nothing of
/// it and stays up. With the copy that `cp -a` made before the update in the
/// directory's place, it runs as it did, on its port, with the key, the
/// configuration and the token of then.
#[test]
fn the_version_before_is_updated_by_a_restart() {
    let Some(before) = binary_before() else {
        return;
    };
    let mut laptop = node_run_by(before.clone(), "laptop", 9);
    laptop.start();
    wait_for("the version before is healthy", &[&laptop], 30, || {
        healthy(&laptop)
    });
    let data = laptop.data_dir();
    let kept = |file: &str| std::fs::read(data.join(file)).unwrap();
    let token = kept("node-token");
    laptop.bin = None;
    says_to_restart(&laptop);
    laptop.stop();
    let as_they_were = [
        kept("identity.key"),
        std::fs::read(laptop.config()).unwrap(),
    ];
    let copy = laptop.dir.path().join("data-before");
    let copied = std::process::Command::new("cp")
        .arg("-a")
        .args([&data, &copy])
        .status()
        .unwrap();
    assert!(copied.success());

    laptop.start();
    wait_for("this build is healthy", &[&laptop], 30, || healthy(&laptop));
    let status = laptop.cli(&["status"]);
    assert!(status.contains("Running:   yes"), "{status}");
    assert_eq!(kept("node-token"), token);
    laptop.stop();

    laptop.bin = Some(before);
    let database = kept("cordelia.db");
    laptop.start();
    wait_for("the version before is held up", &[&laptop], 30, || {
        let status = laptop.cli(&["status"]);
        let held = status.contains("the node cannot go on") && status.contains("a later version");
        held.then_some(())
    });
    laptop.stop();
    assert_eq!(kept("cordelia.db"), database);

    std::fs::remove_dir_all(&data).unwrap();
    std::fs::rename(&copy, &data).unwrap();
    laptop.start();
    wait_for("the version before runs again", &[&laptop], 30, || {
        healthy(&laptop)
    });
    let status = laptop.cli(&["status"]);
    assert!(
        status.contains("Running:   yes") && !status.contains("cannot go on"),
        "{status}"
    );
    let as_they_are = [
        kept("identity.key"),
        std::fs::read(laptop.config()).unwrap(),
    ];
    assert_eq!(as_they_are, as_they_were);
    assert_eq!(kept("node-token"), token);
}

/// The settings of the port, the address and the token stop no node,
/// whatever they hold (rule 6). `cordelia status -v` says where the socket
/// is.
#[test]
fn the_settings_of_the_port_stop_no_node() {
    let mut n = node("laptop", "personal", None);
    let config = std::fs::read_to_string(n.config()).unwrap();
    let set = config
        .replace(
            &format!("http_port = {}\n", n.http),
            "http_port = \"no port\"\n",
        )
        .replace(
            "bind_address = \"127.0.0.1\"\n",
            "bind_address = \"192.0.2.1\"\n",
        );
    assert_ne!(config, set);
    std::fs::write(n.config(), set).unwrap();
    n.start_given(&[("CORDELIA_BIND_ADDRESS", "localhost")]);
    wait_for("node healthy", &[&n], 30, || healthy(&n));
    let socket = cordelia_node::api_socket::path_of(&n.data_dir());
    let status = n.cli(&["status", "-v"]);
    assert!(
        status.contains(&format!("  Socket:    {}\n", socket.display())),
        "{status}"
    );
}

/// A crash leaves the socket. A command then says that no node runs, and
/// the next start takes its place. The socket is its owner's alone, in a
/// directory that is its owner's alone, though it was open to others
/// before (rule 4).
#[test]
fn a_node_starts_again_over_the_socket_that_a_crash_left() {
    use std::os::unix::fs::PermissionsExt;
    let mut n = node("laptop", "personal", None);
    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    std::fs::set_permissions(n.data_dir(), std::fs::Permissions::from_mode(0o777)).unwrap();
    n.start();
    wait_for("node healthy", &[&n], 30, || healthy(&n));
    let socket = cordelia_node::api_socket::path_of(&n.data_dir());
    assert_eq!((mode(&n.data_dir()), mode(&socket)), (0o700, 0o600));
    n.crash();
    assert!(socket.exists());
    let status = n.cli(&["status"]);
    assert!(status.contains("Running:   no. Start it with"), "{status}");
    n.start();
    wait_for("the node is back", &[&n], 30, || healthy(&n));
    assert_eq!(mode(&socket), 0o600);
}

/// A data directory whose path is longer than a socket's address can hold
/// works as any does (rule 5): the node starts there, and a command
/// reaches it.
#[test]
fn a_data_directory_with_a_long_path_works() {
    let mut n = node("laptop", "personal", None);
    let long = n
        .dir
        .path()
        .join("a-folder-of-a-long-name".repeat(6))
        .join("data");
    let given = [("CORDELIA_DATA_DIR", long.to_str().unwrap())];
    let made = n.command_given(&given, &["init", "--non-interactive"]);
    assert!(made.status.success(), "{made:?}");
    let log = std::fs::File::create(n.log()).unwrap();
    n.child = Some(
        n.command_for(&given, &["start"])
            .stdout(Stdio::from(log.try_clone().unwrap()))
            .stderr(Stdio::from(log))
            .spawn()
            .unwrap(),
    );
    wait_for("the node answers there", &[&n], 30, || {
        let status = n.command_given(&given, &["status"]);
        let said = String::from_utf8_lossy(&status.stdout).into_owned();
        said.contains("Running:   yes").then_some(())
    });
    assert!(cordelia_node::api_socket::path_of(&long).exists());
    let devices = n.command_given(&given, &["devices"]);
    assert!(devices.status.success(), "{devices:?}");
    n.stop();
}
