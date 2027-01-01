//! The harness the real-process tests share: nodes started as separate
//! processes on localhost, driven only through the CLI and the local API,
//! as a person would.

// Each test file uses a different part of this.
#![allow(dead_code)]

use std::collections::{BTreeSet, VecDeque};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cordelia_crypto::entry::Entry;
use cordelia_crypto::identity::NodeIdentity;
use cordelia_network::messages::{Protocol, WireMessage};
use cordelia_node::api_socket::{self, Answered};

pub mod chip;
#[cfg(target_os = "linux")]
pub mod lock;
pub mod vault;

/// The usual hold written into each node's configuration: how many messages
/// between two agents, unread by a person, stop sending. The tests take
/// it from here, so a change here keeps them green.
pub const HOLD: u64 = 10;

pub const BIN: &str = env!("CARGO_BIN_EXE_cordelia");

pub struct Node {
    pub name: &'static str,
    pub child: Option<Child>,
    pub dir: tempfile::TempDir,
    /// The port of its API where it is run by a version before the socket
    /// ([`node_run_by`]): written in every node's configuration, as each
    /// has it that was there before the update, and read by nothing of
    /// this build (decision 2026-12-23 (socket), rule 6).
    pub http: u16,
    pub p2p: u16,
    /// The binary that runs the node and its commands, where it is not
    /// this build's ([`node_run_by`]).
    pub bin: Option<PathBuf>,
}

impl Drop for Node {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        // CORDELIA_E2E_KEEP=1 keeps each node's directory (config, data, log).
        if std::env::var_os("CORDELIA_E2E_KEEP").is_some() {
            let dir = std::mem::replace(&mut self.dir, tempfile::tempdir().unwrap());
            eprintln!("kept {} at {}", self.name, dir.keep().display());
        }
    }
}

impl Node {
    pub fn config(&self) -> PathBuf {
        self.dir.path().join("config.toml")
    }

    pub fn data_dir(&self) -> PathBuf {
        self.dir.path().join("data")
    }

    pub fn log(&self) -> PathBuf {
        self.dir.path().join("node.log")
    }

    /// Add a relay to this node's configuration: where to dial and, if
    /// given, the key that must answer there. For before the node starts.
    ///
    /// Where the configuration names the address already, its entry is
    /// replaced, in its place: a device that is to know its relay by its
    /// key (decision 2026-10-10 §13) is given the key in the entry it was
    /// made with, and the address is never named twice.
    pub fn add_relay(&self, addr: &str, key: Option<&str>) {
        assert_on_this_machine(self.name, addr);
        let entry = bootnode_entry(addr, key);
        let mut config = std::fs::read_to_string(self.config()).unwrap();
        match entry_naming(&config, addr) {
            Some(at) => config.replace_range(at, &entry),
            None => config.push_str(&format!("\n{entry}")),
        }
        std::fs::write(self.config(), config).unwrap();
    }

    /// Ask this node's local API as a command does, on its socket. A node
    /// that is run by a version before the socket ([`Self::bin`]) is asked
    /// at its port, with its token. `None` where no answer came.
    pub fn asked(
        &self,
        method: &str,
        path: &str,
        body: Option<&serde_json::Value>,
    ) -> Option<Answered> {
        let data_dir = self.data_dir();
        if self.bin.is_some() && !api_socket::path_of(&data_dir).exists() {
            return self.asked_at_its_port(method, path, body);
        }
        api_socket::ask(&data_dir, method, path, body, Some(ANSWER_WAIT)).ok()
    }

    fn asked_at_its_port(
        &self,
        method: &str,
        path: &str,
        body: Option<&serde_json::Value>,
    ) -> Option<Answered> {
        let url = format!("http://127.0.0.1:{}{path}", self.http);
        let token = std::fs::read_to_string(self.data_dir().join("node-token")).ok()?;
        let auth = format!("Bearer {}", token.trim());
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .proxy(None)
            .http_status_as_error(false)
            .timeout_global(Some(ANSWER_WAIT))
            .build()
            .into();
        let mut answer = match body {
            None => agent.get(&url).header("Authorization", &auth).call(),
            Some(body) => {
                assert_eq!(method, "POST");
                agent
                    .post(&url)
                    .header("Authorization", &auth)
                    .send_json(body)
            }
        }
        .ok()?;
        Some(Answered {
            status: answer.status().as_u16(),
            body: answer.body_mut().read_to_vec().ok()?,
        })
    }

    /// The binary, told to use this node's configuration, data directory
    /// and home, and without seven things of whoever runs the tests: any
    /// `CORDELIA_` variable and `RUST_LOG` (either would stand in place of
    /// the node's configuration), any proxy (the tests of what a command
    /// does with one set their own), git's own variables (the binary
    /// hands its environment to `git` where it asks which repository a
    /// folder is in, and `GIT_DIR` would answer for the caller's), and
    /// `STY`, which says that the tests themselves are run inside GNU
    /// `screen` (a command that shows something once reads it: the test
    /// of that sets its own), and `CLAUDE_PROJECT_DIR`, which says that
    /// they are run in a Claude Code session (the commands of messages
    /// act as the agent of the folder it names: the tests of that set
    /// their own), and `RUST_BACKTRACE` and `RUST_LIB_BACKTRACE` (with
    /// either, a command that ends with an error prints a backtrace
    /// after it, which the tests would read as what it said: issue #354).
    /// The rest of the environment is left. Of it the binary reads
    /// `NO_COLOR` and the user's name.
    fn binary(&self) -> Command {
        self.binary_given(std::env::vars_os().map(|(name, _)| name))
    }

    /// [`Self::binary`], given the names of the variables it would
    /// inherit: the environment's, except in the test of this.
    pub fn binary_given(&self, inherited: impl Iterator<Item = std::ffi::OsString>) -> Command {
        self.binary_at(&self.config(), inherited)
    }

    /// [`Self::binary_given`], told to use the configuration at `config`
    /// in the place of this node's own.
    fn binary_at(
        &self,
        config: &std::path::Path,
        inherited: impl Iterator<Item = std::ffi::OsString>,
    ) -> Command {
        let mut command = match &self.bin {
            Some(bin) => Command::new(bin),
            None => Command::new(BIN),
        };
        for name in inherited {
            let theirs = name.to_str().is_some_and(|name| {
                name.starts_with("CORDELIA_")
                    || name.starts_with("GIT_")
                    || name == "RUST_LOG"
                    || name == "RUST_BACKTRACE"
                    || name == "RUST_LIB_BACKTRACE"
                    || name == "STY"
                    || name == "CLAUDE_PROJECT_DIR"
                    || name.to_lowercase().ends_with("_proxy")
            });
            if theirs {
                command.env_remove(&name);
            }
        }
        command
            .arg("--config")
            .arg(config)
            .env("CORDELIA_DATA_DIR", self.data_dir())
            .env("HOME", self.home());
        command
    }

    /// A CLI command against this node, run as on its machine.
    pub fn command(&self, args: &[&str]) -> std::process::Output {
        self.binary().args(args).output().unwrap()
    }

    /// A CLI command against this node, with `vars` set for it, not yet
    /// run: the caller's own are taken out first, as for any command.
    pub fn command_for(&self, vars: &[(&str, &str)], args: &[&str]) -> Command {
        let mut command = self.binary();
        command.envs(vars.iter().copied()).args(args);
        command
    }

    /// [`Self::command_for`], run.
    pub fn command_given(&self, vars: &[(&str, &str)], args: &[&str]) -> std::process::Output {
        self.command_for(vars, args).output().unwrap()
    }

    /// As [`Self::command`], run in the directory `dir`: for what a
    /// command makes of a relative path.
    pub fn command_in(&self, dir: &std::path::Path, args: &[&str]) -> std::process::Output {
        self.binary().args(args).current_dir(dir).output().unwrap()
    }

    /// Run a CLI command against this node and return its stdout.
    pub fn cli(&self, args: &[&str]) -> String {
        let out = self.command(args);
        assert!(
            out.status.success(),
            "{}: cordelia {args:?} failed:\n{}{}",
            self.name,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    /// Run a CLI command that must be refused, and return what it says.
    pub fn refused(&self, args: &[&str]) -> String {
        let out = self.command(args);
        assert!(
            !out.status.success(),
            "{}: cordelia {args:?} should have been refused:\n{}",
            self.name,
            String::from_utf8_lossy(&out.stdout)
        );
        String::from_utf8_lossy(&out.stderr).into_owned()
    }

    /// Run a CLI command against this node at a terminal of its own, as
    /// a person runs it: what it says is read, and what a person types
    /// is typed, through [`AtTerminal`].
    ///
    /// A command that asks a yes, or the recovery phrase, asks at a
    /// terminal, and refuses where its input is not one (decision
    /// 2026-10-04 §5). A program that has a shell can give a command a
    /// terminal, and this does.
    pub fn at_terminal(&self, args: &[&str]) -> AtTerminal {
        AtTerminal::running(self.name, self.binary(), args, None)
    }

    /// [`Self::at_terminal`], with `vars` set for the command: the
    /// caller's own are taken out first, as for any command.
    pub fn at_terminal_given(&self, vars: &[(&str, &str)], args: &[&str]) -> AtTerminal {
        let mut command = self.binary();
        command.envs(vars.iter().copied());
        AtTerminal::running(self.name, command, args, None)
    }

    /// [`Self::at_terminal`], at a terminal that says it has this many
    /// columns and lines. (The terminal that the others are run at says
    /// nothing of its size.)
    pub fn at_terminal_of(&self, columns: u16, lines: u16, args: &[&str]) -> AtTerminal {
        AtTerminal::running(self.name, self.binary(), args, Some((columns, lines)))
    }

    /// Run a CLI command against this node with a terminal for its input,
    /// and with what it writes sent down a pipe, as `cordelia phrase |
    /// tee log` runs it. It is given twenty seconds to end by itself, and
    /// is stopped then: whether it ended by itself and succeeded, and
    /// what it wrote to its output and to its errors.
    pub fn at_terminal_into_a_pipe(&self, args: &[&str]) -> (Option<bool>, String, String) {
        self.one_end_at_a_terminal(None, args, true)
    }

    /// [`Self::at_terminal_into_a_pipe`], run in the directory `dir`.
    pub fn at_terminal_into_a_pipe_in(
        &self,
        dir: &std::path::Path,
        args: &[&str],
    ) -> (Option<bool>, String, String) {
        self.one_end_at_a_terminal(Some(dir), args, true)
    }

    /// Its mirror: a CLI command against this node, run in `dir`, its
    /// input an empty file and its output a terminal, as `cordelia msg log
    /// < file` runs it at a terminal. Whether it ended by itself within
    /// twenty seconds and succeeded, what its terminal showed, and what it
    /// wrote to its errors.
    pub fn at_terminal_with_input_from_a_file_in(
        &self,
        dir: &std::path::Path,
        args: &[&str],
    ) -> (Option<bool>, String, String) {
        self.one_end_at_a_terminal(Some(dir), args, false)
    }

    /// A command with one end at a terminal of its own and the other not:
    /// its input, where `input_at_it`, and its output a pipe; or its input
    /// an empty file and its output the terminal. Its errors go down a
    /// pipe. What it wrote to its output, and to its errors.
    fn one_end_at_a_terminal(
        &self,
        dir: Option<&std::path::Path>,
        args: &[&str],
        input_at_it: bool,
    ) -> (Option<bool>, String, String) {
        use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
        use std::io::Read;
        let ours = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).expect("a terminal");
        grantpt(&ours).unwrap();
        unlockpt(&ours).unwrap();
        let theirs = ptsname(&ours, Vec::new()).unwrap();
        let end = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(theirs.to_str().unwrap())
            .unwrap();
        let mut command = self.binary();
        command.args(args).stderr(Stdio::piped());
        if let Some(dir) = dir {
            command.current_dir(dir);
        }
        match input_at_it {
            true => command.stdin(end).stdout(Stdio::piped()),
            false => {
                let file = self.dir.path().join("an-empty-input");
                std::fs::write(&file, b"").unwrap();
                command
                    .stdin(std::fs::File::open(&file).unwrap())
                    .stdout(end)
            }
        };
        let mut child = command.spawn().unwrap();
        // The command holds its end of the terminal, and the test none.
        drop(command);
        let reads = |mut from: Box<dyn Read + Send>| {
            std::thread::spawn(move || {
                let mut said = Vec::new();
                let _ = from.read_to_end(&mut said);
                String::from_utf8_lossy(&said).into_owned()
            })
        };
        // What it writes to a terminal is read at the test's end of it,
        // to the moment its own end is closed.
        let out = match child.stdout.take() {
            Some(pipe) => reads(Box::new(pipe)),
            None => reads(Box::new(std::fs::File::from(ours.try_clone().unwrap()))),
        };
        let err = reads(Box::new(child.stderr.take().unwrap()));
        let deadline = Instant::now() + Duration::from_secs(20);
        let ended = loop {
            match child.try_wait().unwrap() {
                Some(status) => break Some(status.success()),
                None if Instant::now() > deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                None => std::thread::sleep(Duration::from_millis(50)),
            }
        };
        drop(ours);
        (ended, out.join().unwrap(), err.join().unwrap())
    }

    /// [`Self::at_terminal`], for a command that is given the data
    /// directory `data_dir`: that of a stand-in for this node, which is
    /// this node's own but for the socket ([`stands_in`]).
    pub fn at_terminal_through(&self, data_dir: &std::path::Path, args: &[&str]) -> AtTerminal {
        self.at_terminal_given(&[("CORDELIA_DATA_DIR", data_dir.to_str().unwrap())], args)
    }

    /// Start a second node on this node's data directory, with a port of
    /// its own: it is given a copy of the node's configuration that
    /// differs in its port, and in nothing else. It is given thirty
    /// seconds to end by itself, and is stopped then: whether it ended
    /// by itself and succeeded, and what it wrote. Its relays are this
    /// node's, which are on this machine.
    pub fn second_on_its_data_dir(&self) -> (Option<bool>, String) {
        for host in self.will_dial() {
            assert_on_this_machine(self.name, &host);
        }
        let p2p = free_port();
        let own = std::fs::read_to_string(self.config()).unwrap();
        let second = own
            .replace(
                &format!("p2p_port = {}", self.p2p),
                &format!("p2p_port = {p2p}"),
            )
            .replace(
                &format!("listen_addr = \"0.0.0.0:{}\"", self.p2p),
                &format!("listen_addr = \"0.0.0.0:{p2p}\""),
            );
        assert_ne!(own, second);
        let config = self.dir.path().join("config-second.toml");
        std::fs::write(&config, second).unwrap();
        let log_path = self.dir.path().join("second.log");
        let log = std::fs::File::create(&log_path).unwrap();
        let inherited = std::env::vars_os().map(|(name, _)| name);
        let mut child = self
            .binary_at(&config, inherited)
            .arg("start")
            .stdout(Stdio::from(log.try_clone().unwrap()))
            .stderr(Stdio::from(log))
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        let ended = loop {
            match child.try_wait().unwrap() {
                Some(status) => break Some(status.success()),
                None if Instant::now() > deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                None => std::thread::sleep(Duration::from_millis(50)),
            }
        };
        (ended, std::fs::read_to_string(log_path).unwrap_or_default())
    }

    /// This node's stand-in home directory (for the sync adapter): a real
    /// path, as Claude Code records them.
    pub fn home(&self) -> PathBuf {
        self.dir.path().canonicalize().unwrap().join("home")
    }

    /// The relays the node will dial if it is started now: its
    /// configuration, read with the node's own reader, and given to the
    /// function the node itself asks when it starts
    /// (`bootstrap::relays_dialled`). So the harness and the node cannot
    /// come to differ on it. Those relays are all a personal node or a
    /// relay dials, and a configuration with any other role is refused
    /// here (see [`assert_a_role_that_is_checked`]).
    pub fn will_dial(&self) -> Vec<String> {
        let config = cordelia_core::config::Config::load(&self.config())
            .unwrap_or_else(|e| panic!("{}: its configuration cannot be read: {e}", self.name));
        assert_a_role_that_is_checked(self.name, &config.network.role);
        let named: Vec<(String, Option<String>)> = config
            .network
            .bootnodes
            .iter()
            .map(|b| (b.addr.clone(), b.key.clone()))
            .collect();
        cordelia_network::bootstrap::relays_dialled(&config.network.role, &named)
            .unwrap_or_else(|e| panic!("{}: its relays cannot be read: {e}", self.name))
            .into_iter()
            .map(|relay| relay.host)
            .collect()
    }

    /// Start the node. Its configuration is read first, and the node is
    /// not started if a relay it would dial is not on this machine, or if
    /// its role is one whose dialling cannot be known beforehand: whatever
    /// wrote the configuration, and whatever a test did to it since. (The
    /// node is given no `RUST_LOG`, and no `CORDELIA_` variable but its
    /// data directory and what [`Self::start_given`] lets through, so
    /// where it dials is the file's to say.)
    pub fn start(&mut self) {
        self.start_given(&[]);
    }

    /// [`Self::start`], with `vars` set for the node, after the same look
    /// at where it will dial. That look is at the file, and a variable
    /// could stand in place of what the file says. So only a variable
    /// that is known not to change where a node dials is let through: the
    /// two that nothing reads any more, the path it finds git in, its log's
    /// format and the address of its metrics listener.
    pub fn start_given(&mut self, vars: &[(&str, &str)]) {
        for (variable, _) in vars {
            assert!(
                matches!(
                    *variable,
                    "CORDELIA_BIND_ADDRESS"
                        | "CORDELIA_HTTP_PORT"
                        | "PATH"
                        | "CORDELIA_LOG_FORMAT"
                        | "CORDELIA_METRICS_LISTEN"
                        // Its clock ([`clock_behind`]).
                        | "LD_PRELOAD"
                ),
                "{}: a test node may not be started with {variable}",
                self.name
            );
        }
        for host in self.will_dial() {
            assert_on_this_machine(self.name, &host);
        }
        self.start_looked_at(vars);
    }

    /// Start the node with `vars`, once it was looked at where it will dial.
    fn start_looked_at(&mut self, vars: &[(&str, &str)]) {
        let log = std::fs::File::create(self.log()).unwrap();
        std::fs::create_dir_all(self.home()).unwrap();
        let child = self
            .command_for(vars, &["start"])
            .stdout(Stdio::from(log.try_clone().unwrap()))
            .stderr(Stdio::from(log))
            .spawn()
            .unwrap();
        self.child = Some(child);
    }

    /// [`Self::start`], with the node's output and errors written to `out`
    /// in place of its log, as launchd writes them on macOS. The same look
    /// at where it will dial is made first.
    pub fn start_writing_to(&mut self, out: std::fs::File) {
        for host in self.will_dial() {
            assert_on_this_machine(self.name, &host);
        }
        std::fs::create_dir_all(self.home()).unwrap();
        let child = self
            .command_for(&[], &["start"])
            .stdout(Stdio::from(out.try_clone().unwrap()))
            .stderr(Stdio::from(out))
            .spawn()
            .unwrap();
        self.child = Some(child);
    }

    /// Tell the node to stop with SIGTERM, as a service manager does, so
    /// that it closes its connections on the way out.
    pub fn stop(&mut self) {
        self.stop_with("TERM");
    }

    /// Tell the node to stop with `signal` (TERM, INT or QUIT). A node that
    /// is told to stop exits within a bounded time, and with success, which
    /// it has only if every part of it stopped in time and without
    /// failing. One that does not exit is killed. Either way the test fails
    /// with the node's log: a node that never exits would otherwise hang
    /// the whole run, and one that gave up on a part of itself would pass
    /// unnoticed.
    pub fn stop_with(&mut self, signal: &str) {
        use cordelia_core::protocol::{NODE_STOP_TIMEOUT_SECS, STREAM_TIMEOUT_SECS};
        let Some(mut child) = self.child.take() else {
            return;
        };
        let _ = Command::new("kill")
            .args([&format!("-{signal}"), &child.id().to_string()])
            .status();
        // The node's own bound, the stream timeout it then gives work that
        // cannot be interrupted, and a margin.
        let allowed = Duration::from_secs(NODE_STOP_TIMEOUT_SECS + STREAM_TIMEOUT_SECS + 5);
        let told = Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) if told.elapsed() < allowed => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                _ => break None,
            }
        };
        let Some(status) = status else {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "{} did not exit within {}s of being told to stop\n{}",
                self.name,
                allowed.as_secs(),
                self.log_tail()
            );
        };
        if !status.success() {
            panic!(
                "{} did not stop as it should ({status})\n{}",
                self.name,
                self.log_tail()
            );
        }
    }

    /// Kill the node outright, as a crash or power loss would: its peers
    /// only find out when the connection times out.
    pub fn crash(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    pub fn get(&self, path: &str) -> Option<serde_json::Value> {
        self.asked("GET", path, None)
            .filter(Answered::is_success)?
            .json()
    }

    pub fn get_text(&self, path: &str) -> String {
        match self.asked("GET", path, None) {
            Some(answer) if answer.is_success() => answer.text(),
            other => panic!("{}: GET {path} failed: {other:?}", self.name),
        }
    }

    pub fn post(&self, path: &str, body: serde_json::Value) -> serde_json::Value {
        match self.post_told(path, &body) {
            (status, answer) if (200..300).contains(&status) => answer,
            (status, answer) => panic!("{}: POST {path}: {status}: {answer}", self.name),
        }
    }

    /// POST `body` to the node's API, as any program of the same user
    /// can, and give back what it answered whether or not it refused: the
    /// HTTP status, and the answer.
    pub fn post_told(&self, path: &str, body: &serde_json::Value) -> (u16, serde_json::Value) {
        let answer = self
            .asked("POST", path, Some(body))
            .unwrap_or_else(|| panic!("{}: POST {path} was not answered", self.name));
        (answer.status, answer.json().unwrap_or_default())
    }

    /// Have this node listen at the address `host` alone, before it is
    /// started: a relay at `[::1]` answers at no IPv4 address.
    pub fn listens_at(&self, host: &str) {
        let config = std::fs::read_to_string(self.config()).unwrap();
        let everywhere = format!("listen_addr = \"0.0.0.0:{}\"", self.p2p);
        assert!(config.contains(&everywhere), "{config}");
        let there = format!("listen_addr = \"{host}:{}\"", self.p2p);
        std::fs::write(self.config(), config.replace(&everywhere, &there)).unwrap();
    }

    /// Set `max_storage_bytes` for this node, before it is started: the
    /// most a relay's database may hold.
    pub fn max_storage_bytes(&self, bytes: u64) {
        let config = std::fs::read_to_string(self.config()).unwrap();
        let (before, after) = config
            .split_once("[network]")
            .expect("the config has a [network] section after [node]");
        std::fs::write(
            self.config(),
            format!("{before}max_storage_bytes = {bytes}\n\n[network]{after}"),
        )
        .unwrap();
    }

    /// How often this node's governor ticks, in seconds, for before the
    /// node starts: at each tick it looks at its connections again.
    pub fn governor_tick_secs(&self, secs: u64) {
        let config = std::fs::read_to_string(self.config()).unwrap();
        let ticks = "tick_interval_secs = 2\n";
        assert_eq!(config.matches(ticks).count(), 1, "{config}");
        let ticks_now = format!("tick_interval_secs = {secs}\n");
        std::fs::write(self.config(), config.replace(ticks, &ticks_now)).unwrap();
    }

    /// How often this node's governor churns its peers, in seconds, with
    /// no jitter: for before the node starts. A test of churn would
    /// otherwise wait an hour.
    pub fn churn_every_secs(&self, secs: u64) {
        let config = std::fs::read_to_string(self.config()).unwrap();
        let ticks = "tick_interval_secs = 2\n";
        assert_eq!(config.matches(ticks).count(), 1, "{config}");
        let churns = format!("{ticks}churn_interval_secs = {secs}\nchurn_jitter_secs = 0\n");
        std::fs::write(self.config(), config.replace(ticks, &churns)).unwrap();
    }

    /// The most channels whose keys one connection proves, for before
    /// the node starts: what a relay remembers for a connection, and what
    /// a device sends on one. A test gives a relay and its devices one
    /// number.
    pub fn proofs_on_a_connection(&self, most: usize) {
        let mut config = std::fs::read_to_string(self.config()).unwrap();
        assert!(!config.contains("[limits]"), "{config}");
        config.push_str(&format!(
            "\n[limits]\nchannels_proved_on_a_connection = {most}\n"
        ));
        std::fs::write(self.config(), config).unwrap();
    }

    /// How long this relay waits before it asks a device again which
    /// channels it holds, and before it takes again a channel it dropped.
    /// For before the node starts.
    pub fn relay_ask_again_secs(&self, secs: u64) {
        let mut config = std::fs::read_to_string(self.config()).unwrap();
        config.push_str(&format!("\n[replication]\nrelay_ask_again_secs = {secs}\n"));
        std::fs::write(self.config(), config).unwrap();
    }

    /// How often this device reads the list of each repository it follows
    /// (decision 2026-11-06 (joining), rule 3), for before the node
    /// starts: ten minutes where it is not set, which no test waits.
    pub fn reads_lists_every_secs(&self, secs: u64) {
        let mut config = std::fs::read_to_string(self.config()).unwrap();
        assert!(!config.contains("[members]"), "{config}");
        config.push_str(&format!("\n[members]\nread_interval_secs = {secs}\n"));
        std::fs::write(self.config(), config).unwrap();
    }

    pub fn log_tail(&self) -> String {
        let log = std::fs::read_to_string(self.log()).unwrap_or_default();
        let lines: Vec<&str> = log.lines().collect();
        lines[lines.len().saturating_sub(40)..].join("\n")
    }
}

/// A port for a test node, free for UDP (QUIC) and TCP (its metrics
/// listener, and the API of a version before the socket).
///
/// It is taken from below the range the system gives to outgoing
/// connections, and one test process never gives the same one out twice.
/// A port found by binding port 0 and letting go is in that range, so by
/// the time the node binds it, some client's connection may have been
/// given the same number, and the node fails to start. A test that starts
/// a node late (a relay that comes up after its device) hit that in CI.
///
/// `cargo nextest` runs each test in a process of its own, several at
/// once, and they share no counter: two tests whose process IDs are close
/// would walk the same ports, and one could take a port that the other
/// has given out and not yet bound. So a test there takes its ports from
/// the block of its slot (`NEXTEST_TEST_GLOBAL_SLOT`), a number that
/// nextest gives no other test of the same run while it runs. There are 25
/// blocks of 400 ports: a slot of 25 or more, from more than 25 test
/// threads, panics, and so does a test that would go round its block and
/// give a port out again.
///
/// Ports can still be shared between two runs at once on one machine:
/// each nextest run numbers its slots from 0, and `cargo test` walks the
/// whole range.
pub fn free_port() -> u16 {
    use std::sync::atomic::{AtomicU16, Ordering};
    const FIRST: u16 = 20_000;
    const COUNT: u16 = 10_000;
    const BLOCK: u16 = 400;
    const BLOCKS: u16 = COUNT / BLOCK;
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let slot = std::env::var("NEXTEST_TEST_GLOBAL_SLOT")
        .ok()
        .and_then(|slot| slot.parse::<u16>().ok());
    let (first, count) = match slot {
        Some(slot) => {
            assert!(
                slot < BLOCKS,
                "nextest slot {slot}: the ports are in {BLOCKS} blocks, one for each \
                 test that runs at once; run with {BLOCKS} test threads or fewer"
            );
            (FIRST + slot * BLOCK, BLOCK)
        }
        None => (FIRST, COUNT),
    };
    // Each test process starts somewhere of its own in its range, so that
    // processes run one after another do not walk over each other's
    // lingering sockets.
    let start = (std::process::id() % u32::from(count)) as u16;
    loop {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        assert!(
            slot.is_none() || n < BLOCK,
            "this test has gone through the {BLOCK} ports of its nextest block, \
             and would give one out again"
        );
        let port = first + (start + n % count) % count;
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok()
            && std::net::UdpSocket::bind(("0.0.0.0", port)).is_ok()
        {
            return port;
        }
    }
}

/// A node whose one relay is the one on this machine at `relay_p2p`, or
/// that has no relay at all ([`NOWHERE`]).
pub fn node(name: &'static str, role: &str, relay_p2p: Option<u16>) -> Node {
    node_with_bootnode(
        name,
        role,
        relay_p2p.map(|port| format!("127.0.0.1:{port}")),
    )
}

/// The one address a personal node is given where a test gives it no
/// relay: this machine, at a port where nothing listens.
///
/// A personal node that is configured with no relay dials the default
/// ones, and those are real and public. A test node that reached them
/// would be counted there as somebody's device, and would leave its
/// channels behind. So no test node is ever left with none.
pub const NOWHERE: &str = "127.0.0.1:9";

/// A relay's name under which nothing can be looked up, on any machine:
/// it has no port, and a name with none is refused where it is read,
/// before any lookup is made; and should it ever be looked up, it is under
/// `.invalid`, which no resolver answers (RFC 2606), whatever search
/// domains the machine is set up with. A test gives a node this relay
/// where it needs one whose name does not resolve: the node is set up
/// with it, and dials nothing for it.
pub const NO_SUCH_NAME: &str = "a-relay-whose-name-does-not-resolve.invalid";

/// The names that are this machine's, one of which gives an IPv4 and an
/// IPv6 address on most machines ([`name_of_both`]). Whoever looks up a name
/// under `localhost` is to find loopback addresses there (RFC 6761).
const NAMES_OF_THIS_MACHINE: [&str; 2] = ["localhost", "relay.localhost"];

/// A name that this machine's resolver gives 127.0.0.1 and ::1: a relay that
/// a device is given by it has an IPv4 and an IPv6 address (issue #485).
///
/// It is `localhost` where the hosts file gives that name both, as on a Mac.
/// Ubuntu's file, and so CI's, gives it 127.0.0.1 alone; there
/// systemd-resolved gives both to any name under `localhost`. **A machine
/// where neither name has both fails the test, which says what to do:** it is
/// never passed in silence.
pub fn name_of_both() -> &'static str {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
    let gives = |name: &str| -> Vec<IpAddr> {
        let found = (name, 9u16).to_socket_addrs();
        found.map_or(Vec::new(), |found| found.map(|at| at.ip()).collect())
    };
    let both = |name: &&str| {
        let found = gives(name);
        let has = |ip: IpAddr| found.contains(&ip);
        has(Ipv4Addr::LOCALHOST.into()) && has(Ipv6Addr::LOCALHOST.into())
    };
    NAMES_OF_THIS_MACHINE
        .into_iter()
        .find(both)
        .unwrap_or_else(|| {
            panic!(
                "no name of this machine gives 127.0.0.1 and ::1, so this test cannot run here: {:?}. \
                 Add the line \"::1 localhost\" to /etc/hosts",
                NAMES_OF_THIS_MACHINE.map(|name| (name, gives(name)))
            )
        })
}

/// A name of this machine that a test can have fail, for one node alone, while
/// the node runs ([`Alias::resolves`]): the relay that is configured by it has
/// 127.0.0.1 and `::1`, or a name that does not resolve.
///
/// It is a name with no dot, which glibc looks up in the file that the
/// variable `HOSTALIASES` names, at each lookup (hostname(7)). The file leads
/// to this machine, or to a name under `.invalid`, which no resolver answers
/// (RFC 2606). **Without the file the name could lead anywhere,** so no node is
/// given it but by [`Alias::names`], and none that has it starts but by
/// [`Alias::start`].
pub struct Alias {
    dir: tempfile::TempDir,
}

impl Alias {
    const NAME: &str = "a-relay-by-an-alias";

    /// An alias that resolves. `None` where this machine's lookups do not read
    /// the file, as where systemd's own module answers them, and on a Mac: the
    /// test says so, and passes without running. In CI it fails.
    pub fn resolving() -> Option<Self> {
        let alias = Self {
            dir: tempfile::tempdir().unwrap(),
        };
        let gives = || -> Vec<String> {
            let mut asks = Command::new("getent");
            let asks = asks.args(["ahosts", Self::NAME]);
            let said = asks.env("HOSTALIASES", alias.file()).output();
            let said = said.map(|said| String::from_utf8_lossy(&said.stdout).into_owned());
            let said = said.unwrap_or_default();
            let first = |line: &str| line.split_whitespace().next().map(String::from);
            said.lines().filter_map(first).collect()
        };
        alias.resolves(false);
        let fails = gives().is_empty();
        alias.resolves(true);
        let found = gives();
        let both = ["127.0.0.1", "::1"];
        let works = fails
            && both.iter().all(|at| found.iter().any(|found| found == at))
            && found.iter().all(|found| both.contains(&found.as_str()));
        if !works {
            assert!(!in_ci(), "HOSTALIASES does not work here: {found:?}");
            eprintln!("HOSTALIASES does not work here: this test did not run");
        }
        works.then_some(alias)
    }

    fn file(&self) -> PathBuf {
        self.dir.path().join("aliases")
    }

    /// Have the name resolve, or not, from now on.
    pub fn resolves(&self, resolves: bool) {
        let leads_to = match resolves {
            true => "relay.localhost",
            false => "no-such-name.invalid",
        };
        // The node reads the file whole, before or after.
        let new = self.dir.path().join("new");
        std::fs::write(&new, format!("{} {leads_to}\n", Self::NAME)).unwrap();
        std::fs::rename(new, self.file()).unwrap();
    }

    /// Have `node`, which is set up with the relay at 127.0.0.1 and the port
    /// `p2p`, name it by the alias. Returns the relay's name.
    pub fn names(&self, node: &Node, p2p: u16) -> String {
        let (was, is) = (
            format!("\"127.0.0.1:{p2p}\""),
            format!("{}:{p2p}", Self::NAME),
        );
        let config = std::fs::read_to_string(node.config()).unwrap();
        assert!(config.contains(&was), "{config}");
        let config = config.replace(&was, &format!("\"{is}\""));
        std::fs::write(node.config(), config).unwrap();
        is
    }

    /// [`Node::start`], for a node that names its relay by the alias.
    pub fn start(&self, node: &mut Node) {
        for host in node.will_dial() {
            if !host.starts_with(&format!("{}:", Self::NAME)) {
                assert_on_this_machine(node.name, &host);
            }
        }
        let file = self.file();
        node.start_looked_at(&[("HOSTALIASES", file.to_str().unwrap())]);
    }
}

/// A test node dials nothing that is not on this machine, whatever a test
/// gives it: a loopback address with its port, read as the node first
/// reads what it is given (so `[::1]:9474` is one, and
/// `[::ffff:127.0.0.1]:9474`, and `[127.0.0.1]:9`,
/// which the node would take for a name, is not); or a name of
/// [`NAMES_OF_THIS_MACHINE`] where the machine's own resolver gives that
/// name loopback addresses and no other. No other name is looked up to find
/// out, so none passes, wherever it leads: but for [`NO_SUCH_NAME`], under
/// which nothing can be looked up, and which so leads nowhere.
pub fn assert_on_this_machine(name: &str, addr: &str) {
    use std::net::{SocketAddr, ToSocketAddrs};
    if addr == NO_SUCH_NAME {
        // It has no port: it is refused as no address, with no lookup.
        let read = addr.to_socket_addrs().map(|_| ());
        let no_address = matches!(&read, Err(e) if e.kind() == std::io::ErrorKind::InvalidInput);
        assert!(
            !addr.contains(':') && no_address,
            "the test node {name} was given {addr}, under which something could be looked up"
        );
        return;
    }
    let host = addr.rsplit_once(':').map_or(addr, |(host, _)| host);
    let here = match addr.parse::<SocketAddr>() {
        Ok(literal) => literal.ip().to_canonical().is_loopback(),
        Err(_) if NAMES_OF_THIS_MACHINE.contains(&host) => addr
            .to_socket_addrs()
            .is_ok_and(|mut found| found.all(|a| a.ip().is_loopback())),
        Err(_) => false,
    };
    assert!(
        here,
        "the test node {name} would dial {addr}, which is not on this machine"
    );
}

/// A personal node and a relay dial relays and nothing else: the ones
/// their configuration names, or for a personal node that names none,
/// the default ones. So what they will dial can be known before they are
/// started ([`Node::will_dial`]). A node of any other role dials the
/// addresses its peers hand it, which nothing read beforehand can show.
/// The harness makes no such node, and starts none.
pub fn assert_a_role_that_is_checked(name: &str, role: &str) {
    assert!(
        role == "personal" || role == "relay",
        "the test node {name} has the role {role:?}: where such a node dials cannot be \
         read from its configuration, and the harness does not run one"
    );
}

/// The relays a node is configured with: those it is given, or
/// [`NOWHERE`] for a personal node that is given none, which is the one
/// kind of node that dials the default relays where it has none of its
/// own. (A relay that is given none dials nothing, and is left with
/// none.)
fn relays_for(role: &str, relays: &[(String, Option<String>)]) -> Vec<(String, Option<String>)> {
    if relays.is_empty() && role == "personal" {
        return vec![(NOWHERE.to_string(), None)];
    }
    relays.to_vec()
}

/// A node whose one bootnode is `bootnode` (`host:port`: `localhost`, or a
/// loopback address).
pub fn node_with_bootnode(name: &'static str, role: &str, bootnode: Option<String>) -> Node {
    node_with_bootnodes(name, role, &bootnode.into_iter().collect::<Vec<_>>())
}

/// A node with these bootnodes (`host:port` each).
pub fn node_with_bootnodes(name: &'static str, role: &str, bootnode_addrs: &[String]) -> Node {
    let relays: Vec<(String, Option<String>)> =
        bootnode_addrs.iter().map(|a| (a.clone(), None)).collect();
    node_with_relays(name, role, &relays)
}

/// A node with these relays: `host:port`, and the key that must answer
/// there if one is given.
pub fn node_with_relays(
    name: &'static str,
    role: &str,
    relays: &[(String, Option<String>)],
) -> Node {
    node_made(name, role, relays, None)
}

/// A personal node whose one relay is the one on this machine at
/// `relay_p2p`, made, run and asked by the binary at `bin` and not by this
/// build's: a version before this one. Once [`Node::bin`] is set to none,
/// it takes this version on the same data directory.
pub fn node_run_by(bin: PathBuf, name: &'static str, relay_p2p: u16) -> Node {
    let relays = [(format!("127.0.0.1:{relay_p2p}"), None)];
    node_made(name, "personal", &relays, Some(bin))
}

/// [`node_run_by`], knowing `relay` by its key, as a device does whose
/// shared channels name it.
#[allow(dead_code)]
pub fn node_run_by_knowing(bin: PathBuf, name: &'static str, relay: &Node) -> Node {
    let relays = [(format!("127.0.0.1:{}", relay.p2p), Some(key_of(relay)))];
    node_made(name, "personal", &relays, Some(bin))
}

/// A relay of the test's own, made, run and asked by the binary at `bin`:
/// a version before this one ([`node_run_by`]), started.
pub fn relay_run_by(bin: PathBuf) -> Node {
    let mut relay = node_made("relay", "relay", &[], Some(bin));
    relay.start();
    wait_for("relay healthy", &[&relay], 30, || healthy(&relay));
    relay
}

/// A relay made, and not started, by the binary at `bin`: a version
/// before this one ([`node_run_by`]). A test gives it the relays it lists
/// before it starts it.
pub fn relay_made_by(bin: PathBuf) -> Node {
    node_made("relay-before", "relay", &[], Some(bin))
}

// ── The older kind of channel (decision 2026-11-10 (older kind), rule 7) ──

/// A channel of the older kind: a group, as a relay of alpha.19 holds one.
pub const OLDER_GROUP: &str = "grp_550e8400-e29b-41d4-a716-446655440000";

/// How many items of the older kind the database of `n` holds, read
/// while the node runs: none where it has no such table, as a database of
/// this version has none (decision 2026-11-10 (older kind), rule 5).
pub fn older_items_held(n: &Node) -> i64 {
    let db = rusqlite::Connection::open_with_flags(
        n.data_dir().join("cordelia.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    db.busy_timeout(Duration::from_secs(10)).unwrap();
    let has_items: bool = db
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'items')",
            [],
            |row| row.get(0),
        )
        .unwrap();
    match has_items {
        true => db
            .query_row("SELECT COUNT(*) FROM items", [], |row| row.get(0))
            .unwrap(),
        false => 0,
    }
}

/// Half a stream timeout: what "at once" is to a test that waits on a
/// node's answer or refusal.
pub fn at_once() -> Duration {
    Duration::from_secs(cordelia_core::protocol::STREAM_TIMEOUT_SECS / 2)
}

/// Ask the node at the other end of `conn` what a node of alpha.19 that
/// carries the older kind asks, on one stream of a sync (0x05): which
/// channels it holds, and then a page of `channel` from its start. What it
/// answered to each, or `None` where it refused, or did not answer
/// [`at_once`].
pub async fn asks_a_sync_of_the_older_kind(
    conn: &quinn::Connection,
    channel: &str,
) -> Option<(Vec<String>, cordelia_network::messages::SyncResponse)> {
    use cordelia_network::codec;
    use cordelia_network::messages::{SyncChannelListRequest, SyncRequest};
    let asked = async {
        let (mut send, mut recv) = conn.open_bi().await.ok()?;
        codec::write_protocol_byte(&mut send, Protocol::ItemSync)
            .await
            .ok()?;
        let list = WireMessage::SyncChannelListRequest(SyncChannelListRequest {});
        codec::write_frame(&mut send, &list).await.ok()?;
        let WireMessage::SyncChannelListResponse(listed) =
            codec::read_frame(&mut recv, Protocol::ItemSync)
                .await
                .ok()?
        else {
            return None;
        };
        let page = WireMessage::SyncRequest(SyncRequest {
            channel_id: channel.to_string(),
            since: None,
            limit: 100,
            after_seq: Some(0),
        });
        codec::write_frame(&mut send, &page).await.ok()?;
        let WireMessage::SyncResponse(page) = codec::read_frame(&mut recv, Protocol::ItemSync)
            .await
            .ok()?
        else {
            return None;
        };
        let _ = send.finish();
        Some((listed.channel_ids, page))
    };
    tokio::time::timeout(at_once(), asked).await.ok().flatten()
}

/// Open a stream of `protocol` on `conn`, and send after the protocol byte
/// a frame of bytes that is no message: whether the node at the other end
/// stopped the stream [`at_once`]. A node that carries no channel of the
/// older kind refuses a push (0x06) or an announcement (0x04) before it
/// reads what follows the byte.
pub async fn refuses_at_once(conn: &quinn::Connection, protocol: Protocol) -> bool {
    use cordelia_network::codec;
    let (mut send, _recv) = conn.open_bi().await.unwrap();
    codec::write_protocol_byte(&mut send, protocol)
        .await
        .unwrap();
    let _ = codec::write_raw_frame(&mut send, &[0x5a; 64]).await;
    matches!(
        tokio::time::timeout(at_once(), send.stopped()).await,
        Ok(Ok(Some(_)))
    )
}

/// A log without the colour codes a terminal would take.
pub fn without_colour(log: &str) -> String {
    let mut plain = String::with_capacity(log.len());
    let mut chars = log.chars();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            for c in chars.by_ref() {
                if c.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            plain.push(c);
        }
    }
    plain
}

/// The variable that names the binary of the version before: alpha.23,
/// the one release this version takes over in place, and refuses at the
/// handshake (decision 2026-12-16 (post-quantum seals), rules 10 to 12).
/// The tests that run it as a relay or a device read it
/// (`.github/workflows/ci.yml`, `VERSION_BEFORE`; TESTING.md).
pub const BINARY_BEFORE: &str = "CORDELIA_TEST_BINARY_BEFORE";

/// Whether the tests run in CI, as GitHub says it: `CI` is `true`. A `CI`
/// set to anything else (`false`, `0`, empty) is not CI.
pub fn in_ci() -> bool {
    std::env::var("CI").is_ok_and(|ci| ci.eq_ignore_ascii_case("true") || ci == "1")
}

/// The binary that the variable `var` names. Where it is not given,
/// `None`, and the test that asks says so and passes without running; but
/// in CI ([`in_ci`]) it fails, so that CI never passes it by.
pub fn binary_given(var: &str) -> Option<PathBuf> {
    let Some(before) = std::env::var_os(var) else {
        assert!(
            !in_ci(),
            "{var} is not set: CI gives this test the binary of the version before"
        );
        eprintln!("{var} is not set: this test did not run");
        return None;
    };
    let before = PathBuf::from(before);
    assert!(before.is_file(), "{}", before.display());
    Some(before)
}

/// The binary of the version before ([`BINARY_BEFORE`]).
pub fn binary_before() -> Option<PathBuf> {
    binary_given(BINARY_BEFORE)
}

/// The variable that names the binary of the last version that knows nothing
/// of `:secrets`, v0.2.0-beta.1, which works beside this one (decision
/// 2026-12-22 (secrets), rule 8; TESTING.md).
pub const BINARY_BETA_1: &str = "CORDELIA_TEST_BINARY_BETA_1";

/// The binary of [`BINARY_BETA_1`]: in CI a test that asks fails without it, and
/// elsewhere it says so, and passes without running.
#[allow(dead_code)]
pub fn binary_beta_1() -> Option<PathBuf> {
    binary_given(BINARY_BETA_1)
}

fn node_made(
    name: &'static str,
    role: &str,
    relays: &[(String, Option<String>)],
    bin: Option<PathBuf>,
) -> Node {
    assert_a_role_that_is_checked(name, role);
    let dir = tempfile::tempdir().unwrap();
    let http = free_port();
    let mut p2p = free_port();
    while p2p == http {
        p2p = free_port();
    }
    let relays = relays_for(role, relays);
    for (addr, _) in &relays {
        assert_on_this_machine(name, addr);
    }
    let bootnodes: String = relays
        .iter()
        .map(|(addr, key)| bootnode_entry(addr, key.as_deref()))
        .collect();
    let (hot_min, hot_max) = if role == "relay" { (1, 10) } else { (1, 2) };
    let config = format!(
        r#"[identity]
entity_id = "{name}"

[node]
http_port = {http}
p2p_port = {p2p}
data_dir = "{data}"

[network]
listen_addr = "0.0.0.0:{p2p}"
role = "{role}"
allow_private_addresses = true
dns_discovery = ""

{bootnodes}
[governor]
hot_min = {hot_min}
hot_max = {hot_max}
warm_min = 1
warm_max = 10
cold_max = 20
tick_interval_secs = 2
min_warm_tenure_secs = 5
keepalive_timeout_secs = 30

[api]
bind_address = "127.0.0.1"

[logging]
level = "debug"

[messages]
hold = {HOLD}
"#,
        data = dir.path().join("data").display(),
    );
    std::fs::write(dir.path().join("config.toml"), config).unwrap();

    let n = Node {
        name,
        child: None,
        dir,
        http,
        p2p,
        bin,
    };
    n.cli(&["init", "--non-interactive", "--name", name]);
    n
}

/// A relay's entry in a configuration, as the harness writes each one:
/// its address, and its key on the next line where it has one.
fn bootnode_entry(addr: &str, key: Option<&str>) -> String {
    let key = key.map(|k| format!("key = \"{k}\"\n")).unwrap_or_default();
    format!("[[network.bootnodes]]\naddr = \"{addr}\"\n{key}")
}

/// Where in `config` the entry that names `addr` is, with its key's line
/// where it has one: the text that [`bootnode_entry`] wrote for it.
fn entry_naming(config: &str, addr: &str) -> Option<std::ops::Range<usize>> {
    let head = bootnode_entry(addr, None);
    let mut found = config.match_indices(&head).map(|(at, _)| at);
    let start = found.next()?;
    assert!(
        found.next().is_none(),
        "the configuration names {addr} twice:\n{config}"
    );
    let after = start + head.len();
    let rest = &config[after..];
    let key_line = if rest.starts_with("key = \"") {
        rest.find('\n').map_or(rest.len(), |end| end + 1)
    } else {
        0
    };
    Some(start..after + key_line)
}

/// **The change that the phrase signs stands directly above its yes** (decision
/// 2026-10-04 §5), in what a command said at a terminal, each time that it
/// showed one: between its heading and the yes there are its own lines, each
/// set in by two spaces, and the question. So it is held at every command
/// that signs a change, in every test that runs one.
pub fn the_change_stands_above_its_yes(said: &str) {
    const ASKS: [&str; 3] = [
        "Make this change?",
        "After a yes, Ctrl-C stops this command, but not the recovery.",
        "Recover on this machine?",
    ];
    let lines: Vec<&str> = said.lines().map(str::trim_end).collect();
    let heading = "The change that the recovery phrase will sign (change ";
    for (at, _) in lines
        .iter()
        .enumerate()
        .filter(|(_, l)| l.starts_with(heading))
    {
        let rest = lines[at + 1..].iter();
        // A command that was stopped before its question asked none.
        let Some(asks) = rest
            .clone()
            .position(|line| line.starts_with("Type yes to go on"))
        else {
            continue;
        };
        for line in rest.take(asks) {
            let is_its_own = line.is_empty() || line.starts_with("  ") || ASKS.contains(line);
            assert!(is_its_own, "between the change and its yes: {line}\n{said}");
        }
    }
}

/// A command that runs at a terminal of its own: a pseudo-terminal,
/// whose other end the test holds. What the command says is read from
/// that end, and what a person would type is written to it.
pub struct AtTerminal {
    name: &'static str,
    args: String,
    child: Child,
    /// The test's end of the terminal, to type at.
    types: std::fs::File,
    /// The command's end of the terminal, by its name: for whoever reads
    /// the terminal once the command has ended.
    theirs: PathBuf,
    /// What the command says, as it arrives.
    reads: std::sync::mpsc::Receiver<Vec<u8>>,
    /// Everything it has said so far, and what was typed where the
    /// terminal showed it.
    pub said: String,
    /// The first bytes of a character that has arrived in part: they are
    /// in `said` once the rest has come.
    begun: Vec<u8>,
    /// How far into `said` what was waited for has been found.
    found_to: usize,
    /// Whether the binary is the one that is tested, and no version before.
    of_this_version: bool,
}

/// How many bytes at the end of `bytes` begin a character and do not end
/// it: what a command says arrives in pieces, and a piece can end in the
/// middle of a character that takes more than one byte.
pub fn begun_at_the_end(bytes: &[u8]) -> usize {
    for back in 1..=bytes.len().min(3) {
        let needs = match bytes[bytes.len() - back] {
            // A byte in the middle of a character: its first is before it.
            0x80..=0xbf => continue,
            0xc0..=0xdf => 2,
            0xe0..=0xef => 3,
            0xf0..=0xf7 => 4,
            _ => return 0,
        };
        return if needs > back { back } else { 0 };
    }
    0
}

/// What came of waiting for more of what a command says at its terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Heard {
    /// Something more.
    More,
    /// Nothing in the time that was waited.
    Nothing,
    /// Nothing, and nothing more can come: the command's end of the
    /// terminal is closed, which it is once the command has ended, and
    /// everything that was written there has been taken in.
    All,
}

impl AtTerminal {
    /// Run `command` with `args` at a terminal of its own, which says
    /// that it has `size` columns and lines where one is given, and
    /// nothing of its size otherwise.
    pub fn running(
        name: &'static str,
        mut command: Command,
        args: &[&str],
        size: Option<(u16, u16)>,
    ) -> Self {
        use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
        let ours = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).expect("a terminal");
        grantpt(&ours).unwrap();
        unlockpt(&ours).unwrap();
        let theirs = ptsname(&ours, Vec::new()).unwrap();
        let theirs = std::path::PathBuf::from(theirs.to_str().unwrap());
        let end = || {
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&theirs)
                .unwrap()
        };
        let of_this_version = command.get_program() == BIN;
        command.args(args).stdin(end()).stdout(end()).stderr(end());
        // After the command's end is open, and before the command runs: macOS
        // refuses a size to a terminal whose other end nobody has open.
        if let Some((columns, lines)) = size {
            let size = rustix::termios::Winsize {
                ws_row: lines,
                ws_col: columns,
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            rustix::termios::tcsetwinsize(&ours, size).expect("the terminal takes its size");
        }
        let child = command.spawn().unwrap();
        // The command holds its end, and the test none of it: when the
        // command ends, there is nothing more to read.
        drop(command);
        let ours = std::fs::File::from(ours);
        let mut reads_from = ours.try_clone().unwrap();
        let (tx, reads) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            use std::io::Read;
            let mut buf = [0u8; 4096];
            while let Ok(n) = reads_from.read(&mut buf) {
                if n == 0 || tx.send(buf[..n].to_vec()).is_err() {
                    break;
                }
            }
        });
        Self {
            name,
            args: args.join(" "),
            child,
            types: ours,
            theirs,
            reads,
            said: String::new(),
            begun: Vec::new(),
            found_to: 0,
            of_this_version,
        }
    }

    /// The process that the command runs in, as the system numbers it.
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Take in what the command has said since, waiting up to `wait` for
    /// more. Says whether anything came, and where nothing did, whether
    /// anything more can come ([`Heard`]).
    fn hears(&mut self, wait: Duration) -> Heard {
        use std::sync::mpsc::RecvTimeoutError;
        match self.reads.recv_timeout(wait) {
            Ok(bytes) => {
                // A character that has arrived in part waits for its
                // rest: a mark of three bytes is one mark in `said`,
                // however it arrived.
                self.begun.extend_from_slice(&bytes);
                let whole = self.begun.len() - begun_at_the_end(&self.begun);
                self.said
                    .push_str(&String::from_utf8_lossy(&self.begun[..whole]));
                self.begun.drain(..whole);
                Heard::More
            }
            Err(RecvTimeoutError::Timeout) => Heard::Nothing,
            Err(RecvTimeoutError::Disconnected) => {
                // Nothing more can come: what had begun is all there is.
                let rest = std::mem::take(&mut self.begun);
                self.said.push_str(&String::from_utf8_lossy(&rest));
                Heard::All
            }
        }
    }

    /// Wait until the command has said `what`, after whatever was waited
    /// for before. Fails, with everything it said, where three minutes
    /// go by first, or the command has ended without saying it.
    ///
    /// **A command that has ended has said nothing more only once its
    /// end of the terminal is closed and everything it wrote there was
    /// taken in** ([`Heard::All`]). This waits for that, and for no
    /// length of silence: on a loaded machine what a command said last
    /// can arrive after the command has ended.
    pub fn says(&mut self, what: &str) -> &mut Self {
        self.says_one_of(&[what]);
        self
    }

    /// Wait until the command has said one of `whats`, after whatever was
    /// waited for before, and say which: the one that it said first.
    /// Fails as [`Self::says`] does where it says none of them.
    ///
    /// It is for a test that goes one of two ways by what a command says:
    /// the test then fails on what was said, at once, and not on what
    /// was never said, after three minutes.
    pub fn says_one_of(&mut self, whats: &[&str]) -> usize {
        let deadline = Instant::now() + Duration::from_secs(180);
        loop {
            let first = whats
                .iter()
                .enumerate()
                .filter_map(|(which, what)| {
                    let at = self.said[self.found_to..].find(what)?;
                    Some((at, which, what.len()))
                })
                .min();
            if let Some((at, which, long)) = first {
                self.found_to += at + long;
                return which;
            }
            let no_more = self.hears(Duration::from_millis(200)) == Heard::All;
            if no_more || Instant::now() > deadline {
                let none_of = match whats {
                    [what] => format!("{what:?}"),
                    _ => format!("any of {whats:?}"),
                };
                panic!(
                    "{}: cordelia {} did not say {none_of}. It said:\n{}",
                    self.name, self.args, self.said
                );
            }
        }
    }

    /// Go on reading what the command says for `long`, and give back
    /// everything it has said so far.
    pub fn hears_for(&mut self, long: Duration) -> &str {
        let until = Instant::now() + long;
        while Instant::now() < until {
            // Nothing more can come: the rest of the time is waited out.
            if self.hears(Duration::from_millis(100)) == Heard::All {
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        &self.said
    }

    /// Type `line` and press Enter, as a person does.
    pub fn types(&mut self, line: &str) -> &mut Self {
        use std::io::Write;
        // A moment, as a person takes: the command has set the terminal
        // as it wants it for this answer by then.
        std::thread::sleep(Duration::from_millis(150));
        self.types
            .write_all(format!("{line}\n").as_bytes())
            .unwrap();
        self.types.flush().unwrap();
        self
    }

    /// Press keys that are no line: `bytes` go to the terminal as they
    /// are, with no Enter after them.
    pub fn presses(&mut self, bytes: &[u8]) -> &mut Self {
        std::thread::sleep(Duration::from_millis(150));
        self.sends(bytes);
        self
    }

    /// Send `bytes` to the terminal at once, with no moment taken before
    /// them, as a person does who goes on typing: when they were sent.
    /// The command cannot have read them before then, so what it says of
    /// them is timed from then.
    pub fn sends(&mut self, bytes: &[u8]) -> Instant {
        use std::io::Write;
        let sent = Instant::now();
        self.types.write_all(bytes).unwrap();
        self.types.flush().unwrap();
        sent
    }

    /// Whether the terminal shows what is typed, and makes signals of the
    /// keys that are for them (Ctrl-C among them): as a terminal is that
    /// no program has set otherwise.
    pub fn is_as_it_was(&self) -> (bool, bool) {
        use rustix::termios::{LocalModes, tcgetattr};
        let set = tcgetattr(&self.types).expect("the terminal says how it is set");
        (
            set.local_modes.contains(LocalModes::ECHO),
            set.local_modes.contains(LocalModes::ISIG),
        )
    }

    /// End the input, as Ctrl-D does at the start of a line.
    pub fn ends_the_input(&mut self) -> &mut Self {
        self.presses(&[0x04])
    }

    /// Wait for the command to end: whether it succeeded, and everything
    /// that its terminal showed. Fails where it does not end in five
    /// minutes.
    pub fn ends(self) -> (bool, String) {
        self.ends_within(Duration::from_secs(300))
    }

    /// [`Self::ends`], and what the command left at its terminal: what
    /// was typed there and is still waiting, unread, for whoever reads
    /// the terminal next, as a shell does once a command has ended.
    pub fn ends_and_leaves(mut self) -> (bool, String, String) {
        let (status, said) = self.has_ended_within(Duration::from_secs(300));
        // The terminal is there for as long as the test holds its end.
        (status.success(), said, left_typed_at(&self.theirs))
    }

    /// [`Self::ends`], for a command that must end within `long`.
    pub fn ends_within(mut self, long: Duration) -> (bool, String) {
        let (status, said) = self.has_ended_within(long);
        (status.success(), said)
    }

    /// [`Self::ends_within`], with the command's exit status in place of
    /// whether it succeeded: `None` where a signal ended it.
    pub fn ends_with_status_within(mut self, long: Duration) -> (Option<i32>, String) {
        let (status, said) = self.has_ended_within(long);
        (status.code(), said)
    }

    /// Wait for the command to end, within `long`: how it ended, and
    /// everything that its terminal showed.
    fn has_ended_within(&mut self, long: Duration) -> (std::process::ExitStatus, String) {
        let deadline = Instant::now() + long;
        let status = loop {
            let heard = self.hears(Duration::from_millis(100));
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() > deadline {
                let _ = self.child.kill();
                panic!(
                    "{}: cordelia {} did not end. It said:\n{}",
                    self.name, self.args, self.said
                );
            }
            // Its end of the terminal is closed, and it has not ended
            // yet: it is asked again in a moment.
            if heard == Heard::All {
                std::thread::sleep(Duration::from_millis(10));
            }
        };
        // Everything that it said, to the end: the command has ended, so
        // its end of the terminal is closed, and what it wrote there is
        // read up to that. This waits for that, and for no length of
        // silence: on a loaded machine what a command said last can
        // arrive after the command has ended, and whoever looks at what
        // it said would not find its last lines. It is given as long
        // again, at most: it takes a moment.
        let all_by = Instant::now() + long;
        while self.hears(Duration::from_millis(200)) != Heard::All {
            if Instant::now() > all_by {
                panic!(
                    "{}: cordelia {} ended, and its terminal was not read to its end. It \
                     said:\n{}",
                    self.name, self.args, self.said
                );
            }
        }
        if self.of_this_version {
            the_change_stands_above_its_yes(&self.said);
        }
        (status, std::mem::take(&mut self.said))
    }

    /// [`Self::ends`], for a command that must succeed: what it said.
    pub fn done(self) -> String {
        let (name, args) = (self.name, self.args.clone());
        let (success, said) = self.ends();
        assert!(success, "{name}: cordelia {args} failed:\n{said}");
        said
    }

    /// [`Self::ends`], for a command that must be refused: what it said.
    pub fn refused(self) -> String {
        self.refused_within(Duration::from_secs(300))
    }

    /// [`Self::refused`], for a command that must be refused with nothing
    /// typed: it ends within `long`. One that asks something would wait
    /// for an answer, and is not waited for longer.
    pub fn refused_within(self, long: Duration) -> String {
        let (name, args) = (self.name, self.args.clone());
        let (success, said) = self.ends_within(long);
        assert!(
            !success,
            "{name}: cordelia {args} should have been refused:\n{said}"
        );
        said
    }
}

/// What waits, typed and unread, at the terminal named `theirs`: read as
/// the next reader of the terminal would read it, a key at a time and
/// without waiting for more.
fn left_typed_at(theirs: &std::path::Path) -> String {
    use rustix::termios::{LocalModes, OptionalActions, SpecialCodeIndex, tcgetattr, tcsetattr};
    use std::io::Read;
    let mut end = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(theirs)
        .unwrap();
    // Each key as it lies there, whether or not a line was ended: and a
    // read that finds none comes back at once.
    let mut reads = tcgetattr(&end).expect("the terminal says how it is set");
    reads
        .local_modes
        .remove(LocalModes::ICANON | LocalModes::ECHO);
    reads.special_codes[SpecialCodeIndex::VMIN] = 0;
    reads.special_codes[SpecialCodeIndex::VTIME] = 0;
    tcsetattr(&end, OptionalActions::Now, &reads).expect("the terminal is set");
    let mut left = Vec::new();
    let mut buf = [0u8; 4096];
    while let Ok(n) = end.read(&mut buf) {
        if n == 0 {
            break;
        }
        left.extend_from_slice(&buf[..n]);
    }
    String::from_utf8_lossy(&left).into_owned()
}

impl Drop for AtTerminal {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Poll `check` until it returns Some, or fail with every node's log tail.
pub fn wait_for<T>(
    what: &str,
    nodes: &[&Node],
    secs: u64,
    mut check: impl FnMut() -> Option<T>,
) -> T {
    let deadline = Instant::now() + Duration::from_secs(secs);
    loop {
        if let Some(v) = check() {
            return v;
        }
        if Instant::now() > deadline {
            let logs: String = nodes
                .iter()
                .map(|n| format!("\n===== {} =====\n{}", n.name, n.log_tail()))
                .collect();
            panic!("timed out after {secs}s waiting for: {what}{logs}");
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// What a node or a command is given, as `LD_PRELOAD`, to have the clock of a machine that is
/// `secs` seconds behind, or ahead where that is less than nothing: a library of the test's own, made in `dir`. Nothing else of the
/// machine changes. The clock that measures how long something takes is as it was.
#[cfg(target_os = "linux")]
pub fn clock_behind(dir: &std::path::Path, secs: i64) -> String {
    let (source, library) = (dir.join("clock.c"), dir.join("clock.so"));
    let code = format!(
        "#define _GNU_SOURCE\n#include <sys/syscall.h>\n#include <time.h>\n#include <unistd.h>\n\
         int clock_gettime(clockid_t which, struct timespec *now) {{\n\
         int done = syscall(SYS_clock_gettime, which, now);\n\
         if (done == 0 && which == CLOCK_REALTIME) now->tv_sec -= ({secs});\nreturn done;\n}}\n"
    );
    std::fs::write(&source, code).unwrap();
    let made = Command::new("cc")
        .args(["-shared", "-fPIC", "-o"])
        .args([&library, &source])
        .output()
        .expect("a C compiler, which the build needs too");
    assert!(made.status.success(), "{made:?}");
    library.to_str().unwrap().to_string()
}

/// Whether the node answers, and is not in the middle of the copy of its
/// first start on this version. A node answers from the moment its port
/// is bound, while that copy is still being made (decision 2026-10-04
/// §10.1): a test that goes on from here finds the node as its start
/// leaves it. ([`answers`] is the first half alone.)
pub fn healthy(n: &Node) -> Option<()> {
    answers(n)?;
    let status = n.get("/api/v1/status")?;
    let under_way = status["held"]["why"]
        .as_str()
        .is_some_and(|why| why.contains("is under way"));
    (!under_way).then_some(())
}

/// Whether the node answers at all.
pub fn answers(n: &Node) -> Option<()> {
    let answer = n.asked("GET", "/api/v1/health", None)?;
    answer.is_success().then_some(())
}

/// How long the harness waits for a node to answer it: longer than any
/// answer takes, and a node that never answers ends its test.
const ANSWER_WAIT: Duration = Duration::from_secs(120);

/// A data directory for a command that is to find something else in the
/// place of `node`: every file is the node's own, by a link, but the
/// socket, on which the listener that is given back listens. The path it
/// gives back is the directory's.
pub fn stands_in(node: &Node) -> (PathBuf, std::os::unix::net::UnixListener) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = node.dir.path().join(format!("through-{n}"));
    std::fs::create_dir(&dir).unwrap();
    for entry in std::fs::read_dir(node.data_dir()).unwrap().flatten() {
        if entry.file_name() != api_socket::API_SOCKET {
            std::os::unix::fs::symlink(entry.path(), dir.join(entry.file_name())).unwrap();
        }
    }
    let listener = api_socket::listen(&dir, true).unwrap();
    (dir, listener)
}

pub fn has_hot_peer(n: &Node) -> Option<()> {
    let status = n.get("/api/v1/status")?;
    (status["peers_hot"].as_u64()? >= 1).then_some(())
}

/// A relay of the test's own, started.
pub fn relay_started() -> Node {
    let mut relay = node("relay", "relay", None);
    relay.start();
    wait_for("relay healthy", &[&relay], 30, || healthy(&relay));
    relay
}

/// A device whose one relay is `relay`, started, and connected to it.
pub fn device_started(name: &'static str, relay: &Node) -> Node {
    started(node(name, "personal", Some(relay.p2p)), relay)
}

/// [`device_started`], with its relay's key in its configuration: a relay
/// that it knows by its key, as a shared channel's relays are known
/// (decision 2026-10-10 §8.2). The key is put in the entry the device was
/// made with, which then names the relay with its key, and only once.
pub fn device_started_with_its_relays_key(name: &'static str, relay: &Node) -> Node {
    let device = node(name, "personal", Some(relay.p2p));
    device.add_relay(&format!("127.0.0.1:{}", relay.p2p), Some(&key_of(relay)));
    started(device, relay)
}

/// `device`, started, and connected to `relay`.
fn started(mut device: Node, relay: &Node) -> Node {
    device.start();
    wait_for("device healthy", &[&device], 30, || healthy(&device));
    wait_for("device reaches its relay", &[&device, relay], 60, || {
        has_hot_peer(&device)
    });
    device
}

pub fn key_of(node: &Node) -> String {
    node.cli(&["id"]).trim().to_string()
}

/// The ML-KEM key of `node`, from the seed in its key file (decision
/// 2026-12-16 (post-quantum seals), rule 5): what a command that makes a
/// change with the phrase there seals its secret to.
#[allow(dead_code)]
pub fn kem_of(node: &Node) -> cordelia_crypto::hybrid::KemPublicKey {
    cordelia_crypto::identity::NodeIdentity::from_file(&node.data_dir().join("identity.key"))
        .unwrap()
        .kem_public_key()
        .unwrap()
}

/// `node` holds the signed ML-KEM key of `device`, as it would have read
/// it in the device's key channel at a relay (decision 2026-12-16
/// (post-quantum seals), rule 7): for a key that no node of the test runs.
#[allow(dead_code)]
pub fn knows_the_kem_key_of(node: &Node, device: &cordelia_crypto::identity::NodeIdentity) {
    let db = rusqlite::Connection::open(node.data_dir().join("cordelia.db")).unwrap();
    db.busy_timeout(std::time::Duration::from_secs(10)).unwrap();
    let signed = device.signed_kem_key().unwrap().to_bytes();
    cordelia_storage::kem_keys::keep(&db, &device.public_key(), &signed).unwrap();
}

/// [`knows_the_kem_key_of`] the device of `other`, from the key in its
/// directory: a node that reaches no relay, or never starts.
#[allow(dead_code)]
pub fn knows_the_kem_key_of_node(node: &Node, other: &Node) {
    let identity =
        cordelia_crypto::identity::NodeIdentity::from_file(&other.data_dir().join("identity.key"))
            .unwrap();
    knows_the_kem_key_of(node, &identity);
}

/// `Some` where `node` holds the ML-KEM key of each of `others` (decision
/// 2026-12-16 (post-quantum seals), rule 9): it seals nothing to a key
/// whose it does not, and a reset by hand that keeps one is refused.
#[allow(dead_code)]
pub fn holds_the_kem_keys_of(node: &Node, others: &[&Node]) -> Option<()> {
    let db = rusqlite::Connection::open_with_flags(
        node.data_dir().join("cordelia.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .ok()?;
    db.busy_timeout(std::time::Duration::from_secs(10)).ok()?;
    for other in others {
        let identity = cordelia_crypto::identity::NodeIdentity::from_file(
            &other.data_dir().join("identity.key"),
        )
        .ok()?;
        cordelia_storage::kem_keys::signed(&db, &identity.public_key()).ok()??;
    }
    Some(())
}

/// `node` as a line of the status names a device: the words of its key's
/// fingerprint, then the name `label`, quoted (decision 2026-11-11 (plain
/// words), rule 4).
pub fn named_in_a_line(node: &Node, label: &str) -> String {
    let key = cordelia_crypto::bech32::decode_public_key(&key_of(node)).unwrap();
    format!("({}) {label:?}", cordelia_crypto::fingerprint::shown(&key))
}

/// What the status says of a device added and not yet cleared, `added`
/// as a line names it, on another device; and on the device added, from
/// its own view (decision 2026-11-11 (plain words), rule 2).
pub fn added_says(added: Option<&str>) -> String {
    match added {
        Some(added) => format!(
            "memory: {added} was added. If you did not add it, remove it. If you did, run \
             cordelia devices --clear."
        ),
        None => "memory: this device was added to your devices. To mark that seen, run \
                 cordelia devices --clear."
            .to_string(),
    }
}

// ── Commands, as a person runs them ──────────────────────────────────

/// The line above the twelve numbers where a command asks for a recovery
/// phrase that is to be proved (`remove-device`, `renew`, `settle`,
/// `recover`, a carry), and the one where `cordelia phrase` asks for the
/// words it showed to be typed back.
pub const ASKS_THE_PHRASE: &str =
    "Type your recovery phrase, one word at a time. What you type is not shown.";
pub const ASKS_THE_WORDS_BACK: &str =
    "Now type the words back, one at a time. What you type is not shown.";

/// What a terminal shows where each number from `from` to `to` was
/// answered with a word that got a tick, and nothing that was typed was
/// shown: each number, right-aligned, with its tick, on a line of its
/// own.
pub fn ticks(from: usize, to: usize) -> String {
    (from..=to)
        .map(|number| format!("  {number:>2}. \u{2713}\r\n"))
        .collect()
}

/// A word of the list that is not `word`: what a person who miswrote a
/// word types in its place.
pub fn another_word_than(word: &str) -> &'static str {
    match word {
        "zoo" => "abandon",
        _ => "zoo",
    }
}

/// The phrase `words` as a person mistypes it: with another word of the
/// list at `place` (the first is 0), so that the twelve are no recovery
/// phrase at all. (One in sixteen such changes makes another phrase:
/// that is not what is given back.)
pub fn mistyped(words: &str, place: usize) -> String {
    [
        "zoo", "wrong", "able", "about", "above", "absent", "abandon",
    ]
    .iter()
    .map(|other| {
        let mut mistyped: Vec<&str> = words.split(' ').collect();
        mistyped[place] = other;
        mistyped.join(" ")
    })
    .find(|mistyped| mistyped != words && cordelia_crypto::phrase::Phrase::parse(mistyped).is_err())
    .expect("one of seven words in the place of another fails the checksum")
}

/// The rows in which `cordelia phrase` showed the twelve words, as its
/// terminal showed them: from the space before the first number to the
/// last word.
pub fn rows_shown(said: &str) -> &str {
    let after = said
        .split("(shown once):")
        .nth(1)
        .unwrap_or_else(|| panic!("no phrase was shown:\n{said}"));
    let rows = after
        .split("Write the twelve words down")
        .next()
        .unwrap_or_default();
    rows.trim_matches(['\r', '\n'])
}

/// The twelve words that `cordelia phrase` showed, read off its terminal
/// as a person reads them: each after its number, the numbers in their
/// order.
pub fn words_shown(said: &str) -> String {
    let read: Vec<&str> = rows_shown(said).split_whitespace().collect();
    assert_eq!(
        read.len(),
        24,
        "twelve numbers and twelve words were not shown:\n{said}"
    );
    let words: Vec<&str> = read
        .chunks(2)
        .enumerate()
        .map(|(at, numbered)| {
            assert_eq!(
                numbered[0],
                format!("{}.", at + 1),
                "the words are not numbered in their order:\n{said}"
            );
            numbered[1]
        })
        .collect();
    words.join(" ")
}

/// `cordelia phrase` on a device that follows none: an Enter to see the
/// words, which are read off the terminal, as a person writes them down,
/// and typed back. Returns the words. A device of the version before
/// ([`node_run_by`]) asks the same, in its own words: those before
/// decision 2026-12-19 (one model).
pub fn makes_a_phrase(device: &Node, label: &str) -> String {
    let mut at = device.at_terminal(&["phrase", "--name", label]);
    at.says_one_of(&[
        "press Enter to see your new recovery phrase",
        "press Enter to see your new phrase",
    ]);
    at.types("");
    at.says("Press Enter when you have");
    let words = words_shown(&at.said);
    at.types("");
    at.says("Now type the words back");
    at.types(&words);
    let said = at.done();
    assert!(
        said.contains("is under the new recovery phrase")
            || said.contains("follows the new recovery phrase"),
        "{said}"
    );
    words
}

/// `cordelia add-device` on `adder`, for `new` under `label`, and
/// `cordelia accept` on `new`, each with its yes. Returns what each said.
/// Where `add-device` says that `new` is not updated, it tries again.
pub fn adds(adder: &Node, new: &Node, label: &str) -> (String, String) {
    // `add-device` waits a minute for the new device's ML-KEM key at the
    // relay, then says the device is not updated, with nothing done
    // (decision 2026-12-16 (post-quantum seals), rule 9). On a loaded
    // machine a device just started can put its key there later than
    // that: as a person would, the test tries again, five times at most.
    const NOT_UPDATED: &str = "is not updated. Nothing was done.";
    let mut tries = 0;
    let added = loop {
        tries += 1;
        let mut at = adder.at_terminal(&["add-device", &key_of(new), "--name", label]);
        if at.says_one_of(&["Type yes to go on", NOT_UPDATED]) == 0 {
            at.types("yes");
            break at.done();
        }
        let said = at.refused();
        assert!(
            tries < 5,
            "{}: add-device, {tries} times:\n{said}",
            adder.name
        );
    };
    let accept = added
        .lines()
        .find_map(|line| line.trim().strip_prefix("cordelia accept "))
        .unwrap_or_else(|| panic!("add-device printed no accept line:\n{added}"))
        .trim()
        .to_string();
    assert_eq!(accept, key_of(adder));
    let mut at = new.at_terminal(&["accept", &accept]);
    at.says("Type yes to go on").types("yes");
    let accepted = became_of_the_key(new, &accept, at.done());
    (added, accepted)
}

/// What became of a key typed at `cordelia accept` on `device`, given
/// what the command said: where the command ended with nothing taken yet
/// (it stays a minute, and the node goes on asking for the rest of the
/// hour), this waits until the node says that a hand-over was read with
/// the key, and gives back what the command said with what the node says
/// became of it, in the node's own words: nothing here is made to look as
/// the command prints it. It waits for that state, and for no length of
/// time: on a loaded machine a hand-over can arrive after the command has
/// ended, and a test that went on at once would go on before the device
/// stands where the test takes it to stand.
pub fn became_of_the_key(device: &Node, key: &str, said: String) -> String {
    // In the words of this version, or of the version before.
    if !said.contains("Nothing was received yet") && !said.contains("Nothing was taken yet") {
        return said;
    }
    let became = wait_for(
        "a hand-over is read with the key typed at accept",
        &[device],
        600,
        || {
            let seen = person_of(device);
            let of_the_key = seen["accepting"]
                .as_array()?
                .iter()
                .find(|typed| typed["key"] == key)?
                .clone();
            let became = of_the_key["said"].as_str().unwrap_or_default().to_string();
            (of_the_key["taken"] == true || !became.is_empty()).then_some(became)
        },
    );
    format!("{said}\n{became}.")
}

/// `cordelia remove-device` on `device`, for the device whose key is
/// `key`, at a terminal: of each other device added since the last
/// change, in the order it is asked, the answer in `answers` (`stays` or
/// `removed`); then the yes, and the recovery phrase `words`. Returns the
/// command, still running, after the phrase was typed: whoever calls this
/// reads on (it says that the change is made, and then stays and says
/// what is still missing), or drops the terminal.
pub fn removes(device: &Node, key: &str, answers: &[&str], words: &str) -> AtTerminal {
    let mut at = device.at_terminal(&["remove-device", key]);
    changes(&mut at, answers, words);
    at
}

/// `cordelia renew` on `device`, at a terminal, as [`removes`] is.
pub fn renews(device: &Node, answers: &[&str], words: &str) -> AtTerminal {
    let mut at = device.at_terminal(&["renew"]);
    changes(&mut at, answers, words);
    at
}

/// Answer a command that makes a change: of each device it asks about,
/// then its yes, then the phrase.
fn changes(at: &mut AtTerminal, answers: &[&str], words: &str) {
    for answer in answers {
        // In the words of this version, or of the version before.
        at.says_one_of(&["Type stays or removed", "Type `stays` or `removed`"]);
        at.types(answer);
    }
    at.says("Make this change?")
        .says("Type yes to go on")
        .types("yes");
    at.says(ASKS_THE_PHRASE).types(words);
}

/// What the node says of its device and its person
/// (`POST /api/v1/devices/list`).
pub fn person_of(node: &Node) -> serde_json::Value {
    node.post("/api/v1/devices/list", serde_json::json!({}))
}

/// Wait until `device` has applied change `number`.
pub fn has_applied(device: &Node, number: u64, all: &[&Node]) {
    wait_for("the device applies the change", all, 90, || {
        (person_of(device)["change"].as_u64() == Some(number)).then_some(())
    });
}

/// Make `a` and `b` two devices of one person, as the documented flow
/// does (decision 2026-10-04 §5.2, §6): `a` makes a recovery phrase where
/// it follows none yet, `cordelia add-device` on `a` and `cordelia accept`
/// on `b`, each at a terminal with its yes; `a` labels `b` with `label`.
/// It comes back once `b` has joined: it follows `a`'s phrase and has
/// applied its change. Returns the twelve words where `a` made a phrase
/// here.
pub fn pair(a: &Node, b: &Node, label: &str, all: &[&Node]) -> Option<String> {
    let words = (person_of(a)["state"] == "no_phrase").then(|| makes_a_phrase(a, "desktop"));
    adds(a, b, label);
    let change = person_of(a)["change"]
        .as_u64()
        .expect("a has applied a change");
    has_applied(b, change, all);
    words
}

/// A person clears, at a terminal and with a yes, the one thing that `n`
/// has to tell them (`cordelia devices --clear`): after a device was
/// added, each device tells of it until it is cleared there, and the
/// status line is amber meanwhile (decision 2026-10-04 §10.1).
pub fn clears_what_it_tells(n: &Node) {
    let told = person_of(n)["notices"].as_array().map_or(0, Vec::len);
    assert_eq!(told, 1, "{}: one thing to clear", n.name);
    let mut at = n.at_terminal(&["devices", "--clear"]);
    at.says("Type yes to go on").types("yes");
    let said = at.done();
    assert!(
        said.contains("It is cleared on this device.") || said.contains("Cleared on this device."),
        "{said}"
    );
}

/// The folder Claude Code keeps for a session started in `dir`.
pub fn claude_project(home: &std::path::Path, dir: &std::path::Path) -> PathBuf {
    let name: String = dir
        .display()
        .to_string()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    home.join(".claude/projects").join(name)
}

/// Record a Claude Code session started in `cwd` under `home`; returns the
/// memory folder of its project folder (created).
pub fn claude_folder(home: &std::path::Path, cwd: &std::path::Path) -> PathBuf {
    let folder = claude_project(home, cwd);
    std::fs::create_dir_all(folder.join("memory")).unwrap();
    std::fs::write(
        folder.join("session.jsonl"),
        format!(
            "{{\"cwd\":{:?},\"type\":\"user\"}}\n",
            cwd.display().to_string()
        ),
    )
    .unwrap();
    folder.join("memory")
}

/// Where a node stands with each relay it was configured with, from
/// `cordelia peers --json`.
pub fn relays_of(n: &Node) -> Vec<serde_json::Value> {
    let out = n.command(&["peers", "--json"]);
    if !out.status.success() {
        return Vec::new();
    }
    serde_json::from_slice::<serde_json::Value>(&out.stdout)
        .ok()
        .and_then(|v| v["relays"].as_array().cloned())
        .unwrap_or_default()
}

// ── What a test of a recovery phrase searches ───────────────────────

/// A phrase of twelve words that are words of nothing this program
/// says, so that a search for any one of them finds only the phrase.
pub fn a_phrase_of_words_that_nothing_else_says() -> String {
    let first = [
        "giraffe", "kangaroo", "squirrel", "dolphin", "elephant", "lobster", "mushroom", "pumpkin",
        "sausage", "walnut", "banana",
    ];
    let last = [
        "cactus", "coconut", "dinosaur", "gorilla", "hamster", "lizard", "monkey", "oyster",
        "pelican", "pigeon", "rabbit", "raccoon", "salmon", "spider", "turkey", "turtle", "tomato",
        "potato", "peanut", "pepper", "noodle", "muffin", "garlic", "ginger", "cherry", "cereal",
        "butter", "bamboo", "avocado", "tornado", "volcano", "umbrella", "trumpet", "violin",
        "guitar",
    ];
    // The last word carries the checksum: one in sixteen fits.
    last.iter()
        .map(|last| format!("{} {last}", first.join(" ")))
        .find(|words| cordelia_crypto::phrase::Phrase::parse(words).is_ok())
        .expect("one of these words ends a phrase that begins with those")
}

/// What crossed on each connection of a [`PassesOn`]: what was asked of
/// the node, and what it answered.
type Crossed = std::sync::Arc<std::sync::Mutex<Vec<(Vec<u8>, Vec<u8>)>>>;

/// Everything that a command asks of a node is passed on to it, and kept:
/// for a test that reads what a node was sent, and what it answered.
pub struct PassesOn {
    /// The data directory for a command that is to go through here
    /// ([`stands_in`]).
    pub data_dir: PathBuf,
    /// What crossed on each connection, in the order the connections were
    /// made: what was asked of the node, and what it answered.
    crossed: Crossed,
}

impl PassesOn {
    pub fn to(node: &Node) -> Self {
        Self::holding(node, Duration::ZERO)
    }

    /// [`Self::to`], holding what the node answers for `hold`
    /// before it is passed back: a node that answers late. What it
    /// answered is kept when it answers, before the hold.
    pub fn holding(node: &Node, hold: Duration) -> Self {
        Self::holding_answers_to(node, None, hold)
    }

    /// [`Self::holding`], holding only the answers to requests POSTed to
    /// `path`, where it is given: a node that answers one route late.
    pub fn holding_answers_to(node: &Node, path: Option<&str>, hold: Duration) -> Self {
        use std::io::{Read, Write};
        use std::net::Shutdown;
        use std::os::unix::net::UnixStream;
        let (data_dir, listener) = stands_in(node);
        let own = api_socket::path_of(&node.data_dir());
        let crossed: Crossed = Default::default();
        let kept = crossed.clone();
        let held = path.map(|path| format!("POST {path} HTTP/1.1\r\n"));
        std::thread::spawn(move || {
            for from in listener.incoming().flatten() {
                let Ok(to) = UnixStream::connect(&own) else {
                    continue;
                };
                let k = {
                    let mut kept = kept.lock().unwrap();
                    kept.push((Vec::new(), Vec::new()));
                    kept.len() - 1
                };
                let (mut asks, mut node) = (from.try_clone().unwrap(), to.try_clone().unwrap());
                let asked = kept.clone();
                std::thread::spawn(move || {
                    let mut buf = [0u8; 16 * 1024];
                    while let Ok(n) = asks.read(&mut buf) {
                        if n == 0 || node.write_all(&buf[..n]).is_err() {
                            break;
                        }
                        asked.lock().unwrap()[k].0.extend_from_slice(&buf[..n]);
                    }
                    let _ = node.shutdown(Shutdown::Write);
                });
                let (mut node, mut asks) = (to, from);
                let answered = kept.clone();
                let held = held.clone();
                std::thread::spawn(move || {
                    let mut buf = [0u8; 16 * 1024];
                    while let Ok(n) = node.read(&mut buf) {
                        let holds = {
                            let mut crossed = answered.lock().unwrap();
                            crossed[k].1.extend_from_slice(&buf[..n]);
                            held.as_ref()
                                .is_none_or(|held| crossed[k].0.starts_with(held.as_bytes()))
                        };
                        if holds {
                            std::thread::sleep(hold);
                        }
                        if n == 0 || asks.write_all(&buf[..n]).is_err() {
                            break;
                        }
                    }
                    let _ = asks.shutdown(Shutdown::Write);
                });
            }
        });
        Self { data_dir, crossed }
    }

    /// The body of each request that was POSTed to `path` through here,
    /// as JSON, in the order they were sent: what a program that sees
    /// the requests cross to the node has seen of them.
    pub fn bodies(&self, path: &str) -> Vec<serde_json::Value> {
        self.answered(path)
            .into_iter()
            .map(|(body, _)| body)
            .collect()
    }

    /// [`Self::bodies`], each with the status the node answered it
    /// with, or `None` where it has not answered it (yet).
    pub fn answered(&self, path: &str) -> Vec<(serde_json::Value, Option<u16>)> {
        let crossed = self.crossed.lock().unwrap().clone();
        let asked = format!("POST {path} HTTP/1.1\r\n");
        let mut found = Vec::new();
        for (sent, back) in crossed {
            let text = String::from_utf8_lossy(&sent).to_string();
            let back = String::from_utf8_lossy(&back).to_string();
            // Each request on a connection is answered in its order.
            let requests: Vec<usize> = ["GET /", "POST /", "PUT /", "DELETE /"]
                .iter()
                .flat_map(|verb| text.match_indices(verb).map(|(at, _)| at))
                .filter(|at| *at == 0 || text[..*at].ends_with("\r\n"))
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect();
            let statuses: Vec<u16> = back
                .match_indices("HTTP/1.1 ")
                .filter(|(at, _)| *at == 0 || back[..*at].ends_with("\r\n"))
                .filter_map(|(at, said)| back.get(at + said.len()..at + said.len() + 3))
                .filter_map(|code| code.parse().ok())
                .collect();
            for (n, at) in requests.into_iter().enumerate() {
                let request = &text[at..];
                if !request.starts_with(&asked) {
                    continue;
                }
                let Some((head, rest)) = request.split_once("\r\n\r\n") else {
                    continue;
                };
                let length = head.lines().find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().ok())?
                });
                let body = length.and_then(|length| rest.get(..length));
                if let Some(body) = body.and_then(|body| serde_json::from_str(body).ok()) {
                    found.push((body, statuses.get(n).copied()));
                }
            }
        }
        found
    }

    /// Everything that was sent through here, each connection's in turn.
    pub fn sent(&self) -> Vec<u8> {
        let crossed = self.crossed.lock().unwrap();
        crossed.iter().flat_map(|(sent, _)| sent.clone()).collect()
    }
}

/// Whether the system says that process `pid` cannot be dumped or traced
/// by its user, and the most that it may leave as a core file. What the
/// system keeps of a process that can be dumped belongs to its user, as
/// what it keeps of this test does; of one that cannot, it does not.
#[cfg(target_os = "linux")]
pub fn guarded(pid: u32) -> (bool, String) {
    use std::os::unix::fs::MetadataExt;
    let owner = |pid: &str| {
        std::fs::metadata(format!("/proc/{pid}/stat"))
            .unwrap()
            .uid()
    };
    let limits = std::fs::read_to_string(format!("/proc/{pid}/limits")).unwrap();
    let core = limits
        .lines()
        .find(|line| line.starts_with("Max core file size"))
        .unwrap_or_default();
    let core: Vec<&str> = core.split_whitespace().skip(4).take(2).collect();
    (owner(&pid.to_string()) != owner("self"), core.join(" "))
}

/// Every file under `dir`, with its bytes.
pub fn files_under(dir: &std::path::Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let path = entry.path();
        if path.is_dir() {
            found.extend(files_under(&path));
        } else if let Ok(bytes) = std::fs::read(&path) {
            found.push((path, bytes));
        }
    }
    found
}

/// The words in `bytes`: each run of letters, in lower case.
pub fn words_in(bytes: &[u8]) -> std::collections::HashSet<String> {
    bytes
        .split(|byte| !byte.is_ascii_alphabetic())
        .filter(|word| !word.is_empty())
        .map(|word| String::from_utf8_lossy(word).to_lowercase())
        .collect()
}

/// Two words of `phrase` that follow one another there and stand one
/// after the other in `bytes`, where there are two.
///
/// It is what is asked of what a terminal showed: the terminal shows the
/// first words of keys' fingerprints, which are from the list that a
/// phrase's words are from, and one of them can be a word of the phrase
/// by chance. Two in a row are not.
pub fn two_words_in_a_row(bytes: &[u8], phrase: &[&str]) -> Option<(String, String)> {
    let said: Vec<String> = bytes
        .split(|byte| !byte.is_ascii_alphabetic())
        .filter(|word| !word.is_empty())
        .map(|word| String::from_utf8_lossy(word).to_lowercase())
        .collect();
    said.windows(2)
        .find(|pair| {
            phrase
                .windows(2)
                .any(|two| two[0] == pair[0] && two[1] == pair[1])
        })
        .map(|pair| (pair[0].clone(), pair[1].clone()))
}

// ── What answers in the node's place ─────────────────────────────────

/// A stand-in for a node: each request is passed on to the node, and the
/// node's answer is handed back as `changed` leaves it. It is what a
/// program of the same user that answers in the node's place could say to
/// a command.
pub struct Answers {
    /// The data directory for a command that is to ask here
    /// ([`stands_in`]).
    pub data_dir: PathBuf,
    /// Each request that a command made here, in their order.
    asked: std::sync::Arc<std::sync::Mutex<Vec<Asked>>>,
}

/// A request that a command made: its path, and its body.
pub type Asked = (String, Vec<u8>);

impl Answers {
    pub fn in_the_place_of(
        node: &Node,
        changed: impl Fn(&str, &mut serde_json::Value) + Send + Sync + 'static,
    ) -> Self {
        Self::losing(node, changed, |_| None)
    }

    /// [`Self::in_the_place_of`], where the answer to some requests is
    /// lost: `lost` says of a request's path whether its answer is lost
    /// once the node has done what was asked (`Some(true)`), or the
    /// request is lost before it reaches the node (`Some(false)`). The
    /// command is then answered nothing, and its connection is closed.
    pub fn losing(
        node: &Node,
        changed: impl Fn(&str, &mut serde_json::Value) + Send + Sync + 'static,
        lost: impl Fn(&str) -> Option<bool> + Send + Sync + 'static,
    ) -> Self {
        use std::io::{BufRead, BufReader, Read, Write};
        let (data_dir, listener) = stands_in(node);
        let own = node.data_dir();
        let changed = std::sync::Arc::new(changed);
        let lost = std::sync::Arc::new(lost);
        let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let kept = asked.clone();
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let (changed, own) = (changed.clone(), own.clone());
                let (lost, kept) = (lost.clone(), kept.clone());
                std::thread::spawn(move || {
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut line = String::new();
                    if reader.read_line(&mut line).is_err() {
                        return;
                    }
                    let mut parts = line.split_whitespace();
                    let method = parts.next().unwrap_or_default().to_string();
                    let path = parts.next().unwrap_or_default().to_string();
                    let mut length = 0usize;
                    loop {
                        let mut header = String::new();
                        let read = reader.read_line(&mut header).unwrap_or(0);
                        if read == 0 || header == "\r\n" {
                            break;
                        }
                        if let Some((name, value)) = header.split_once(':')
                            && name.eq_ignore_ascii_case("content-length")
                        {
                            length = value.trim().parse().unwrap_or(0);
                        }
                    }
                    let mut body = vec![0u8; length];
                    if reader.read_exact(&mut body).is_err() {
                        return;
                    }
                    kept.lock().unwrap().push((path.clone(), body.clone()));
                    let loses = lost(&path);
                    if loses == Some(false) {
                        return;
                    }
                    let sent = serde_json::from_slice(&body).ok();
                    let answered =
                        api_socket::ask(&own, &method, &path, sent.as_ref(), Some(ANSWER_WAIT));
                    let Ok(answered) = answered else {
                        return;
                    };
                    if loses == Some(true) {
                        return;
                    }
                    let status = answered.status;
                    let mut answer = answered.json().unwrap_or_default();
                    changed(&path, &mut answer);
                    let out = answer.to_string();
                    let _ = write!(
                        stream,
                        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\n\
                         Content-Length: {}\r\nConnection: close\r\n\r\n{out}",
                        out.len()
                    );
                });
            }
        });
        Self { data_dir, asked }
    }

    /// Every request that a command has made here: its path, and its
    /// body.
    pub fn asked(&self) -> Vec<Asked> {
        self.asked.lock().unwrap().clone()
    }
}

/// Every file under `dir` that contains `needle`, as raw bytes: SQLite
/// keeps text and bytes as they were written, so this finds it in a
/// database, in the write-ahead log beside it, and in a log file alike.
pub fn files_containing(dir: &std::path::Path, needle: impl AsRef<[u8]>) -> Vec<PathBuf> {
    let needle = needle.as_ref();
    let mut found = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in std::fs::read_dir(&d).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if let Ok(bytes) = std::fs::read(&path)
                && bytes.windows(needle.len()).any(|w| w == needle)
            {
                found.push(path);
            }
        }
    }
    found
}

// ── A stand-in for a relay ──────────────────────────────────────────

/// What a stand-in for a relay was sent on a stream of entries: the
/// stream it came on, its bytes as they travelled, and the request that
/// they are, where they are one.
#[derive(Clone)]
pub struct HeardOnAStream {
    pub protocol: Protocol,
    pub bytes: Vec<u8>,
    pub request: Option<WireMessage>,
}

/// The entries of a page, each as it travels.
type Page = Vec<Vec<u8>>;

/// What a stand-in for a relay holds, and how it answers.
pub struct Script {
    /// Whether it has room. Without room it takes no entry: one that is
    /// shown or pushed is refused for room, as a relay that is full
    /// refuses it.
    pub has_room: bool,
    /// How many pushes it still answers with an answer that says nothing
    /// of any entry: fewer things than the push held entries.
    pub says_nothing_of: usize,
    /// The entries it took, each by what it is named by.
    pub holds: BTreeSet<[u8; 32]>,
    /// A channel it has no room for, whatever `has_room` says: an entry
    /// of it that is shown or pushed is refused for room.
    pub no_room_in: Option<[u8; 32]>,
    /// The channels it holds entries of, each with those entries as they
    /// travel, in its order: a proof of one is answered yes, and a pull of
    /// one is handed what follows its place.
    pub serves: std::collections::HashMap<[u8; 32], Vec<Vec<u8>>>,
    /// How long it keeps back each page of a channel that it serves, where
    /// it does: the page then holds one entry, and the place always moves,
    /// as if there were more.
    pub stalls: Option<Duration>,
    /// Whether it answers no show as one to go by: a device has no leave
    /// there.
    pub no_leave: bool,
    /// A channel that it serves, with the pages that it still hands of it,
    /// one a pull, each the entries as they travel. **At the pull after the
    /// last it goes away:** it closes every connection and takes no other,
    /// until it comes back ([`StandIn::comes_back`]).
    pub then_goes: Option<([u8; 32], VecDeque<Page>)>,
    /// Whether it is away.
    pub away: bool,
}

/// A stand-in for a relay. It completes the handshake as a relay does,
/// and records what each node that connects does: the protocol of every
/// stream it opens, and every request it makes on a stream of entries
/// (decision 2026-10-04 §2.4).
///
/// It answers those requests as a relay with room does, until a test
/// says otherwise: an entry that is shown, it takes; a proof it answers
/// with no, as a relay that holds nothing of the channel yet; a pull,
/// with a page of nothing; and a push, with "stored" for each entry.
pub struct StandIn {
    pub port: u16,
    /// The stand-in's own key, as a device would be configured with it.
    pub key: String,
    pub streams: Arc<Mutex<Vec<Protocol>>>,
    pub heard: Arc<Mutex<Vec<HeardOnAStream>>>,
    pub script: Arc<Mutex<Script>>,
    /// Each connection that a node made to it, on which it can ask that
    /// node what a relay may ask.
    pub connections: Arc<Mutex<Vec<quinn::Connection>>>,
}

/// A stand-in relay that has room.
pub fn stand_in_relay() -> StandIn {
    use cordelia_network::{connection, transport};

    let identity = Arc::new(NodeIdentity::generate().unwrap());
    let key = cordelia_crypto::bech32::encode_public_key(&identity.public_key()).unwrap();
    let endpoint = transport::create_endpoint(&identity, "127.0.0.1:0".parse().unwrap()).unwrap();
    let port = endpoint.local_addr().unwrap().port();
    let manager =
        connection::ConnectionManager::new(identity, endpoint.clone(), vec!["relay".into()], port);
    let ctx = manager.connect_context();
    let relay = StandIn {
        port,
        key,
        streams: Arc::default(),
        heard: Arc::default(),
        script: Arc::new(Mutex::new(Script {
            has_room: true,
            says_nothing_of: 0,
            holds: BTreeSet::new(),
            no_room_in: None,
            serves: Default::default(),
            stalls: None,
            no_leave: false,
            then_goes: None,
            away: false,
        })),
        connections: Arc::default(),
    };

    let (streams, heard, script, connections) = (
        relay.streams.clone(),
        relay.heard.clone(),
        relay.script.clone(),
        relay.connections.clone(),
    );
    tokio::spawn(async move {
        let _manager = manager; // keeps the endpoint's context alive
        while let Some(incoming) = endpoint.accept().await {
            if script.lock().unwrap().away {
                incoming.refuse();
                continue;
            }
            let ctx = ctx.clone();
            let (streams, heard, script) = (streams.clone(), heard.clone(), script.clone());
            let connections = connections.clone();
            tokio::spawn(async move {
                let Ok(outcome) = connection::inbound_accept(&ctx, incoming).await else {
                    return;
                };
                connections.lock().unwrap().push(outcome.conn.clone());
                while let Ok((send, recv)) = outcome.conn.accept_bi().await {
                    let (streams, heard, script) = (streams.clone(), heard.clone(), script.clone());
                    let answers = StandIn::answers(streams, heard, script.clone(), send, recv);
                    let connections = connections.clone();
                    tokio::spawn(async move {
                        answers.await;
                        if script.lock().unwrap().away {
                            for connection in connections.lock().unwrap().drain(..) {
                                connection.close(0u32.into(), b"shutdown");
                            }
                        }
                    });
                }
            });
        }
    });
    relay
}

impl StandIn {
    /// Answer one stream.
    async fn answers(
        streams: Arc<Mutex<Vec<Protocol>>>,
        heard: Arc<Mutex<Vec<HeardOnAStream>>>,
        script: Arc<Mutex<Script>>,
        mut send: quinn::SendStream,
        mut recv: quinn::RecvStream,
    ) {
        use cordelia_network::codec;
        use cordelia_network::messages::{
            ChannelProved, EntryPulled, EntryPushed, EntryRefused, EntryShown, PushAnswer,
            ShowAnswer,
        };

        let Ok(protocol) = codec::read_protocol_byte(&mut recv).await else {
            return;
        };
        streams.lock().unwrap().push(protocol);
        let of_entries = [
            Protocol::EntryShow,
            Protocol::ChannelProve,
            Protocol::EntryPull,
            Protocol::EntryPush,
        ];
        if !of_entries.contains(&protocol) {
            return;
        }
        let Ok(bytes) = codec::read_raw_frame(&mut recv).await else {
            return;
        };
        let request = codec::decode_message(protocol, &bytes).ok();
        // What an entry that is shown or pushed is answered with, where
        // its bytes are an entry's: it is held, or taken, or refused for
        // room.
        let taken = |script: &mut Script, bytes: &[u8]| -> Option<PushAnswer> {
            let entry = Entry::from_wire(bytes).ok()?;
            let id = entry.id();
            let room = script.has_room && script.no_room_in != Some(entry.channel);
            Some(if script.holds.contains(&id) {
                PushAnswer::Held
            } else if room {
                script.holds.insert(id);
                PushAnswer::Stored
            } else {
                PushAnswer::Refused(EntryRefused::NoRoom)
            })
        };
        let kept_back = {
            let script = script.lock().unwrap();
            match &request {
                Some(WireMessage::EntryPull(pull)) if script.serves.contains_key(&pull.channel) => {
                    script.stalls
                }
                _ => None,
            }
        };
        if let Some(long) = kept_back {
            tokio::time::sleep(long).await;
        }
        let answer = {
            let mut script = script.lock().unwrap();
            match &request {
                Some(WireMessage::EntryShow(_) | WireMessage::EntryShowShort(_))
                    if script.no_leave =>
                {
                    let answer = ShowAnswer::Refused(EntryRefused::NotSigned);
                    Some(WireMessage::EntryShown(EntryShown { answer }))
                }
                Some(WireMessage::EntryPull(pull)) if kept_back.is_some() => {
                    let served = &script.serves[&pull.channel];
                    let one = served[pull.after as usize % served.len()].clone();
                    Some(WireMessage::EntryPulled(EntryPulled {
                        next: pull.after + 1,
                        entries: vec![serde_bytes::ByteBuf::from(one)],
                        mark: [1; 8],
                    }))
                }
                Some(WireMessage::EntryPull(pull))
                    if script
                        .then_goes
                        .as_ref()
                        .is_some_and(|(of, _)| *of == pull.channel) =>
                {
                    let page = script
                        .then_goes
                        .as_mut()
                        .and_then(|(_, pages)| pages.pop_front());
                    script.away = page.is_none();
                    page.map(|page| {
                        WireMessage::EntryPulled(EntryPulled {
                            next: pull.after + 1,
                            entries: page.into_iter().map(serde_bytes::ByteBuf::from).collect(),
                            mark: [1; 8],
                        })
                    })
                }
                Some(WireMessage::EntryShow(show)) => {
                    taken(&mut script, &show.entry).map(|became| {
                        let answer = match became {
                            PushAnswer::Stored => ShowAnswer::Taken,
                            PushAnswer::Refused(why) => ShowAnswer::Refused(why),
                            _ => ShowAnswer::Held,
                        };
                        WireMessage::EntryShown(EntryShown { answer })
                    })
                }
                // It holds the entry, or holds none: "show it whole".
                Some(WireMessage::EntryShowShort(short)) => {
                    let answer = match script.holds.contains(&short.id) {
                        true => ShowAnswer::Held,
                        false => ShowAnswer::Whole,
                    };
                    Some(WireMessage::EntryShown(EntryShown { answer }))
                }
                Some(WireMessage::ChannelProve(prove)) => {
                    let proved = script.serves.contains_key(&prove.channel);
                    Some(WireMessage::ChannelProved(ChannelProved { proved }))
                }
                Some(WireMessage::EntryPull(pull)) => match script.serves.get(&pull.channel) {
                    // What follows the place asked from, under a mark of
                    // its own, at most as many as asked for.
                    Some(served) => {
                        let from = usize::try_from(pull.after).unwrap_or(usize::MAX);
                        let handed: Vec<serde_bytes::ByteBuf> = served
                            .iter()
                            .skip(from)
                            .take(pull.limit.max(1) as usize)
                            .map(|bytes| serde_bytes::ByteBuf::from(bytes.clone()))
                            .collect();
                        Some(WireMessage::EntryPulled(EntryPulled {
                            next: (from.min(served.len()) + handed.len()) as u64,
                            entries: handed,
                            mark: [1; 8],
                        }))
                    }
                    None => Some(WireMessage::EntryPulled(EntryPulled {
                        entries: Vec::new(),
                        next: pull.after,
                        mark: pull.mark,
                    })),
                },
                Some(WireMessage::EntryPush(push)) if script.says_nothing_of > 0 => {
                    script.says_nothing_of -= 1;
                    let answers = vec![PushAnswer::Stored; push.entries.len().saturating_sub(1)];
                    Some(WireMessage::EntryPushed(EntryPushed { answers }))
                }
                Some(WireMessage::EntryPush(push)) => {
                    let answers: Option<Vec<PushAnswer>> = push
                        .entries
                        .iter()
                        .map(|bytes| taken(&mut script, bytes))
                        .collect();
                    answers.map(|answers| WireMessage::EntryPushed(EntryPushed { answers }))
                }
                _ => None,
            }
        };
        heard.lock().unwrap().push(HeardOnAStream {
            protocol,
            bytes,
            request,
        });
        // What is no request for a stream of entries is answered nothing.
        if let Some(answer) = answer {
            let _ = codec::write_frame(&mut send, &answer).await;
            let _ = send.finish();
        }
    }

    /// From now on it has room, or has none, as `has_room` says.
    pub fn has_room(&self, has_room: bool) {
        self.script.lock().unwrap().has_room = has_room;
    }

    /// From now on it holds `entries` of the channel `channel`, and only
    /// those: it proves it, and hands them to a pull, in this order.
    pub fn serves(&self, channel: [u8; 32], entries: &[Entry]) {
        let wire = entries.iter().map(|entry| entry.to_wire()).collect();
        self.script.lock().unwrap().serves.insert(channel, wire);
    }

    /// From now on it hands `pages` of the channel `channel`, which it
    /// serves, one a pull, and then goes away ([`Script::then_goes`]).
    pub fn hands_and_goes(&self, channel: [u8; 32], pages: Vec<Vec<Entry>>) {
        let wire = |page: Vec<Entry>| page.iter().map(|entry| entry.to_wire()).collect();
        let pages = pages.into_iter().map(wire).collect();
        self.script.lock().unwrap().then_goes = Some((channel, pages));
    }

    /// It takes connections again, and hands what it serves.
    pub fn comes_back(&self) {
        let mut script = self.script.lock().unwrap();
        (script.then_goes, script.away) = (None, false);
    }

    /// From now on it has no room for the channel `channel`, and room for
    /// the others as [`Self::has_room`] says.
    pub fn has_no_room_in(&self, channel: [u8; 32]) {
        self.script.lock().unwrap().no_room_in = Some(channel);
    }

    /// Every request it was sent on a stream of entries, in the order
    /// they arrived.
    pub fn heard(&self) -> Vec<HeardOnAStream> {
        self.heard.lock().unwrap().clone()
    }

    /// The entries that it was shown whole, in the order they were
    /// shown, each by what it is named by.
    pub fn shown_whole(&self) -> Vec<[u8; 32]> {
        self.heard()
            .iter()
            .filter_map(|heard| match &heard.request {
                Some(WireMessage::EntryShow(show)) => {
                    Some(Entry::from_wire(&show.entry).ok()?.id())
                }
                _ => None,
            })
            .collect()
    }

    /// The entries of each push, in the order the pushes arrived.
    pub fn pushes(&self) -> Vec<Vec<Entry>> {
        self.heard()
            .iter()
            .filter_map(|heard| match &heard.request {
                Some(WireMessage::EntryPush(push)) => Some(
                    push.entries
                        .iter()
                        .filter_map(|bytes| Entry::from_wire(bytes).ok())
                        .collect(),
                ),
                _ => None,
            })
            .collect()
    }

    /// How many pushes held the entry that is named by `id`, in hex.
    pub fn pushes_of(&self, id: &str) -> usize {
        let holds = |push: &Vec<Entry>| push.iter().any(|entry| hex::encode(entry.id()) == id);
        self.pushes().iter().filter(|push| holds(push)).count()
    }
}
