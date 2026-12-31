//! `cordelia secret` against OpenBao itself: its own program and its own dev
//! server, on this machine's loopback (decision 2026-12-22 (secrets), slice
//! 1). What the record says of OpenBao, and the few words of its errors that
//! Cordelia knows, are held to the version that CI runs, which `ci.yml`
//! names with the hash of its release.
//!
//! These run where `CORDELIA_TEST_BAO` names the program `bao`. Without it
//! they pass without running, except in CI. Every name, token and value is
//! invented, and the server keeps nothing: it ends with the test.
//!
//! The last test here needs no vault. It needs a machine that is thrown away
//! after: it sets where the kernel sends a core dump.

mod common;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use serde_json::{Value, json};

/// The variable that names the program `bao`.
const BAO: &str = "CORDELIA_TEST_BAO";

/// The dev server's root token.
const ROOT: &str = "invented-root-token";

/// A value with what JSON, a URL and a shell each write in another way.
const VALUE: &str = "inv/ented+value <0001>&\"two\" \\ é\u{2028}=";

/// The name that two devices share, and the places that it points to in turn,
/// each with its value. None of them is a word that something else holds.
const SHARED: &str = "invented-name-7734";
const PLACES: [(&str, &str); 3] = [
    ("invented-place-one-7731", "invented-value-one-0001"),
    ("invented-place-two-7732", "invented-value-two-0002"),
    ("invented-place-three-7733", "invented-value-three-0003"),
];

/// OpenBao's program, where this test is given one.
fn bao() -> Option<PathBuf> {
    let Some(bao) = std::env::var_os(BAO) else {
        assert!(!in_ci(), "{BAO} is not set: CI gives this test OpenBao");
        eprintln!("{BAO} is not set: this test did not run");
        return None;
    };
    Some(PathBuf::from(bao))
}

/// OpenBao's dev server, on a port of its own.
struct Vault {
    bao: PathBuf,
    dir: tempfile::TempDir,
    server: Child,
    address: String,
    /// The file of its own CA, where it serves TLS.
    ca: Option<PathBuf>,
}

impl Drop for Vault {
    fn drop(&mut self) {
        let _ = self.server.kill();
        let _ = self.server.wait();
    }
}

impl Vault {
    /// Start one, with TLS where `tls`, and with a policy `reader` that
    /// reads what the tests put at `secret/`.
    fn started(bao: PathBuf, tls: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        for folder in ["home", "tls"] {
            std::fs::create_dir(dir.path().join(folder)).unwrap();
        }
        // It listens on the next port too, for the servers of a cluster, so
        // both are this one's.
        let port = loop {
            let port = free_port();
            if free_port() == port + 1 {
                break port;
            }
        };
        let mut command = Command::new(&bao);
        command
            .args(["server", "-dev", "-dev-no-store-token"])
            .arg(format!("-dev-root-token-id={ROOT}"))
            .arg(format!("-dev-listen-address=127.0.0.1:{port}"));
        if tls {
            let at = dir.path().join("tls");
            command.arg("-dev-tls");
            command.arg(format!("-dev-tls-cert-dir={}", at.display()));
        }
        let log = std::fs::File::create(dir.path().join("log")).unwrap();
        let server = command
            .env_clear()
            .env("HOME", dir.path().join("home"))
            .env("BAO_CONFIG_PATH", "/dev/null")
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap();
        std::fs::write(dir.path().join("root"), ROOT).unwrap();
        let scheme = if tls { "https" } else { "http" };
        let vault = Self {
            address: format!("{scheme}://127.0.0.1:{port}"),
            ca: tls.then(|| dir.path().join("tls/vault-ca.pem")),
            bao,
            dir,
            server,
        };
        for _ in 0..300 {
            if vault.asks(&["status"]).status.success() {
                let paths = ["github", "one/two", "odd", "gone", "empty", "burnt"]
                    .into_iter()
                    .chain(PLACES.map(|(path, _)| path));
                let policy = paths
                    .map(|path| {
                        format!("path \"secret/data/{path}\" {{ capabilities = [\"read\"] }}")
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
                    + "\npath \"kv1/*\" { capabilities = [\"read\"] }\npath \"transit/*\" { capabilities \
                       = [\"read\"] }\n";
                vault.does_with(&["policy", "write", "reader", "-"], policy.as_bytes());
                return vault;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let log = std::fs::read_to_string(vault.dir.path().join("log")).unwrap_or_default();
        panic!("OpenBao's dev server did not answer. Its log:\n{log}");
    }

    /// Ask it something as its root.
    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(&self.bao);
        command
            .args(args)
            .env_clear()
            .env("HOME", self.dir.path().join("home"))
            .env("BAO_CONFIG_PATH", "/dev/null")
            .env("BAO_ADDR", &self.address)
            .env("BAO_TOKEN_PATH", self.dir.path().join("root"));
        if let Some(ca) = &self.ca {
            command.env("BAO_CACERT", ca);
        }
        command
    }

    fn asks(&self, args: &[&str]) -> std::process::Output {
        self.command(args).output().unwrap()
    }

    fn does(&self, args: &[&str]) -> String {
        self.does_with(args, b"")
    }

    fn does_with(&self, args: &[&str], input: &[u8]) -> String {
        let mut child = self
            .command(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "bao {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    }

    /// Put `fields` at a path of the mount `secret`.
    fn has(&self, path: &str, fields: Value) {
        self.does_with(
            &["kv", "put", "-mount=secret", path, "-"],
            fields.to_string().as_bytes(),
        );
    }

    /// A token, made as `with` says: the token, and its accessor.
    fn token(&self, how: &str, with: &[&str]) -> (String, String) {
        let args: Vec<&str> = ["write", "-format=json", how]
            .into_iter()
            .chain(with.iter().copied())
            .collect();
        let made: Value = serde_json::from_str(&self.does(&args)).unwrap();
        let of = |field: &str| made["auth"][field].as_str().unwrap_or_default().to_string();
        (of("client_token"), of("accessor"))
    }

    /// A token as `secret login`'s help says to make one.
    fn a_login(&self) -> (String, String) {
        self.token(
            "auth/token/create-orphan",
            &["policies=reader", "ttl=1h", "explicit_max_ttl=2h"],
        )
    }
}

/// A device with secrets on, and the vault `work` at `address`, not started.
fn a_device(vault: &Vault, address: &str, more: &str) -> Node {
    let device = node("laptop", "personal", None);
    has_the_vault(&device, vault, address, more);
    device
}

/// Turn secrets on in the configuration of `device`, with the vault `work` at
/// `address`.
fn has_the_vault(device: &Node, vault: &Vault, address: &str, more: &str) {
    let config = std::fs::read_to_string(device.config()).unwrap();
    let secrets = format!(
        "\n[secrets]\nenabled = true\n\n[secrets.vaults.work]\naddress = \"{address}\"\nbao = \
         \"{}\"\n{more}",
        vault.bao.display()
    );
    std::fs::write(device.config(), config + &secrets).unwrap();
}

/// Log in with `token`, up to what the vault says of it.
fn begins_a_login(device: &Node, token: &str) -> AtTerminal {
    let mut at = device.at_terminal(&["secret", "login", "work"]);
    at.says("Type yes to go on").types("yes");
    at.says("Token (will be hidden):").types(token);
    at
}

fn logs_in(device: &Node, token: &str) -> String {
    let mut at = begins_a_login(device, token);
    at.says("says this of the token")
        .says("Type yes")
        .types("yes");
    at.done()
}

fn adds(device: &Node, name: &str, path: &str) -> String {
    let add = [
        "secret", "add", name, "--vault", "work", "--path", path, "--field", "token",
    ];
    device.at_terminal(&add).done()
}

fn add_refused(device: &Node, mount: &str, path: &str, field: &str) -> String {
    let add = ["secret", "add", "a", "--vault", "work", "--mount", mount];
    let add: Vec<&str> = add
        .into_iter()
        .chain(["--path", path, "--field", field])
        .collect();
    device
        .at_terminal(&add)
        .refused_within(Duration::from_secs(60))
}

fn runs(device: &Node, script: &str) -> (String, String, Option<i32>) {
    let args = [
        "secret", "run", "--env", "T=github", "--", "/bin/sh", "-c", script,
    ];
    let output = device.command(&args);
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    (
        text(&output.stdout),
        text(&output.stderr),
        output.status.code(),
    )
}

/// The files of a login that are there. The lock is none, and nor is the key
/// of the leak check, which the node makes.
fn login_files(device: &Node) -> Vec<String> {
    let secrets = device.data_dir().join("secrets");
    let mut names: Vec<String> = std::fs::read_dir(secrets)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|name| name != "work.lock" && name != "check.key")
        .collect();
    names.sort();
    names
}

/// **The whole way, with OpenBao itself:** a person logs in, adds a name,
/// and an agent's program gets the value, which comes back as the name. The
/// token that was typed is shown nowhere. A log out ends the login at the
/// vault: its own lookup finds it no more.
#[test]
fn a_secret_goes_from_openbao_to_a_program_and_to_nobody_else() {
    let Some(bao) = bao() else { return };
    let vault = Vault::started(bao, false);
    vault.has(
        "github",
        json!({ "token": VALUE, "other": "not asked for" }),
    );
    let (token, accessor) = vault.a_login();
    let mut device = a_device(&vault, &vault.address, "");
    let said = logs_in(&device, &token);
    assert!(said.contains("Policies:  default, reader"), "{said}");
    assert!(!said.contains(&token), "{said}");
    assert_eq!(login_files(&device), ["work.login", "work.token"]);
    let kept = std::fs::read_to_string(device.data_dir().join("secrets/work.token")).unwrap();
    assert_eq!(kept, token);
    for file in ["work.token", "work.login"] {
        use std::os::unix::fs::PermissionsExt;
        let found = std::fs::metadata(device.data_dir().join("secrets").join(file)).unwrap();
        assert_eq!(found.permissions().mode() & 0o777, 0o600, "{file}");
    }
    device.start();
    wait_for("healthy", &[&device], 30, || healthy(&device));

    let said = adds(&device, "github", "github");
    assert!(
        said.contains(&format!("of {} bytes", VALUE.len())),
        "{said}"
    );
    let expected = device.dir.path().join("expected");
    std::fs::write(&expected, VALUE).unwrap();
    let script = format!(
        "printf %s \"$T\" | cmp - '{}' && echo the same; echo \"$T\"; printf 'u:%s' \"$T\" | base64; \
         exit 3",
        expected.display()
    );
    let (out, err, code) = runs(&device, &script);
    let mark = "[secret github]";
    assert!(
        out.starts_with(&format!("the same\n{mark}\ndT")),
        "{out}{err}"
    );
    assert_eq!(out.matches(mark).count(), 2, "{out}");
    assert_eq!(code, Some(3));
    std::fs::remove_file(expected).unwrap();
    device.stop();
    assert!(files_containing(device.dir.path(), "inv/ented").is_empty());

    let looks_up = ["token", "lookup", "-accessor", &accessor];
    assert!(vault.asks(&looks_up).status.success());
    let said = device.cli(&["secret", "logout", "work"]);
    assert!(said.contains("The vault ended it"), "{said}");
    assert!(
        !vault.asks(&looks_up).status.success(),
        "the token still lives"
    );
    assert!(login_files(&device).is_empty());
}

/// Each way that OpenBao refuses is said as what it is (rule 6), by the
/// words of the version that CI runs.
#[test]
fn each_refusal_of_openbao_is_said_as_what_it_is() {
    let Some(bao) = bao() else { return };
    let mut vault = Vault::started(bao, false);
    vault.has("github", json!({ "token": VALUE }));
    vault.has("one/two", json!({ "token": VALUE }));
    vault.has("denied", json!({ "token": VALUE }));
    vault.has(
        "odd",
        json!({ "n": 5, "z": "a\u{0}b", "long": "a".repeat(70_000) }),
    );
    vault.has("gone", json!({ "token": VALUE }));
    vault.does(&["kv", "delete", "-mount=secret", "gone"]);
    vault.has("burnt", json!({ "token": VALUE }));
    vault.does(&["kv", "destroy", "-mount=secret", "-versions=1", "burnt"]);
    vault.does(&["secrets", "enable", "transit"]);
    vault.does(&["write", "-f", "transit/keys/k"]);
    vault.does(&["secrets", "enable", "-path=kv1", "-version=1", "kv"]);
    vault.does_with(&["kv", "put", "-mount=kv1", "old", "token=-"], b"invented");
    let (token, accessor) = vault.a_login();
    let mut device = a_device(&vault, &vault.address, "");
    logs_in(&device, &token);
    device.start();
    wait_for("healthy", &[&device], 30, || healthy(&device));

    adds(&device, "deep", "one/two");
    adds(&device, "github", "github");
    for (mount, path, field, says) in [
        ("secret", "empty", "token", "has nothing at secret/empty."),
        ("secret", "github", "none", "has no field none."),
        (
            "secret",
            "denied",
            "token",
            "refused secret/denied, or has no mount secret.",
        ),
        // A path with `data/` in it, as a policy has it and a name does not.
        (
            "secret",
            "data/github",
            "token",
            "refused secret/data/github",
        ),
        ("nomount", "github", "token", "or has no mount nomount."),
        (
            "secret",
            "gone",
            "token",
            "Somebody deleted the value at secret/gone",
        ),
        ("secret", "odd", "n", "is not text"),
        ("secret", "odd", "z", "has a zero byte"),
        ("secret", "odd", "long", "is too long"),
        ("kv1", "old", "token", "is KV version 1, and"),
        ("kv1", "nothing", "token", "is KV version 1, and"),
        ("transit", "keys/k", "type", "is of the type transit, and"),
        (
            "secret",
            "burnt",
            "token",
            "Somebody destroyed the value at secret/burnt",
        ),
    ] {
        let said = add_refused(&device, mount, path, field);
        assert!(said.contains(says), "{mount} {path} {field}: {said}");
        assert!(said.contains("Nothing was added or changed."), "{said}");
    }

    // The login ends at the vault, by somebody else.
    vault.does(&["token", "revoke", "-accessor", &accessor]);
    let (out, err, code) = runs(&device, "echo started");
    assert_eq!((out.as_str(), code), ("", Some(1)), "{err}");
    assert!(err.contains("The vault work refused (403)"), "{err}");
    assert!(err.contains("cordelia secret logout work"), "{err}");
    // It has ended, and nothing that this device can ask says so for sure.
    let said = device.cli(&["secret", "logout", "work"]);
    assert!(
        said.contains("It may have ended before, or it may still work."),
        "{said}"
    );
    assert!(said.contains(&accessor), "{said}");

    let (token, _) = vault.a_login();
    logs_in(&device, &token);
    vault.does(&["operator", "seal"]);
    let (_, err, _) = runs(&device, "echo started");
    assert!(err.contains("The vault work is sealed"), "{err}");
    vault.server.kill().unwrap();
    vault.server.wait().unwrap();
    let (out, err, _) = runs(&device, "echo started");
    assert!(
        err.contains("The vault work did not answer at"),
        "{out}{err}"
    );
    let said = device.cli(&["secret", "logout", "work"]);
    assert!(said.contains("bao token revoke -accessor"), "{said}");
}

/// **A token that may look itself up and not end itself is alive after a
/// logout, and the logout says so** (rule 2): the vault answers its revoke
/// with the 403 that it gives to one that has ended. What the logout says to
/// run ends it.
#[test]
fn a_logout_does_not_say_ended_of_a_token_that_still_works() {
    let Some(bao) = bao() else { return };
    let vault = Vault::started(bao, false);
    let device = a_device(&vault, &vault.address, "");
    let looks = "path \"auth/token/lookup-self\" { capabilities = [\"read\"] }\n";
    vault.does_with(&["policy", "write", "looks", "-"], looks.as_bytes());
    let (token, accessor) = vault.token(
        "auth/token/create-orphan",
        &["policies=looks", "ttl=1h", "no_default_policy=true"],
    );
    logs_in(&device, &token);
    let said = device.cli(&["secret", "logout", "work"]);
    assert!(said.contains("The vault refused to end it."), "{said}");
    assert!(!said.contains("The vault ended it"), "{said}");
    assert!(login_files(&device).is_empty());

    let looks_up = ["token", "lookup", "-accessor", &accessor];
    assert!(vault.asks(&looks_up).status.success(), "it still works");
    let ends = ["token", "revoke", "-accessor", &accessor];
    assert!(said.contains(&format!("bao {}", ends.join(" "))), "{said}");
    vault.does(&ends);
    assert!(!vault.asks(&looks_up).status.success());
}

/// **The commands of a removal end the login at its own vault, and a login that was seen
/// first and is not there after has ended** (rule 9, S4). A person has two vaults, and
/// their shell is set to the other. OpenBao says `Success!` there of an accessor that it
/// does not know, and the login works on. It says `invalid accessor` there too, so that
/// alone proves nothing. The line that Cordelia shows names the address, so it goes to
/// the right one, and the same line with `lookup` shows the login until it has ended.
#[test]
fn the_lines_of_a_removal_end_the_login_at_its_own_vault() {
    let Some(bao) = bao() else { return };
    let (vault, other) = (
        Vault::started(bao.clone(), false),
        Vault::started(bao.clone(), false),
    );
    vault.has("github", json!({ "token": VALUE }));
    let (token, accessor) = vault.a_login();
    let relay = relay_started();
    let on_the_relay = |name: &'static str| {
        let device = node(name, "personal", Some(relay.p2p));
        has_the_vault(&device, &vault, &vault.address, "");
        device
    };
    let (mut laptop, mut desktop) = (on_the_relay("laptop"), on_the_relay("desktop"));
    logs_in(&laptop, &token);
    for device in [&mut laptop, &mut desktop] {
        device.start();
        wait_for("healthy", &[&*device], 30, || healthy(device));
    }
    let words = makes_a_phrase(&laptop, "laptop");
    adds(&laptop, "github", "github");
    common::adds(&laptop, &desktop, "desktop");
    let all = [&relay, &laptop, &desktop];
    has_applied(&desktop, 1, &all);
    wait_for("the desktop has the name", &all, 60, || {
        let said = desktop.cli(&["secret", "list"]);
        said.contains("github").then_some(())
    });
    let mut at = desktop.at_terminal(&["remove-device", &key_of(&laptop)]);
    at.says("Type list to list this machine").types("list");
    at.says("Make this change?").says("Type yes to go on");
    at.types("yes").says(ASKS_THE_PHRASE).types(&words);
    at.says("The change is made")
        .says("run cordelia secret removed.");
    drop(at);

    let said = desktop.cli(&["secret", "removed"]);
    let its_line = |line: &&str| line.contains(&accessor);
    let line = said
        .lines()
        .find(its_line)
        .unwrap_or_else(|| panic!("{said}"));
    let folder = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(&bao, folder.path().join("bao")).unwrap();
    // As an admin has it, whose shell is set to the other vault.
    let types = |line: &str| {
        let output = Command::new("/bin/sh")
            .args(["-c", line])
            .env_clear()
            .env("PATH", format!("{}:/usr/bin:/bin", folder.path().display()))
            .env("HOME", folder.path())
            .env("BAO_ADDR", &other.address)
            .env("BAO_TOKEN", ROOT)
            .output()
            .unwrap();
        let said = [output.stdout, output.stderr].concat();
        (
            output.status.success(),
            String::from_utf8_lossy(&said).into_owned(),
        )
    };
    let works = || {
        let mut asks = vault.command(&["token", "lookup"]);
        asks.env("BAO_TOKEN", &token)
            .output()
            .unwrap()
            .status
            .success()
    };
    let looks = line.replace("revoke", "lookup");
    let (done, says) = types(&format!("bao token revoke -accessor {accessor}"));
    assert!(done && says.contains("Success!"), "{says}");
    assert!(works(), "the other vault did not know it");
    let (there, says) = types(&format!("bao token lookup -accessor {accessor}"));
    assert!(!there && says.contains("invalid accessor"), "{says}");
    let (there, says) = types(&looks);
    assert!(there && says.contains(&accessor), "{says}");

    let (done, says) = types(line);
    assert!(done && says.contains("Success!"), "{says}");
    assert!(!works());
    let (there, says) = types(&looks);
    assert!(!there && says.contains("invalid accessor"), "{says}");
    // It knows the option that names a namespace too.
    let (_, says) = types(&looks.replace(" -accessor", " -namespace=team/one -accessor"));
    assert!(!says.contains("flag provided but not defined"), "{says}");
}

/// Two devices of one person, each with a login of its own at `vault`. The name
/// [`SHARED`] points to the first of [`PLACES`], and each has run it.
fn two_that_run_it(vault: &Vault) -> (Node, Node, Node) {
    for (path, value) in PLACES {
        vault.has(path, json!({ "token": value }));
    }
    let relay = relay_started();
    let logged_in = |name: &'static str| {
        let mut device = node(name, "personal", Some(relay.p2p));
        has_the_vault(&device, vault, &vault.address, "");
        logs_in(&device, &vault.a_login().0);
        device.start();
        wait_for("healthy", &[&device], 30, || healthy(&device));
        device
    };
    let (laptop, desktop) = (logged_in("laptop"), logged_in("desktop"));
    makes_a_phrase(&laptop, "laptop");
    adds(&laptop, SHARED, PLACES[0].0);
    common::adds(&laptop, &desktop, "desktop");
    let all = [&relay, &laptop, &desktop];
    has_applied(&desktop, 1, &all);
    lists(&desktop, PLACES[0].0, &all);
    for device in [&laptop, &desktop] {
        gives(device, PLACES[0].1);
    }
    (relay, laptop, desktop)
}

/// Wait until `device` lists `what`.
fn lists(device: &Node, what: &str, all: &[&Node]) {
    wait_for(what, all, 120, || {
        let said = device.cli(&["secret", "list"]);
        said.contains(what).then_some(())
    });
}

/// Run `script` with the value of [`SHARED`] as `T`.
fn runs_shared(device: &Node, script: &str) -> std::process::Output {
    let env = format!("T={SHARED}");
    let args = [
        "secret", "run", "--env", &env, "--", "/bin/sh", "-c", script,
    ];
    device.command(&args)
}

/// A program on `device` gets `value`.
fn gives(device: &Node, value: &str) {
    let output = runs_shared(device, &format!("test \"$T\" = {value}"));
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{}: {said}", device.name);
}

/// No program on `device` starts: the name points to another place, and nobody
/// there has said yes to it.
fn waits_for_a_yes(device: &Node) {
    let ran = device.dir.path().join("ran");
    let output = runs_shared(device, &format!("touch '{}'", ran.display()));
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{}: it ran", device.name);
    assert!(said.contains("points to another place"), "{said}");
    assert!(!ran.exists(), "{}: the program started", device.name);
}

/// Point the name elsewhere, as a person does who says yes to that.
fn repoints(device: &Node, path: &str) {
    let add = [
        "secret", "add", SHARED, "--vault", "work", "--path", path, "--field", "token",
    ];
    let mut at = device.at_terminal(&add);
    at.says("already.").types("yes");
    at.done();
}

/// `secret accept`, up to its question, which shows `path`.
fn is_asked_of(device: &Node, path: &str) -> AtTerminal {
    let mut at = device.at_terminal(&["secret", "accept", SHARED]);
    at.says("It is now:").says(path);
    at.says("Type yes to go on");
    at
}

/// Remove the name from every device.
fn removes_the_name(device: &Node) {
    let mut at = device.at_terminal(&["secret", "rm", SHARED]);
    at.says("from all your devices").types("yes");
    at.done();
}

/// Stop them all, and look in every file: a device has the name and no value, and
/// the relay has neither, nor a place.
fn no_value_was_kept(mut relay: Node, devices: [Node; 2]) {
    for mut device in devices {
        device.stop();
        let has = |what: &str| files_containing(device.dir.path(), what);
        assert!(!has(SHARED).is_empty(), "the search finds what is there");
        for (_, value) in PLACES {
            assert!(has(value).is_empty(), "{}: {:?}", device.name, has(value));
        }
    }
    relay.stop();
    let of_places = PLACES.iter().flat_map(|(path, value)| [*path, *value]);
    for what in of_places.chain([SHARED]) {
        let found = files_containing(relay.dir.path(), what);
        assert!(found.is_empty(), "the relay has {what}: {found:?}");
    }
}

/// **A yes counts for the place that was shown, and for no other** (rule 8). The name
/// moves on while a person reads where it points, and then goes back to where it was.
/// Neither yes changes anything.
#[test]
fn a_yes_counts_for_no_place_but_the_one_that_was_shown() {
    let Some(bao) = bao() else { return };
    let vault = Vault::started(bao, false);
    let (relay, laptop, desktop) = two_that_run_it(&vault);
    let all = [&relay, &laptop, &desktop];
    let [first, second, third] = PLACES;
    repoints(&laptop, second.0);
    lists(&desktop, second.0, &all);
    waits_for_a_yes(&desktop);

    // From the place that is shown to the one it has when they say yes.
    for (shown, then) in [(second, third), (third, first)] {
        let mut at = is_asked_of(&desktop, shown.0);
        repoints(&laptop, then.0);
        lists(&desktop, then.0, &all);
        at.types("yes");
        let said = at.refused();
        assert!(
            said.contains("The secret changed while this command ran, so nothing was changed."),
            "{said}"
        );
        if then == first {
            // It is where this device last used it: nothing waits.
            gives(&desktop, first.1);
        } else {
            waits_for_a_yes(&desktop);
        }
    }

    repoints(&laptop, third.0);
    lists(&desktop, third.0, &all);
    waits_for_a_yes(&desktop);
    let mut at = is_asked_of(&desktop, third.0);
    at.types("yes");
    at.done();
    gives(&desktop, third.1);
    gives(&laptop, third.1);
    no_value_was_kept(relay, [laptop, desktop]);
}

/// **A name that was removed and made again is no new name** on a device that ran it
/// (rule 8): it waits for a yes there, whether the device was off meanwhile or saw it
/// go. One that was pointed away and back while the device was off waits for nothing.
#[test]
fn a_name_that_was_made_again_elsewhere_waits_for_a_yes() {
    let Some(bao) = bao() else { return };
    let vault = Vault::started(bao, false);
    let (relay, laptop, mut desktop) = two_that_run_it(&vault);
    let [first, second, third] = PLACES;

    desktop.stop();
    repoints(&laptop, second.0);
    repoints(&laptop, first.0);
    // A name that comes after says when the desktop has read the ones before.
    adds(&laptop, "marker", first.0);
    desktop.start();
    wait_for("healthy", &[&desktop], 30, || healthy(&desktop));
    lists(&desktop, "marker\n", &[&relay, &laptop, &desktop]);
    gives(&desktop, first.1);

    desktop.stop();
    removes_the_name(&laptop);
    adds(&laptop, SHARED, second.0);
    gives(&laptop, second.1);
    desktop.start();
    wait_for("healthy", &[&desktop], 30, || healthy(&desktop));
    let all = [&relay, &laptop, &desktop];
    lists(&desktop, second.0, &all);
    waits_for_a_yes(&desktop);
    let mut at = is_asked_of(&desktop, second.0);
    at.types("yes");
    at.done();
    gives(&desktop, second.1);

    removes_the_name(&laptop);
    wait_for("the desktop sees it go", &all, 120, || {
        let said = desktop.cli(&["secret", "list"]);
        (!said.contains(SHARED)).then_some(())
    });
    adds(&laptop, SHARED, third.0);
    lists(&desktop, third.0, &all);
    waits_for_a_yes(&desktop);
    no_value_was_kept(relay, [laptop, desktop]);
}

/// **Two devices that point a name elsewhere with no relay in reach come to one
/// place,** and the one whose place it is not waits for a yes (rule 8).
#[test]
fn two_places_set_apart_come_to_one_and_the_other_device_waits_for_a_yes() {
    let Some(bao) = bao() else { return };
    let vault = Vault::started(bao, false);
    let (mut relay, laptop, desktop) = two_that_run_it(&vault);
    let [_, second, third] = PLACES;
    relay.stop();
    repoints(&desktop, third.0);
    repoints(&laptop, second.0);
    gives(&desktop, third.1);
    gives(&laptop, second.1);
    relay.start();
    wait_for("healthy", &[&relay], 30, || healthy(&relay));
    let shows = |device: &Node| {
        let said = device.cli(&["secret", "list"]);
        [second, third].map(|(path, _)| said.contains(path))
    };
    let agreed = wait_for(
        "one place on both",
        &[&relay, &laptop, &desktop],
        240,
        || {
            let (one, other) = (shows(&laptop), shows(&desktop));
            (one == other && one[0] != one[1]).then_some(one)
        },
    );
    let ((path, value), set_it, other) = match agreed {
        [true, _] => (second, &laptop, &desktop),
        _ => (third, &desktop, &laptop),
    };
    gives(set_it, value);
    waits_for_a_yes(other);
    let mut at = is_asked_of(other, path);
    at.types("yes");
    at.done();
    gives(other, value);
    no_value_was_kept(relay, [laptop, desktop]);
}

/// Of the tokens that OpenBao makes, a root token and a batch token are not
/// kept (rule 2), and neither is one that it does not know. A periodic one,
/// and one that ends with its maker's, are warned of.
#[test]
fn openbaos_root_and_batch_tokens_are_refused_at_login() {
    let Some(bao) = bao() else { return };
    let vault = Vault::started(bao, false);
    let device = a_device(&vault, &vault.address, "");
    let refused = |token: &str, says: &str| {
        let said = begins_a_login(&device, token).refused();
        assert!(said.contains(says), "{said}");
        assert!(!said.contains(token), "{said}");
        assert!(login_files(&device).is_empty(), "{says}");
    };
    let orphan = "auth/token/create-orphan";
    refused(ROOT, "That is a root token");
    // With no policy named, a token takes its maker's: the root's.
    refused(&vault.token(orphan, &["ttl=1h"]).0, "That is a root token");
    let (batch, accessor) = vault.token(orphan, &["policies=reader", "ttl=1h", "type=batch"]);
    assert_eq!(accessor, "");
    refused(&batch, "That is a batch token");
    refused(
        "s.InventedTokenInvented01",
        "did not log in, and says why above",
    );
    // One that may not look itself up is not kept: nothing would say when it
    // ends.
    let (bare, _) = vault.token(
        orphan,
        &["policies=reader", "ttl=1h", "no_default_policy=true"],
    );
    refused(&bare, "did not log in, and says why above");

    let periodic = vault.token(orphan, &["policies=reader", "period=1h"]).0;
    let child = vault
        .token("auth/token/create", &["policies=reader", "ttl=1h"])
        .0;
    for (token, warns) in [
        (periodic, "This token is periodic."),
        (child, "This token is not an orphan."),
    ] {
        let mut at = begins_a_login(&device, &token);
        at.says(warns).says("Type yes").types("no");
        at.refused();
        assert!(login_files(&device).is_empty());
    }
}

/// **A login goes where the certificate is the one that the configuration
/// names, and nowhere else** (rules 2 and 3; S5): roots that the environment
/// names are not taken, and neither is its order to skip the check. With the
/// vault's CA file it works, and with another a run refuses.
#[test]
fn a_vault_is_trusted_by_the_configurations_ca_and_not_by_the_environments() {
    let Some(bao) = bao() else { return };
    let vault = Vault::started(bao, true);
    vault.has("github", json!({ "token": VALUE }));
    let (token, _) = vault.a_login();
    let ca = vault.ca.clone().unwrap().display().to_string();
    let hostile = [
        ("SSL_CERT_FILE", ca.as_str()),
        ("BAO_CACERT", &ca),
        ("VAULT_CACERT", &ca),
        ("BAO_SKIP_VERIFY", "true"),
        ("VAULT_SKIP_VERIFY", "true"),
    ];
    let device = a_device(&vault, &vault.address, "");
    let mut at = device.at_terminal_given(&hostile, &["secret", "login", "work"]);
    at.says("Type yes").types("yes");
    at.says("Token (will be hidden):").types(&token);
    let said = at.refused();
    assert!(said.contains("certificate"), "{said}");
    assert!(login_files(&device).is_empty());

    let own = device.dir.path().join("ca.pem");
    std::fs::write(&own, std::fs::read(&ca).unwrap()).unwrap();
    let mut device = a_device(
        &vault,
        &vault.address,
        &format!("ca_cert = \"{}\"\n", own.display()),
    );
    logs_in(&device, &token);
    device.start();
    wait_for("healthy", &[&device], 30, || healthy(&device));
    adds(&device, "github", "github");
    assert_eq!(runs(&device, "echo $T").0, "[secret github]\n");
    let mut more = std::fs::OpenOptions::new().append(true).open(&own).unwrap();
    more.write_all(b"\n").unwrap();
    let (out, err, _) = runs(&device, "echo $T");
    assert_eq!(out, "", "{err}");
    assert!(
        err.contains("The CA file of the vault work changed"),
        "{err}"
    );
}

/// A server between a device and a vault: it passes on what it is sent, until
/// it is told to send whoever asks to another address.
struct Between {
    address: String,
    sends_on: Arc<AtomicBool>,
    asked: Arc<AtomicUsize>,
}

impl Between {
    fn of(vault: &Vault, elsewhere: String) -> Self {
        let listens = TcpListener::bind("127.0.0.1:0").unwrap();
        let it = Self {
            address: format!("http://{}", listens.local_addr().unwrap()),
            sends_on: Default::default(),
            asked: Default::default(),
        };
        let to = vault.address.strip_prefix("http://").unwrap().to_string();
        let (sends_on, asked) = (Arc::clone(&it.sends_on), Arc::clone(&it.asked));
        std::thread::spawn(move || {
            for device in listens.incoming() {
                let device = device.unwrap();
                if sends_on.load(Ordering::SeqCst) {
                    asked.fetch_add(1, Ordering::SeqCst);
                    answers_elsewhere(device, &elsewhere);
                    continue;
                }
                let vault = TcpStream::connect(&to).unwrap();
                for (mut from, mut to) in [
                    (device.try_clone().unwrap(), vault.try_clone().unwrap()),
                    (vault, device),
                ] {
                    std::thread::spawn(move || {
                        let _ = std::io::copy(&mut from, &mut to);
                        let _ = to.shutdown(std::net::Shutdown::Write);
                    });
                }
            }
        });
        it
    }
}

/// Answer a request with 307 and the same path at `elsewhere`.
fn answers_elsewhere(mut device: TcpStream, elsewhere: &str) {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") && device.read(&mut byte).is_ok_and(|n| n == 1) {
        head.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    let path = head.split(' ').nth(1).unwrap_or("/");
    let _ = device.write_all(
        format!(
            "HTTP/1.1 307 Temporary Redirect\r\nLocation: {elsewhere}{path}\r\nContent-Length: \
             0\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    );
}

/// **A redirect is not followed** (rule 3; S5): a vault that answers with
/// another address gets the login itself, as it would, and the other address
/// is not even asked. The run says so, and starts nothing.
#[test]
fn a_redirect_does_not_take_the_login_elsewhere() {
    let Some(bao) = bao() else { return };
    let vault = Vault::started(bao, false);
    vault.has("github", json!({ "token": VALUE }));
    let (token, _) = vault.a_login();
    let elsewhere = TcpListener::bind("127.0.0.1:0").unwrap();
    let reached: Arc<Mutex<Vec<u8>>> = Arc::default();
    let address = format!("http://{}", elsewhere.local_addr().unwrap());
    let heard = Arc::clone(&reached);
    std::thread::spawn(move || {
        for from in elsewhere.incoming() {
            let mut bytes = [0u8; 4096];
            let n = from.unwrap().read(&mut bytes).unwrap_or(0);
            heard.lock().unwrap().extend_from_slice(&bytes[..n.max(1)]);
        }
    });
    let between = Between::of(&vault, address);
    let mut device = a_device(&vault, &between.address, "");
    logs_in(&device, &token);
    device.start();
    wait_for("healthy", &[&device], 30, || healthy(&device));
    adds(&device, "github", "github");
    assert_eq!(runs(&device, "echo $T").0, "[secret github]\n");

    between.sends_on.store(true, Ordering::SeqCst);
    let (out, err, code) = runs(&device, "echo started");
    assert_eq!((out.as_str(), code), ("", Some(1)), "{err}");
    assert!(
        err.contains("Cordelia does not take a login there"),
        "{err}"
    );
    assert!(
        between.asked.load(Ordering::SeqCst) >= 1,
        "the vault was asked"
    );
    let reached = String::from_utf8_lossy(&reached.lock().unwrap()).into_owned();
    assert_eq!(reached, "", "the other address was asked");
}

/// Whether this machine is one of GitHub's own, which is thrown away once
/// its job is done.
fn is_thrown_away() -> bool {
    let is = |var: &str, value: &str| std::env::var(var).is_ok_and(|v| v == value);
    is("GITHUB_ACTIONS", "true") && is("RUNNER_ENVIRONMENT", "github-hosted")
}

/// Where the kernel sends a core dump, set for one test and then set back.
#[cfg(target_os = "linux")]
struct CorePattern(String);

#[cfg(target_os = "linux")]
impl CorePattern {
    const AT: &str = "/proc/sys/kernel/core_pattern";

    fn set(pattern: &str) -> Self {
        let was = std::fs::read_to_string(Self::AT).unwrap();
        Self::write(pattern);
        assert_eq!(
            std::fs::read_to_string(Self::AT).unwrap().trim_end(),
            pattern
        );
        Self(was.trim_end().into())
    }

    fn write(pattern: &str) {
        let mut tee = Command::new("sudo")
            .args(["-n", "/usr/bin/tee", Self::AT])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        tee.stdin
            .take()
            .unwrap()
            .write_all(pattern.as_bytes())
            .unwrap();
        assert!(
            tee.wait().unwrap().success(),
            "the core pattern could not be set"
        );
    }
}

#[cfg(target_os = "linux")]
impl Drop for CorePattern {
    fn drop(&mut self) {
        Self::write(&self.0);
    }
}

/// **A program that crashes under a run leaves no core dump, also where the
/// kernel pipes dumps to a program** (rule 4): that program is not started.
/// It is, for the same crash at a limit of zero, which the kernel does not
/// hold to there.
///
/// This changes a setting of the whole machine, so it runs on GitHub's own
/// machines alone, which are thrown away after.
#[cfg(target_os = "linux")]
#[test]
fn a_program_that_crashes_under_a_run_leaves_no_core_dump() {
    let Some(bao) = bao() else { return };
    if !is_thrown_away() {
        assert!(
            !in_ci(),
            "CI runs this on a machine that is not thrown away after: nothing would see to the \
             claim"
        );
        eprintln!("this machine is not thrown away after: this test did not run");
        return;
    }
    let vault = Vault::started(bao, false);
    vault.has("github", json!({ "token": VALUE }));
    let mut device = a_device(&vault, &vault.address, "");
    logs_in(&device, &vault.a_login().0);
    device.start();
    wait_for("healthy", &[&device], 30, || healthy(&device));
    adds(&device, "github", "github");

    // The kernel starts it as root, with no environment.
    let dir = tempfile::tempdir().unwrap();
    let (takes, dumped) = (dir.path().join("takes"), dir.path().join("dumped"));
    let script = format!(
        "#!/bin/sh\necho \"limit $1\" >> '{}'\nexec /bin/cat > /dev/null\n",
        dumped.display()
    );
    write_a_program(&takes, &script);
    let _pattern = CorePattern::set(&format!("|{} %c", takes.display()));
    let dumps = || std::fs::read_to_string(&dumped).unwrap_or_default();

    let (_, err, code) = runs(&device, "kill -SEGV $$");
    assert_eq!(code, Some(128 + 11), "{err}");
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(
        dumps(),
        "",
        "a dump was taken of a program that had a secret"
    );

    // The same crash, at a limit of zero: the pattern is taken, and the
    // limit is not.
    let crash = Command::new("/bin/sh")
        .args(["-c", "ulimit -c 0; kill -SEGV $$"])
        .status()
        .unwrap();
    assert!(!crash.success());
    wait_for("a dump at a limit of zero", &[&device], 30, || {
        (dumps() == "limit 0\n").then_some(())
    });

    // Where the kernel hands each dump to a socket, no limit stops it: the
    // list says so, and a login does before its first yes. Neither did for
    // the pattern above.
    let stops = "sudo systemctl disable --now systemd-coredumpd.service";
    assert!(!device.cli(&["secret", "list"]).contains(stops));
    CorePattern::write("@/run/nothing-listens-here.sock");
    assert!(device.cli(&["secret", "list"]).contains(stops));
    device.cli(&["secret", "logout", "work"]);
    let mut at = device.at_terminal(&["secret", "login", "work"]);
    at.says("variables to its journal").says(stops);
    at.says("Type yes to go on").types("no");
    at.refused();
}

/// Write a program from another process, so that no fork of this one has it
/// open for writing as it is run.
#[cfg(target_os = "linux")]
fn write_a_program(at: &Path, script: &str) {
    let mut writes = Command::new("/bin/sh")
        .args(["-c", "/bin/cat > \"$0\" && /bin/chmod 755 \"$0\""])
        .arg(at)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    writes
        .stdin
        .take()
        .unwrap()
        .write_all(script.as_bytes())
        .unwrap();
    assert!(writes.wait().unwrap().success());
}
