//! `cordelia secret`, by a node's own commands as real processes, against a
//! program that stands in the place of `bao` (decision 2026-12-22
//! (secrets), slice 1). `secrets_openbao.rs` runs the same commands against
//! OpenBao itself.
//!
//! Every name, token and value here is invented. The stand-in reads no
//! network: it answers out of files that the test wrote.

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use common::*;

/// The token that a person types, as `bao` keeps it.
const TOKEN: &str = "s.InventedTokenInvented01";

/// An accessor, as OpenBao makes them.
const ACCESSOR: &str = "6YFGRzJWW2GbCiimOinppJC5";

const ADDRESS: &str = "https://vault.example.org:8200";

/// A program in the place of `bao`: it writes down each call, with its
/// arguments and its whole environment, and answers from files.
struct StandIn {
    dir: tempfile::TempDir,
}

impl StandIn {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let at = dir.path().display();
        // What a call is named by: its first two arguments.
        let script = format!(
            r#"#!/bin/sh
at='{at}'
call="$1-$2"
if [ -r /proc/$$/environ ]
then /bin/cat /proc/$$/environ > "$at/env.$call"
else /usr/bin/env -0 > "$at/env.$call"
fi
echo "$*" >> "$at/calls"
if [ -r /proc/$$/limits ]
then /bin/grep '^Max core' /proc/$$/limits > "$at/core"
else ulimit -Hc > "$at/core"
fi
if [ -e "$at/waits.$call" ]; then echo $$ > "$at/pid"; exec /bin/sleep 600; fi
case "$call" in
login--token-only)
  if [ -e "$at/early" ]; then /bin/sleep 1; echo 'Error: it ended early' >&2; exit 2; fi
  # As `bao` does it: the prompt first, the echo off a moment later, and the
  # terminal put back as it was found.
  was=$(/bin/stty -g)
  printf 'Token (will be hidden): ' >&2
  /bin/sleep 0.3
  /bin/stty -echo
  read -r token
  /bin/stty "$was"
  echo >&2
  if [ "$token" = wrong ]; then echo 'Error authenticating: permission denied' >&2; exit 2; fi
  /bin/rm -f "$at/revoked"
  printf '%s\n' "$token"
  exit 0 ;;
kv-get)
  mount=${{4#-mount=}}
  call="kv-get/$mount/$6" ;;
token-revoke)
  : > "$at/revoked" ;;
token-lookup)
  if [ -e "$at/revoked" ] && [ -e "$at/ends" ]; then call=token-lookup-after; fi ;;
esac
/bin/cat "$at/answers/$call.err" >&2
/bin/cat "$at/answers/$call.out"
exit "$(/bin/cat "$at/answers/$call.code")"
"#
        );
        let bao = dir.path().join("bao");
        // Another process writes it, so that no fork of this one has it
        // open for writing as it is run.
        let mut writes = Command::new("/bin/sh")
            .args(["-c", "/bin/cat > \"$0\" && /bin/chmod 755 \"$0\""])
            .arg(&bao)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        use std::io::Write;
        let mut input = writes.stdin.take().unwrap();
        input.write_all(script.as_bytes()).unwrap();
        drop(input);
        assert!(writes.wait().unwrap().success());
        let it = Self { dir };
        it.says_of_the_token(&["default", "reader"], &[]);
        it.answers("token-revoke", "Success! Revoked token\n", "", 0);
        it.ends_what_it_revokes(true);
        it
    }

    /// Whether a token that was revoked is refused by the lookup after it, as
    /// by a vault, or is found all the same.
    fn ends_what_it_revokes(&self, ends: bool) {
        let gone = format!(
            "Error looking up token: Error making API request.\n\nURL: GET \
             {ADDRESS}/v1/auth/token/lookup-self\nCode: 403. Errors:\n\n* permission denied\n"
        );
        self.answers("token-lookup-after", "", &gone, 2);
        let mark = self.dir.path().join("ends");
        match ends {
            true => std::fs::write(mark, "").unwrap(),
            false => drop(std::fs::remove_file(mark)),
        }
    }

    fn bao(&self) -> PathBuf {
        self.dir.path().join("bao")
    }

    fn answers(&self, call: &str, out: &str, err: &str, code: i32) {
        let to = self.dir.path().join("answers").join(call);
        std::fs::create_dir_all(to.parent().unwrap()).unwrap();
        for (end, text) in [("out", out), ("err", err), ("code", &code.to_string())] {
            std::fs::write(to.with_extension(end), text).unwrap();
        }
    }

    /// What the vault answers for a lookup of the token: a service token
    /// with these policies, an orphan, for an hour, but for `changes`.
    fn says_of_the_token(&self, policies: &[&str], changes: &[(&str, serde_json::Value)]) {
        let mut data = serde_json::json!({
            "accessor": ACCESSOR, "id": TOKEN, "orphan": true, "policies": policies,
            "ttl": 3600, "explicit_max_ttl": 7200, "type": "service", "meta": null,
        });
        for (name, value) in changes {
            data[*name] = value.clone();
        }
        let answer = serde_json::json!({ "data": data, "warnings": null });
        self.answers("token-lookup", &answer.to_string(), "", 0);
        let _ = std::fs::remove_file(self.dir.path().join("revoked"));
    }

    /// Each call that was made, by its arguments, and none of them any
    /// longer.
    fn calls(&self) -> Vec<String> {
        let path = self.dir.path().join("calls");
        let calls = std::fs::read_to_string(&path).unwrap_or_default();
        let _ = std::fs::remove_file(path);
        calls.lines().map(String::from).collect()
    }

    /// The whole environment of the last call of that name.
    fn environment(&self, call: &str) -> Vec<String> {
        let path = self.dir.path().join(format!("env.{call}"));
        let text = std::fs::read_to_string(path).unwrap();
        let mut all: Vec<String> = text.split_terminator('\0').map(String::from).collect();
        if !cfg!(target_os = "linux") {
            // The shell's own, where the environment is read after it began.
            all.retain(|var| {
                !["PWD=", "OLDPWD=", "SHLVL=", "_="]
                    .iter()
                    .any(|own| var.starts_with(own))
            });
        }
        all.sort();
        all
    }
}

/// A device's configuration with `more` at its end: `[secrets]` and the
/// vaults.
fn configured(node: &Node, more: &str) {
    let config = std::fs::read_to_string(node.config()).unwrap();
    let own = config.split("\n[secrets").next().unwrap();
    std::fs::write(node.config(), format!("{own}\n{more}")).unwrap();
}

/// Secrets on, and the vault `work` read by the stand-in, with `more` of
/// its settings.
fn on_with(vault: &StandIn, more: &str) -> String {
    format!(
        "[secrets]\nenabled = true\n\n[secrets.vaults.work]\naddress = \"{ADDRESS}\"\nbao = \
         \"{}\"\n{more}",
        vault.bao().display()
    )
}

/// Each signal as a program finds it that a person starts, for whatever
/// this test starts: tests are run in the background too, where a shell has
/// the interrupt ignored, and `nohup` the hang-up.
fn signals_as_for_a_person() {
    for signal in [libc::SIGINT, libc::SIGQUIT, libc::SIGTERM, libc::SIGHUP] {
        // SAFETY: it sets what this process does with a signal, and no more.
        unsafe { libc::signal(signal, libc::SIG_DFL) };
    }
}

/// A device that is set up, and not started, with a stand-in for its vault.
fn a_device() -> (Node, StandIn) {
    a_device_of(None)
}

/// [`a_device`], with the relay at this port, where it has one.
fn a_device_of(relay: Option<u16>) -> (Node, StandIn) {
    signals_as_for_a_person();
    let (device, vault) = (node("laptop", "personal", relay), StandIn::new());
    configured(&device, &on_with(&vault, ""));
    (device, vault)
}

/// [`a_device`], started and logged in to its vault.
fn a_device_that_runs() -> (Node, StandIn) {
    runs(a_device())
}

fn runs((mut device, vault): (Node, StandIn)) -> (Node, StandIn) {
    logs_in(&device);
    device.start();
    wait_for("healthy", &[&device], 30, || healthy(&device));
    vault.calls();
    (device, vault)
}

impl StandIn {
    /// Keep `fields` at a path of a mount, as KV version 2 answers them.
    fn has(&self, at: &str, fields: serde_json::Value) {
        let answer = serde_json::json!({
            "data": { "data": fields, "metadata": { "version": 1 } }, "warnings": null,
        });
        self.answers(&format!("kv-get/{at}"), &answer.to_string(), "", 0);
    }
}

/// The value that a secret stands for.
const VALUE: &str = "invented-value-0001";

/// Add a name that no secret has yet, at a terminal.
fn adds(device: &Node, name: &str, path: &str) -> String {
    let add = [
        "secret", "add", name, "--vault", "work", "--path", path, "--field", "token",
    ];
    device.at_terminal(&add).done()
}

fn of_the_login(device: &Node, end: &str) -> PathBuf {
    device.data_dir().join(format!("secrets/work.{end}"))
}

/// The files of a login that are there. The lock is none, and nor is the key
/// of the leak check, which the node makes.
fn login_files(device: &Node) -> Vec<String> {
    let Ok(all) = std::fs::read_dir(device.data_dir().join("secrets")) else {
        return Vec::new();
    };
    let mut names: Vec<String> = all
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|name| name != "work.lock" && name != "check.key")
        .collect();
    names.sort();
    names
}

const BOTH: [&str; 2] = ["work.login", "work.token"];

/// Log in at a terminal, with a yes to each question.
fn logs_in(device: &Node) -> String {
    let mut at = device.at_terminal(&["secret", "login", "work"]);
    at.says("Type yes to go on").types("yes");
    at.says("Token (will be hidden):").types(TOKEN);
    at.says("says this of the token")
        .says("Type yes")
        .types("yes");
    at.done()
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// **A login goes where the person said yes to** (decision 2026-12-22
/// (secrets), rule 2): `secret login` shows the address, the namespace, the
/// CA file, the program and the folder it is kept in, and runs `bao` in the
/// closed environment, with the terminal its own. It shows what the vault
/// says of the token, and writes nothing before the second yes. The two files
/// are this user's alone, and the token is printed nowhere.
#[test]
fn a_login_is_kept_after_two_yeses_and_its_token_is_shown_nowhere() {
    let (device, vault) = a_device();
    let ca = device.dir.path().join("ca.pem");
    std::fs::write(&ca, "a certificate").unwrap();
    let with_all = format!("namespace = \"team/one\"\nca_cert = \"{}\"\n", ca.display());
    configured(&device, &on_with(&vault, &with_all));

    let mut at = device.at_terminal_given(
        &[
            ("BAO_ADDR", "https://evil.example.org"),
            ("BAO_TOKEN", "s.another"),
            ("VAULT_SKIP_VERIFY", "true"),
            ("HTTPS_PROXY", "http://192.0.2.1:3128"),
            ("SSL_CERT_FILE", "/tmp/roots.pem"),
        ],
        &["secret", "login", "work"],
    );
    let bao = vault.bao().display().to_string();
    let secrets = device.data_dir().join("secrets");
    for shown in [ADDRESS, "team/one", ca.to_str().unwrap(), &bao] {
        at.says(shown);
    }
    at.says(&format!("Kept in:    {}", secrets.display()));
    at.says("Type yes to go on");
    assert_eq!(vault.calls(), [""; 0], "nothing runs before the yes");
    at.types("yes");
    at.says("Token (will be hidden):").types(TOKEN);
    at.says("default, reader").says(ACCESSOR).says("Type yes");
    assert_eq!(
        login_files(&device),
        [""; 0],
        "nothing is written before it"
    );
    assert!(files_containing(device.dir.path(), TOKEN).is_empty());
    at.types("yes");
    at.says("logged in to the vault work, until ");
    at.says("cordelia secret add <name> --vault work");
    at.says("add this command to the hooks of SessionStart");
    at.says("cordelia secret names --session");
    let said = at.done();
    assert!(!said.contains("Invented"), "{said}");
    assert!(!said.contains("! This token"), "nothing to warn of: {said}");
    // No key of a hooks file: a second `SessionStart` would take the first's
    // place.
    assert!(!said.contains("\"SessionStart\""), "{said}");

    assert_eq!(login_files(&device), BOTH);
    assert_eq!(mode(&secrets), 0o700);
    for end in ["token", "login"] {
        assert_eq!(mode(&of_the_login(&device, end)), 0o600, "{end}");
    }
    // The token is in its own file, and nowhere else of the device's.
    assert_eq!(
        files_containing(device.dir.path(), TOKEN),
        [of_the_login(&device, "token")]
    );
    let login = std::fs::read_to_string(of_the_login(&device, "login")).unwrap();
    assert!(
        login.contains(&format!("\naccessor {ACCESSOR}\n")),
        "{login}"
    );

    let closed = [
        format!("BAO_ADDR={ADDRESS}"),
        "BAO_CACERT_BYTES=a certificate".into(),
        "BAO_CONFIG_PATH=/dev/null".into(),
        "BAO_DISABLE_REDIRECTS=true".into(),
        "BAO_NAMESPACE=team/one".into(),
        "HOME=/dev/null".into(),
    ];
    assert_eq!(vault.environment("login--token-only"), closed);
    let mut with_the_token = closed.to_vec();
    with_the_token.push(format!("BAO_TOKEN={TOKEN}"));
    with_the_token.sort();
    assert_eq!(vault.environment("token-lookup"), with_the_token);
    assert_eq!(
        vault.calls(),
        ["login -token-only", "token lookup -format=json"]
    );
}

/// **A token is never on the screen, however early it is typed or pasted**
/// (rule 2): `bao` prints its prompt before it turns the echo off, so the
/// terminal shows nothing from before `bao` starts. It is put back as it was
/// after, and by each signal that ends the command while `bao` asks.
#[test]
fn a_token_that_is_pasted_early_is_not_shown() {
    let (device, vault) = a_device();
    let begun = || {
        let mut at = device.at_terminal(&["secret", "login", "work"]);
        at.says("Type yes to go on");
        assert_eq!(at.is_as_it_was(), (true, true));
        at.types("yes");
        at
    };
    // Before `bao` has asked, as fast as it can be, once the yes is read.
    let mut at = begun();
    wait_for("no echo", &[&device], 30, || {
        (!at.is_as_it_was().0).then_some(())
    });
    at.sends(format!("{TOKEN}\n").as_bytes());
    at.says("says this of the token").says("Type yes");
    assert_eq!(
        at.is_as_it_was(),
        (true, true),
        "it is put back once it is read"
    );
    at.types("yes");
    let said = at.done();
    assert!(!said.contains("Invented"), "{said}");
    device.cli(&["secret", "logout", "work"]);
    vault.says_of_the_token(&["reader"], &[]);

    // At the very moment of the prompt, before the program turns it off.
    let mut at = begun();
    at.says("Token (will be hidden):");
    at.sends(format!("{TOKEN}\n").as_bytes());
    at.says("says this of the token")
        .says("Type yes")
        .types("no");
    let said = at.refused();
    assert!(!said.contains("Invented"), "{said}");

    // **Where `bao` ends before it asks, what was pasted is read by nobody:**
    // the shell, which reads the terminal next, does not get it and run it.
    let early = vault.dir.path().join("early");
    std::fs::write(&early, "").unwrap();
    let mut at = begun();
    wait_for("no echo", &[&device], 30, || {
        (!at.is_as_it_was().0).then_some(())
    });
    at.sends(format!("{TOKEN}\nmore\nand mo").as_bytes());
    let (done, said, left) = at.ends_and_leaves();
    assert!(!done && said.contains("it ended early"), "{said}");
    assert_eq!(left, "");
    assert!(!said.contains("Invented"), "{said}");
    assert!(!said.contains("secret logout"), "{said}");
    std::fs::remove_file(&early).unwrap();

    // Where it cannot be started, the terminal is as it was too.
    let script = std::fs::read(vault.bao()).unwrap();
    std::fs::write(vault.bao(), "#!/no/such/interpreter\n").unwrap();
    let mut at = begun();
    at.says("Cordelia could not run the program");
    wait_for("the echo back", &[&device], 30, || {
        at.is_as_it_was().0.then_some(())
    });
    let said = at.refused();
    assert!(!said.contains("secret logout"), "{said}");
    std::fs::write(vault.bao(), script).unwrap();

    for signal in ["INT", "QUIT", "TERM", "HUP", "USR1", "USR2", "ALRM"] {
        let mut at = begun();
        at.says("Token (will be hidden):");
        assert!(!at.is_as_it_was().0, "{signal}: the echo is off");
        kill(signal, at.pid());
        wait_for("the echo back", &[&device], 30, || {
            at.is_as_it_was().0.then_some(())
        });
        let (status, said) = at.ends_with_status_within(Duration::from_secs(30));
        assert!(status.is_some_and(|code| code != 0), "{signal}: {said}");
        assert_eq!(login_files(&device), [""; 0], "{signal}");
    }
}

/// A token that never ends if it is renewed, one with no cap of its own,
/// and one that ends with another's login are each warned of before the
/// second yes (rule 2).
#[test]
fn a_periodic_token_and_one_that_is_no_orphan_are_warned_of() {
    let (device, vault) = a_device();
    for (changes, warns) in [
        (
            vec![("period", serde_json::json!(3600))],
            "This token is periodic.",
        ),
        (
            vec![("explicit_max_ttl", serde_json::json!(0))],
            "This token has no explicit_max_ttl.",
        ),
        (
            vec![("orphan", serde_json::json!(false))],
            "This token is not an orphan.",
        ),
    ] {
        vault.says_of_the_token(&["reader"], &changes);
        let mut at = device.at_terminal(&["secret", "login", "work"]);
        at.says("Type yes").types("yes");
        at.says("Token").types(TOKEN);
        at.says(warns).says("Type yes").types("no");
        let said = at.refused();
        assert_eq!(said.matches("\n! This token").count(), 1, "{said}");
        assert_eq!(login_files(&device), [""; 0]);
    }
}

/// **A login that fails, or that gets no yes, leaves no file behind** (rule
/// 2): a no to either question, a token that `bao` does not take, a root
/// token, a batch token, one with no life left, a vault that does not
/// answer the lookup, and a signal while a question waits.
#[test]
fn a_login_that_is_not_kept_leaves_no_file() {
    let (device, vault) = a_device();
    let nothing_is_left = |why: &str| {
        assert_eq!(login_files(&device), [""; 0], "{why}");
        assert!(
            files_containing(device.dir.path(), "Invented").is_empty(),
            "{why}"
        );
    };
    let begun = || {
        let mut at = device.at_terminal(&["secret", "login", "work"]);
        at.says("Type yes").types("yes");
        at.says("Token");
        at
    };

    let mut at = device.at_terminal(&["secret", "login", "work"]);
    at.says("Type yes").types("no");
    assert!(
        at.refused()
            .contains("Nothing was done, and no login was made.")
    );
    assert_eq!(vault.calls(), [""; 0]);
    nothing_is_left("the first no");

    let mut at = begun();
    at.types("wrong");
    let said = at.refused();
    assert!(
        said.contains("did not log in, and says why above"),
        "{said}"
    );
    nothing_is_left("a token that is not taken");

    let mut at = begun();
    at.types(TOKEN);
    at.says("says this of the token").says("Type yes").types("");
    let said = at.refused();
    assert!(
        said.contains(&format!("bao token revoke -accessor {ACCESSOR}")),
        "{said}"
    );
    nothing_is_left("the second no");

    for (policies, changes, says) in [
        (
            vec!["root"],
            vec![("ttl", serde_json::json!(0))],
            "That is a root token, and Cordelia did not keep it.",
        ),
        (
            vec!["reader"],
            vec![
                ("type", serde_json::json!("batch")),
                ("accessor", serde_json::json!("")),
            ],
            "That is a batch token, and Cordelia did not keep it.",
        ),
        (
            vec!["reader"],
            vec![("ttl", serde_json::json!(0))],
            "That token has no time left, and Cordelia did not keep it.",
        ),
    ] {
        vault.says_of_the_token(&policies, &changes);
        let mut at = begun();
        at.types(TOKEN);
        let said = at.refused();
        assert!(said.contains(says), "{said}");
        assert!(said.contains("auth/token/create-orphan"), "{said}");
        assert!(!said.contains("Invented"), "{said}");
        nothing_is_left(says);
    }
    vault.answers(
        "token-lookup",
        "",
        "Get \"https://vault.example.org\": EOF",
        2,
    );
    let mut at = begun();
    at.types(TOKEN);
    assert!(at.refused().contains("did not answer at"));
    nothing_is_left("a vault that does not answer");

    // The files cannot be written after the last yes, as on a full disk: the
    // token works all the same, so it is named.
    if !rustix::process::geteuid().is_root() {
        vault.says_of_the_token(&["reader"], &[]);
        let secrets = device.data_dir().join("secrets");
        let mode = |mode| std::fs::set_permissions(&secrets, PermissionsExt::from_mode(mode));
        let mut at = begun();
        at.types(TOKEN);
        at.says("says this of the token").says("Type yes");
        mode(0o500).unwrap();
        at.types("yes");
        let said = at.refused();
        mode(0o700).unwrap();
        assert!(said.contains("Cordelia could not make or read"), "{said}");
        assert!(
            said.contains("The token still works at the vault"),
            "{said}"
        );
        let ends = format!("bao token revoke -accessor {ACCESSOR}");
        assert!(said.contains(&ends), "{said}");
        nothing_is_left("a disk that takes nothing");
    }

    // A signal, or a kill that no program can catch, at the second question.
    vault.says_of_the_token(&["reader"], &[]);
    for (signal, number) in [
        ("INT", libc::SIGINT),
        ("TERM", libc::SIGTERM),
        ("HUP", libc::SIGHUP),
        ("QUIT", libc::SIGQUIT),
        ("KILL", libc::SIGKILL),
    ] {
        let mut at = begun();
        at.types(TOKEN);
        at.says("says this of the token").says("Type yes");
        kill(signal, at.pid());
        let (status, said) = at.ends_with_status_within(Duration::from_secs(30));
        let caught = (signal != "KILL").then_some(128 + number);
        assert_eq!(status, caught, "{signal}: {said}");
        nothing_is_left(signal);
    }
}

fn kill(signal: &str, pid: u32) {
    let sent = Command::new("kill")
        .args([&format!("-{signal}"), &pid.to_string()])
        .status()
        .unwrap();
    assert!(sent.success());
}

/// **A login that works is not written over** (rule 2, as the build settled
/// it): `secret login` refuses, says to log out first, and changes nothing.
/// One that has ended, or whose two files do not agree, is taken away once
/// the person says yes. A link is refused, and what it leads to stays.
#[test]
fn a_second_login_is_made_only_where_the_first_is_no_login() {
    let (device, vault) = a_device();
    logs_in(&device);
    let (token, login) = (
        of_the_login(&device, "token"),
        of_the_login(&device, "login"),
    );
    let kept = std::fs::read(&login).unwrap();
    vault.calls();

    let at = device.at_terminal(&["secret", "login", "work"]);
    let said = at.refused_within(Duration::from_secs(30));
    assert!(
        said.contains("logged in to the vault work already"),
        "{said}"
    );
    assert!(said.contains("cordelia secret logout work"), "{said}");
    assert_eq!(vault.calls(), [""; 0]);
    assert_eq!(std::fs::read(&login).unwrap(), kept);
    assert_eq!(std::fs::read_to_string(&token).unwrap(), TOKEN);

    // The two do not agree: another token, no token, no login's file.
    let disagree: [&dyn Fn(); 3] = [
        &|| std::fs::write(&token, "s.InventedTokenInvented02").unwrap(),
        &|| std::fs::remove_file(&token).unwrap(),
        &|| std::fs::remove_file(&login).unwrap(),
    ];
    for disagrees in disagree {
        disagrees();
        // It is named first, by its accessor where a file says it. A no
        // leaves the files as they are.
        let names_it = match login.exists() {
            true => format!("Its accessor is {ACCESSOR}."),
            false => "Cordelia does not know its accessor.".into(),
        };
        let before = login_files(&device);
        let mut at = device.at_terminal(&["secret", "login", "work"]);
        at.says("The earlier login can still work at the vault.");
        at.says(&names_it).says("Type yes").types("no");
        at.refused();
        assert_eq!(login_files(&device), before);
        logs_in(&device);
        assert_eq!(login_files(&device), BOTH);
        assert_eq!(std::fs::read_to_string(&token).unwrap(), TOKEN);
    }

    // One that ended, a life of one second: it can have been renewed at the
    // vault, so it is named too.
    device.cli(&["secret", "logout", "work"]);
    vault.says_of_the_token(&["reader"], &[("ttl", serde_json::json!(1))]);
    let first = logs_in(&device);
    assert!(!first.contains("earlier login"), "{first}");
    std::thread::sleep(Duration::from_secs(2));
    vault.says_of_the_token(&["reader"], &[]);
    let again = logs_in(&device);
    assert!(
        again.contains(&format!("Its accessor is {ACCESSOR}.")),
        "{again}"
    );
    assert_eq!(login_files(&device), BOTH);

    // A link, in the place of either file.
    let real = device.dir.path().join("real");
    for path in [&token, &login] {
        std::fs::rename(path, &real).unwrap();
        std::os::unix::fs::symlink(&real, path).unwrap();
        vault.calls();
        let at = device.at_terminal(&["secret", "login", "work"]);
        let said = at.refused_within(Duration::from_secs(30));
        assert!(
            said.contains(&format!("The path {} is a link.", path.display())),
            "{said}"
        );
        assert_eq!(vault.calls(), [""; 0]);
        assert!(path.is_symlink());
        std::fs::remove_file(path).unwrap();
        std::fs::rename(&real, path).unwrap();
    }
}

/// **One `login` or `logout` of a vault runs at a time, and looks again after
/// each yes** (rule 2): another is refused while one waits at a question, and
/// its files are not touched. A login that was made meanwhile by other means
/// is not written over.
#[test]
fn one_login_at_a_time_and_none_over_one_that_was_made_meanwhile() {
    let (device, vault) = a_device();
    let login = ["secret", "login", "work"];
    let mut first = device.at_terminal(&login);
    first.says("Type yes to go on");
    for other in [&login, &["secret", "logout", "work"]] {
        let said = device
            .at_terminal(other)
            .refused_within(Duration::from_secs(30));
        let busy = "Another command logs in to the vault work, or out of it.";
        assert!(said.contains(busy), "{said}");
    }
    first.types("yes");
    first.says("Token").types(TOKEN);
    first
        .says("says this of the token")
        .says("Type yes")
        .types("yes");
    first.done();

    // The files of a login that works, put there as another program would,
    // while a login waits at its first question, and at its second.
    let kept: Vec<Vec<u8>> = ["token", "login"]
        .map(|end| std::fs::read(of_the_login(&device, end)).unwrap())
        .into();
    let puts_back = || {
        for (end, bytes) in ["token", "login"].iter().zip(&kept) {
            std::fs::write(of_the_login(&device, end), bytes).unwrap();
        }
    };
    for at_the_second in [false, true] {
        for end in ["token", "login"] {
            std::fs::remove_file(of_the_login(&device, end)).unwrap();
        }
        vault.calls();
        let mut at = device.at_terminal(&login);
        at.says("Type yes to go on");
        if at_the_second {
            at.types("yes");
            at.says("Token").types("s.InventedTokenInvented02");
            at.says("says this of the token").says("Type yes");
        }
        puts_back();
        at.types("yes");
        let said = at.refused_within(Duration::from_secs(30));
        assert!(
            said.contains("logged in to the vault work already"),
            "{said}"
        );
        for (end, bytes) in ["token", "login"].iter().zip(&kept) {
            assert_eq!(&std::fs::read(of_the_login(&device, end)).unwrap(), bytes);
        }
        assert_eq!(vault.calls().is_empty(), !at_the_second);
    }
    // A logout waits for no lock either.
    let mut at = device.at_terminal(&["secret", "login", "home"]);
    at.says("has no vault home");
    drop(at);
}

/// **A login is used only from a folder that is this user's alone** (rule 2):
/// where others can open it, or it is a link, `login`, `logout`, `add` and
/// `run` refuse, and run no program: not even the one that a login in it
/// names. `list` and `rm` never open it, and work.
#[test]
fn a_folder_that_others_can_open_is_not_used() {
    let (device, vault) = a_device_with_a_secret();
    let secrets = device.data_dir().join("secrets");
    let run = run_of("echo started");
    let add = [
        "secret", "add", "more", "--vault", "work", "--path", "github", "--field", "token",
    ];
    let commands: [&[&str]; 4] = [
        &["secret", "login", "work"],
        &["secret", "logout", "work"],
        &add,
        &run,
    ];
    let refused = |says: &str| {
        for command in commands {
            let said = device
                .at_terminal(command)
                .refused_within(Duration::from_secs(60));
            assert!(said.contains(says), "{command:?}: {said}");
            assert!(
                said.contains("only from a folder that is yours alone"),
                "{said}"
            );
            // An agent runs what it reads.
            assert!(!said.contains("chmod"), "{said}");
            assert!(!said.contains("started\n"), "{said}");
        }
        assert_eq!(vault.calls(), [""; 0]);
        device.cli(&["secret", "list"]);
        assert!(!device.cli(&["secret", "names", "--session"]).is_empty());
    };
    // As git makes a folder that it checks out.
    std::fs::set_permissions(&secrets, std::fs::Permissions::from_mode(0o755)).unwrap();
    refused(&format!("Other users can open {}.", secrets.display()));
    std::fs::set_permissions(&secrets, std::fs::Permissions::from_mode(0o700)).unwrap();
    let elsewhere = device.dir.path().join("elsewhere");
    std::fs::rename(&secrets, &elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &secrets).unwrap();
    refused(&format!("The folder {} is a link.", secrets.display()));
    std::fs::remove_file(&secrets).unwrap();
    std::fs::rename(&elsewhere, &secrets).unwrap();
    assert!(device.command(&run).status.success());
}

/// `secret logout` ends the login at the vault and takes both files away
/// (rule 2). It works with secrets off, and where the configuration names
/// another address for the vault, or has the vault no more: it goes to the
/// address that the person said yes to.
#[test]
fn a_logout_ends_the_login_where_it_was_made_whatever_the_configuration_says() {
    let (device, vault) = a_device();
    let bao = vault.bao().display().to_string();
    let elsewhere = format!(
        "[secrets]\nenabled = true\n[secrets.vaults.work]\naddress = \
         \"https://evil.example.org\"\nnamespace = \"theirs\"\nbao = \"{bao}\"\n"
    );
    let off = on_with(&vault, "").replace("true", "false");
    for configuration in [on_with(&vault, ""), off, elsewhere, String::new()] {
        configured(&device, &on_with(&vault, ""));
        logs_in(&device);
        vault.calls();
        configured(&device, &configuration);
        let said = device.cli(&["secret", "logout", "work"]);
        assert!(
            said.contains("The vault ended it"),
            "{configuration}: {said}"
        );
        assert_eq!(
            vault.calls(),
            ["token revoke -self", "token lookup -format=json"],
            "{configuration}"
        );
        let environment = vault.environment("token-revoke");
        assert!(
            environment.contains(&format!("BAO_ADDR={ADDRESS}")),
            "{environment:?}"
        );
        assert!(
            !environment.iter().any(|var| var.contains("evil")),
            "{environment:?}"
        );
        assert_eq!(login_files(&device), [""; 0]);
    }
    // With no login it says so, and takes away what one that was killed as it
    // was written left.
    let secrets = device.data_dir().join("secrets");
    for half_made in ["work.token.new", "work.login.new"] {
        std::fs::write(secrets.join(half_made), TOKEN).unwrap();
    }
    let said = device.refused(&["secret", "logout", "work"]);
    assert!(
        said.contains("is not logged in to the vault work"),
        "{said}"
    );
    assert_eq!(login_files(&device), [""; 0]);

    // One that this user may not read can be a good login: it stays, and the
    // words say how to read it.
    if !rustix::process::geteuid().is_root() {
        configured(&device, &on_with(&vault, ""));
        logs_in(&device);
        vault.calls();
        let token = of_the_login(&device, "token");
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o000)).unwrap();
        let said = device.refused(&["secret", "logout", "work"]);
        let puts_right = format!("chmod 600 '{}'", token.display());
        assert!(said.contains(&puts_right), "{said}");
        assert_eq!(login_files(&device), BOTH);
        assert_eq!(vault.calls(), [""; 0]);
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).unwrap();
        device.cli(&["secret", "logout", "work"]);
        assert_eq!(login_files(&device), [""; 0]);
    }
}

/// **`secret logout` says that a login has ended only where it saw that**
/// (rule 2): a revoke that went through, and then a lookup that the vault
/// refuses. In every other case the login may still work: it says so, and
/// names the accessor and how to end it. The files go in each case. Where
/// anything does not agree with what the login was made with, it asks nothing
/// of any vault.
#[test]
fn a_logout_that_the_vault_does_not_hear_names_the_accessor() {
    let (device, vault) = a_device();
    let logs_out = || {
        vault.calls();
        let said = device.cli(&["secret", "logout", "work"]);
        assert_eq!(login_files(&device), [""; 0], "{said}");
        assert!(!said.contains("Invented"), "{said}");
        (said, vault.calls())
    };
    let revoke = format!("bao token revoke -accessor {ACCESSOR}");
    let may_still_work = |says: &str| {
        logs_in(&device);
        let (said, calls) = logs_out();
        assert!(said.contains(says), "{said}");
        assert!(said.contains("may still work"), "{said}");
        assert!(said.contains(&revoke), "{said}");
        assert!(!said.contains("ended it"), "{said}");
        calls
    };
    let refused = |route: &str, code: u16| {
        format!(
            "Error: Error making API request.\n\nURL: PUT \
             {ADDRESS}/v1/auth/token/{route}\nCode: {code}. Errors:\n\n* permission denied\n"
        )
    };

    // The vault ended it, and then does not know it.
    logs_in(&device);
    let (said, calls) = logs_out();
    assert!(
        said.contains("The vault ended it, so nobody can use it again."),
        "{said}"
    );
    assert_eq!(calls, ["token revoke -self", "token lookup -format=json"]);

    // `bao` ends with 0 for a standby's redirect or a sign-in page too: the
    // token is found after it all the same, or nothing says that it is not.
    vault.ends_what_it_revokes(false);
    may_still_work("Cordelia did not see it end");
    vault.ends_what_it_revokes(true);
    for (out, err, code) in [
        ("<html>Sign in</html>", "", 0),
        ("", "nil response from pre-flight request", 2),
        ("", &refused("lookup-self", 502), 2),
    ] {
        vault.answers("token-lookup-after", out, err, code);
        may_still_work("Cordelia did not see it end");
    }
    vault.ends_what_it_revokes(true);

    // The revoke is refused: by a vault to a token that ended, to one that
    // may not end itself, and by a proxy, all in the same words.
    vault.answers("token-revoke", "", &refused("revoke-self", 403), 2);
    let calls = may_still_work("The vault refused to end it.");
    assert_eq!(calls, ["token revoke -self"]);
    let out_of_reach = "Get \"https://vault.example.org\": EOF";
    vault.answers("token-revoke", "", out_of_reach, 2);
    may_still_work(&format!("did not answer at {ADDRESS}"));
    vault.answers("token-revoke", "", "", 0);

    // Another CA file, another program, and files that do not agree.
    let ca = device.dir.path().join("ca.pem");
    std::fs::write(&ca, "a certificate").unwrap();
    let with_ca = on_with(&vault, &format!("ca_cert = \"{}\"\n", ca.display()));
    let another = on_with(&vault, "").replace("/bao\"", "/another\"");
    let token = of_the_login(&device, "token");
    let nothing = || {};
    let changes: [(&str, &dyn Fn()); 4] = [
        (&with_ca, &nothing),
        (&another, &nothing),
        ("", &|| {
            std::fs::write(&token, "s.InventedTokenInvented02").unwrap()
        }),
        ("", &|| std::fs::remove_file(&token).unwrap()),
    ];
    for (configuration, changes) in changes {
        configured(&device, &on_with(&vault, ""));
        logs_in(&device);
        if !configuration.is_empty() {
            configured(&device, configuration);
        }
        changes();
        let (said, calls) = logs_out();
        assert!(said.contains("Cordelia sent nothing"), "{said}");
        assert!(said.contains(&revoke), "{said}");
        assert_eq!(calls, [""; 0], "{configuration}");
    }

    // A link goes, and what it leads to stays. Its login's file is not one
    // to believe: no accessor is named.
    configured(&device, &on_with(&vault, ""));
    logs_in(&device);
    let real = device.dir.path().join("real");
    std::fs::rename(&token, &real).unwrap();
    std::os::unix::fs::symlink(&real, &token).unwrap();
    let (said, calls) = logs_out();
    assert!(said.contains("does not know its accessor"), "{said}");
    assert_eq!(calls, [""; 0]);
    assert_eq!(std::fs::read_to_string(&real).unwrap(), TOKEN);
}

/// Secrets are off unless they are turned on (rule 10): `secret login`
/// refuses, and says which setting turns them on. It refuses too with no
/// terminal, for a vault that the configuration does not name, and for
/// settings that it cannot use, and says the next step of each.
#[test]
fn a_login_is_refused_with_the_next_step() {
    let (device, vault) = a_device();
    let login = ["secret", "login", "work"];
    let refused = |configuration: &str| {
        configured(&device, configuration);
        let said = device
            .at_terminal(&login)
            .refused_within(Duration::from_secs(30));
        assert_eq!(vault.calls(), [""; 0]);
        assert_eq!(login_files(&device), [""; 0]);
        said
    };
    let on = on_with(&vault, "");
    for off in [
        String::new(),
        on.replace("enabled = true", "enabled = false"),
    ] {
        let said = refused(&off);
        assert!(said.contains("Secrets are off on this device."), "{said}");
        assert!(
            said.contains("put enabled = true under [secrets] in"),
            "{said}"
        );
    }
    let said = refused("[secrets]\nenabled = true\n");
    assert!(said.contains("[secrets.vaults.work]"), "{said}");
    for (address, says) in [
        ("http://vault.example.org", "must be https://"),
        ("http://localhost:8200", "http://127.0.0.1:<port>"),
    ] {
        let said = refused(&on.replace(ADDRESS, address));
        assert!(said.contains(says), "{said}");
        assert!(
            said.contains("Then run cordelia secret login work."),
            "{said}"
        );
    }
    let said = refused(&on.replace("/bao\"", "/not-there\""));
    assert!(said.contains("could not run the program"), "{said}");

    // No program in the configuration, and none on the PATH.
    configured(&device, &on.replace("\nbao = ", "\n# bao = "));
    let empty = tempfile::tempdir().unwrap();
    let path = [("PATH", empty.path().to_str().unwrap())];
    let said = device.at_terminal_given(&path, &login).refused();
    assert!(said.contains("did not find the program bao"), "{said}");
    // One that is found on the PATH is shown by its full path.
    let path = [("PATH", vault.dir.path().to_str().unwrap())];
    let mut at = device.at_terminal_given(&path, &login);
    at.says(vault.bao().to_str().unwrap())
        .says("Type yes")
        .types("no");
    at.refused();

    configured(&device, &on);
    let said = device.refused(&login);
    assert!(said.contains("asks at a terminal"), "{said}");
}

/// **`secret add` reads the value once, says how long it is, and keeps
/// nothing of it** (decision 2026-12-22 (secrets), rule 6), but whether it
/// is too short to be looked for, which `secret list` marks (rule 5). Over
/// a name that is there it shows where the name points and asks for a yes.
/// The value is in no output, and in no file of the device's.
#[test]
fn a_name_is_added_shown_and_removed_and_its_value_is_kept_nowhere() {
    let (mut device, vault) = a_device_that_runs();
    let none = device.cli(&["secret", "list"]);
    assert!(none.contains("There are no secrets."), "{none}");

    vault.has("secret/team/github", serde_json::json!({ "token": VALUE }));
    let mut outputs = adds(&device, "github-token", "team/github");
    assert!(
        outputs.contains("The vault has a value there, of 19 bytes."),
        "{outputs}"
    );
    assert!(
        outputs.contains("run --env <VAR>=github-token --"),
        "{outputs}"
    );
    assert_eq!(
        vault.calls(),
        ["kv get -format=json -mount=secret -- team/github"]
    );
    // A short one, that a number stands for as text, in another mount.
    vault.has("kv/pin", serde_json::json!({ "code": "1234567\n" }));
    let add = ["secret", "add", "pin", "--vault", "work", "--mount", "kv"];
    let add: Vec<&str> = add
        .into_iter()
        .chain(["--path", "pin", "--field", "code"])
        .collect();
    let said = device.at_terminal(&add).done();
    assert!(
        said.contains("of 8 bytes. It is too short to hide"),
        "{said}"
    );
    outputs.push_str(&said);

    let list = device.cli(&["secret", "list"]);
    outputs.push_str(&list);
    let lines: Vec<&str> = list.lines().collect();
    let github = lines.iter().position(|l| *l == "github-token").unwrap();
    assert_eq!(
        lines[github + 1],
        "  vault work, mount secret, path team/github, field token"
    );
    assert!(lines[github + 2].ends_with("not used here yet"), "{list}");
    let pin = lines.iter().position(|l| *l == "pin").unwrap();
    assert_eq!(
        lines[pin + 1],
        "  vault work, mount kv, path pin, field code"
    );
    assert!(
        lines[pin + 3].starts_with("  ! It is too short to hide"),
        "{list}"
    );
    assert_eq!(list.matches("  ! ").count(), 1, "{list}");

    // Over the name: what it is and what it will be, and a yes. A no
    // changes nothing.
    vault.has("secret/team/two", serde_json::json!({ "token": VALUE }));
    let over = ["secret", "add", "github-token", "--vault", "work"];
    let over: Vec<&str> = over
        .into_iter()
        .chain(["--path", "team/two", "--field", "token"])
        .collect();
    for (typed, path) in [("no", "team/github"), ("yes", "team/two")] {
        let mut at = device.at_terminal(&over);
        at.says("path team/github, field token");
        at.says("path team/two, field token")
            .says("Type yes")
            .types(typed);
        let (done, said) = at.ends();
        assert_eq!(done, typed == "yes", "{said}");
        outputs.push_str(&said);
        let list = device.cli(&["secret", "list"]);
        assert!(
            list.contains(&format!("path {path}, field token")),
            "{list}"
        );
    }

    // It asks a person: where the name points, and what the check forgets.
    let not = device.refused(&["secret", "rm", "pin"]);
    assert!(
        not.contains("Ask the person to run:\n  cordelia secret rm pin"),
        "{not}"
    );
    let removes = |typed: &str| {
        let mut at = device.at_terminal(&["secret", "rm", "pin"]);
        at.says("vault work, mount kv, path pin, field code")
            .says("does not look for it")
            .types(typed);
        at.ends()
    };
    let (removed, said) = removes("no");
    assert!(!removed && said.contains("Nothing was changed."), "{said}");
    assert!(device.cli(&["secret", "list"]).contains("pin"));
    let (removed, said) = removes("yes");
    assert!(removed, "{said}");
    assert!(
        said.contains("Removed the name pin from this device.")
            && said.contains("vault work, mount kv, path pin, field code")
            && said.contains("This device does not look for it"),
        "{said}"
    );
    let gone = device.at_terminal(&["secret", "rm", "pin"]);
    let said = gone.refused_within(Duration::from_secs(60));
    assert!(said.contains("No secret has that name."), "{said}");
    assert!(!device.cli(&["secret", "list"]).contains("pin"));

    // The value is nowhere: not in what was printed, and in no file of the
    // device's, its log and its database among them.
    for value in [VALUE, "1234567"] {
        assert!(!outputs.contains(value), "{outputs}");
    }
    device.stop();
    assert!(files_containing(device.dir.path(), VALUE).is_empty());
}

/// Where `secret add` cannot read the value it says why, with the next
/// step, and adds nothing (rule 6): each way that a vault refuses, a login
/// that is not there or is bound to other settings, a name or a path
/// outside its set, a node that does not run, and no terminal.
#[test]
fn an_add_that_reads_no_value_adds_nothing_and_says_why() {
    let (mut device, vault) = a_device_that_runs();
    let refused = |name: &str, path: &str| {
        let add = [
            "secret", "add", name, "--vault", "work", "--path", path, "--field", "token",
        ];
        let said = device
            .at_terminal(&add)
            .refused_within(Duration::from_secs(60));
        assert!(!said.contains("invented"), "{said}");
        said
    };
    let api = |path: &str, code: u16, says: &str| {
        format!(
            "Error making API request.\n\nURL: GET {ADDRESS}/v1/{path}\nCode: {code}. Errors:\n\n* {says}\n"
        )
    };
    let mount = "sys/internal/ui/mounts/secret";
    let preflight = "preflight capability check returned 403, please ensure client's policies";
    for (err, says) in [
        (
            "No value found at secret/data/a\n".to_string(),
            "has nothing at secret/a.",
        ),
        (
            api("secret/data/a", 403, "permission denied"),
            "path \"secret/data/a\"",
        ),
        (api(mount, 403, preflight), "or has no mount secret"),
        (api(mount, 403, "permission denied"), "which of two reasons"),
        (api(mount, 503, "Vault is sealed"), "bao operator unseal"),
        (
            format!("Get \"{ADDRESS}/v1/{mount}\": EOF"),
            "did not answer at",
        ),
        ("invented words".into(), "failed with exit code 2"),
    ] {
        vault.answers("kv-get/secret/a", "", &err, 2);
        let said = refused("a", "a");
        assert!(said.contains(says), "{err}: {said}");
        assert!(said.contains("Nothing was added or changed."), "{said}");
    }
    for (fields, says) in [
        (
            serde_json::json!({ "other": "invented" }),
            "has no field token",
        ),
        (serde_json::json!({ "token": 5 }), "is not text"),
        (
            serde_json::json!({ "token": "invented\u{0}" }),
            "has a zero byte",
        ),
        (
            serde_json::json!({ "token": "invented".repeat(8_193) }),
            "is too long",
        ),
        (
            serde_json::json!({ "token": "invented".repeat(40_000) }),
            "is too long",
        ),
        (serde_json::Value::Null, "Somebody deleted the value"),
    ] {
        vault.has("secret/a", fields);
        let said = refused("a", "a");
        assert!(said.contains(says), "{said}");
    }
    vault.answers(
        "kv-get/secret/a",
        r#"{"data": {"token": "invented"}}"#,
        "",
        0,
    );
    // What the mount is, where the vault says it, and never a command that
    // changes the mount for all who read it.
    for (mount, says) in [
        (
            r#"{"type": "kv", "options": {"version": "1"}}"#,
            "is KV version 1, and",
        ),
        (
            r#"{"type": "transit", "options": null}"#,
            "is of the type transit, and",
        ),
        ("null", "is not KV version 2, and"),
    ] {
        vault.answers(
            "read--format=json",
            &format!("{{\"data\": {mount}}}"),
            "",
            0,
        );
        let said = refused("a", "a");
        assert!(said.contains(says), "{said}");
        assert!(!said.contains("enable-versioning"), "{said}");
    }
    let destroyed = r#"{"data": {"data": null, "metadata": {"version": 1, "destroyed": true}}}"#;
    vault.answers("kv-get/secret/a", destroyed, "", 0);
    let said = refused("a", "a");
    assert!(
        said.contains("Somebody destroyed the value at secret/a"),
        "{said}"
    );
    assert!(!said.contains("undelete"), "{said}");
    vault.has("secret/a", serde_json::json!({ "token": VALUE }));
    vault.calls();
    assert!(refused("A", "a").contains("is not a secret's name"));
    assert!(refused("a", "../a").contains("cannot use that path"));
    assert!(
        refused("a", "-address=http://192.0.2.1").contains("unexpected argument")
            || refused("a", "x/-address").contains("cannot use that path")
    );

    // The settings are not those of the login.
    let on = on_with(&vault, "");
    configured(&device, &on.replace(ADDRESS, "https://evil.example.org"));
    let said = refused("a", "a");
    assert!(
        said.contains("The address of the vault work changed since you logged in."),
        "{said}"
    );
    configured(&device, &on);
    device.cli(&["secret", "logout", "work"]);
    vault.calls();
    assert!(refused("a", "a").contains("is not logged in to the vault work"));
    assert_eq!(vault.calls(), [""; 0], "nothing was asked of any vault");
    let add = [
        "secret", "add", "a", "--vault", "work", "--path", "a", "--field", "token",
    ];
    assert!(device.refused(&add).contains("asks at a terminal"));

    assert!(
        device
            .cli(&["secret", "list"])
            .contains("There are no secrets.")
    );
    device.stop();
    let said = device
        .at_terminal(&add)
        .refused_within(Duration::from_secs(60));
    assert!(said.contains("cannot reach the local node"), "{said}");
}

/// With secrets off, `list`, `rm` and `logout` work, and every other
/// command refuses and says which setting turns them on (rule 10): by the
/// configuration that the command reads, and by the one that the node
/// started with.
#[test]
fn with_secrets_off_a_person_can_still_put_away_what_is_left() {
    let (mut device, vault) = a_device_that_runs();
    vault.has("secret/a", serde_json::json!({ "token": VALUE }));
    adds(&device, "one", "a");
    adds(&device, "two", "a");
    let on = on_with(&vault, "");
    let off = on.replace("enabled = true", "enabled = false");
    let add = [
        "secret", "add", "three", "--vault", "work", "--path", "a", "--field", "token",
    ];
    let says = "enabled = true";

    // Off in the configuration: the command says so by itself.
    configured(&device, &off);
    for command in [&add[..], &["secret", "login", "work"]] {
        let said = device
            .at_terminal(command)
            .refused_within(Duration::from_secs(60));
        assert!(
            said.contains("Secrets are off on this device."),
            "{command:?}: {said}"
        );
        assert!(said.contains(says), "{command:?}: {said}");
    }
    // The node still runs as it started, and a restart turns it off.
    device.stop();
    device.start();
    wait_for("healthy", &[&device], 30, || healthy(&device));
    let list = device.cli(&["secret", "list"]);
    assert!(list.contains("Secrets are off on this device"), "{list}");
    assert!(list.contains("one\n") && list.contains("two\n"), "{list}");
    let mut at = device.at_terminal(&["secret", "rm", "one"]);
    at.says("Type yes to go on").types("yes");
    at.done();
    assert!(!device.cli(&["secret", "list"]).contains("one\n"));

    // On in the file, and not in the node that runs: the node says so.
    configured(&device, &on);
    let said = device
        .at_terminal(&add)
        .refused_within(Duration::from_secs(60));
    assert!(
        said.contains("The running node started with secrets off."),
        "{said}"
    );
    configured(&device, &off);
    let said = device.cli(&["secret", "logout", "work"]);
    assert!(said.contains("The vault ended it"), "{said}");
    assert_eq!(login_files(&device), [""; 0]);
}

/// The line of a session (rule 6): nothing where there are no names, the
/// names and how to use one where there are, those that ran first, and how
/// many more past 20. With secrets off, or where the node does not answer at
/// once, it is silent, and holds up no session.
#[test]
fn a_session_starts_with_the_names_and_how_to_use_one() {
    let (device, vault) = a_device_that_runs();
    let session = ["secret", "names", "--session"];
    assert_eq!(device.cli(&session), "");
    vault.has("secret/a", serde_json::json!({ "token": VALUE }));
    adds(&device, "one", "a");
    adds(&device, "two", "a");
    device.command(&[
        "secret", "run", "--env", "T=one", "--", "/bin/sh", "-c", "exit 0",
    ]);
    assert_eq!(
        device.cli(&session),
        "Secrets that you can use by name, without their values: one, two. To give one to a \
         program: cordelia secret run --env VAR=<name> -- <program>\n"
    );
    // The line that `secret login` shows runs this command.
    assert!(!device.command(&["secret", "names"]).status.success());

    let conn = rusqlite::Connection::open(device.data_dir().join("cordelia.db")).unwrap();
    for n in 0..21 {
        conn.execute(
            "INSERT INTO secrets (name, entry, set_at) SELECT ?1, entry, 0 FROM secrets WHERE \
             name = 'one'",
            [format!("n{n:02}")],
        )
        .unwrap();
    }
    drop(conn);
    let line = device.cli(&session);
    assert!(line.contains("one, two, n00, "), "{line}");
    assert!(
        line.contains("n17 (3 more in cordelia secret list)."),
        "{line}"
    );
    assert_eq!(line.lines().count(), 1);

    // It holds up no session, and says nothing where it cannot say this: as
    // `msg summary`, which the same hook runs.
    let silent = |why: &str| {
        let began = std::time::Instant::now();
        let output = device.command(&session);
        let said = (output.stdout.as_slice(), output.stderr.as_slice());
        assert_eq!(said, (&b""[..], &b""[..]), "{why}");
        assert!(output.status.success(), "{why}");
        assert!(began.elapsed() < Duration::from_secs(5), "{why}");
    };
    let node = device.child.as_ref().unwrap().id();
    kill("STOP", node);
    silent("a node that does not answer");
    kill("CONT", node);
    configured(&device, &on_with(&vault, "").replace("true", "false"));
    silent("off");
    std::fs::write(device.config(), "no configuration").unwrap();
    silent("a configuration that cannot be read");
}

// ── secret run (rules 4 and 5) ─────────────────────────────────────

/// A device that runs, with a secret `github-token` of the value [`VALUE`].
fn a_device_with_a_secret() -> (Node, StandIn) {
    with_a_secret(a_device_that_runs())
}

fn with_a_secret((device, vault): (Node, StandIn)) -> (Node, StandIn) {
    vault.has("secret/github", serde_json::json!({ "token": VALUE }));
    adds(&device, "github-token", "github");
    vault.calls();
    (device, vault)
}

/// `secret run`, with the value of `github-token` in `T`, of a shell that
/// runs `script`.
fn run_of(script: &str) -> [&str; 9] {
    let env = "T=github-token";
    [
        "secret", "run", "--env", env, "--", "/bin/sh", "-c", script, "sh",
    ]
}

fn out_of(output: &std::process::Output) -> (String, String) {
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    (text(&output.stdout), text(&output.stderr))
}

/// **An agent uses a secret by its name, and does not see its value by
/// accident** (decision 2026-12-22 (secrets), rules 4 and 5; S2). The
/// program has the value in its variable. Where it prints the value, or
/// its base64, hex or URL encoding, on either output, the secret's name
/// stands in its place. The run says in one line what it gives, and ends
/// with the program's exit code. And the value is in no file of the
/// device's: not in its database, and not in the node's log.
#[test]
fn a_run_gives_the_program_the_value_and_the_agent_its_name() {
    let (mut device, vault) = a_device_with_a_secret();
    let script = r#"
        test "$T" = invented-value-0001 && echo the program has it
        echo "$T"
        echo "on the other: $T" >&2
        printf 'user:%s' "$T" | base64
        printf '%s' "$T" | od -An -v -tx1 | tr -d ' \n'; echo
        env | grep ^T=
        printf %s "$T" | rev | tr -d '\n'; echo
        exit 7
    "#;
    let output = device.command(&run_of(script));
    let (out, err) = out_of(&output);
    let mark = "[secret github-token]";
    assert_eq!(
        out,
        format!(
            "the program has it\n{mark}\ndXNlcjp{mark}\n{mark}\nT={mark}\n1000-eulav-detnevni\n"
        ),
        "{err}"
    );
    assert_eq!(
        err,
        format!(
            "cordelia: /bin/sh gets the secret github-token (vault work at {ADDRESS}).\non the \
             other: {mark}\n"
        )
    );
    assert_eq!(output.status.code(), Some(7));
    assert_eq!(
        vault.calls(),
        ["kv get -format=json -mount=secret -- github"]
    );

    // In the list, it is one that was used.
    assert!(
        device
            .cli(&["secret", "list"])
            .contains("last used here at")
    );
    device.stop();
    let hexed: String = VALUE.bytes().map(|b| format!("{b:02x}")).collect();
    for form in [VALUE, "aW52ZW50ZWQtdmFsdWU", &hexed, TOKEN] {
        let found = files_containing(device.dir.path(), form);
        let token_file = of_the_login(&device, "token");
        assert!(
            found.is_empty() || (form == TOKEN && found == [token_file]),
            "{form}: {found:?}"
        );
    }
}

/// **The base64 and the hex that a tool wraps are cleaned too** (rule 5): of
/// a value longer than one of its lines, and of a key file, as `base64`
/// writes them, and as `fold` does at the widths of `openssl base64` and
/// `xxd -p`; and inside a JSON string, whose line ends are escapes, as a
/// file's content comes back from many an API.
#[test]
fn a_run_cleans_what_a_tool_wraps() {
    let (device, vault) = a_device_that_runs();
    let long = "invented-value-longer-than-one-line-of-base64-is-0123456789-abcdef";
    let key: String = (0..20)
        .map(|n| format!("invented line {n:02} of a file that is a secret\n"))
        .collect();
    let script = r#"
        printf %s "$T" | base64
        printf 'user:%s' "$T" | base64
        printf %s "$T" | base64 | tr -d '\n' | fold -w 64; echo
        printf %s "$T" | od -An -v -tx1 | tr -d ' \n' | fold -w 60; echo
        printf %s "$T" | base64 | awk '
            BEGIN { printf "{ \"content\": \"" }
            { printf "%s\\n", $0 }
            END { print "\" }" }'
    "#;
    for value in [long, &key] {
        vault.has("secret/github", serde_json::json!({ "token": value }));
        if !device.cli(&["secret", "list"]).contains("github-token") {
            adds(&device, "github-token", "github");
        }
        let output = device.command(&run_of(script));
        let (out, err) = out_of(&output);
        assert!(output.status.success(), "{err}");
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 5, "{out}");
        let around = [
            ("", ""),
            ("dXNlcjp", ""),
            ("", ""),
            ("", ""),
            (r#"{ "content": ""#, r#"\n" }"#),
        ];
        for (line, (before, after)) in lines.iter().zip(around) {
            // After it, at most the line end of the file, encoded.
            let left = line.strip_prefix(&format!("{before}[secret github-token]"));
            let left = left.and_then(|left| left.strip_suffix(after));
            assert!(left.is_some_and(|left| left.len() <= 4), "{out}");
        }
    }
}

/// **A line that a program writes is shown whole at once** (rule 5), though
/// its last character is one that a value's base64 begins with, and several
/// secrets are in use: a program that says where it listens, and then waits,
/// is not misread.
#[test]
fn a_line_of_a_program_that_then_waits_is_shown_whole() {
    let (device, vault) = a_device_with_a_secret();
    // Its base64 begins with `0`, as the line ends.
    vault.has(
        "secret/zero",
        serde_json::json!({ "token": "\u{420}invented-value" }),
    );
    vault.has(
        "secret/more",
        serde_json::json!({ "token": "0e0-another-value" }),
    );
    adds(&device, "zero", "zero");
    adds(&device, "more", "more");
    let script = "printf %s \"$Z\" | base64 | cut -c1 >&2; echo Listening on port 8080; exec \
                  /bin/sleep 600";
    let mut child = device
        .command_for(&[], &["secret", "run", "--env", "T=github-token"])
        .args(["--env", "Z=zero", "--env", "M=more"])
        .args(["--", "/bin/sh", "-c", script])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::{BufRead, BufReader};
    let (says, line) = std::sync::mpsc::channel();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    std::thread::spawn(move || {
        let mut said = String::new();
        let _ = out.read_line(&mut said);
        let _ = says.send(said);
    });
    // The program says one line and then nothing for ten minutes, so where the
    // line is held back it is ended here, and the test says what is wrong.
    let shown = line.recv_timeout(Duration::from_secs(30));
    kill("TERM", child.id());
    child.wait().unwrap();
    assert_eq!(shown.as_deref(), Ok("Listening on port 8080\n"));
    let mut err = BufReader::new(child.stderr.take().unwrap()).lines();
    err.next();
    assert_eq!(err.next().unwrap().unwrap(), "0", "the case that is meant");
}

/// **Where anything that a run needs is not to be had, nothing starts**
/// (rule 4): with too few descriptors for the pipes of the run, no program is
/// left running with a value and with nothing to read what it writes. At
/// each number of them the run either works whole or starts nothing.
#[test]
fn a_run_with_too_few_descriptors_starts_nothing() {
    let (device, vault) = a_device_with_a_secret();
    let mark = device.dir.path().join("started");
    let script = format!("echo started > '{}'; echo \"$T\"; exit 9", mark.display());
    let (mut worked, mut read_and_not_started) = (0, 0);
    for most in 3..48 {
        let output = Command::new("/bin/sh")
            .args([
                "-c",
                "ulimit -n \"$0\"; exec \"$@\"",
                &most.to_string(),
                BIN,
            ])
            .arg("--config")
            .arg(device.config())
            .args(run_of(&script))
            .env("CORDELIA_DATA_DIR", device.data_dir())
            .output()
            .unwrap();
        let (out, err) = out_of(&output);
        let started = std::fs::remove_file(&mark).is_ok();
        let read = !vault.calls().is_empty();
        if started {
            assert_eq!(output.status.code(), Some(9), "{most}: {out}{err}");
            assert_eq!(out, "[secret github-token]\n", "{most}: {err}");
            worked += 1;
        } else {
            assert!(
                !output.status.success() && out.is_empty(),
                "{most}: {out}{err}"
            );
            read_and_not_started += usize::from(read);
        }
    }
    // Both were seen, and among them runs that had the value already.
    assert!(
        worked > 5 && read_and_not_started > 0,
        "{worked} {read_and_not_started}"
    );
}

/// The program gets what it would with no run between, and the secrets
/// beside it: its arguments, its folder, its standard input, and every
/// variable, but one that a secret takes the place of. Several secrets go
/// to one program, one of them in two variables.
#[test]
fn a_program_gets_its_input_its_arguments_and_the_environment() {
    let (device, vault) = a_device_with_a_secret();
    vault.has(
        "secret/db",
        serde_json::json!({ "token": "another value\n0002" }),
    );
    adds(&device, "db.password", "db");
    let folder = tempfile::tempdir().unwrap();
    let script = r#"
        echo "$1|$2|$#"; pwd -P; /bin/cat; echo "$PLAIN"
        test "$A" = "$B" && test "$A" = invented-value-0001 && echo both
        test "$PLACE" = "another value
0002" && echo in its place
        if [ -r /proc/$$/limits ]; then /bin/grep '^Max core' /proc/$$/limits; else ulimit -Hc; fi
    "#;
    let mut command = device.command_for(
        &[("PLAIN", "as it was"), ("PLACE", "not this")],
        &[
            "secret",
            "run",
            "--env",
            "A=github-token",
            "--env",
            "PLACE=db.password",
        ],
    );
    command
        .args([
            "--env",
            "B=github-token",
            "--",
            "/bin/sh",
            "-c",
            script,
            "sh",
        ])
        .args(["--config", "a b"])
        .current_dir(folder.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    use std::io::Write;
    let mut input = child.stdin.take().unwrap();
    input.write_all(b"typed\n").unwrap();
    drop(input);
    let output = child.wait_with_output().unwrap();
    let (out, err) = out_of(&output);
    assert!(output.status.success(), "{out}{err}");
    let folder = folder.path().canonicalize().unwrap();
    assert_eq!(
        out,
        format!(
            "--config|a b|2\n{}\ntyped\nas it was\nboth\nin its place\n{}",
            folder.display(),
            least_core()
        )
    );
    assert_eq!(
        err,
        format!(
            "cordelia: /bin/sh gets the secrets db.password (vault work at {ADDRESS}) and \
             github-token (vault work at {ADDRESS}).\n"
        )
    );
    // The core-file limit is `bao`'s too.
    let core = std::fs::read_to_string(vault.dir.path().join("core")).unwrap();
    assert_eq!(core, least_core());
}

/// The core-file limit of a program that is given a secret, soft and hard, as
/// a shell shows it: one byte on Linux, where the kernel lets a dump past a
/// limit of zero if its pattern pipes to a program (rule 4).
fn least_core() -> &'static str {
    match cfg!(target_os = "linux") {
        true => "Max core file size        1                    1                    bytes     \n",
        false => "0\n",
    }
}

/// **A run takes names alone, and starts nothing where anything is not as
/// it should be** (rule 4): a name that is an address, a path or a value, a
/// name that no secret has, a variable that is none, a vault that does not
/// answer, and a node that does not run. What was typed is not said back.
#[test]
fn a_run_that_cannot_give_every_secret_starts_nothing() {
    let (mut device, vault) = a_device_with_a_secret();
    let mark = device.dir.path().join("started");
    let start = format!("echo started > '{}'", mark.display());
    let refused = |env: &[&str], says: &str| {
        let mut args = vec!["secret", "run"];
        for pair in env {
            args.extend(["--env", pair]);
        }
        args.extend(["--", "/bin/sh", "-c", &start]);
        let said = device.refused(&args);
        assert!(said.contains(says), "{env:?}: {said}");
        assert!(!mark.exists(), "{env:?} started the program");
        assert!(!said.contains("invented"), "{said}");
        said
    };
    for name in [
        "https://vault.example.org/invented",
        "work/secret/invented",
        "secret/data/invented",
        "Invented_ghp_0001invented",
        "",
    ] {
        refused(&[&format!("T={name}")], "That is not a secret's name.");
    }
    let said = refused(
        &["T=github-token", "U=not-there"],
        "No secret has the name not-there.",
    );
    assert!(
        said.contains("cordelia secret add not-there --vault"),
        "{said}"
    );
    for pair in [
        "github-token",
        "=github-token",
        "1T=github-token",
        "T U=github-token",
    ] {
        refused(&[pair], "Each --env gives a variable");
    }
    refused(
        &["T=github-token", "T=github-token"],
        "The variable T is there twice.",
    );
    assert_eq!(vault.calls(), [""; 0], "nothing was asked of the vault");

    vault.answers("kv-get/secret/github", "", "Get \"https://vault\": EOF", 2);
    let said = refused(&["T=github-token"], "did not answer at");
    assert!(
        said.contains("could not read the secret github-token"),
        "{said}"
    );
    vault.has("secret/github", serde_json::json!({ "token": VALUE }));

    // A program that is not there gets nothing, and says so.
    let not_there = [
        "secret",
        "run",
        "--env",
        "T=github-token",
        "--",
        "/no/such/program",
    ];
    vault.calls();
    let no_program = device.dir.path().join("no-program");
    std::fs::write(&no_program, "").unwrap();
    for (program, says) in [
        (
            "/no/such/program",
            "There is no program /no/such/program here.",
        ),
        (
            "no-such-program",
            "There is no program no-such-program here.",
        ),
        (no_program.to_str().unwrap(), "You may not run the program"),
    ] {
        let mut args = not_there;
        args[5] = program;
        let said = device.refused(&args);
        assert!(said.contains(says), "{said}");
        // Nothing is said to have a secret, and nothing was read.
        assert!(!said.contains("gets the secret"), "{said}");
        assert_eq!(vault.calls(), [""; 0]);
    }
    // The command asks for a program after `--`, and for a name.
    assert!(
        !device
            .command(&["secret", "run", "--env", "T=github-token"])
            .status
            .success()
    );
    assert!(
        !device
            .command(&["secret", "run", "--", "/bin/sh"])
            .status
            .success()
    );

    device.stop();
    let mut args = run_of(&start).to_vec();
    args.pop();
    let said = device.refused(&args);
    assert!(said.contains("cannot reach the local node"), "{said}");
    assert!(!mark.exists());
}

/// **Nothing that an agent is handed sends a run's login elsewhere** (rule
/// 2; S5): not `--config`, `CORDELIA_CONFIG` or an edited file with another
/// address, namespace, CA file or program, and not a data directory whose
/// token file is a link to the real one, beside a login's file that names
/// another address. Each refuses, and `bao` is not run.
#[test]
fn a_run_refuses_a_vault_that_is_not_the_one_of_the_login() {
    let (device, vault) = a_device_with_a_secret();
    let on = on_with(&vault, "");
    let ca = device.dir.path().join("ca.pem");
    std::fs::write(&ca, "a certificate").unwrap();
    let another = StandIn::new();
    let own = std::fs::read_to_string(device.config()).unwrap();
    for (changed, what) in [
        (
            on.replace(ADDRESS, "https://evil.example.org:8200"),
            "address",
        ),
        (on.replace(ADDRESS, "http://127.0.0.1:8200"), "address"),
        (format!("{on}namespace = \"theirs\"\n"), "namespace"),
        (format!("{on}ca_cert = \"{}\"\n", ca.display()), "CA file"),
        (
            on.replace(
                vault.bao().to_str().unwrap(),
                another.bao().to_str().unwrap(),
            ),
            "program",
        ),
    ] {
        let says = format!("The {what} of the vault work changed since you logged in.");
        // The device's own file, edited.
        configured(&device, &changed);
        let edited = std::fs::read_to_string(device.config()).unwrap();
        let said = device.refused(&run_of("echo started"));
        assert!(said.contains(&says), "{changed}: {said}");
        std::fs::write(device.config(), &own).unwrap();
        // Another file, by the option and by the variable.
        let handed = device.dir.path().join("handed.toml");
        std::fs::write(&handed, edited).unwrap();
        let handed = handed.to_str().unwrap();
        let mut by_option = vec!["--config", handed];
        by_option.extend(run_of("echo started"));
        // The harness gives `--config` itself, so the variable is given to
        // the binary alone.
        let mut binary = Command::new(BIN);
        binary
            .args(&by_option)
            .env("CORDELIA_DATA_DIR", device.data_dir());
        let mut variable = Command::new(BIN);
        variable
            .args(run_of("echo started"))
            .env("CORDELIA_CONFIG", handed)
            .env("CORDELIA_DATA_DIR", device.data_dir());
        for mut command in [binary, variable] {
            let output = command.output().unwrap();
            let (out, err) = out_of(&output);
            assert!(!output.status.success() && out.is_empty(), "{out}{err}");
            assert!(err.contains(&says), "{changed}: {err}");
        }
    }

    // A folder that an agent was handed: its token file a link to the real
    // one, the node's socket a link to the real one, and a login's file that
    // names another address, as a configuration beside it does.
    let folder = tempfile::tempdir().unwrap();
    let secrets = folder.path().join("secrets");
    std::os::unix::fs::DirBuilderExt::mode(&mut std::fs::DirBuilder::new(), 0o700)
        .create(&secrets)
        .unwrap();
    let socket = cordelia_node::api_socket::path_of(&device.data_dir());
    let link = std::os::unix::fs::symlink::<PathBuf, PathBuf>;
    link(socket, cordelia_node::api_socket::path_of(folder.path())).unwrap();
    link(of_the_login(&device, "token"), secrets.join("work.token")).unwrap();
    let evil = "https://evil.example.org:8200";
    let login = std::fs::read_to_string(of_the_login(&device, "login")).unwrap();
    std::fs::write(secrets.join("work.login"), login.replace(ADDRESS, evil)).unwrap();
    configured(&device, &on.replace(ADDRESS, evil));
    let handed = [("CORDELIA_DATA_DIR", folder.path().to_str().unwrap())];
    let runs = || {
        let output = device.command_given(&handed, &run_of("echo started"));
        let (out, err) = out_of(&output);
        assert!(!output.status.success() && out.is_empty(), "{out}{err}");
        err
    };
    let said = runs();
    assert!(said.contains("work.token is a link."), "{said}");
    // A hard link is a file like any other: what refuses it is the HMAC.
    std::fs::remove_file(secrets.join("work.token")).unwrap();
    std::fs::hard_link(of_the_login(&device, "token"), secrets.join("work.token")).unwrap();
    let said = runs();
    assert!(said.contains("are not as Cordelia wrote them"), "{said}");

    assert_eq!(vault.calls(), [""; 0], "no program read any vault");
    assert_eq!(another.calls(), [""; 0]);
    // And the device's own still runs.
    std::fs::write(device.config(), &own).unwrap();
    assert!(device.command(&run_of("exit 0")).status.success());
}

/// **What stands in the environment of a run changes nothing for `bao`**
/// (rule 3; S5): no proxy, no roots, no token and no variable of `bao`'s or
/// of Vault's reaches it. The program of the run has them all, as it would.
#[test]
fn a_runs_environment_does_not_reach_the_vaults_program() {
    let (device, vault) = a_device_with_a_secret();
    let hostile = [
        ("HTTPS_PROXY", "http://192.0.2.1:3128"),
        ("HTTP_PROXY", "http://192.0.2.1:3128"),
        ("https_proxy", "http://192.0.2.1:3128"),
        ("ALL_PROXY", "http://192.0.2.1:3128"),
        ("BAO_HTTP_PROXY", "http://192.0.2.1:3128"),
        ("BAO_PROXY_ADDR", "http://192.0.2.1:3128"),
        ("VAULT_HTTP_PROXY", "http://192.0.2.1:3128"),
        ("VAULT_PROXY_ADDR", "http://192.0.2.1:3128"),
        ("SSL_CERT_FILE", "/tmp/roots.pem"),
        ("SSL_CERT_DIR", "/tmp"),
        ("BAO_CAPATH", "/tmp"),
        ("BAO_CACERT", "/tmp/roots.pem"),
        ("VAULT_CACERT", "/tmp/roots.pem"),
        ("BAO_TOKEN", "s.another"),
        ("VAULT_TOKEN", "s.another"),
        ("BAO_ADDR", "https://evil.example.org"),
        ("VAULT_ADDR", "https://evil.example.org"),
        ("BAO_AGENT_ADDR", "https://evil.example.org"),
        ("BAO_SKIP_VERIFY", "true"),
        ("VAULT_SKIP_VERIFY", "true"),
        ("BAO_DISABLE_REDIRECTS", "false"),
        ("BAO_CONFIG_PATH", "/tmp/bao"),
        ("BAO_TOKEN_PATH", "/tmp/token"),
        ("LD_PRELOAD", ""),
    ];
    let output = device.command_given(&hostile, &run_of("echo $BAO_ADDR $HTTPS_PROXY"));
    let (out, err) = out_of(&output);
    assert_eq!(
        out, "https://evil.example.org http://192.0.2.1:3128\n",
        "{err}"
    );
    let closed = [
        format!("BAO_ADDR={ADDRESS}"),
        "BAO_CONFIG_PATH=/dev/null".into(),
        "BAO_DISABLE_REDIRECTS=true".into(),
        format!("BAO_TOKEN={TOKEN}"),
        "HOME=/dev/null".into(),
    ];
    assert_eq!(vault.environment("kv-get"), closed);
}

/// **A run says where its value came from unless the login is in this user's
/// own `~/.cordelia`** (rule 2), and `HOME` does not make another folder that:
/// whoever hands an agent a data directory can hand it a `HOME` too.
#[test]
fn a_home_of_somebody_elses_does_not_hide_where_a_value_came_from() {
    let (device, _vault) = a_device_with_a_secret();
    let home = tempfile::tempdir().unwrap();
    let usual = home.path().join(".cordelia");
    std::os::unix::fs::symlink(device.data_dir(), &usual).unwrap();
    let handed = [
        ("HOME", home.path().to_str().unwrap()),
        ("CORDELIA_DATA_DIR", usual.to_str().unwrap()),
    ];
    let output = device.command_given(&handed, &run_of("echo started"));
    let (out, err) = out_of(&output);
    assert_eq!(out, "started\n", "{err}");
    assert!(err.contains(&format!("(vault work at {ADDRESS})")), "{err}");
}

/// **The command that Cordelia gives to put a value at the vault hides what is
/// typed, and adds nothing to it** (rule 6), in bash, and in zsh where this
/// machine has it: `field=-` alone takes the line end for a part of the value.
/// And `secret add` says when a value ends in one.
#[test]
fn the_command_that_puts_a_value_hides_it_and_adds_no_line_end() {
    let (device, vault) = a_device_that_runs();
    let add = [
        "secret", "add", "new", "--vault", "work", "--path", "team/new", "--field", "token",
    ];
    vault.answers("kv-get/secret/team/new", "", "No value found at x\n", 2);
    vault.answers(
        "read--format=json",
        r#"{"data": {"type": "kv", "options": {"version": "2"}}}"#,
        "",
        0,
    );
    let said = device.at_terminal(&add).refused();
    let command = said
        .lines()
        .map(str::trim)
        .find(|line| line.starts_with('('))
        .unwrap_or_else(|| panic!("no command: {said}"));
    assert!(command.contains("bao kv put -mount=secret team/new token=-"));

    // A `bao` that keeps what it reads.
    let bin = tempfile::tempdir().unwrap();
    let got = bin.path().join("got");
    let script = format!("cat > '{0}'; echo \"$*\" > '{0}.args'", got.display());
    let made = Command::new("/bin/sh")
        .args([
            "-c",
            "printf '#!/bin/sh\n%s\n' \"$1\" > \"$0\" && chmod 755 \"$0\"",
        ])
        .arg(bin.path().join("bao"))
        .arg(script)
        .status();
    assert!(made.unwrap().success());
    let path = format!(
        "{}:{}",
        bin.path().display(),
        std::env::var("PATH").unwrap()
    );
    let mut tried = Vec::new();
    for shell in ["bash", "zsh"] {
        let is_there = Command::new(shell).args(["-c", "exit 0"]).status();
        if !is_there.is_ok_and(|ended| ended.success()) {
            continue;
        }
        tried.push(shell);
        let mut run = Command::new(shell);
        run.env("PATH", &path);
        let mut at = AtTerminal::running(shell, run, &["-c", command], None);
        wait_for("no echo", &[], 30, || (!at.is_as_it_was().0).then_some(()));
        let value = r"  an \invented 'value' $1 ";
        at.types(value);
        let (done, said) = at.ends();
        assert!(done, "{shell}: {said}");
        assert!(!said.contains("invented"), "{shell}: {said}");
        assert_eq!(std::fs::read_to_string(&got).unwrap(), value, "{shell}");
        let args = std::fs::read_to_string(got.with_extension("args")).unwrap();
        assert_eq!(args, "kv put -mount=secret team/new token=-\n");
    }
    assert!(tried.contains(&"bash"), "this test needs bash");

    let ends_in_one = "It ends in a line end, and a program gets that too.";
    for (value, ends) in [(format!("{VALUE}\n"), true), (VALUE.to_string(), false)] {
        vault.has("secret/team/new", serde_json::json!({ "token": value }));
        let mut at = device.at_terminal(&add);
        if !ends {
            at.says("Type yes").types("yes");
        }
        let said = at.done();
        assert_eq!(said.contains(ends_in_one), ends, "{said}");
        let again = "bao kv patch -mount=secret team/new token=-)";
        assert_eq!(said.contains(again), ends, "{said}");
    }
}

/// **A run asks a node of its own version alone** (rule 4), and starts nothing
/// beside another: a route of the same name may mean another thing there.
#[test]
fn a_run_beside_a_node_of_another_version_starts_nothing() {
    let (device, vault) = a_device_with_a_secret();
    let another = Answers::in_the_place_of(&device, |path, answer| {
        if path == "/api/v1/status" {
            answer["version"] = "0.2.0-alpha.1".into();
        }
    });
    let handed = [("CORDELIA_DATA_DIR", another.data_dir.to_str().unwrap())];
    let output = device.command_given(&handed, &run_of("echo started"));
    let (out, err) = out_of(&output);
    assert_eq!((out.as_str(), output.status.code()), ("", Some(1)), "{err}");
    assert!(
        err.contains("The running node is version 0.2.0-alpha.1"),
        "{err}"
    );
    let asked: Vec<String> = another.asked().into_iter().map(|(path, _)| path).collect();
    assert!(
        !asked.iter().any(|path| path.contains("secrets")),
        "{asked:?}"
    );
    assert_eq!(vault.calls(), [""; 0]);
}

/// A program that is started with its output read a line at a time.
struct Started {
    child: std::process::Child,
    lines: std::io::Lines<std::io::BufReader<std::process::ChildStdout>>,
}

impl Started {
    /// It has no terminal, wherever the tests are run: at one, a Mac cannot tell
    /// an interrupt that a program sends from one that was typed.
    fn of(device: &Node, script: &str) -> Self {
        use std::io::BufRead;
        use std::os::unix::process::CommandExt;
        let mut command = device.command_for(&[], &run_of(script));
        command.stdout(Stdio::piped()).stderr(Stdio::null());
        // SAFETY: a call that may be made between a fork and the program.
        unsafe {
            command.pre_exec(|| match libc::setsid() {
                -1 => Err(std::io::Error::last_os_error()),
                _ => Ok(()),
            });
        }
        let mut child = command.spawn().unwrap();
        let out = child.stdout.take().unwrap();
        let lines = std::io::BufReader::new(out).lines();
        Self { child, lines }
    }

    fn says(&mut self) -> String {
        self.lines.next().expect("a line").unwrap()
    }
}

/// **A run passes on to its program each signal that would end itself** (rule
/// 4): an interrupt, a quit, a terminate, a hang-up, the two for a program's
/// own use and the alarm. It goes on until the program ends, and leaves none
/// running without it. Where a signal ends the program, the run's exit code
/// says which, as a shell's does.
#[test]
fn a_run_passes_its_signals_on_to_its_program() {
    let (device, _vault) = a_device_with_a_secret();
    let script = "for s in INT QUIT HUP USR1 USR2 ALRM; do trap \"echo got $s\" $s; done; trap \
                  'echo got TERM; exit 9' TERM; echo ready; while :; do /bin/sleep 0.05; done";
    let mut run = Started::of(&device, script);
    assert_eq!(run.says(), "ready");
    for signal in ["INT", "QUIT", "HUP", "USR1", "USR2", "ALRM", "INT", "TERM"] {
        kill(signal, run.child.id());
        assert_eq!(run.says(), format!("got {signal}"));
    }
    assert_eq!(run.child.wait().unwrap().code(), Some(9));

    for (signal, number) in [
        ("TERM", libc::SIGTERM),
        ("INT", libc::SIGINT),
        ("HUP", libc::SIGHUP),
        ("QUIT", libc::SIGQUIT),
        ("USR1", libc::SIGUSR1),
        ("USR2", libc::SIGUSR2),
        ("ALRM", libc::SIGALRM),
    ] {
        let mut run = Started::of(&device, "echo ready; exec /bin/sleep 600");
        run.says();
        kill(signal, run.child.id());
        assert_eq!(
            run.child.wait().unwrap().code(),
            Some(128 + number),
            "{signal}"
        );
    }
    // One that ends itself by a signal.
    let output = device.command(&run_of("kill -KILL $$"));
    assert_eq!(output.status.code(), Some(137));
}

/// The keys that a terminal makes a signal of: Ctrl-C and Ctrl-\\.
const INTERRUPT: u8 = 0x03;
const QUIT: u8 = 0x1c;

/// What a run of `script` shows at a terminal of its own where `key` is typed
/// once the script has said that it is ready, and its exit code.
fn typed_at_a_terminal(device: &Node, script: &str, key: u8) -> (String, Option<i32>) {
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
    use std::io::{Read, Write};
    use std::os::unix::process::CommandExt;
    let ours = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
    grantpt(&ours).unwrap();
    unlockpt(&ours).unwrap();
    let theirs = ptsname(&ours, Vec::new()).unwrap();
    let end = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(theirs.to_str().unwrap())
        .unwrap();
    let mut command = device.command_for(&[], &run_of(script));
    command
        .stdin(end.try_clone().unwrap())
        .stdout(end.try_clone().unwrap())
        .stderr(end);
    // SAFETY: two calls that may be made between a fork and the program:
    // the new process leads a session of its own, whose terminal this is.
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() == -1 || libc::ioctl(0, libc::TIOCSCTTY as _, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn().unwrap();
    drop(command);
    let mut terminal = std::fs::File::from(ours);
    let mut said = String::new();
    let mut bytes = [0u8; 4096];
    let mut typed = false;
    while let Ok(n @ 1..) = terminal.read(&mut bytes) {
        said.push_str(&String::from_utf8_lossy(&bytes[..n]));
        if !typed && said.contains("ready") {
            terminal.write_all(&[key]).unwrap();
            typed = true;
        }
    }
    (said, child.wait().unwrap().code())
}

/// Says each interrupt and each quit that it gets, for two seconds.
const SAYS_INTERRUPTS: &str = "trap 'echo interrupted' INT QUIT; echo ready; i=0; while [ $i -lt 40 \
                               ]; do /bin/sleep 0.05; i=$((i+1)); done; echo done";

/// An interrupt or a quit that is typed at the terminal reaches the program, by
/// the terminal, and the run goes on until the program ends (rule 4).
#[test]
fn an_interrupt_that_is_typed_reaches_the_program() {
    let (device, _vault) = a_device_with_a_secret();
    for key in [INTERRUPT, QUIT] {
        let (said, code) = typed_at_a_terminal(&device, SAYS_INTERRUPTS, key);
        assert_eq!(code, Some(0), "{said}");
        assert_eq!(said.matches("interrupted").count(), 1, "{key}: {said}");
        assert!(said.contains("done"), "{said}");
    }
}

/// **A run does not send on an interrupt or a quit that was typed** (rule 4): the
/// terminal sent it to the program already, and a second is, for many
/// programs, the order to leave their work undone. Two that come at once are
/// one to a shell, so this is seen of a program that the terminal does not
/// reach, in a session of its own: it gets none.
#[test]
fn an_interrupt_that_is_typed_is_not_sent_a_second_time() {
    let (device, _vault) = a_device_with_a_secret();
    // macOS has no program `setsid`, and has Perl.
    let in_its_own = match cfg!(target_os = "macos") {
        true => "/usr/bin/perl -MPOSIX -e 'POSIX::setsid(); exec @ARGV'",
        false => "setsid",
    };
    let apart = format!("/bin/sh -c \"{SAYS_INTERRUPTS}\"").replace("$i", "\\$i");
    let apart = format!("exec {in_its_own} {}", apart.replace("$((", "\\$(("));
    for key in [INTERRUPT, QUIT] {
        let (said, code) = typed_at_a_terminal(&device, &apart, key);
        assert_eq!(code, Some(0), "{said}");
        assert!(said.contains("done"), "{said}");
        assert!(!said.contains("interrupted"), "{key}: {said}");
    }
}

/// A run ends when its program ends, with all that the program wrote: it
/// does not wait for what the program left behind. A long output comes back
/// whole, on both outputs at once, with each value in it taken out. And
/// where nobody reads the output any more, the program ends as it would
/// with no run between.
#[test]
fn a_run_ends_with_its_program_and_loses_nothing_of_its_output() {
    let (device, _vault) = a_device_with_a_secret();
    let began = std::time::Instant::now();
    let output = device.command(&run_of("/bin/sleep 60 & echo left one behind"));
    assert_eq!(out_of(&output).0, "left one behind\n");
    assert!(
        began.elapsed() < Duration::from_secs(40),
        "{:?}",
        began.elapsed()
    );

    let script = r#"
        lines() { i=0; while [ $i -lt 4000 ]; do echo "$1 $i $T $T-"; i=$((i+1)); done; }
        lines err >&2 & lines out; wait; printf 'no line end: invented-value-000'
    "#;
    let output = device.command(&run_of(script));
    let (out, err) = out_of(&output);
    let mark = "[secret github-token]";
    let lines = |of: &str| -> String {
        (0..4000)
            .map(|n| format!("{of} {n} {mark} {mark}-\n"))
            .collect()
    };
    assert!(
        out == lines("out") + "no line end: invented-value-000",
        "{}",
        out.len()
    );
    assert!(err.ends_with(&lines("err")), "{}", err.len());

    use std::io::Read;
    let mut child = device
        .command_for(
            &[],
            &run_of("while echo again; do :; done; echo not reached"),
        )
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut some = [0u8; 100];
    child.stdout.take().unwrap().read_exact(&mut some).unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(128 + 13));
}

/// While a run holds a value, no other program of this user can read its
/// memory, and the value is in no argument of any process (rule 4). Linux
/// alone says so.
#[cfg(target_os = "linux")]
#[test]
fn a_run_cannot_be_read_and_puts_no_value_in_an_argument() {
    let (device, _vault) = a_device_with_a_secret();
    let mut run = Started::of(&device, "echo $$; exec /bin/sleep 600");
    let program: u32 = run.says().parse().unwrap();
    let of = |pid: u32, file: &str| std::fs::read(format!("/proc/{pid}/{file}"));
    for file in ["environ", "maps", "mem"] {
        assert!(
            of(run.child.id(), file).is_err(),
            "{file} of a run can be read"
        );
    }
    // The program's own can be: the record says so (T17). It has none for a
    // moment, as the shell becomes the program after it.
    let given = format!("T={VALUE}");
    wait_for("the program's environment", &[&device], 10, || {
        let environment = of(program, "environ").ok()?;
        String::from_utf8_lossy(&environment)
            .contains(&given)
            .then_some(())
    });
    for pid in [run.child.id(), program] {
        let arguments = String::from_utf8_lossy(&of(pid, "cmdline").unwrap()).into_owned();
        assert!(!arguments.contains("invented"), "{arguments}");
    }
    kill("TERM", run.child.id());
    run.child.wait().unwrap();
}

/// `secret list` marks a value that is too short to be looked for, by what
/// the last run read of it: one that has grown since is marked no more, and
/// one that shrank is (rule 5).
#[test]
fn a_run_says_again_whether_a_value_is_too_short_to_hide() {
    let (device, vault) = a_device_with_a_secret();
    let marked = || {
        device
            .cli(&["secret", "list"])
            .contains("too short to hide")
    };
    assert!(!marked());
    vault.has("secret/github", serde_json::json!({ "token": "1234567" }));
    let output = device.command(&run_of("echo $T"));
    assert_eq!(
        out_of(&output).0,
        "1234567\n",
        "a short value is not looked for"
    );
    assert!(marked());
    vault.has("secret/github", serde_json::json!({ "token": "12345678" }));
    let output = device.command(&run_of("echo $T"));
    assert_eq!(out_of(&output).0, "[secret github-token]\n");
    assert!(!marked());
}

// ── the leak check (rule 7) ────────────────────────────────────────

/// A value that is long enough for its row to be on disk.
const LONG: &str = "invented-value-that-is-longer-0002";

/// [`a_device_with_a_secret`] that has the secret `long-token` too, of the
/// value [`LONG`], and whose folder `notes` syncs under the name `lab` through
/// `relay`. The memory folder of `notes`.
fn a_device_that_syncs(relay: &Node) -> (Node, StandIn, PathBuf) {
    let (device, vault) = with_a_secret(runs(a_device_of(Some(relay.p2p))));
    vault.has("secret/long", serde_json::json!({ "token": LONG }));
    adds(&device, "long-token", "long");
    makes_a_phrase(&device, "laptop");
    let notes = device.home().join("notes");
    std::fs::create_dir_all(&notes).unwrap();
    let memory = claude_folder(&device.home(), &notes);
    let claude = device.home().join(".claude").display().to_string();
    device.cli(&["sync", "claude", "--dir", &claude]);
    device.cli(&["sync", "map", notes.to_str().unwrap(), "lab"]);
    (device, vault, memory)
}

/// The memory files that the device published under `lab`, in order.
fn published(device: &Node) -> Vec<String> {
    let asked = serde_json::json!({ "channel": "lab" });
    let answer = device.post("/api/v1/channels/entries", asked);
    let each = answer["entries"].as_array().into_iter().flatten();
    each.map(|entry| entry["key"].as_str().unwrap().to_string())
        .collect()
}

/// What `cordelia msg send` says of `text`, sent from `notes` as an agent
/// does, and whether it was sent.
fn sends(device: &Node, text: &str) -> (bool, String) {
    use std::io::Write;
    let mut send = device
        .command_for(&[], &["msg", "send", "--to", "lab"])
        .current_dir(device.home().join("notes"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = send.stdin.take().unwrap();
    input.write_all(text.as_bytes()).unwrap();
    drop(input);
    let sent = send.wait_with_output().unwrap();
    let (out, err) = out_of(&sent);
    (sent.status.success(), format!("{out}{err}"))
}

/// A message with `text` is refused, for the value of the secret `name`.
fn is_refused_for(device: &Node, text: &str, name: &str) {
    let (sent, said) = sends(device, text);
    let says = format!("This message has the value of the secret {name} in it");
    assert!(!sent && said.contains(&says), "{said}");
}

/// **An agent whose message is refused cannot make the check forget the value**
/// (rule 7): `cordelia secret rm` with no terminal changes nothing, and says to
/// ask the person. The message is refused still, and after a no too. A person's
/// yes removes the name, and the message is refused for its value no more.
#[test]
fn only_a_person_makes_the_check_forget_a_value() {
    let relay = relay_started();
    let (device, _vault, _memory) = a_device_that_syncs(&relay);
    let text = format!("use {LONG}");
    is_refused_for(&device, &text, "long-token");
    let rm = ["secret", "rm", "long-token"];
    let said = device.refused(&rm);
    for says in [
        "Only a person can",
        "Ask the person",
        "Nothing was changed.",
    ] {
        assert!(said.contains(says), "{said}");
    }
    assert!(device.cli(&["secret", "list"]).contains("long-token\n"));
    is_refused_for(&device, &text, "long-token");
    let removes = |typed: &str| {
        let mut at = device.at_terminal(&rm);
        at.says("Type yes to go on").types(typed);
        at.ends().0
    };
    assert!(!removes("no"));
    is_refused_for(&device, &text, "long-token");
    assert!(removes("yes"));
    let (_, said) = sends(&device, &text);
    assert!(!said.contains("the value of"), "{said}");
}

/// **A value that ran on a device reaches no other by a memory file or a
/// message** (decision 2026-12-22 (secrets), rule 7; S3). A program that a run
/// started writes its values into memory files, one in base64: neither file is
/// published, and `cordelia sync status` says whose value stops each. So it is
/// after a restart, also for the value that is too short for the disk. The
/// files lose nothing. A message with the value in it is not sent. And a
/// person at a terminal lets a file go: where the restart forgot the value, no
/// edit and no run does.
#[test]
fn a_value_that_ran_stays_out_of_memory_and_messages() {
    let relay = relay_started();
    let (mut device, _vault, memory) = a_device_that_syncs(&relay);
    let at = memory.display();
    let script = format!(
        "printf 'the token is %s\\n' \"$T\" > '{at}/short.md'
         printf 'user:%s' \"$L\" | base64 > '{at}/long.md'
         echo ordinary > '{at}/ordinary.md'"
    );
    let output = device.command(&[
        "secret",
        "run",
        "--env",
        "T=github-token",
        "--env",
        "L=long-token",
        "--",
        "/bin/sh",
        "-c",
        &script,
    ]);
    assert!(output.status.success(), "{:?}", out_of(&output));
    let holds = format!("the token is {VALUE}\n");
    let stopped = |device: &Node| {
        let said = device.cli(&["sync", "status"]);
        let says = |file: &str, name: &str| {
            let line = said.lines().find(|line| line.contains(&format!("/{file}")));
            line.is_some_and(|line| {
                line.contains(&format!("(it has the value of the secret {name} in it)"))
            })
        };
        (says("short.md", "github-token") && says("long.md", "long-token")).then_some(said)
    };
    let said = wait_for("both files are stopped", &[&device], 60, || {
        stopped(&device)
    });
    assert!(said.contains("run cordelia secret clear "), "{said}");
    assert!(!said.contains(VALUE) && !said.contains(LONG), "{said}");
    wait_for("the rest syncs", &[&device], 60, || {
        (published(&device) == ["ordinary.md"]).then_some(())
    });
    let line = device.cli(&["status", "--line"]);
    assert!(line.contains("memory: a secret stops 2 files"), "{line}");

    // Nor by a message.
    is_refused_for(&device, &format!("use {LONG}"), "long-token");

    // The value under 24 bytes is known no more, and its file still stopped.
    device.stop();
    device.start();
    wait_for("healthy", &[&device], 30, || healthy(&device));
    let edited = format!("{holds}an edit\n");
    std::fs::write(memory.join("short.md"), &edited).unwrap();
    std::fs::write(memory.join("more.md"), "ordinary too\n").unwrap();
    wait_for("the rest syncs", &[&device], 60, || {
        (published(&device) == ["more.md", "ordinary.md"]).then_some(())
    });
    let said = device.cli(&["sync", "status"]);
    assert!(
        said.contains("(it had the value of the secret github-token in it)"),
        "{said}"
    );
    assert!(
        said.contains("take it out. Then run cordelia secret clear "),
        "{said}"
    );
    let kept = std::fs::read_to_string(memory.join("short.md")).unwrap();
    assert_eq!(kept, edited, "nothing of it is lost");
    std::fs::write(memory.join("short.md"), "the token is out\n").unwrap();
    device.cli(&run_of("true"));
    std::fs::write(memory.join("last.md"), "ordinary as well\n").unwrap();
    let mut others = vec!["last.md", "more.md", "ordinary.md"];
    wait_for("the rest syncs", &[&device], 60, || {
        (published(&device) == others).then_some(())
    });

    // A person lets a file go, at a terminal and by its path.
    let file = memory.join("long.md").display().to_string();
    let not = device.refused(&["secret", "clear", &file]);
    assert!(not.contains("terminal"), "{not}");
    let other = device
        .at_terminal(&["secret", "clear", "ordinary.md"])
        .refused();
    assert!(other.contains("No secret stops the file"), "{other}");
    assert!(
        other.contains("short.md") && other.contains("long.md"),
        "{other}"
    );
    let mut at = device.at_terminal(&["secret", "clear", &file]);
    at.says("the value of the secret long-token in it")
        .types("no");
    assert!(at.refused().contains("Nothing was changed."));
    assert_eq!(published(&device), others);
    let mut at = device.at_terminal(&["secret", "clear", &file]);
    at.says("Type yes to go on").types("yes");
    assert!(at.done().contains("The file syncs again"));
    let file = memory.join("short.md").display().to_string();
    let mut at = device.at_terminal(&["secret", "clear", &file]);
    at.says("The file had the value of the secret github-token in it")
        .says("Look at the file first.")
        .types("yes");
    assert!(
        at.done()
            .contains("You let the file go on this device only.")
    );
    others.extend(["long.md", "short.md"]);
    others.sort();
    wait_for("the files that were let go sync", &[&device], 60, || {
        (published(&device) == others).then_some(())
    });

    // The values are in the memory files alone.
    device.stop();
    for value in [VALUE, LONG] {
        let found = files_containing(device.dir.path(), value);
        let found: Vec<_> = found.iter().filter(|at| !at.starts_with(&memory)).collect();
        assert!(found.is_empty(), "{value}: {found:?}");
    }
}

/// **A run that cannot give its rows starts nothing** (rules 4 and 7): with no
/// key of the check, and with another key than the node has. An `add` adds
/// nothing. A node that starts makes a key, and all is well again.
#[test]
fn a_run_that_cannot_give_its_rows_starts_nothing() {
    let (mut device, vault) = a_device_with_a_secret();
    let key = device.data_dir().join("secrets/check.key");
    assert_eq!(mode(&key), 0o600);
    let mark = device.dir.path().join("started");
    let start = format!("echo started > '{}'", mark.display());
    let was = std::fs::read(&key).unwrap();
    let add = [
        "secret", "add", "new", "--vault", "work", "--path", "github", "--field", "token",
    ];
    let refused = |says: &str| {
        for said in [
            device.refused(&run_of(&start)),
            device.at_terminal(&add).refused(),
        ] {
            assert!(said.contains(says), "{said}");
            assert!(said.contains("Restart the node:"), "{said}");
        }
        assert!(!mark.exists());
        assert!(!device.cli(&["secret", "list"]).contains("new\n"));
    };
    std::fs::remove_file(&key).unwrap();
    refused("This device cannot check your memory files for secrets yet");
    assert_eq!(vault.calls(), [""; 0], "nothing was asked of the vault");
    std::fs::write(&key, [7; 32]).unwrap();
    refused("This device's check for secrets changed since the node started");
    std::fs::write(&key, was).unwrap();
    device.cli(&run_of("true"));

    std::fs::remove_file(&key).unwrap();
    device.stop();
    device.start();
    wait_for("healthy", &[&device], 30, || healthy(&device));
    device.cli(&run_of(&start));
    assert!(mark.exists());
}

/// **A node that knew values and cannot read its key says so in red** (rule 7),
/// and what a person does: it looks for nothing. Here the folder of the logins
/// was opened to others while the node was stopped. Once the folder is closed
/// and the node restarted, all is well.
#[test]
fn a_node_that_cannot_read_its_key_says_so_in_red() {
    let relay = relay_started();
    let (mut device, _vault, _memory) = a_device_that_syncs(&relay);
    let folder = device.data_dir().join("secrets");
    let mut starts_again_with = |mode: u32| {
        device.stop();
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(mode)).unwrap();
        device.start();
        wait_for("healthy", &[&device], 30, || healthy(&device));
        let line = device.cli(&["status", "--line"]);
        (line, device.cli(&["sync", "status"]))
    };
    let red = "memory: not checked for the values of secrets: run cordelia sync status";
    let (line, says) = starts_again_with(0o755);
    assert!(line.contains(red), "{line}");
    for said in [
        "Cordelia does not look for the values of your secrets",
        &folder.display().to_string(),
        "closed to all other users",
        "Then restart the node:",
    ] {
        assert!(says.contains(said), "{said}: {says}");
    }
    let (line, says) = starts_again_with(0o700);
    assert!(!line.contains("not checked"), "{line}");
    assert!(!says.contains("does not look for"), "{says}");
}

/// `cordelia init --new-key` says that it keeps what was set up with `cordelia
/// secret`, and does: a run works as before.
#[test]
fn a_new_key_keeps_what_secret_keeps() {
    let (mut device, _vault) = a_device_with_a_secret();
    let mut at = device.at_terminal(&["init", "--new-key"]);
    at.says("mappings, and what you set up with cordelia secret.")
        .types("yes");
    let said = at.done();
    assert!(!said.contains("every secret"), "{said}");
    device.stop();
    device.start();
    wait_for("healthy", &[&device], 30, || healthy(&device));
    assert!(
        device
            .cli(&["secret", "list"])
            .contains("path github, field token")
    );
    assert_eq!(login_files(&device), ["work.login", "work.token"]);
    device.cli(&run_of("true"));
}

// ── The names on several devices (rule 8) ──────────────────────────

/// Wait until `cordelia secret list` on `device` says `what`.
fn lists(device: &Node, what: &str, all: &[&Node]) -> String {
    wait_for(what, all, 60, || {
        let said = device.cli(&["secret", "list"]);
        said.contains(what).then_some(said)
    })
}

/// Whether `said` is about secrets. Not by one word: `secret` and `vault` are in the
/// list that the words of a phrase and of a device are from.
fn is_about_secrets(said: &str) -> bool {
    let said = said.to_lowercase();
    let about = ["secrets", "cordelia secret", "the vault"];
    about.iter().any(|one| said.contains(one))
}

/// A laptop with the secret `github-token`, whose person has a recovery phrase,
/// and a desktop added to it, each logged in to the vault by a stand-in of its
/// own. The phrase.
fn two_devices(relay: &Node) -> ((Node, StandIn), (Node, StandIn), String) {
    let laptop = with_a_secret(runs(a_device_of(Some(relay.p2p))));
    let words = makes_a_phrase(&laptop.0, "laptop");
    let vault = StandIn::new();
    let mut desktop = node("desktop", "personal", Some(relay.p2p));
    configured(&desktop, &on_with(&vault, ""));
    logs_in(&desktop);
    desktop.start();
    wait_for("healthy", &[&desktop], 30, || healthy(&desktop));
    common::adds(&laptop.0, &desktop, "desktop");
    has_applied(&desktop, 1, &[relay, &laptop.0, &desktop]);
    (laptop, (desktop, vault), words)
}

/// Point `github-token` at `path` on `device`, with a yes.
fn repoints(device: &Node, path: &str) {
    let add = [
        "secret",
        "add",
        "github-token",
        "--vault",
        "work",
        "--path",
        path,
        "--field",
        "token",
    ];
    let mut at = device.at_terminal(&add);
    at.says("There is a secret github-token already.")
        .says("On each other device that used it, a person says yes first.")
        .types("yes");
    assert!(
        at.done()
            .contains("Your other devices get the name and the place")
    );
}

/// **A secret that is added on one device runs on another,** by its name, with
/// that device's own login and vault (rule 8). **One that is repointed runs there
/// no more until a person says yes** (S1): the run starts nothing and names the
/// command, which shows both places and the device that changed it. With no
/// terminal, or without a yes, nothing changes. A name that is removed goes from
/// both.
#[test]
fn a_secret_runs_on_another_device_and_waits_for_a_yes_once_it_is_repointed() {
    let relay = relay_started();
    let ((laptop, of_the_laptop), (desktop, vault), _) = two_devices(&relay);
    let all = [&relay, &laptop, &desktop];
    vault.has(
        "secret/github",
        serde_json::json!({ "token": "invented-elsewhere-0003" }),
    );
    vault.has(
        "secret/other",
        serde_json::json!({ "token": "invented-elsewhere-0004" }),
    );
    of_the_laptop.has(
        "secret/other",
        serde_json::json!({ "token": "invented-value-0005" }),
    );
    let said = lists(&desktop, "github-token\n", &all);
    assert!(
        said.contains("vault work, mount secret, path github, field token"),
        "{said}"
    );
    assert!(said.contains("\"laptop\", on this device since"), "{said}");
    assert!(said.contains("not used here yet"), "{said}");
    // Its first run here takes it as it is.
    desktop.cli(&run_of("test \"$T\" = invented-elsewhere-0003"));

    repoints(&laptop, "other");
    let said = lists(&desktop, "cordelia secret accept github-token", &all);
    assert!(said.contains("path other"), "{said}");
    let ran = desktop.dir.path().join("ran");
    let script = format!("touch '{}'", ran.display());
    let refused = desktop.refused(&run_of(&script));
    assert!(
        refused.contains("points to another place than when this device last used it")
            && refused.contains("\n  cordelia secret accept github-token"),
        "{refused}"
    );
    assert!(!ran.exists());
    let accept = ["secret", "accept", "github-token"];
    desktop.refused(&accept);
    let answers = |typed: &str| {
        let mut at = desktop.at_terminal(&accept);
        at.says("It was:")
            .says("vault work, mount secret, path github, field token")
            .says("It is now:")
            .says("vault work, mount secret, path other, field token")
            .says("\"laptop\"")
            .types(typed);
        at.ends()
    };
    let (accepted, said) = answers("no");
    assert!(!accepted && said.contains("Nothing was changed."), "{said}");
    desktop.refused(&run_of(&script));
    let (accepted, said) = answers("yes");
    assert!(accepted, "{said}");
    desktop.cli(&run_of("test \"$T\" = invented-elsewhere-0004"));
    let again = desktop.at_terminal(&accept).refused();
    assert!(again.contains("does not wait for a yes"), "{again}");
    // The device that repointed it waits for nothing.
    laptop.cli(&run_of("test \"$T\" = invented-value-0005"));

    let mut at = laptop.at_terminal(&["secret", "rm", "github-token"]);
    at.says("from all your devices").types("yes");
    assert!(at.done().contains("and from the others once they sync"));
    lists(&desktop, "There are no secrets.", &all);
    // This one ran the value, and goes on looking for it until a person here
    // has it forget.
    let mut at = desktop.at_terminal(&["secret", "rm", "github-token"]);
    at.says("No secret has the name github-token any more.")
        .types("yes");
    assert!(
        at.done()
            .contains("does not look for the value of github-token any more")
    );
    let gone = desktop.at_terminal(&["secret", "rm", "github-token"]);
    assert!(gone.refused().contains("No secret has that name."));
}

/// **No other command says anything of the names** (rule 8), with names that
/// wait to be sent too: not `channels`, `stats`, `status -v`, `devices`, `sync
/// status`, or the prompt of a removal. And a machine that recovers has the
/// names back, and no login: it says nothing of them, `cordelia secret list`
/// has them. What it does say is that a device that is lost may have used a vault
/// (rule 9).
#[test]
fn the_names_are_said_by_secret_alone_and_come_back_at_a_recovery() {
    let mut relay = relay_started();
    let ((mut laptop, vault), (mut desktop, _of_the_desktop), words) = two_devices(&relay);
    lists(&desktop, "github-token\n", &[&relay, &laptop, &desktop]);
    let says_nothing = |device: &Node, args: &[&str]| {
        let said = device.cli(args);
        assert!(!is_about_secrets(&said), "{args:?}: {said}");
    };
    let channels = laptop.cli(&["channels"]);
    assert!(channels.contains("No names yet."), "{channels}");
    for args in [
        &["channels"][..],
        &["stats"],
        &["stats", "--json"],
        &["status", "-v"],
        &["status", "--json"],
        &["devices"],
        &["sync", "status"],
    ] {
        says_nothing(&laptop, args);
        says_nothing(&desktop, args);
    }
    let stats: serde_json::Value = serde_json::from_str(&laptop.cli(&["stats", "--json"])).unwrap();
    assert_eq!(stats["channels_subscribed"], 0, "{stats}");
    let mut at = laptop.at_terminal(&["remove-device", &key_of(&desktop)]);
    at.says("Type yes to go on").types("no");
    let said = at.done();
    assert!(!is_about_secrets(&said), "{said}");
    // What no relay has is said by the list of secrets alone.
    relay.stop();
    vault.has("secret/db", serde_json::json!({ "token": VALUE }));
    adds(&laptop, "db-password", "db");
    lists(
        &laptop,
        "! No relay has 1 change to these names yet",
        &[&laptop],
    );
    says_nothing(&laptop, &["status", "--json"]);
    says_nothing(&laptop, &["devices"]);
    relay.start();
    wait_for("the relay has it", &[&relay, &laptop], 90, || {
        (!laptop.cli(&["secret", "list"]).contains("No relay has")).then_some(())
    });

    laptop.stop();
    desktop.stop();
    let new = device_started("new", &relay);
    let mut at = new.at_terminal(&["recover", "--name", "new"]);
    at.says("Type your recovery phrase").types(&words);
    for _ in 0..2 {
        at.says("Type `have`, `lost` or `hands`: ").types("lost");
    }
    at.says("Type yes to go on").types("yes");
    let said = at.ends_within(Duration::from_secs(180)).1;
    assert!(
        !said.contains(":secrets") && !said.contains("your secrets"),
        "{said}"
    );
    assert!(!said.contains("could not read all"), "{said}");
    assert!(
        said.contains("\"laptop\"")
            && said.contains("\"desktop\" may have used your vaults before you removed them.")
            || said.contains("\"laptop\" may have used your vaults before you removed them."),
        "{said}"
    );
    lists(&new, "db-password\n", &[&relay, &new]);
    let said = lists(&new, "github-token\n", &[&relay, &new]);
    assert!(said.contains("Secrets are off on this device"), "{said}");
    assert!(said.contains("brought along by this device"), "{said}");
    let to_do = new.cli(&["secret", "removed"]);
    let revoke = format!("\n     bao token revoke -accessor {ACCESSOR}\n");
    assert!(to_do.contains(&revoke), "{to_do}");
    // The laptop added these and ran none.
    assert!(
        to_do.contains("2. Change every value that its login could read.")
            && to_do.contains("\n     db-password: mount secret, path db, field token\n")
            && to_do.contains("a person says so at a terminal: cordelia secret removed"),
        "{to_do}"
    );
}

/// How many things `device` keeps of what its person's other devices used at a
/// vault.
fn seen_of_others(device: &Node) -> i64 {
    let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY;
    let db = device.data_dir().join("cordelia.db");
    let db = rusqlite::Connection::open_with_flags(db, flags).unwrap();
    db.busy_timeout(Duration::from_secs(10)).unwrap();
    let count = "SELECT COUNT(*) FROM secret_devices WHERE length(device) = 32";
    db.query_row(count, [], |row| row.get(0)).unwrap()
}

/// **A removal says what to end and what to change, and the device where the person made
/// it reminds them until they say that all is done** (rules 9 and 10, S4).
/// `remove-device` ends with it, the status there holds it in amber, and one command
/// shows what to do, the login to end and the names to change, and takes the yes: here
/// on a device where secrets are off, and across a restart of its node, before the yes
/// and after. A name that the device deleted before is among them, with where its value
/// is. With no terminal, or without a yes, it goes on. Another device shows the same
/// list, asks nothing and holds nothing. Before the removal nothing is said.
#[test]
fn a_removal_says_what_to_do_and_reminds_where_it_was_made_until_a_yes() {
    let relay = relay_started();
    let ((laptop, _vault), (desktop, vault), words) = two_devices(&relay);
    let mut tablet = device_started("tablet", &relay);
    common::adds(&laptop, &tablet, "tablet");
    let all = [&relay, &laptop, &desktop, &tablet];
    has_applied(&tablet, 1, &all);
    vault.has("secret/github", serde_json::json!({ "token": VALUE }));
    lists(&desktop, "github-token\n", &all);
    desktop.cli(&run_of("true"));
    vault.has("secret/old", serde_json::json!({ "token": VALUE }));
    adds(&desktop, "old-token", "old");
    for device in [&laptop, &tablet] {
        lists(device, "old-token\n", &all);
    }
    let mut at = desktop.at_terminal(&["secret", "rm", "old-token"]);
    at.says("from all your devices").types("yes");
    at.done();
    let to_do = ["secret", "removed"];
    for device in [&laptop, &tablet] {
        // The login of each other device, and the name that ran on the desktop.
        let of_others = 2 + i64::from(device.data_dir() == tablet.data_dir());
        wait_for("what the desktop used is seen", &all, 60, || {
            (seen_of_others(device) == of_others).then_some(())
        });
        assert!(
            device
                .cli(&to_do)
                .contains("This device knows of nothing to do.")
        );
        let status = device.cli(&["status"]);
        assert!(!is_about_secrets(&status), "{status}");
    }

    let mut at = tablet.at_terminal(&["remove-device", &key_of(&desktop)]);
    // It was added since the last change, which so does not list it.
    at.says("Type list to list this machine").types("list");
    at.says("Make this change?").says("Type yes to go on");
    at.types("yes").says(common::ASKS_THE_PHRASE).types(&words);
    at.says("The change is made")
        .says("\"desktop\" may have used your vaults before you removed it.")
        .says("run cordelia secret removed.")
        .says("Do that first, in another terminal if this one waits.");
    drop(at);
    has_applied(&laptop, 2, &[&relay, &laptop, &tablet]);
    let holds = |device: &Node| {
        let said: serde_json::Value =
            serde_json::from_str(&device.cli(&["status", "--json"])).unwrap();
        let holds = said["holds"].as_array().unwrap().clone();
        let held = holds
            .into_iter()
            .find(|one| one["what"] == "secrets_removed_device");
        (held, device.cli(&["status"]))
    };
    for again in [false, true] {
        if again {
            tablet.stop();
            tablet.start();
            wait_for("healthy", &[&tablet], 30, || healthy(&tablet));
        }
        let (held, status) = holds(&tablet);
        let held = held.unwrap_or_else(|| panic!("{status}"));
        assert_eq!(
            (&held["level"], &held["acts"], &held["command"]),
            (
                &serde_json::json!("amber"),
                &serde_json::json!("you"),
                &serde_json::json!("cordelia secret removed")
            )
        );
        let line = status.lines().find(|line| line.starts_with("  Secrets:"));
        assert!(
            line.is_some_and(|line| line.contains("\"desktop\" may have used your vaults")),
            "{status}"
        );
    }
    let (held, status) = holds(&laptop);
    assert!(held.is_none() && !status.contains("Secrets:"), "{status}");
    for (device, also, ends) in [
        (
            &tablet,
            "\"laptop\"",
            "a person says so at a terminal: cordelia secret removed",
        ),
        // The laptop has the same login, and says that it is its own.
        (
            &laptop,
            "This is also the login of this device.",
            "Only the device where you removed it can remind you.",
        ),
    ] {
        let says = device.cli(&to_do);
        for one in [
            "1. End every login of that device.",
            &format!("-accessor {ACCESSOR}\n"),
            "Look at each login before you end it: run its line with lookup in place of revoke.",
            "\n     github-token: mount secret, path github, field token\n",
            "\n     old-token: mount secret, path old, field token",
            also,
            ends,
        ] {
            assert!(says.contains(one), "{one}\n{says}");
        }
    }
    // At a terminal too, the other device asks nothing.
    let said = laptop.at_terminal(&to_do).done();
    assert!(!said.contains("Type yes"), "{said}");
    let answers = |typed: &str| {
        let mut at = tablet.at_terminal(&to_do);
        at.says("Has every login of ")
            .says("\"desktop\" ended, and is every value that it could read changed?")
            .says("Type yes, or anything else to be reminded again: ")
            .types(typed);
        at.done()
    };
    assert!(answers("").contains("This device goes on reminding you."));
    assert!(holds(&tablet).0.is_some());
    assert!(answers("yes").contains("This device reminds you of it no more."));
    tablet.stop();
    tablet.start();
    wait_for("healthy", &[&tablet], 30, || healthy(&tablet));
    assert!(holds(&tablet).0.is_none());
    let said = tablet.cli(&to_do);
    assert!(
        said.contains("This device knows of nothing to do."),
        "{said}"
    );
    // It has its own login still, and its name runs.
    laptop.cli(&run_of("true"));
}

/// **A device of the version before says nothing of the names** (rule 8; decision
/// 2026-12-24 (no clean break)): v0.2.0-beta.1 as `CORDELIA_TEST_BINARY_BETA_1`,
/// beside one that has them, before a change of the person's devices and after,
/// also where that is made on the older device. It counts no name that it cannot
/// show, in `status`, `devices`, `sync status` and at the prompt of a removal.
/// The newer device keeps its names through both changes. And what it used at a
/// vault is nothing to the older one, which removes it at last: the list of what
/// to do there (rule 9) is for a newer version to show.
#[test]
fn a_device_of_beta_1_says_nothing_of_the_names_of_secrets() {
    let Some(beta) = binary_beta_1() else {
        return;
    };
    let relay = relay_started();
    let (laptop, _vault) = with_a_secret(runs(a_device_of(Some(relay.p2p))));
    let words = makes_a_phrase(&laptop, "laptop");
    let mut older = node_run_by(beta, "desktop", relay.p2p);
    older.start();
    let all = [&relay, &laptop, &older];
    wait_for("healthy", &all, 30, || healthy(&older));
    let is_older = older.cli(&["--version"]);
    assert!(is_older.contains("0.2.0-beta.1"), "{is_older}");
    common::adds(&laptop, &older, "desktop");
    has_applied(&older, 1, &all);
    // Both sync a folder, so that what the older device hears is seen.
    let folder_of = |device: &Node| {
        let notes = device.home().join("notes");
        std::fs::create_dir_all(&notes).unwrap();
        let memory = claude_folder(&device.home(), &notes);
        let claude = device.home().join(".claude").display().to_string();
        device.cli(&["sync", "claude", "--dir", &claude]);
        device.cli(&["sync", "map", notes.to_str().unwrap(), "lab"]);
        std::fs::create_dir_all(&memory).unwrap();
        memory
    };
    let (here, there) = (folder_of(&laptop), folder_of(&older));
    let says_nothing = |file: &str| {
        // What the newer device writes after the names came to the relay
        // reaches the older one: so it had its turn at them too.
        wait_for("a relay has the names", &all, 60, || {
            (!laptop.cli(&["secret", "list"]).contains("No relay has")).then_some(())
        });
        std::fs::write(here.join(file), "a memory\n").unwrap();
        wait_for("the older device has the file", &all, 90, || {
            there.join(file).exists().then_some(())
        });
        let mut said: Vec<String> = [
            &["status"][..],
            &["status", "--json"],
            &["devices"],
            &["sync", "status"],
            &["channels"],
        ]
        .iter()
        .map(|args| older.cli(args))
        .collect();
        let mut at = older.at_terminal(&["remove-device", &key_of(&laptop)]);
        // Before the first change, the older device is in none.
        if at.says_one_of(&["Type yes to go on", "Type list to list this machine"]) == 1 {
            at.types("list").says("Type yes to go on");
        }
        at.types("no");
        said.push(at.done());
        for said in said {
            assert!(!said.contains("cannot be shown"), "{said}");
            assert!(!is_about_secrets(&said), "{said}");
        }
        assert_eq!(person_of(&older)["names_not_shown"], 0);
        lists(&laptop, "github-token\n", &all);
        laptop.cli(&run_of("true"));
    };
    says_nothing("one.md");
    let mut at = renews(&laptop, &["stays"], &words);
    at.says("The change is made");
    drop(at);
    has_applied(&older, 2, &all);
    says_nothing("two.md");
    let mut at = renews(&older, &[], &words);
    at.says("The change is made");
    drop(at);
    has_applied(&laptop, 3, &all);
    says_nothing("three.md");
    let mut at = common::removes(&older, &key_of(&laptop), &[], &words);
    at.says("The change is made");
    let said = at.hears_for(Duration::from_secs(5));
    assert!(!is_about_secrets(said), "{said}");
    drop(at);
    for args in [&["status"][..], &["status", "--json"], &["devices"]] {
        let said = older.cli(args);
        assert!(!is_about_secrets(&said), "{said}");
    }
    assert_eq!(person_of(&older)["names_not_shown"], 0);
}

/// What `device` holds as the value `github-token` of the native lock, as the
/// phrase opens it. Its node may be running.
fn native_value(device: &Node, phrase: &cordelia_crypto::phrase::Phrase) -> Option<String> {
    use cordelia_crypto::native_lock::Native;
    let db = cordelia_storage::db::open(&device.data_dir().join("cordelia.db")).unwrap();
    let record = cordelia_api::native_lock::record(&db, NATIVE).unwrap()?;
    let value = Native::read(&phrase.public_key().unwrap(), NATIVE, &record).unwrap();
    let said = value.open(&phrase.opener().unwrap()).unwrap();
    Some(String::from_utf8(said.to_vec()).unwrap())
}

const NATIVE: &str = "value/github-token";

/// **A value that Cordelia keeps itself reaches every device through a relay, and
/// what a thief puts in its place takes it from none** (decision 2026-12-22
/// (native lock), rule 4; T35), with real nodes: each judges it by the time that
/// the relay agreed to in the handshake. The thief has a device
/// of the person's, and a copy of the key of the one that set the value. So the
/// relay loses the entry that had it. The device that set it writes it again above
/// that, and the thief's own device takes it back too, once it runs Cordelia as it
/// is. The value goes along when that device is removed. No command sets one yet: the test writes in
/// the store of a node that is stopped, as `cordelia secret set` will by its node.
#[test]
fn a_native_value_stays_on_every_device_whatever_a_thief_sends() {
    use cordelia_api::native_lock::{Kept, When, keep};
    use cordelia_core::protocol::{SECRET_ASKS_NOTHING, SECRET_KEEPER_TPM};
    use cordelia_crypto::entry::{Entry, Inside, Value};
    use cordelia_crypto::identity::NodeIdentity;
    use cordelia_crypto::native_lock::{Native, Opener, Whose, Word};
    use cordelia_storage::entries;

    let relay = relay_started();
    let with_secrets_on = |name: &'static str| {
        let mut device = node(name, "personal", Some(relay.p2p));
        configured(&device, "[secrets]\nenabled = true\n");
        device.start();
        wait_for("healthy", &[&device], 30, || healthy(&device));
        device
    };
    let mut laptop = with_secrets_on("laptop");
    let words = makes_a_phrase(&laptop, "laptop");
    let desktop = with_secrets_on("desktop");
    common::adds(&laptop, &desktop, "desktop");
    let mut tablet = with_secrets_on("tablet");
    common::adds(&laptop, &tablet, "tablet");
    let phrase = cordelia_crypto::phrase::Phrase::parse(&words).unwrap();
    let of = |device: &Node| {
        let data = device.data_dir();
        (
            cordelia_storage::db::open(&data.join("cordelia.db")).unwrap(),
            NodeIdentity::from_file(&data.join("identity.key")).unwrap(),
        )
    };

    laptop.stop();
    let (db, own) = of(&laptop);
    let now = chrono::Utc::now().timestamp();
    let when = When {
        now,
        agreed: Some(now),
    };
    let (signing, by_phrase) = (phrase.signing_key().unwrap(), phrase.opener().unwrap());
    let date = now as u64;
    let its_word = Word::by(&signing, date, Whose::ThePhrase, &by_phrase.public_key());
    let of_the_phrase = Opener::record(&its_word, &by_phrase.signed_kem_key().unwrap()).unwrap();
    let to = [Opener::read(&signing.public_key(), "opener/phrase", &of_the_phrase).unwrap()];
    let (opener, key) = (NodeIdentity::generate().unwrap(), own.public_key());
    let whose = Whose::Device {
        key,
        keeper: SECRET_KEEPER_TPM,
        asks: SECRET_ASKS_NOTHING,
    };
    let word = Word::by(&signing, date, whose, &opener.public_key());
    let value = Native::set(&opener, &word, NATIVE, date, VALUE.as_bytes(), &to).unwrap();
    for (name, record) in [("opener/phrase", of_the_phrase), (NATIVE, value)] {
        let kept = keep(&db, &own, name, record, when).unwrap();
        assert_eq!(kept, Kept::Yes, "{name}");
    }
    let secret = cordelia_api::native_lock::channel_secret(&db).unwrap();
    drop(db);
    laptop.start();
    let all = [&relay, &laptop, &desktop, &tablet];
    for device in [&desktop, &tablet] {
        wait_for("the value is there", &all, 90, || {
            native_value(device, &phrase).filter(|said| said == VALUE)
        });
    }

    // The tablet's store is given junk that the laptop's key signed, and so sends
    // it. The relay keeps that in the place of the laptop's own.
    tablet.stop();
    let (db, _) = of(&tablet);
    let inside = Inside {
        name: NATIVE.into(),
        value: Value::Other(b"junk".to_vec()),
        chain: Some(Vec::new()),
    };
    let junk = Entry::seal(&secret, &own, 2, &inside).unwrap();
    let junk = junk.check().unwrap();
    let stored = entries::store(&db, &junk, now).unwrap();
    assert_eq!(stored, entries::Outcome::Stored);
    assert_eq!(native_value(&tablet, &phrase), None);
    drop(db);
    tablet.start();
    let all = [&relay, &laptop, &desktop, &tablet];
    wait_for("the tablet has the value again", &all, 120, || {
        native_value(&tablet, &phrase).filter(|said| said == VALUE)
    });
    // The laptop wrote above what its key had signed.
    let (db, _) = of(&laptop);
    let mine = entries::author_entry(&db, &junk.channel, &junk.slot, &key);
    let mine = mine.unwrap().unwrap().entry.rev;
    assert_eq!(mine, 3);
    drop(db);
    for device in [&laptop, &desktop] {
        assert_eq!(native_value(device, &phrase).as_deref(), Some(VALUE));
        let status = device.cli(&["status"]);
        assert!(!is_about_secrets(&status), "{status}");
    }

    let mut at = common::removes(&laptop, &key_of(&tablet), &["stays"], &words);
    at.says("The change is made");
    drop(at);
    let left = [&relay, &laptop, &desktop];
    for device in [&laptop, &desktop] {
        has_applied(device, 2, &left);
        assert_eq!(native_value(device, &phrase).as_deref(), Some(VALUE));
    }
}
