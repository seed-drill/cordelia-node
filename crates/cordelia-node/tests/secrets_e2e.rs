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
else /usr/bin/env | /usr/bin/tr '\n' '\0' > "$at/env.$call"
fi
echo "$*" >> "$at/calls"
if [ -e "$at/waits.$call" ]; then echo $$ > "$at/pid"; exec /bin/sleep 600; fi
case "$call" in
login--no-print)
  /bin/stty -echo
  printf 'Token (will be hidden): ' >&2
  read -r token
  /bin/stty echo
  echo >&2
  if [ "$token" = wrong ]; then echo 'Error authenticating: permission denied' >&2; exit 2; fi
  umask 077
  printf %s "$token" > "$BAO_TOKEN_PATH.new"
  /bin/mv "$BAO_TOKEN_PATH.new" "$BAO_TOKEN_PATH"
  exit 0 ;;
kv-get)
  mount=${{4#-mount=}}
  call="kv-get/$mount/$6" ;;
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
        it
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
    for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        // SAFETY: it sets what this process does with a signal, and no more.
        unsafe { libc::signal(signal, libc::SIG_DFL) };
    }
}

/// A device that is set up, and not started, with a stand-in for its vault.
fn a_device() -> (Node, StandIn) {
    signals_as_for_a_person();
    let (device, vault) = (node("laptop", "personal", None), StandIn::new());
    configured(&device, &on_with(&vault, ""));
    (device, vault)
}

/// [`a_device`], started and logged in to its vault.
fn a_device_that_runs() -> (Node, StandIn) {
    let (mut device, vault) = a_device();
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

/// The files of a login that are there.
fn login_files(device: &Node) -> Vec<String> {
    let Ok(all) = std::fs::read_dir(device.data_dir().join("secrets")) else {
        return Vec::new();
    };
    let mut names: Vec<String> = all
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|name| name != "home")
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
/// CA file and the program, and runs `bao` in the closed environment, with
/// the terminal its own. It shows what the vault says of the token, keeps
/// it at a second yes, and prints none of it. The two files are this user's
/// alone, and the program's home stays empty.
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
    for shown in [ADDRESS, "team/one", ca.to_str().unwrap(), &bao] {
        at.says(shown);
    }
    at.says("Type yes to go on");
    assert_eq!(vault.calls(), [""; 0], "nothing runs before the yes");
    at.types("yes");
    at.says("Token (will be hidden):").types(TOKEN);
    at.says("default, reader").says("Type yes");
    assert_eq!(login_files(&device), ["work.token"]);
    at.types("yes");
    at.says("logged in to the vault work, until ");
    at.says("cordelia secret add <name> --vault work");
    at.says("cordelia secret names --session");
    let said = at.done();
    assert!(!said.contains("Invented"), "{said}");
    assert!(!said.contains('!'), "nothing to warn of: {said}");

    assert_eq!(login_files(&device), BOTH);
    let secrets = device.data_dir().join("secrets");
    assert_eq!(mode(&secrets), 0o700);
    assert_eq!(mode(&secrets.join("home")), 0o700);
    assert_eq!(std::fs::read_dir(secrets.join("home")).unwrap().count(), 0);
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

    let secrets = secrets.canonicalize().unwrap();
    let closed = {
        let secrets = secrets.display();
        let mut closed = vec![
            format!("BAO_ADDR={ADDRESS}"),
            format!("BAO_CACERT={}", ca.display()),
            "BAO_CONFIG_PATH=/dev/null".into(),
            "BAO_DISABLE_REDIRECTS=true".into(),
            "BAO_NAMESPACE=team/one".into(),
            format!("BAO_TOKEN_PATH={secrets}/work.token"),
            format!("HOME={secrets}/home"),
        ];
        closed.sort();
        closed
    };
    let of = |call: &str| -> Vec<String> {
        let as_given = device.data_dir().join("secrets").display().to_string();
        let real = secrets.display().to_string();
        vault
            .environment(call)
            .iter()
            .map(|var| var.replace(&as_given, &real))
            .collect()
    };
    assert_eq!(of("login--no-print"), closed);
    assert_eq!(of("token-lookup"), closed);
    assert_eq!(
        vault.calls(),
        ["login -no-print", "token lookup -format=json"]
    );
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
        assert_eq!(said.matches("\n! ").count(), 1, "{said}");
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

    // Ctrl-C, or another signal, at the second question, and while `bao`
    // asks for the token.
    vault.says_of_the_token(&["reader"], &[]);
    for signal in ["INT", "TERM", "HUP"] {
        let mut at = begun();
        at.types(TOKEN);
        at.says("says this of the token").says("Type yes");
        assert_eq!(login_files(&device), ["work.token"]);
        kill(signal, at.pid());
        let (status, said) = at.ends_with_status_within(Duration::from_secs(30));
        let number = [("INT", 2), ("TERM", 15), ("HUP", 1)];
        let number = number.iter().find(|(name, _)| *name == signal).unwrap().1;
        assert_eq!(status, Some(128 + number), "{signal}: {said}");
        nothing_is_left(signal);

        let at = begun();
        kill(signal, at.pid());
        let (status, said) = at.ends_with_status_within(Duration::from_secs(30));
        assert!(status.is_some_and(|code| code != 0), "{signal}: {said}");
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
        // A no leaves them as they are.
        let before = login_files(&device);
        let mut at = device.at_terminal(&["secret", "login", "work"]);
        at.says("Type yes").types("no");
        at.refused();
        assert_eq!(login_files(&device), before);
        logs_in(&device);
        assert_eq!(login_files(&device), BOTH);
        assert_eq!(std::fs::read_to_string(&token).unwrap(), TOKEN);
    }

    // One that ended: a life of one second.
    device.cli(&["secret", "logout", "work"]);
    vault.says_of_the_token(&["reader"], &[("ttl", serde_json::json!(1))]);
    logs_in(&device);
    std::thread::sleep(Duration::from_secs(2));
    vault.says_of_the_token(&["reader"], &[]);
    logs_in(&device);
    assert_eq!(login_files(&device), BOTH);

    // A link, in the place of either file.
    let real = device.dir.path().join("real");
    for path in [&token, &login] {
        std::fs::rename(path, &real).unwrap();
        std::os::unix::fs::symlink(&real, path).unwrap();
        vault.calls();
        let at = device.at_terminal(&["secret", "login", "work"]);
        let said = at.refused_within(Duration::from_secs(30));
        assert!(said.contains("is a link, or is not a file"), "{said}");
        assert!(said.contains(path.to_str().unwrap()), "{said}");
        assert_eq!(vault.calls(), [""; 0]);
        assert!(path.is_symlink());
        std::fs::remove_file(path).unwrap();
        std::fs::rename(&real, path).unwrap();
    }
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
        assert_eq!(vault.calls(), ["token revoke -self"], "{configuration}");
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
    let said = device.refused(&["secret", "logout", "work"]);
    assert!(
        said.contains("is not logged in to the vault work"),
        "{said}"
    );
}

/// Where the vault does not end the login, `secret logout` takes the files
/// away all the same, and says that the login lives there until it ends,
/// with its accessor (rule 2). Where anything does not agree with what the
/// login was made with, it asks nothing of any vault.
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

    logs_in(&device);
    vault.answers(
        "token-revoke",
        "",
        "Get \"https://vault.example.org\": EOF",
        2,
    );
    let (said, calls) = logs_out();
    assert!(
        said.contains(&format!("did not answer at {ADDRESS}")),
        "{said}"
    );
    assert!(said.contains(&revoke), "{said}");
    assert_eq!(calls, ["token revoke -self"]);

    logs_in(&device);
    let ended = "Error revoking token: Error making API request.\n\nURL: PUT \
                 https://vault.example.org:8200/v1/auth/token/revoke-self\nCode: 403. \
                 Errors:\n\n* permission denied\n";
    vault.answers("token-revoke", "", ended, 2);
    let (said, _) = logs_out();
    assert!(said.contains("it had ended"), "{said}");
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
            said.contains("[secrets]") && said.contains("enabled = true"),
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
    std::fs::create_dir_all(device.data_dir().join("secrets/home")).unwrap();
    std::fs::write(device.data_dir().join("secrets/home/.bao"), "x").unwrap();
    let said = device
        .at_terminal(&login)
        .refused_within(Duration::from_secs(30));
    assert!(said.contains("must be an empty folder"), "{said}");
    assert_eq!(vault.calls(), [""; 0]);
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
    assert!(none.contains("This device has no secrets."), "{none}");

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
    assert!(lines[github + 2].ends_with("not used yet"), "{list}");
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

    let said = device.cli(&["secret", "rm", "pin"]);
    assert!(
        said.contains("Removed the name pin from this device."),
        "{said}"
    );
    let said = device.refused(&["secret", "rm", "pin"]);
    assert!(said.contains("No secret has that name."), "{said}");
    assert!(!device.cli(&["secret", "list"]).contains("pin"));

    // The value is nowhere: not in what was printed, and in no file of the
    // device's, its log and its database among them.
    for value in [VALUE, "1234567"] {
        assert!(!outputs.contains(value), "{outputs}");
    }
    device.stop();
    assert_eq!(
        files_containing(device.dir.path(), VALUE),
        [PathBuf::new(); 0]
    );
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
    assert!(refused("a", "a").contains("is KV version 1"));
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
            .contains("This device has no secrets.")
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
    device.cli(&["secret", "rm", "one"]);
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
