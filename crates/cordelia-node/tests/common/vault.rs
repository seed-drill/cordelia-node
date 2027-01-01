//! A program in the place of `bao`, which reads a vault (decision 2026-12-22 (secrets)): it
//! answers from files that a test wrote, and asks for a token at the terminal as `bao` does.
//!
//! Every name, token and value here is invented.

// Each test uses a different part of this.
#![allow(dead_code)]

use std::path::PathBuf;
use std::process::{Command, Stdio};

use super::*;

/// The token that a person types, as `bao` keeps it.
pub const TOKEN: &str = "s.InventedTokenInvented01";

/// An accessor, as OpenBao makes them.
pub const ACCESSOR: &str = "6YFGRzJWW2GbCiimOinppJC5";

pub const ADDRESS: &str = "https://vault.example.org:8200";

/// A program in the place of `bao`: it writes down each call, with its
/// arguments and its whole environment, and answers from files.
pub struct StandIn {
    pub dir: tempfile::TempDir,
}

impl StandIn {
    pub fn new() -> Self {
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
    pub fn ends_what_it_revokes(&self, ends: bool) {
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

    pub fn bao(&self) -> PathBuf {
        self.dir.path().join("bao")
    }

    pub fn answers(&self, call: &str, out: &str, err: &str, code: i32) {
        let to = self.dir.path().join("answers").join(call);
        std::fs::create_dir_all(to.parent().unwrap()).unwrap();
        for (end, text) in [("out", out), ("err", err), ("code", &code.to_string())] {
            std::fs::write(to.with_extension(end), text).unwrap();
        }
    }

    /// What the vault answers for a lookup of the token: a service token
    /// with these policies, an orphan, for an hour, but for `changes`.
    pub fn says_of_the_token(&self, policies: &[&str], changes: &[(&str, serde_json::Value)]) {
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
    pub fn calls(&self) -> Vec<String> {
        let path = self.dir.path().join("calls");
        let calls = std::fs::read_to_string(&path).unwrap_or_default();
        let _ = std::fs::remove_file(path);
        calls.lines().map(String::from).collect()
    }

    /// The whole environment of the last call of that name.
    pub fn environment(&self, call: &str) -> Vec<String> {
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

impl StandIn {
    /// Keep `fields` at a path of a mount, as KV version 2 answers them.
    pub fn has(&self, at: &str, fields: serde_json::Value) {
        let answer = serde_json::json!({
            "data": { "data": fields, "metadata": { "version": 1 } }, "warnings": null,
        });
        self.answers(&format!("kv-get/{at}"), &answer.to_string(), "", 0);
    }
}

/// A device's configuration with `more` at its end: `[secrets]` and the
/// vaults.
pub fn configured(node: &Node, more: &str) {
    let config = std::fs::read_to_string(node.config()).unwrap();
    let own = config.split("\n[secrets").next().unwrap();
    std::fs::write(node.config(), format!("{own}\n{more}")).unwrap();
}

/// Secrets on, and the vault `work` read by the stand-in, with `more` of
/// its settings.
pub fn on_with(vault: &StandIn, more: &str) -> String {
    format!(
        "[secrets]\nenabled = true\n\n[secrets.vaults.work]\naddress = \"{ADDRESS}\"\nbao = \
         \"{}\"\n{more}",
        vault.bao().display()
    )
}

/// Log in at a terminal, with a yes to each question.
pub fn logs_in(device: &Node) -> String {
    let mut at = device.at_terminal(&["secret", "login", "work"]);
    at.says("Type yes to go on").types("yes");
    at.says("Token (will be hidden):").types(TOKEN);
    at.says("says this of the token")
        .says("Type yes")
        .types("yes");
    at.done()
}
