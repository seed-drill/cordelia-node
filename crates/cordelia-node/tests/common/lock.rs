//! What the tests of the secrets that Cordelia keeps itself share (decision 2026-12-22 (native
//! lock)): a device with secrets on, and the commands of one whose chip is a stand-in
//! ([`super::chip`]).

// Each test uses a different part of this.
#![allow(dead_code)]

use std::io::Write;
use std::process::{Child, Command, Stdio};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use cordelia_crypto::identity::NodeIdentity;

use super::chip::StandInChip;
use super::*;

/// Start `command`, ask it `question`, and close its input.
pub fn asked(mut command: Command, question: &[u8]) -> Child {
    let mut process = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    process.stdin.take().unwrap().write_all(question).unwrap();
    process
}

/// Whether `bytes` have `secret` in them, as it is, in hex or in base64.
pub fn has(bytes: &[u8], secret: &[u8]) -> bool {
    let in_base64 = BASE64.encode(secret);
    let in_base64 = in_base64.trim_end_matches('=');
    [
        secret.to_vec(),
        hex::encode(secret).into_bytes(),
        // Without its last character, which says less than the others.
        in_base64[..in_base64.len() - 1].into(),
    ]
    .iter()
    .any(|form| bytes.windows(form.len()).any(|at| at == form))
}

/// A part of a question to the short process: its length, and its bytes.
pub fn part(bytes: &[u8]) -> Vec<u8> {
    [&(bytes.len() as u32).to_be_bytes()[..], bytes].concat()
}

/// The parts of what the short process answered: none where it gave a reason.
pub fn parts_of(answer: &[u8]) -> Vec<Vec<u8>> {
    let Some((0, mut rest)) = answer.split_first() else {
        return Vec::new();
    };
    let mut parts = Vec::new();
    while let Some((length, after)) = rest.split_first_chunk() {
        let (part, after) = after.split_at(u32::from_be_bytes(*length) as usize);
        parts.push(part.to_vec());
        rest = after;
    }
    assert_eq!(rest, b"");
    parts
}

/// A device with secrets on, which `relay` knows, started with `vars`.
pub fn with_secrets_on(name: &'static str, relay: &Node, vars: &[(&str, &str)]) -> Node {
    started_with_secrets_on(node(name, "personal", Some(relay.p2p)), vars)
}

/// `device`, with secrets on, started with `vars`.
pub fn started_with_secrets_on(mut device: Node, vars: &[(&str, &str)]) -> Node {
    let mut config = std::fs::read_to_string(device.config()).unwrap();
    config.push_str("[secrets]\nenabled = true\n");
    std::fs::write(device.config(), config).unwrap();
    device.start_given(vars);
    wait_for("healthy", &[&device], 30, || healthy(&device));
    device
}

/// `cordelia` with `args` on `device`, by the program at `program`, started with `vars`, with
/// `chip` in the place of the service.
pub fn with_the_chip(
    device: &Node,
    chip: &StandInChip,
    program: &str,
    vars: &[(&str, &str)],
    args: &[&str],
) -> Command {
    let own = device.command_for(vars, args);
    let arguments: Vec<&str> = own.get_args().map(|one| one.to_str().unwrap()).collect();
    let mut command = chip.in_the_place_of_the_service(program, &arguments);
    for (variable, value) in own.get_envs() {
        match value {
            Some(value) => command.env(variable, value),
            None => command.env_remove(variable),
        };
    }
    command
}

/// `cordelia secret setup` on `device` at a terminal, by the program at `program`, with `chip`
/// in the place of the service.
pub fn sets_up(
    device: &Node,
    chip: &StandInChip,
    program: &str,
    vars: &[(&str, &str)],
) -> AtTerminal {
    let command = with_the_chip(device, chip, program, vars, &["secret", "setup"]);
    AtTerminal::running(device.name, command, &[], None)
}

pub fn db_of(device: &Node) -> rusqlite::Connection {
    cordelia_storage::db::open(&device.data_dir().join("cordelia.db")).unwrap()
}

/// The opener whose seed `chip` was given last.
pub fn opener_of(chip: &StandInChip) -> NodeIdentity {
    let seed: [u8; 32] = chip.seeds().last().unwrap()[..].try_into().unwrap();
    NodeIdentity::from_seed(seed).unwrap()
}

/// The record of an opener of the person's own that opens unasked, by hand, as no version
/// makes one yet: the phrase `signs` for it. It stands for a device of theirs, and takes a place.
pub fn of_the_persons_own(signs: &NodeIdentity, n: u8) -> (String, Vec<u8>) {
    let own = NodeIdentity::from_seed([100 + n; 32]).unwrap();
    let key = own.public_key();
    let mut word = [&1u64.to_be_bytes()[..], &key, &[2, 9, 1], &key].concat();
    let label = cordelia_core::protocol::LABEL_OPENER;
    word.extend(signs.sign(&[label, &word].concat()));
    let record = [&[1][..], &word, &own.signed_kem_key().unwrap().to_bytes()].concat();
    let key = cordelia_crypto::bech32::encode_public_key(&key).unwrap();
    (format!("opener/{key}/1"), record)
}

/// Put `record` in the store under `name`, as an entry that came from a relay does.
pub fn plants(
    db: &rusqlite::Connection,
    own: &NodeIdentity,
    name: &str,
    record: Vec<u8>,
    now: i64,
) -> bool {
    use cordelia_crypto::entry::{Entry, Inside, Value};
    use cordelia_storage::entries::{self, Outcome};
    let secret = cordelia_api::native_lock::channel_secret(db).unwrap();
    let inside = Inside {
        name: name.into(),
        value: Value::Other(record),
        chain: Some(Vec::new()),
    };
    let entry = Entry::seal(&secret, own, 1, &inside).unwrap();
    let entry = entry.check().unwrap();
    entries::store(db, &entry, now).unwrap() == Outcome::Stored
}

/// The processes that `pid` started, with the command line of each.
pub fn started_by(pid: u32) -> Vec<(u32, String)> {
    let of = Command::new("ps")
        .args(["-o", "pid=,args=", "--ppid", &pid.to_string()])
        .output()
        .unwrap();
    let said = String::from_utf8(of.stdout).unwrap();
    let one = |line: &str| {
        let (pid, args) = line.trim().split_once(' ')?;
        Some((pid.parse().ok()?, args.trim().to_string()))
    };
    said.lines().filter_map(one).collect()
}
