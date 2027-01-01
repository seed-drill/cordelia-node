//! `cordelia secret setup` and the short process that has an opener's seed (decision
//! 2026-12-22 (native lock), rule 2), as whole processes. The chip is a stand-in in the place
//! of systemd's service ([`common::chip`]). The real service, with a software chip, is
//! tested in a virtual machine.
#![cfg(target_os = "linux")]

mod common;

use std::io::{Read, Write};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use common::chip::{Does, StandInChip};
use common::*;
use cordelia_api::native_lock::setup::its_block;
use cordelia_api::native_lock::{Kept, When, keep, openers, record};
use cordelia_crypto::identity::{NodeIdentity, SignedKemKey};
use cordelia_crypto::native_lock::{Native, NotOpened, Opener};
use cordelia_crypto::phrase::Phrase;

/// Start `command`, ask it `question`, and close its input.
fn asked(mut command: Command, question: &[u8]) -> Child {
    let mut process = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    process.stdin.take().unwrap().write_all(question).unwrap();
    process
}

/// Whether `bytes` have `seed` in them, as it is, in hex or in base64.
fn has(bytes: &[u8], seed: &[u8]) -> bool {
    [
        seed.to_vec(),
        hex::encode(seed).into_bytes(),
        // Without its last character, which says less than the others.
        BASE64.encode(seed).as_bytes()[..42].to_vec(),
    ]
    .iter()
    .any(|form| bytes.windows(form.len()).any(|at| at == form))
}

/// **The process that has a seed cannot be dumped or attached to, and says nothing of the
/// seed** (rule 2): not in its answer, and not beside it. It is seen while the stand-in holds
/// the answer, so while the seed is there. A plain program in the same place can be dumped:
/// so it is the guard, and not the namespace. What it answers makes an opener, and the seed
/// of that is the one that the chip has.
#[test]
fn the_process_that_has_the_seed_is_guarded_and_tells_nothing_of_it() {
    let chip = StandInChip::that(Does::as_a_chip());
    chip.holds_its_answers();
    let plain = chip.in_the_place_of_the_service("sleep", &["60"]);
    let mut plain = asked(plain, b"");
    let process = asked(
        chip.in_the_place_of_the_service(BIN, &["secret", "seed"]),
        b"make",
    );
    let question = chip.was_asked(1).remove(0);
    let is_guarded = guarded(process.id());
    let plain_is = guarded(plain.id()).0;
    let _ = plain.kill();
    let _ = plain.wait();
    chip.goes_on();
    let ended = process.wait_with_output().unwrap();
    assert_eq!(is_guarded, (true, "1 1".to_string()));
    assert!(!plain_is);

    // Nothing here prints what it wrote: it is what the test asks about.
    assert!(ended.status.success());
    let seed: [u8; 32] = chip.seeds()[0][..].try_into().unwrap();
    assert!(
        has(question.to_string().as_bytes(), &seed),
        "the search finds it"
    );
    assert!(!has(&ended.stdout, &seed) && !has(&ended.stderr, &seed));
    let answer: serde_json::Value = serde_json::from_slice(&ended.stdout).unwrap();
    let bytes = |part: &str| hex::decode(answer["made"][part].as_str().unwrap()).unwrap();
    let opener = NodeIdentity::from_seed(seed).unwrap();
    assert_eq!(bytes("key"), opener.public_key());
    let kem = SignedKemKey::from_bytes(&bytes("kem")).unwrap();
    assert!(kem.key_of(&opener.public_key()).is_some());
    assert_eq!(chip.connections(), 2);
}

/// **One alarm ends it where the chip gives no answer,** also where the program that started
/// it had the alarm ignored and held back: else a person would wait for ever, since whoever
/// starts it has no time of its own (rule 2).
#[test]
fn a_chip_that_gives_no_answer_ends_the_process_by_its_alarm() {
    let chip = StandInChip::that(Does::as_a_chip());
    chip.holds_its_answers();
    let mut command = chip.in_the_place_of_the_service(BIN, &["secret", "seed"]);
    // SAFETY: both are safe between a fork and an exec, and each is given what is whole.
    unsafe {
        command.pre_exec(|| {
            libc::signal(libc::SIGALRM, libc::SIG_IGN);
            let mut alarm: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut alarm);
            libc::sigaddset(&mut alarm, libc::SIGALRM);
            libc::sigprocmask(libc::SIG_BLOCK, &alarm, std::ptr::null_mut());
            Ok(())
        });
    }
    let began = Instant::now();
    let mut process = asked(command, b"make");
    chip.was_asked(1);
    let ended = loop {
        if let Some(ended) = process.try_wait().unwrap() {
            break ended;
        }
        if began.elapsed() > Duration::from_secs(20) {
            let _ = process.kill();
            let _ = process.wait();
            panic!("no alarm ended it");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(ended.signal(), Some(libc::SIGALRM));
    assert!(began.elapsed() >= Duration::from_secs(9));
    let mut said = Vec::new();
    process
        .stdout
        .take()
        .unwrap()
        .read_to_end(&mut said)
        .unwrap();
    assert_eq!(said, b"");
    assert_eq!(chip.connections(), 1);
}

/// It answers one question, and takes no other. No help shows it.
#[test]
fn the_short_process_answers_nothing_else() {
    for question in [&b""[..], b"open", b"make ", &[b'm'; 100_000]] {
        let mut process = Command::new(BIN)
            .args(["secret", "seed"])
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let _ = process.stdin.take().unwrap().write_all(question);
        let ended = process.wait_with_output().unwrap();
        assert_eq!(ended.status.code(), Some(1));
        assert_eq!(ended.stdout, b"");
    }
    let help = Command::new(BIN)
        .args(["secret", "--help"])
        .output()
        .unwrap();
    let help = String::from_utf8(help.stdout).unwrap();
    assert!(help.contains("logout"), "{help}");
    assert!(!help.contains("seed") && !help.contains("setup"), "{help}");
}

// ── `cordelia secret setup` ──────────────────────────────────────────

const TOKEN: &str = "value/github-token";
const VALUE: &[u8] = b"an invented value";

/// A device with secrets on, which `relay` knows, started with `vars`.
fn with_secrets_on(name: &'static str, relay: &Node, vars: &[(&str, &str)]) -> Node {
    started_with_secrets_on(node(name, "personal", Some(relay.p2p)), vars)
}

/// `device`, with secrets on, started with `vars`.
fn started_with_secrets_on(mut device: Node, vars: &[(&str, &str)]) -> Node {
    let mut config = std::fs::read_to_string(device.config()).unwrap();
    config.push_str("[secrets]\nenabled = true\n");
    std::fs::write(device.config(), config).unwrap();
    device.start_given(vars);
    wait_for("healthy", &[&device], 30, || healthy(&device));
    device
}

/// `cordelia secret setup` on `device` at a terminal, by the program at `program`, with `chip`
/// in the place of the service.
fn sets_up(device: &Node, chip: &StandInChip, program: &str, vars: &[(&str, &str)]) -> AtTerminal {
    let own = device.command_for(vars, &["secret", "setup"]);
    let arguments: Vec<&str> = own.get_args().map(|one| one.to_str().unwrap()).collect();
    let mut command = chip.in_the_place_of_the_service(program, &arguments);
    for (variable, value) in own.get_envs() {
        match value {
            Some(value) => command.env(variable, value),
            None => command.env_remove(variable),
        };
    }
    AtTerminal::running(device.name, command, &[], None)
}

fn db_of(device: &Node) -> rusqlite::Connection {
    cordelia_storage::db::open(&device.data_dir().join("cordelia.db")).unwrap()
}

/// The opener whose seed `chip` was given last.
fn opener_of(chip: &StandInChip) -> NodeIdentity {
    let seed: [u8; 32] = chip.seeds().last().unwrap()[..].try_into().unwrap();
    NodeIdentity::from_seed(seed).unwrap()
}

/// What `opener` reads of the value on `device`.
fn opens(device: &Node, phrase: &Phrase, opener: &NodeIdentity) -> Result<Vec<u8>, NotOpened> {
    let record = record(&db_of(device), TOKEN).unwrap().unwrap();
    let value = Native::read(&phrase.public_key().unwrap(), TOKEN, &record).unwrap();
    value.open(opener).map(|value| value.to_vec())
}

/// The opener on `device` whose key is that of `opener`.
fn named_on(device: &Node, opener: &NodeIdentity) -> Option<Opener> {
    let named = openers(&db_of(device)).unwrap().into_iter();
    let mut its = named.filter(|one| *one.word().opener() == opener.public_key());
    its.next()
}

/// The processes that `pid` started, with the command line of each.
fn started_by(pid: u32) -> Vec<(u32, String)> {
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

/// Send `signal` to the process of `node`, which this test started.
fn send(node: &Node, signal: libc::c_int) {
    let pid = node.child.as_ref().unwrap().id() as libc::pid_t;
    assert!(pid > 1);
    // SAFETY: a signal to one process that is this test's own.
    assert_eq!(unsafe { libc::kill(pid, signal) }, 0);
}

/// **`setup` on a first laptop, from end to end** (rules 2 and 3), with real nodes: the chip
/// first, then the relay, then the phrase, and the node keeps all of it. The command is
/// guarded, and so is the short process that it starts, which is the very program that runs,
/// also where an update has taken it from the disk meanwhile. The seed is in no file and in no
/// word of either. A `setup` that finds no relay stops before the phrase, and the opener that
/// was there still works.
#[test]
fn a_first_laptop_is_set_up_and_a_refused_setup_takes_nothing_from_it() {
    let mut relay = relay_started();
    let mut laptop = with_secrets_on("laptop", &relay, &[]);
    let words = makes_a_phrase(&laptop, "laptop");

    // The program is run from a second name of it, which goes while the command waits for its
    // node, before it starts the short process.
    let second = format!("cordelia-{}", std::process::id());
    let second = std::path::Path::new(BIN).with_file_name(second);
    std::fs::hard_link(BIN, &second).unwrap();
    let chip = StandInChip::that(Does::as_a_chip());
    chip.holds_its_answers();
    send(&laptop, libc::SIGSTOP);
    let mut at = sets_up(&laptop, &chip, second.to_str().unwrap(), &[]);
    wait_for("the command runs", &[], 20, || {
        let line = std::fs::read(format!("/proc/{}/cmdline", at.pid())).ok()?;
        let program = second.to_str().unwrap().as_bytes();
        line.starts_with(program).then_some(())
    });
    std::fs::remove_file(&second).unwrap();
    send(&laptop, libc::SIGCONT);

    chip.was_asked(1);
    let short = started_by(at.pid());
    assert_eq!(short.len(), 1, "{short:?}");
    assert_eq!(short[0].1, "cordelia secret seed");
    assert!(guarded(at.pid()).0 && guarded(short[0].0).0);
    chip.goes_on();
    at.says("No other device opens them.")
        .says("type your recovery phrase");
    at.types(&words);
    let said = at.done();
    assert!(said.contains("This device is set up."), "{said}");
    assert!(said.contains("A relay has it"), "{said}");

    let opener = opener_of(&chip);
    let block = its_block(&db_of(&laptop)).unwrap().unwrap();
    assert_eq!(block.key, opener.public_key());
    assert!(chip.gave(&block.block));
    let its = named_on(&laptop, &opener).expect("the opener counts");
    assert_eq!((its.word().keeper(), its.word().asks()), (1, 1));
    assert!(!has(said.as_bytes(), opener.seed()));
    for (file, bytes) in files_under(laptop.dir.path()) {
        assert!(!has(&bytes, opener.seed()), "{}", file.display());
    }

    // No relay: refused before the phrase, and nothing is changed.
    relay.stop();
    let before = record(&db_of(&laptop), "opener/phrase").unwrap();
    let said = sets_up(&laptop, &chip, BIN, &[]).refused_within(Duration::from_secs(300));
    assert!(said.contains("could not read any of your relays"), "{said}");
    assert!(!said.contains("recovery phrase"), "{said}");
    assert_eq!(chip.seeds().len(), 2);
    assert_eq!(its_block(&db_of(&laptop)).unwrap().unwrap(), block);
    assert_eq!(record(&db_of(&laptop), "opener/phrase").unwrap(), before);
    assert!(named_on(&laptop, &opener).is_some());
    laptop.stop();
}

/// **A second laptop opens what the first one set** (rule 3), with real nodes and a relay, where
/// its clock is four minutes behind: one that is behind by less than five is a clock that a
/// relay takes. Its words come a second after the first one's, and not four minutes before
/// them. The first one still opens the value, sealed again, and with the wrong phrase
/// nothing is done.
#[test]
fn a_second_laptop_whose_clock_is_behind_is_set_up() {
    let relay = relay_started();
    let mut laptop = with_secrets_on("laptop", &relay, &[]);
    let words = makes_a_phrase(&laptop, "laptop");
    let phrase = Phrase::parse(&words).unwrap();
    let chips = [0, 1].map(|_| StandInChip::that(Does::as_a_chip()));
    let sets = |device: &Node, chip: &StandInChip, vars: &[(&str, &str)], words: &str| {
        let mut at = sets_up(device, chip, BIN, vars);
        at.says("type your recovery phrase").types(words);
        at
    };
    let said = sets(&laptop, &chips[0], &[], &words).done();
    assert!(said.contains("This device is set up."), "{said}");
    let first = opener_of(&chips[0]);

    // As `cordelia secret set` is to do it, by the node of the laptop.
    laptop.stop();
    let (db, now) = (db_of(&laptop), chrono::Utc::now().timestamp());
    let to = openers(&db).unwrap();
    let word = *named_on(&laptop, &first).unwrap().word();
    let value = Native::set(&first, &word, TOKEN, now as u64, VALUE, &to).unwrap();
    let own = NodeIdentity::from_file(&laptop.data_dir().join("identity.key")).unwrap();
    let agreed = Some(now);
    let kept = keep(&db, &own, TOKEN, value, When { now, agreed }).unwrap();
    assert_eq!(kept, Kept::Yes);
    drop(db);
    laptop.start();

    let dir = tempfile::tempdir().unwrap();
    let clock = clock_behind(dir.path(), 240);
    let behind = [("LD_PRELOAD", clock.as_str())];
    let desktop = with_secrets_on("desktop", &relay, &behind);
    adds(&laptop, &desktop, "desktop");
    let all = [&relay, &laptop, &desktop];
    let own = fingerprint_words(&laptop);

    let another = a_phrase_of_words_that_nothing_else_says();
    let said = sets(&desktop, &chips[1], &behind, &another).refused();
    assert!(
        said.contains("not the one that this device is under"),
        "{said}"
    );
    assert_eq!(its_block(&db_of(&desktop)).unwrap(), None);

    // The command has the node read the relay first: nothing is waited for here.
    let said = sets(&desktop, &chips[1], &behind, &words).done();
    assert!(
        said.contains(&own) && said.contains("opens 1 secret now"),
        "{said}"
    );
    let second = opener_of(&chips[1]);
    assert_eq!(opens(&desktop, &phrase, &second).unwrap(), VALUE);
    let word = *named_on(&desktop, &second).unwrap().word();
    let of_the_first = *named_on(&desktop, &first).unwrap().word();
    assert_eq!(word.date(), of_the_first.date() + 1, "its clock is behind");
    wait_for("the laptop has the new seal", &all, 90, || {
        opens(&laptop, &phrase, &second).ok()
    });
    assert_eq!(opens(&laptop, &phrase, &first).unwrap(), VALUE);
}

/// The record of an opener of the person's own that opens unasked, by hand, as no version
/// makes one yet: the phrase `signs` for it. It stands for a device of theirs, and takes a place.
fn of_the_persons_own(signs: &NodeIdentity, n: u8) -> (String, Vec<u8>) {
    let own = NodeIdentity::from_seed([100 + n; 32]).unwrap();
    let key = own.public_key();
    let mut word = [&1u64.to_be_bytes()[..], &key, &[2, 9, 1], &key].concat();
    let label = cordelia_core::protocol::LABEL_OPENER;
    word.extend(signs.sign(&[label, &word].concat()));
    let record = [&[1][..], &word, &own.signed_kem_key().unwrap().to_bytes()].concat();
    let key = cordelia_crypto::bech32::encode_public_key(&key).unwrap();
    (format!("opener/{key}/1"), record)
}

/// **Seven others that open the secrets stop a `setup` before the phrase** (rule 3), and it
/// names them and what to do. And where the node's answer to the last call is lost, the command
/// says that it does not know what became of it: the node has done it, and a second run goes
/// through.
#[test]
fn a_setup_with_no_place_stops_before_the_phrase_and_one_with_no_answer_says_so() {
    let relay = relay_started();
    let mut laptop = with_secrets_on("laptop", &relay, &[]);
    let words = makes_a_phrase(&laptop, "laptop");
    let phrase = Phrase::parse(&words).unwrap();
    let chip = StandInChip::that(Does::as_a_chip());

    let lost = Answers::losing(
        &laptop,
        |_, _| {},
        |path| path.ends_with("/setup/keep").then_some(true),
    );
    let through = [("CORDELIA_DATA_DIR", lost.data_dir.to_str().unwrap())];
    let mut at = sets_up(&laptop, &chip, BIN, &through);
    at.says("type your recovery phrase").types(&words);
    let said = at.refused();
    assert!(
        said.contains("does not know if this device is set up now"),
        "{said}"
    );
    let first = its_block(&db_of(&laptop)).unwrap().unwrap();
    assert_eq!(first.key, opener_of(&chip).public_key());

    laptop.stop();
    let (db, now) = (db_of(&laptop), chrono::Utc::now().timestamp());
    let own = NodeIdentity::from_file(&laptop.data_dir().join("identity.key")).unwrap();
    let when = When {
        now,
        agreed: Some(now),
    };
    for n in 1..=7 {
        let (name, record) = of_the_persons_own(&phrase.signing_key().unwrap(), n);
        // The last one takes the eighth place, as where two devices were set up apart.
        let kept = match n {
            7 => plants(&db, &own, &name, record, now),
            _ => keep(&db, &own, &name, record, when).unwrap() == Kept::Yes,
        };
        assert!(kept, "{n}");
    }
    drop(db);
    laptop.start();
    wait_for("healthy", &[&laptop], 30, || healthy(&laptop));
    let said = sets_up(&laptop, &chip, BIN, &[]).refused_within(Duration::from_secs(150));
    assert!(
        said.contains("Seven other devices open your secrets"),
        "{said}"
    );
    assert!(said.contains("Run cordelia devices"), "{said}");
    assert!(!said.contains("recovery phrase"), "{said}");
    assert_eq!(its_block(&db_of(&laptop)).unwrap().unwrap(), first);
}

/// Put `record` in the store under `name`, as an entry that came from a relay does.
fn plants(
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

/// **Each relay that was not read is named, and at the end what to do about it** (rule 3): what
/// another device's opener is known by can be there alone. One of two is read here, and the
/// other is not there. That is enough to go on.
#[test]
fn a_relay_that_was_not_read_is_named_before_the_phrase_and_at_the_end() {
    let relay = relay_started();
    let away = format!("127.0.0.1:{}", free_port());
    let relays = [
        (format!("127.0.0.1:{}", relay.p2p), None),
        (away.clone(), None),
    ];
    let laptop = node_with_relays("laptop", "personal", &relays);
    let laptop = started_with_secrets_on(laptop, &[]);
    let words = makes_a_phrase(&laptop, "laptop");
    let chip = StandInChip::that(Does::as_a_chip());
    let mut at = sets_up(&laptop, &chip, BIN, &[]);
    at.says(&format!("could not read these relays to the end: {away}."));
    at.says("type your recovery phrase").types(&words);
    let said = at.done();
    assert!(said.contains("This device is set up."), "{said}");
    let at_the_end =
        "If another device then has no copy of a secret, run cordelia secret setup there.";
    assert!(said.contains(at_the_end), "{said}");
}

/// The words of the ID of `device`, as another device names it.
fn fingerprint_words(device: &Node) -> String {
    let key = cordelia_crypto::bech32::decode_public_key(&key_of(device)).unwrap();
    cordelia_crypto::fingerprint::shown(&key)
}

// ── With the real service, in a virtual machine ──────────────────────

/// Ask systemd's service, or what stands in its place at `service`, for `method`: its whole
/// answer, without the zero byte that ends it.
fn asks(service: &std::path::Path, method: &str, field: &str, given: &[u8]) -> serde_json::Value {
    let asked = serde_json::json!({
        "method": format!("io.systemd.Credentials.{method}"),
        "parameters": {
            "name": "cordelia-secrets", field: BASE64.encode(given), "scope": "user",
        },
    });
    let mut service = std::os::unix::net::UnixStream::connect(service).unwrap();
    let question = [asked.to_string().as_bytes(), b"\0"].concat();
    service.write_all(&question).unwrap();
    let (mut answer, mut byte) = (Vec::new(), [0]);
    while service.read(&mut byte).unwrap() == 1 && byte[0] != 0 {
        answer.push(byte[0]);
    }
    serde_json::from_slice(&answer).unwrap()
}

/// What `answer` is made of, with no value in it.
fn shape(answer: &serde_json::Value) -> serde_json::Value {
    match answer {
        serde_json::Value::Object(parts) => {
            let parts = parts.iter().map(|(name, part)| (name.clone(), shape(part)));
            serde_json::Value::Object(parts.collect())
        }
        serde_json::Value::String(_) => "text".into(),
        other => other.clone(),
    }
}

/// **The shipped program with systemd's own service and a chip** (rule 2), which is a program in
/// a virtual machine (`scripts/test-chip-vm.sh`, which says what each boot of it tries).
/// `CORDELIA_TEST_CHIP` says what is to be seen, `CORDELIA_TEST_CHIP_PROGRAM` where the
/// program is, and `CORDELIA_TEST_CHIP_BLOCK` the file that a block is kept in from one
/// boot to the next. Without them this does nothing, as in CI's shards of ignored tests.
///
/// Nothing that it prints is a seed. **What the service answers is held against what the
/// stand-in of the other tests answers:** where the two differ, those tests show nothing.
#[test]
#[ignore = "runs in the virtual machine of scripts/test-chip-vm.sh"]
fn on_a_machine_with_a_chip_of_its_own() {
    let Ok(to_be_seen) = std::env::var("CORDELIA_TEST_CHIP") else {
        return;
    };
    let given = |variable: &str| std::path::PathBuf::from(std::env::var_os(variable).unwrap());
    let kept = given("CORDELIA_TEST_CHIP_BLOCK");
    let service = std::path::Path::new("/run/systemd/io.systemd.Credentials");
    // The seed in the block of the file, and the key that it is to be of.
    let opened = || {
        let text = std::fs::read_to_string(&kept).unwrap();
        let (key, block) = text.split_once(' ').unwrap();
        (
            key.to_string(),
            asks(service, "Decrypt", "blob", &BASE64.decode(block).unwrap()),
        )
    };
    let opens = || {
        let (key, answer) = opened();
        let seed = BASE64
            .decode(answer["parameters"]["data"].as_str().unwrap())
            .unwrap();
        let opener = NodeIdentity::from_seed(seed.try_into().unwrap()).unwrap();
        assert_eq!(hex::encode(opener.public_key()), key);
        shape(&answer)
    };
    let refused = match to_be_seen.as_str() {
        "opens" => {
            println!("it opens: {}", opens());
            return;
        }
        "does not open" => {
            let (_, answer) = opened();
            println!("it does not open: {answer:?}", answer = shape(&answer));
            println!("the service says: {}", answer["error"]);
            assert!(answer["error"].is_string() && answer["parameters"]["data"].is_null());
            return;
        }
        "keeps" => None,
        "no library" => Some("This machine has a chip, but systemd cannot use it."),
        "no chip" => Some("This machine has no chip that Cordelia can use."),
        "no service" => Some("That needs systemd 256 or later."),
        "a stopped service" => Some("The chip did not keep what opens your secrets."),
        other => panic!("{other}"),
    };

    let program = given("CORDELIA_TEST_CHIP_PROGRAM");
    let relay = relay_run_by(program.clone());
    let mut laptop = node_run_by(program, "laptop", relay.p2p);
    let mut config = std::fs::read_to_string(laptop.config()).unwrap();
    config.push_str("[secrets]\nenabled = true\n");
    std::fs::write(laptop.config(), config).unwrap();
    laptop.start();
    wait_for("healthy", &[&laptop], 120, || healthy(&laptop));
    let words = makes_a_phrase(&laptop, "laptop");
    let mut at = laptop.at_terminal(&["secret", "setup"]);
    if let Some(why) = refused {
        let said = at.refused();
        println!("{said}");
        assert!(said.contains(why), "{why}");
        assert_eq!(its_block(&db_of(&laptop)).unwrap(), None);
        return;
    }
    at.says("type your recovery phrase").types(&words);
    let said = at.done();
    println!("{said}");
    assert!(said.contains("This device is set up."));
    let its = its_block(&db_of(&laptop)).unwrap().unwrap();
    println!(
        "kept with a key of the kind {}, in {} bytes",
        hex::encode(&its.block[..16]),
        its.block.len()
    );
    let text = format!("{} {}", hex::encode(its.key), BASE64.encode(&its.block));
    std::fs::write(&kept, text).unwrap();

    // The stand-in answers as the service does: to a seed, to its block, and to a block that
    // was damaged.
    let stand_in = StandInChip::that(Does::as_a_chip());
    for service in [service, &stand_in.service()] {
        let answer = asks(service, "Encrypt", "data", &[7; 32]);
        assert_eq!(
            shape(&answer),
            serde_json::json!({ "parameters": { "blob": "text" } })
        );
        let block = BASE64
            .decode(answer["parameters"]["blob"].as_str().unwrap())
            .unwrap();
        let answer = asks(service, "Decrypt", "blob", &block);
        assert_eq!(
            shape(&answer),
            serde_json::json!({ "parameters": { "data": "text" } })
        );
        assert_eq!(answer["parameters"]["data"], BASE64.encode([7; 32]));
        let answer = asks(service, "Decrypt", "blob", &block[..16]);
        println!("a damaged block: {answer}");
        assert_eq!(answer["error"], "io.systemd.Credentials.BadFormat");
    }
    println!("it opens: {}", opens());
}
