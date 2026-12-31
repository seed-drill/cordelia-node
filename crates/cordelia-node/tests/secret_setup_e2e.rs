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
use common::{BIN, guarded};
use cordelia_crypto::identity::{NodeIdentity, SignedKemKey};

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
    assert!(help.contains("logout") && !help.contains("seed"), "{help}");
}
