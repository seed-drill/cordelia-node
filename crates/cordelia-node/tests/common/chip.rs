//! A stand-in for systemd's service that has a chip keep a seed (decision 2026-12-22
//! (native lock), rule 2): what it is asked for over its socket it gives as the service
//! does, with no chip. What a real service and a chip do is tested in a virtual machine.
//!
//! The shipped program has no way to be pointed at it. A unit test asks it by its path. A
//! process of a test finds it where the service is, in a mount namespace of its own
//! ([`StandInChip::in_the_place_of_the_service`]).

// Each test uses a different part of this.
#![allow(dead_code)]

use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde_json::{Value, json};

/// The kinds of key that systemd 262 names in a block that need the chip and are bound to
/// one user, as `creds-util.h` has them.
pub const OF_A_CHIP: [(&str, &str); 4] = [
    (
        "HOST_AND_TPM2_HMAC_SCOPED",
        "ef4ac13679a9480ea7db68897f9f165d",
    ),
    (
        "HOST_AND_TPM2_HMAC_WITH_PK_SCOPED",
        "adbc4ca3efb64201ba881b6f2e4095ea",
    ),
    (
        "HOST_AND_TPM2_HMAC_SCOPED_PINNED_SRK",
        "2a1f877a4275431ab3f9ed1f5d8f6601",
    ),
    (
        "HOST_AND_TPM2_HMAC_WITH_PK_SCOPED_PINNED_SRK",
        "16e492949f94400286758f94b7c52bc7",
    ),
];

/// All of its others: the key on the disk, no key, and those that need the chip and open
/// for any user of the machine.
pub const OF_NONE: [(&str, &str); 11] = [
    ("HOST_SCOPED", "55b9ed1d38594d43a8319d2ebb332ac6"),
    ("HOST", "5a1c6a86df9d4096b1d5a65e0862f19a"),
    ("NULL", "058469daf6f54324800549da0f8ea2fb"),
    ("TPM2_HMAC", "0c7cc07b117645919c4b0bea08bc20fe"),
    ("TPM2_HMAC_WITH_PK", "faf7eb9341e3412ca1a436f95a29362f"),
    ("HOST_AND_TPM2_HMAC", "93a894094874449090caf2fc93cab553"),
    (
        "HOST_AND_TPM2_HMAC_WITH_PK",
        "af4950a849134eb1a73846304ff30c05",
    ),
    ("TPM2_HMAC_PINNED_SRK", "d4062dfb71ad4c86804b40ef1180f1fc"),
    (
        "TPM2_HMAC_WITH_PK_PINNED_SRK",
        "5e2d5c7603724eaf843c6fb5f64098f5",
    ),
    (
        "HOST_AND_TPM2_HMAC_PINNED_SRK",
        "1414258818a240cd900bce862db5c7b9",
    ),
    (
        "HOST_AND_TPM2_HMAC_WITH_PK_PINNED_SRK",
        "afbfeaaceb6a4a3795419d135c47f37b",
    ),
];

/// The 16 bytes of a kind.
pub fn kind(of: &str) -> [u8; 16] {
    hex::decode(of).unwrap().try_into().unwrap()
}

/// What the stand-in does when it is asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Does {
    /// It keeps a seed with a key of this kind, and gives it back.
    Keeps([u8; 16]),
    /// It gives back another seed than it was given.
    GivesAnother,
    /// It closes the connection before it reads anything, as the service does with the 17th
    /// of one user.
    Closes,
    /// It reads the question, and closes the connection.
    ClosesUnanswered,
    /// It closes the first so many connections, and then it is a chip: as where others ask
    /// at the same time.
    ClosesFirst(usize),
    /// It is a chip that takes this many connections at once, and closes each other one before
    /// it reads anything. It takes a tenth of a second for an answer.
    TakesAtOnce(usize),
    /// It says these bytes, and closes the connection.
    Says(Vec<u8>),
}

impl Does {
    /// It keeps a seed as systemd 262 does with a chip.
    pub fn as_a_chip() -> Self {
        Self::Keeps(kind(OF_A_CHIP[2].1))
    }
}

#[derive(Default)]
struct Seen {
    /// Each question, as it came.
    asked: Vec<Value>,
    /// Each seed that it keeps. A block has the place of one here, and nothing of it.
    seeds: Vec<Vec<u8>>,
    /// What is in each block of its own: that of another chip it does not open.
    mark: Vec<u8>,
    connections: usize,
    /// Of those, the ones that it answers now.
    taken: usize,
    /// The most that it ever had to answer at once.
    most_taken: usize,
    /// How long it takes for an answer.
    takes: Duration,
    is_held: bool,
}

/// The stand-in, for as long as it is held.
pub struct StandInChip {
    folder: tempfile::TempDir,
    seen: Arc<(Mutex<Seen>, Condvar)>,
}

impl StandInChip {
    pub fn that(does: Does) -> Self {
        let folder = tempfile::tempdir().unwrap();
        let service = UnixListener::bind(folder.path().join("io.systemd.Credentials")).unwrap();
        let seen = Seen {
            mark: folder.path().as_os_str().as_encoded_bytes().to_vec(),
            ..Seen::default()
        };
        let seen = Arc::new((Mutex::new(seen), Condvar::new()));
        let its = Arc::clone(&seen);
        std::thread::spawn(move || {
            for connection in service.incoming() {
                let Ok(connection) = connection else { return };
                let mut seen = its.0.lock().unwrap();
                seen.connections += 1;
                let does = match does {
                    Does::ClosesFirst(most) if seen.connections <= most => Does::Closes,
                    Does::ClosesFirst(_) => Does::as_a_chip(),
                    Does::TakesAtOnce(most) if seen.taken >= most => Does::Closes,
                    _ => does.clone(),
                };
                seen.taken += 1;
                seen.most_taken = seen.most_taken.max(seen.taken);
                drop(seen);
                let its = Arc::clone(&its);
                std::thread::spawn(move || {
                    answers(connection, &does, &its);
                });
            }
        });
        Self { folder, seen }
    }

    /// Where it listens.
    pub fn service(&self) -> PathBuf {
        self.folder.path().join("io.systemd.Credentials")
    }

    /// Have it take `long` for each answer from here on, as a real one does.
    pub fn takes(&self, long: Duration) {
        self.seen.0.lock().unwrap().takes = long;
    }

    /// The most questions that it ever had at once.
    pub fn most_at_once(&self) -> usize {
        self.seen.0.lock().unwrap().most_taken
    }

    /// Have it hold each answer from here on, until [`Self::goes_on`].
    pub fn holds_its_answers(&self) {
        self.seen.0.lock().unwrap().is_held = true;
    }

    pub fn goes_on(&self) {
        self.seen.0.lock().unwrap().is_held = false;
        self.seen.1.notify_all();
    }

    /// Wait until it was asked `count` questions.
    pub fn was_asked(&self, count: usize) -> Vec<Value> {
        let (seen, changes) = &*self.seen;
        let long = Duration::from_secs(20);
        let fewer = |seen: &mut Seen| seen.asked.len() < count;
        let (seen, waited) = changes
            .wait_timeout_while(seen.lock().unwrap(), long, fewer)
            .unwrap();
        assert!(!waited.timed_out(), "the stand-in was not asked");
        seen.asked.clone()
    }

    pub fn connections(&self) -> usize {
        self.seen.0.lock().unwrap().connections
    }

    /// Whether `block` is one that it gave for the last seed that it was given.
    pub fn gave(&self, block: &[u8]) -> bool {
        let last = self.seeds().len().checked_sub(1);
        last.is_some_and(|last| block.get(16).map(|place| usize::from(*place)) == Some(last))
    }

    /// The seeds that it was given.
    pub fn seeds(&self) -> Vec<Vec<u8>> {
        self.seen.0.lock().unwrap().seeds.clone()
    }

    /// `program` with `arguments`, in a mount namespace of its own where this stands in the
    /// place of the service. Nothing outside that namespace changes, and where it cannot be
    /// made the program is not started. The process that is started becomes the program, so
    /// its number is the program's.
    ///
    /// It needs no root. Ubuntu forbids it to a user until one setting is changed, and then
    /// this fails and says which: a test that is not run would pass with the rule broken.
    #[cfg(target_os = "linux")]
    pub fn in_the_place_of_the_service(
        &self,
        program: &str,
        arguments: &[&str],
    ) -> std::process::Command {
        let of_its_own = |command: &str| {
            let mut unshare = std::process::Command::new("unshare");
            unshare
                .args(["--user", "--map-current-user", "--keep-caps", "--mount"])
                .args(["/bin/sh", "-c"])
                .arg(format!("mount --bind \"$1\" /run/systemd && {command}"))
                .arg("sh")
                .arg(self.folder.path());
            unshare
        };
        let tried = of_its_own("test -S /run/systemd/io.systemd.Credentials")
            .output()
            .unwrap();
        assert!(
            tried.status.success(),
            "This test puts a stand-in in the place of systemd's service, in a mount namespace \
             of its own, and this machine forbids that: {}\nOn Ubuntu, run\n  sudo sysctl -w \
             kernel.apparmor_restrict_unprivileged_userns=0",
            String::from_utf8_lossy(&tried.stderr)
        );
        let mut command = of_its_own("shift && exec \"$@\"");
        command.arg(program).args(arguments);
        command
    }
}

/// Answer the one question of `connection`. **It counts as answered before the answer goes:**
/// whoever has that can ask at once, or let another ask.
fn answers(mut connection: UnixStream, does: &Does, seen: &(Mutex<Seen>, Condvar)) {
    let answer = answer_to(&mut connection, does, seen);
    seen.0.lock().unwrap().taken -= 1;
    if let Some(answer) = answer {
        let _ = connection.write_all(&answer);
    }
}

fn answer_to(
    connection: &mut UnixStream,
    does: &Does,
    seen: &(Mutex<Seen>, Condvar),
) -> Option<Vec<u8>> {
    if *does == Does::Closes {
        return None;
    }
    let mut question = Vec::new();
    let mut byte = [0];
    while connection.read(&mut byte).is_ok_and(|n| n == 1) && byte[0] != 0 {
        question.push(byte[0]);
    }
    let question = serde_json::from_slice::<Value>(&question).ok()?;
    if matches!(does, Does::TakesAtOnce(_)) {
        std::thread::sleep(Duration::from_millis(100));
    }
    let (its, changes) = seen;
    let takes = its.lock().unwrap().takes;
    std::thread::sleep(takes);
    let mut now = its.lock().unwrap();
    now.asked.push(question.clone());
    changes.notify_all();
    let mut now = changes.wait_while(now, |now| now.is_held).unwrap();
    Some(match does {
        Does::Closes | Does::ClosesUnanswered | Does::ClosesFirst(_) => return None,
        Does::Says(bytes) => bytes.clone(),
        Does::Keeps(kind) => said(&mut now, *kind, &question, false),
        Does::TakesAtOnce(_) => said(&mut now, kind(OF_A_CHIP[2].1), &question, false),
        Does::GivesAnother => said(&mut now, kind(OF_A_CHIP[2].1), &question, true),
    })
}

/// What systemd 262 answers, as it was seen: its JSON, and a zero byte.
fn said(seen: &mut Seen, kind: [u8; 16], question: &Value, another: bool) -> Vec<u8> {
    let given = &question["parameters"];
    let bytes = |part: &str| BASE64.decode(given[part].as_str().unwrap_or_default());
    let error = |name: &str| json!({ "error": format!("io.systemd.Credentials.{name}") });
    let answer = match question["method"].as_str() {
        Some("io.systemd.Credentials.Encrypt") => {
            let place = seen.seeds.len() as u8;
            seen.seeds.push(bytes("data").unwrap());
            let block = [&kind[..], &[place], &seen.mark].concat();
            json!({ "parameters": { "blob": BASE64.encode(block) } })
        }
        Some("io.systemd.Credentials.Decrypt") => {
            let block = bytes("blob").unwrap_or_default();
            let its = block.get(17..) == Some(&seen.mark[..]);
            let place = block.get(16).map(|place| usize::from(*place));
            match place
                .filter(|_| its)
                .and_then(|place| seen.seeds.get(place))
            {
                Some(_) if another => {
                    json!({ "parameters": { "data": BASE64.encode([7; 32]) } })
                }
                Some(seed) => json!({ "parameters": { "data": BASE64.encode(seed) } }),
                None => error("BadFormat"),
            }
        }
        _ => json!({ "error": "org.varlink.service.MethodNotFound" }),
    };
    [answer.to_string().as_bytes(), b"\0"].concat()
}
