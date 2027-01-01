//! The short process that has an opener's seed (decision 2026-12-22 (native lock),
//! rule 2). **The seed is there and nowhere else:** not in the node, not in the command that
//! starts it, and in no process that speaks with a person or with a program.
//!
//! It is this same program, started with a command that no help shows
//! ([`COMMAND`]). It reads one question from a pipe ([`form`]), asks the chip
//! ([`super::chip`]), writes one answer to a pipe, and ends. There are three:
//!
//! - **`make`,** of `setup`: make a seed, have the chip keep it, and see that it opens.
//! - **`open`,** of a run: the values of these records.
//! - **`seal`,** of `set` and `rm`: the record of this value, or that this name was removed.
//!
//! How it is kept to itself:
//!
//! - **It cannot be dumped or attached to,** from before it reads anything, and it
//!   has an empty environment.
//! - **It has one alarm** (`SECRET_CHIP_TIMEOUT_SECS`), which ends it. Whoever started it
//!   has no time of its own: it reads the pipe to its end, and sees how the process
//!   ended. With two, the one could end the process as the other was about to say why.
//! - **One of them runs at a time on a device** ([`turn`]). A chip does one thing at a time,
//!   so three that began together would all be ended by their alarms.
//! - **It writes no seed,** and it writes nothing of an error but which of a few it is
//!   ([`Refused`]).
//! - **To `open` it writes values, as they are.** No other command of Cordelia's does, and it
//!   gives a program nothing that it could not have without it (T17, T22): any program of the
//!   person's can ask the chip itself. Where its output is a terminal, it answers nothing.

use std::fs::File;
use std::io::{self, Write};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

use cordelia_core::protocol::{
    SECRET_CHIP_AGAIN_MS, SECRET_CHIP_TIMEOUT_SECS, SECRET_CHIP_TURN_MAX_SECS,
};
use cordelia_crypto::identity::{NodeIdentity, SignedKemKey};
use cordelia_crypto::native_lock::setup::Named;
use cordelia_crypto::native_lock::{Native, NotOpened, Opener};
use zeroize::Zeroizing;

use super::answer::SecretValue;
use super::chip::{Chip, Refused};
use super::places::{Places, all_of};
use super::{signals, standard_input};
use crate::out;
use crate::terminal::{Guarded, cannot_be_dumped};

mod form;

pub use form::{Opened, Opens, Seals};
use form::{Parts, Question};

/// The command that starts it.
const COMMAND: [&str; 2] = ["secret", "seed"];

// ── The process itself ───────────────────────────────────────────────

/// `cordelia secret seed`: read one question, answer it, and end.
pub fn answers() -> anyhow::Result<()> {
    cannot_be_dumped(Guarded::Secret)?;
    signals::ends_this_process_after(SECRET_CHIP_TIMEOUT_SECS);
    let question = match out::is_a_terminal() {
        true => None,
        false => Question::read(standard_input()?),
    };
    let question = question.ok_or_else(|| anyhow::anyhow!(FOR_CORDELIA_ITSELF))?;
    let answer = Chip::of_this_machine().and_then(|chip| answer_to(&question, &chip));
    Ok(out::straight(&answer.unwrap_or_else(form::refused))?)
}

const FOR_CORDELIA_ITSELF: &str =
    "This command is for Cordelia itself. Run cordelia secret --help.";

fn answer_to(question: &Question, chip: &Chip) -> Result<Zeroizing<Vec<u8>>, Refused> {
    match question {
        Question::Make => makes(chip).map(|made| form::made(&made)),
        Question::Open(opens) => reads(opens, chip).map(|all| form::opened(&all)),
        Question::Seal(seals) => signs(seals, chip).map(|record| form::sealed(&record)),
    }
}

/// Make a seed and have `chip` keep it. **Then have the chip open it, over a new
/// connection, and compare:** no device is told of an opener whose seed did not come back.
fn makes(chip: &Chip) -> Result<Made, Refused> {
    let failed = |_| Refused::Failed;
    let opener = NodeIdentity::generate().map_err(failed)?;
    let block = in_its_turn(|| chip.keeps(opener.seed()))?;
    if *in_its_turn(|| chip.opens(&block))? != *opener.seed() {
        return Err(Refused::Failed);
    }
    Ok(Made {
        block,
        key: opener.public_key(),
        kem: opener.signed_kem_key().map_err(failed)?,
    })
}

/// The value in each record, or why this opener does not open it. What stands by no word of the
/// phrase is not opened.
fn reads(asked: &Opens, chip: &Chip) -> Result<Opened, Refused> {
    let opener = opener_in(&asked.block, chip)?;
    let value_in = |(name, record): &Named| -> Result<SecretValue, NotOpened> {
        let value = Native::read(&asked.phrase, name, record).ok_or(NotOpened::DidNotOpen)?;
        value.open(&opener).map(SecretValue::of)
    };
    Ok(asked.records.iter().map(value_in).collect())
}

/// The record of the value, sealed to all of the openers, or that its name was removed, signed
/// by this device's opener: the one of them whose seed the chip gives.
fn signs(asked: &Seals, chip: &Chip) -> Result<Vec<u8>, Refused> {
    let signer = opener_in(&asked.block, chip)?;
    let (name, date) = (&asked.name, asked.date);
    let read = |(name, record): &Named| Opener::read(&asked.phrase, name, record);
    let openers: Option<Vec<Opener>> = asked.openers.iter().map(read).collect();
    let openers = openers.ok_or(Refused::Failed)?;
    let mut words = openers.iter().map(Opener::word);
    let own = words.find(|word| *word.opener() == signer.public_key());
    let word = own.ok_or(Refused::DoesNotOpen)?;
    let record = match &asked.value {
        Some(value) => Native::set(&signer, word, name, date, value.bytes(), &openers),
        None => Native::removed(&signer, word, name, date),
    };
    record.map_err(|_| Refused::Failed)
}

/// The opener whose seed the chip keeps in `block`.
///
/// Where the service gives none, it does not say why. So the chip is then asked to keep a seed
/// of nobody's: where it cannot, that says why, as where a library of systemd's went with an
/// update. Where it can, the chip works and this block is not its own, or was damaged: only
/// then is `setup` the cure.
fn opener_in(block: &[u8], chip: &Chip) -> Result<NodeIdentity, Refused> {
    match in_its_turn(|| chip.opens(block)) {
        Ok(seed) => NodeIdentity::from_wiped_seed(&seed).map_err(|_| Refused::Failed),
        Err(Refused::Failed) => {
            in_its_turn(|| chip.keeps(&[0; 32]))?;
            Err(Refused::DoesNotOpen)
        }
        Err(why) => Err(why),
    }
}

/// `ask` the chip, again each quarter of a second where its service cut the connection: it
/// takes 16 of one user at once. **It has no end of its own:** the process's alarm is one.
fn in_its_turn<T>(ask: impl Fn() -> Result<T, Refused>) -> Result<T, Refused> {
    loop {
        match ask() {
            Err(Refused::Busy) => {
                std::thread::sleep(Duration::from_millis(SECRET_CHIP_AGAIN_MS));
            }
            answered => return answered,
        }
    }
}

// ── The side that starts it ──────────────────────────────────────────

/// An opener that was just made, by what is public of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Made {
    /// What the chip opens to the seed. The node keeps it.
    pub block: Vec<u8>,
    /// The opener's key.
    pub key: [u8; 32],
    /// Its ML-KEM key, which it signed.
    pub kem: SignedKemKey,
}

/// A command's turn at the chip of its device. **Whoever asks the chip shows it.** It ends as it
/// is dropped, and with the process.
pub struct Turn {
    _lock: Option<File>,
}

/// Wait for the turn of this command at the chip. The short process's alarm begins only then. A
/// person at a terminal is told that the command waits.
///
/// **What is to be opened or sealed is asked of the node after it,** and not before: while a
/// command waits, a value can be replaced, and a device set up.
pub fn turn(places: &Places) -> Result<Turn, Refused> {
    let says = || {
        if rustix::termios::isatty(rustix::stdio::stderr()) {
            eprintln!("{WAITS_FOR_ITS_TURN}");
        }
    };
    let at_most = Duration::from_secs(SECRET_CHIP_TURN_MAX_SECS);
    let turn = places.turn_at_the_chip(at_most, says);
    turn.map(|_lock| Turn { _lock }).map_err(|_| Refused::Busy)
}

const WAITS_FOR_ITS_TURN: &str = "Another command uses the chip now. This one waits for its turn.";

/// Have a new seed made in a process of its own, and kept by the chip of this machine.
pub fn make(_: &Turn) -> Result<Made, Refused> {
    made_by(the_process()?)
}

/// The values of `asked`, in the order of its records. Whoever asks has guarded itself first.
pub fn open(_: &Turn, asked: Opens) -> Result<Opened, Refused> {
    opened_by(the_process()?, asked)
}

/// The record that `asked` is for.
pub fn seal(_: &Turn, asked: Seals) -> Result<Vec<u8>, Refused> {
    sealed_by(the_process()?, asked)
}

fn the_process() -> Result<Command, Refused> {
    let program = this_program().map_err(|_| Refused::Failed)?;
    let mut process = Command::new(program);
    process.arg0("cordelia").args(COMMAND);
    Ok(process)
}

/// The program that runs now. On Linux the system finds it also where an update has put
/// another in its place meanwhile, or none.
fn this_program() -> io::Result<PathBuf> {
    match cfg!(target_os = "linux") {
        true => Ok("/proc/self/exe".into()),
        false => std::env::current_exe(),
    }
}

/// What `process` makes, with each part of it checked.
fn made_by(process: Command) -> Result<Made, Refused> {
    asked(process, &Question::Make, form::read_made)
}

fn opened_by(process: Command, opens: Opens) -> Result<Opened, Refused> {
    let count = opens.records.len();
    let read = |parts: Parts<&[u8]>| form::read_opened(parts, count);
    asked(process, &Question::Open(opens), read)
}

fn sealed_by(process: Command, seals: Seals) -> Result<Vec<u8>, Refused> {
    asked(process, &Question::Seal(seals), form::read_sealed)
}

/// Start `process` with nothing in its environment, ask it `question`, and read what it
/// answers to the end. One that its alarm ended waited for the chip. One that ended in any
/// other way of its own, or that answers what nobody can read, has failed.
fn asked<T>(
    mut process: Command,
    question: &Question,
    read: impl FnOnce(Parts<&[u8]>) -> Option<T>,
) -> Result<T, Refused> {
    let failed = |_| Refused::Failed;
    let mut process = process
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(failed)?;
    // Where it has ended already nothing reads this, and how it ended says why.
    if let Some(mut to) = process.stdin.take() {
        let _ = to.write_all(&question.written());
    }
    let answer = process
        .stdout
        .take()
        .map(|from| all_of(from, question.answer_max_bytes()));
    let ended = process.wait().map_err(failed)?;
    if ended.signal() == Some(libc::SIGALRM) {
        return Err(Refused::Busy);
    }
    match answer {
        Some(Ok(answer)) if ended.success() => {
            read(form::answered(&answer)?).ok_or(Refused::Failed)
        }
        _ => Err(Refused::Failed),
    }
}

#[cfg(test)]
mod tests;
