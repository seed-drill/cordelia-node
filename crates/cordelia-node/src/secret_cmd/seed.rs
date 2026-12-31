//! The short process that has an opener's seed (decision 2026-12-22 (native lock),
//! rule 2). **The seed is there and nowhere else:** not in the node, and not in the
//! command that starts it.
//!
//! It is this same program, started with a command that no help shows
//! ([`COMMAND`]). It reads one question from a pipe, asks the chip ([`super::chip`]),
//! writes one answer to a pipe, and ends. There is one question today, [`MAKE`]. A run
//! and `set` are to ask theirs beside it.
//!
//! - **It cannot be dumped or attached to,** from before it reads anything, and it
//!   has an empty environment.
//! - **It has one alarm** (`SECRET_CHIP_TIMEOUT_SECS`), which ends it. Whoever started it
//!   has no time of its own: it reads the pipe to its end, and sees how the process
//!   ended. With two, the one could end the process as the other was about to say why.
//! - **Nothing that it writes is secret,** and it writes nothing of an error but which
//!   of a few it is ([`Refused`]).

use std::io::{self, Write};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use cordelia_core::protocol::{SECRET_CHIP_BLOCK_MAX_BYTES, SECRET_CHIP_TIMEOUT_SECS};
use cordelia_crypto::identity::{NodeIdentity, SignedKemKey};
use serde::{Deserialize, Serialize};

use super::chip::{Chip, Refused};
use super::places::all_of;
use super::signals;
use crate::out;
use crate::terminal::{Guarded, cannot_be_dumped};

/// The command that starts it.
const COMMAND: [&str; 2] = ["secret", "seed"];

/// The question of `setup`: make a seed, have the chip keep it, and see that it opens.
const MAKE: &[u8] = b"make";

/// The most of a question that is read.
const QUESTION_MAX_BYTES: usize = 64;

/// The most of an answer that is read: the block and the two keys, as text.
const ANSWER_MAX_BYTES: usize = 2 * SECRET_CHIP_BLOCK_MAX_BYTES;

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Answer {
    Made {
        /// What the chip gave back for the seed, in base64.
        block: String,
        /// The opener's key, in hex.
        key: String,
        /// Its ML-KEM key, which it signed, in hex.
        kem: String,
    },
    Refused(Refused),
}

// ── The process itself ───────────────────────────────────────────────

/// `cordelia secret seed`: read one question, answer it, and end.
pub fn answers() -> anyhow::Result<()> {
    cannot_be_dumped(Guarded::Secret)?;
    signals::ends_this_process_after(SECRET_CHIP_TIMEOUT_SECS);
    let question = all_of(io::stdin().lock(), QUESTION_MAX_BYTES);
    anyhow::ensure!(
        question.is_ok_and(|question| *question == MAKE),
        "This command is for Cordelia itself. Run cordelia secret --help."
    );
    let answer = match Chip::of_this_machine().and_then(|chip| makes(&chip)) {
        Ok(answer) => answer,
        Err(why) => Answer::Refused(why),
    };
    Ok(out::as_it_is(&serde_json::to_string(&answer)?)?)
}

/// Make a seed and have `chip` keep it. **Then have the chip open it, over a new
/// connection, and compare:** no device is told of an opener whose seed did not come back.
fn makes(chip: &Chip) -> Result<Answer, Refused> {
    let failed = |_| Refused::Failed;
    let opener = NodeIdentity::generate().map_err(failed)?;
    let block = chip.keeps(opener.seed())?;
    if *chip.opens(&block)? != *opener.seed() {
        return Err(Refused::Failed);
    }
    Ok(Answer::Made {
        block: BASE64.encode(block),
        key: hex::encode(opener.public_key()),
        kem: hex::encode(opener.signed_kem_key().map_err(failed)?.to_bytes()),
    })
}

// ── The side that starts it ──────────────────────────────────────────

/// An opener that was just made, by what is public of it.
#[cfg_attr(not(test), expect(dead_code, reason = "the command setup reads it"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Made {
    /// What the chip opens to the seed. The node keeps it.
    pub block: Vec<u8>,
    /// The opener's key.
    pub key: [u8; 32],
    /// Its ML-KEM key, which it signed.
    pub kem: SignedKemKey,
}

/// Have a new seed made in a process of its own, and kept by the chip of this machine.
#[expect(dead_code, reason = "the command setup calls it")]
pub fn make() -> Result<Made, Refused> {
    let program = this_program().map_err(|_| Refused::Failed)?;
    let mut process = Command::new(program);
    process.arg0("cordelia").args(COMMAND);
    made_by(process)
}

/// The program that runs now. On Linux the system finds it also where an update has put
/// another in its place meanwhile, or none.
fn this_program() -> io::Result<PathBuf> {
    match cfg!(target_os = "linux") {
        true => Ok("/proc/self/exe".into()),
        false => std::env::current_exe(),
    }
}

/// What `process` answers to [`MAKE`], with each part of it checked.
fn made_by(process: Command) -> Result<Made, Refused> {
    let (block, key, kem) = match asked(process, MAKE)? {
        Answer::Made { block, key, kem } => (block, key, kem),
        Answer::Refused(why) => return Err(why),
    };
    let read = || {
        let key = <[u8; 32]>::try_from(hex::decode(key).ok()?).ok()?;
        let kem = SignedKemKey::from_bytes(&hex::decode(kem).ok()?)?;
        kem.key_of(&key)?;
        let block = BASE64.decode(block).ok()?;
        Some(Made { block, key, kem })
    };
    read().ok_or(Refused::Failed)
}

/// Start `process` with nothing in its environment, ask it `question`, and read what it
/// answers to the end. One that its alarm ended waited for the chip. One that ended in any
/// other way of its own, or that answers what nobody can read, has failed.
fn asked(mut process: Command, question: &[u8]) -> Result<Answer, Refused> {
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
        let _ = to.write_all(question);
    }
    let answer = process
        .stdout
        .take()
        .map(|from| all_of(from, ANSWER_MAX_BYTES));
    let ended = process.wait().map_err(failed)?;
    if ended.signal() == Some(libc::SIGALRM) {
        return Err(Refused::Busy);
    }
    match answer {
        Some(Ok(answer)) if ended.success() => {
            serde_json::from_slice(&answer).map_err(|_| Refused::Failed)
        }
        _ => Err(Refused::Failed),
    }
}

#[cfg(test)]
mod tests;
