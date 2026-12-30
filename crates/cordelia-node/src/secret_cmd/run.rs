//! The program of a run (decision 2026-12-22 (secrets), rules 4 and 5): it
//! is given each value in a variable, its output comes back cleaned, the
//! signals of the run go on to it, and the run ends as it ends.

use std::ffi::{OsStr, OsString};
use std::io::{self, PipeReader};
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::{Command, ExitStatus};
use std::sync::Arc;

use rustix::event::{PollFd, PollFlags, poll};
use zeroize::Zeroizing;

use super::answer::SecretValue;
use super::clean::{Cleaner, Forms, READ};
use super::login::can_be_run;
use super::refusal::Refusal;
use super::signals::{self, NotStarted, Program, Signals, Taken};

/// See that `program` is there to be run, as the system looks for it: at its
/// path, or in the folders of the PATH. Where the PATH is not set, the system
/// has a list of its own, and says at the start what it finds.
pub fn is_there(program: &OsStr) -> Result<(), Refusal> {
    let mut places: Vec<PathBuf> = vec![program.into()];
    if !program.as_bytes().contains(&b'/') {
        let Some(path) = std::env::var_os("PATH") else {
            return Ok(());
        };
        places = std::env::split_paths(&path)
            .map(|folder| folder.join(program))
            .collect();
    }
    if places.iter().any(|place| can_be_run(place)) {
        return Ok(());
    }
    let is_no_program = places.iter().any(|place| place.exists());
    Err(Refusal::ProgramNotStarted {
        program: program.to_string_lossy().into_owned(),
        why: match is_no_program {
            true => io::ErrorKind::PermissionDenied,
            false => io::ErrorKind::NotFound,
        },
    })
}

/// Run `program` with each of `given` in its variable, and wait for it to
/// end: how it ended. `forms` is what its output is cleaned of.
///
/// **The program is started last,** once all that can fail is there: the
/// pipes, the threads that read them and the one that passes signals on. So
/// where any of that fails, no program was started, and none is left running
/// with a value and with nothing to read what it writes.
///
/// The signals go on to the program for as long as it runs. One that comes
/// before it started, or after it ended, ends this process.
pub fn runs(
    program: &[OsString],
    given: Vec<(String, &SecretValue)>,
    forms: Forms,
) -> anyhow::Result<ExitStatus> {
    let (name, arguments) = program
        .split_first()
        .expect("the parser asks for a program");
    let (out, out_to) = io::pipe()?;
    let (err, err_to) = io::pipe()?;
    // Closed at both readers once the program has ended.
    let (out_ends, out_ended) = io::pipe()?;
    let (err_ends, err_ended) = io::pipe()?;
    let mut command = Command::new(name);
    // The library keeps a copy of each value for the new process, and does
    // not overwrite it. This process has the value until the program ends in
    // any case, and nobody can read its memory.
    command
        .args(arguments)
        .envs(
            given
                .iter()
                .map(|(variable, value)| (variable, OsStr::from_bytes(value.bytes()))),
        )
        .stdout(out_to)
        .stderr(err_to);

    let runs = Arc::new(Program::default());
    let forms = Arc::new(forms);
    std::thread::scope(|scope| {
        let threads = || std::thread::Builder::new();
        let (of_out, of_err) = (Arc::clone(&forms), Arc::clone(&forms));
        threads().spawn_scoped(scope, || {
            cleans(out, out_ends, rustix::stdio::stdout(), of_out)
        })?;
        // Where this one fails, the first ends with the pipes.
        threads().spawn_scoped(scope, || {
            cleans(err, err_ends, rustix::stdio::stderr(), of_err)
        })?;
        let signals = signals::catch()?;
        let passes_on = Arc::clone(&runs);
        threads().spawn(move || pass_on(&signals, &passes_on))?;

        let started = runs.starts(&mut command);
        // The other ends of the two pipes are the program's alone now.
        drop(command);
        let mut child = started.map_err(|not| match not {
            NotStarted::Because(e) => Refusal::ProgramNotStarted {
                program: name.to_string_lossy().into_owned(),
                why: e.kind(),
            },
            // The other thread ends this process, by the signal that came.
            NotStarted::Stopped => loop {
                std::thread::park();
            },
        })?;
        let ended = runs.ends(&mut child);
        drop((out_ended, err_ended));
        Ok(ended?)
    })
}

/// Pass each signal on to the program, until one comes that it does not
/// take: that one ends this process.
fn pass_on(signals: &Signals, program: &Program) {
    while let Some(signal) = signals.next() {
        if program.takes(signal) == Taken::ByNone {
            std::process::exit(signals::exit_code(signal.number));
        }
    }
}

/// Write what comes from `from` to `to`, cleaned, until the program ends,
/// which it has once the other end of `ended` is closed.
///
/// All that the program wrote is in the pipe when it ends, and is read then.
/// What another program that it left behind writes later is not waited for.
/// And where nothing reads `to` any more, this stops: `from` is closed, and
/// the program learns of it as it would with no run between.
fn cleans(from: PipeReader, ended: PipeReader, to: impl AsFd, forms: Arc<Forms>) {
    let mut cleaner = Cleaner::of(forms);
    let mut read = Zeroizing::new(vec![0u8; READ]);
    let mut out = Vec::with_capacity(READ);
    // How much there is still to read, once the program has ended.
    let mut left: Option<u64> = None;
    loop {
        if left.is_none() {
            let mut asked = [
                PollFd::new(&from, PollFlags::IN),
                PollFd::new(&ended, PollFlags::IN),
            ];
            match poll(&mut asked, None) {
                Ok(_) => {}
                Err(rustix::io::Errno::INTR) => continue,
                Err(_) => break,
            }
            if !asked[1].revents().is_empty() {
                left = Some(rustix::io::ioctl_fionread(&from).unwrap_or(0));
            }
        }
        let most = left.map_or(READ as u64, |left| left.min(READ as u64)) as usize;
        if most == 0 {
            break;
        }
        match rustix::io::read(&from, &mut read[..most]) {
            Ok(0) => break,
            Ok(n) => {
                cleaner.takes(&read[..n], &mut out);
                left = left.map(|left| left.saturating_sub(n as u64));
            }
            Err(rustix::io::Errno::INTR) => continue,
            Err(_) => break,
        }
        if !writes(&to, &mut out) {
            return;
        }
    }
    cleaner.ends(&mut out);
    writes(&to, &mut out);
}

/// Write all of `out` to `to`, straight, and empty it: `false` where nothing
/// reads there any more.
fn writes(to: &impl AsFd, out: &mut Vec<u8>) -> bool {
    let mut left = out.as_slice();
    while !left.is_empty() {
        match rustix::io::write(to, left) {
            Ok(written) => left = &left[written..],
            Err(rustix::io::Errno::INTR) => {}
            // The other end was left as one that does not wait, by whoever
            // shares it: wait until it takes more.
            Err(rustix::io::Errno::AGAIN) => {
                let _ = poll(&mut [PollFd::new(to, PollFlags::OUT)], None);
            }
            Err(_) => return false,
        }
    }
    out.clear();
    true
}

/// The exit code of a run whose program ended so: the program's own, or as a
/// shell says it where a signal ended it.
pub fn exit_code(ended: ExitStatus) -> i32 {
    ended
        .code()
        .or_else(|| ended.signal().map(signals::exit_code))
        .unwrap_or(1)
}
