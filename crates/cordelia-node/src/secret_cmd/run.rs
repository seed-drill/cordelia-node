//! The program of a run (decision 2026-12-22 (secrets), rules 4 and 5): it
//! is given each value in a variable, its output comes back cleaned, the
//! signals of the run go on to it, and the run ends as it ends.
//!
//! **Each copy of a value here is overwritten when it is dropped.** The
//! library's own way to set a variable for a program leaves copies that
//! nothing overwrites, in its list and in the block that it makes of it. So
//! the block is made here ([`Environment`]), and the new process takes it
//! just before it becomes the program.

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Arc;

use rustix::event::{PollFd, PollFlags, poll};
use zeroize::Zeroizing;

use super::answer::SecretValue;
use super::clean::{Cleaner, Forms, READ};
use super::refusal::Refusal;
use super::signals::{self, Program, Signals, Taken};

/// The variables of a program, as the system takes them: `NAME=value` and a
/// zero byte each, and a list of where each begins, with a zero at its end.
/// Overwritten when it is dropped.
struct Environment {
    /// What the list points into. Nothing is put in or taken out once the
    /// list is made.
    _variables: Vec<Zeroizing<Vec<u8>>>,
    list: Vec<*const libc::c_char>,
}

impl Environment {
    /// `own`, this process's variables, with each of `given` in its place or
    /// beside them.
    fn of(
        own: impl Iterator<Item = (OsString, OsString)>,
        given: &[(String, &SecretValue)],
    ) -> Self {
        let one = |name: &[u8], value: &[u8]| {
            let mut one = Zeroizing::new(Vec::with_capacity(name.len() + value.len() + 2));
            for part in [name, b"=", value, b"\0"] {
                one.extend_from_slice(part);
            }
            one
        };
        let is_given = |name: &OsStr| given.iter().any(|(given, _)| name == given.as_str());
        let mut variables: Vec<Zeroizing<Vec<u8>>> = own
            .filter(|(name, _)| !is_given(name))
            .map(|(name, value)| one(name.as_bytes(), value.as_bytes()))
            .collect();
        variables.extend(
            given
                .iter()
                .map(|(name, value)| one(name.as_bytes(), value.bytes())),
        );
        let list = variables
            .iter()
            .map(|one| one.as_ptr().cast())
            .chain([std::ptr::null()])
            .collect();
        Self {
            _variables: variables,
            list,
        }
    }
}

/// Have the process that `command` starts take `environment` for its own.
/// The environment has to be there until the process has started.
///
/// It rests on one thing of the library's: a `Command` that sets no variable
/// leaves `environ` as it finds it, and starts the program with that. A test
/// holds it to that, since the program would have none of the secrets.
fn gives(command: &mut Command, environment: &Environment) {
    // An address, and no pointer, so that the closure can be another
    // thread's: nothing here reads through it.
    let list = environment.list.as_ptr() as usize;
    // SAFETY: what is given to `pre_exec` runs in the new process between
    // its fork and the program, where another thread of this one may have
    // held any lock as it was forked. So nothing there may allocate, free,
    // lock or panic. Each step of it:
    // - `environ_at` gives the address of a variable of the C library's. On
    //   Linux that is known when the program is linked. On a Mac it is one
    //   call, which returns an address and does nothing else.
    // - The write is of one word, to that variable. The new process has one
    //   thread, so nothing else reads or writes it.
    // - `Ok(())` allocates nothing.
    // What the word points to was made whole before the fork: the list ends
    // in a null, each entry of it ends in a zero byte, and the new process
    // has its own copy of all of it. `runs` drops `environment` only once
    // `spawn` has returned, by when the program has started or has not.
    unsafe {
        command.pre_exec(move || {
            *environ_at() = list as *const *const libc::c_char;
            Ok(())
        });
    }
}

/// Where the C library keeps the variables of this process.
#[cfg(not(target_vendor = "apple"))]
unsafe fn environ_at() -> *mut *const *const libc::c_char {
    unsafe extern "C" {
        static mut environ: *const *const libc::c_char;
    }
    &raw mut environ
}

#[cfg(target_vendor = "apple")]
unsafe fn environ_at() -> *mut *const *const libc::c_char {
    unsafe { libc::_NSGetEnviron().cast() }
}

/// Run `program` with each of `given` in its variable, and wait for it to
/// end: how it ended. `forms` is what its output is cleaned of.
///
/// The three signals go on to the program for as long as it runs. One that
/// comes before it started, or after it ended, ends this process.
pub fn runs(
    program: &[OsString],
    given: Vec<(String, &SecretValue)>,
    forms: Forms,
) -> anyhow::Result<ExitStatus> {
    let (name, arguments) = program
        .split_first()
        .expect("the parser asks for a program");
    let mut command = Command::new(name);
    command
        .args(arguments)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let environment = Environment::of(std::env::vars_os(), &given);
    gives(&mut command, &environment);

    let signals = signals::catch()?;
    let runs = Arc::new(Program::default());
    let passes_on = Arc::clone(&runs);
    std::thread::spawn(move || pass_on(&signals, &passes_on));
    let started = runs.starts(&mut command);
    // The program has its own copy now.
    drop(environment);
    let mut child = started.map_err(|e| Refusal::ProgramNotStarted {
        program: name.to_string_lossy().into_owned(),
        why: e.kind(),
    })?;
    let ended = comes_back(&runs, &mut child, Arc::new(forms))?;
    Ok(ended)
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

/// Bring the output of `child` back, cleaned, until it ends: how it ended.
fn comes_back(runs: &Program, child: &mut Child, forms: Arc<Forms>) -> io::Result<ExitStatus> {
    let (out, err) = (child.stdout.take(), child.stderr.take());
    // Closed at both readers once the program has ended.
    let (out_ends, out_ended) = io::pipe()?;
    let (err_ends, err_ended) = io::pipe()?;
    std::thread::scope(|scope| {
        for (from, ends, to) in [
            (out.map(OwnedFd::from), out_ends, rustix::stdio::stdout()),
            (err.map(OwnedFd::from), err_ends, rustix::stdio::stderr()),
        ] {
            let forms = Arc::clone(&forms);
            if let Some(from) = from {
                scope.spawn(move || cleans(from, OwnedFd::from(ends), to, forms));
            }
        }
        let ended = runs.ends(child);
        drop((out_ended, err_ended));
        ended
    })
}

/// Write what comes from `from` to `to`, cleaned, until the program ends,
/// which it has once the other end of `ended` is closed.
///
/// All that the program wrote is in the pipe when it ends, and is read then.
/// What another program that it left behind writes later is not waited for.
/// And where nothing reads `to` any more, this stops: `from` is closed, and
/// the program learns of it as it would with no run between.
fn cleans(from: OwnedFd, ended: OwnedFd, to: impl AsFd, forms: Arc<Forms>) {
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
