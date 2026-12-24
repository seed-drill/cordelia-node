//! The three signals that ask a command to stop, caught: an interrupt, a
//! terminate and a hang-up (decision 2026-12-22 (secrets), rule 4).
//!
//! A run passes them on to its program, and a login that is asked to stop
//! takes its files away first. Each needs a signal to be a thing that is
//! read, and not the end of the process. So a handler writes one byte down a
//! pipe, which is all that it does, and a thread reads the pipe.
//!
//! A signal that was ignored when the command started stays so: `nohup`
//! ignores the hang-up for the program that it starts and for all that this
//! one starts, and a handler here would undo that.

use std::io;
use std::os::fd::{IntoRawFd, OwnedFd};
use std::process::{Child, Command, ExitStatus};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Mutex, MutexGuard};

/// The signals that are caught.
const CAUGHT: [libc::c_int; 3] = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP];

/// Where the handler writes: the pipe's one end, for the life of the
/// process once [`catch`] has made it.
static WRITES_TO: AtomicI32 = AtomicI32::new(-1);

/// The bit beside a signal's number that says that the system itself sent
/// it, as it does for a key that is pressed at a terminal.
const BY_THE_SYSTEM: u8 = 0x80;

/// One signal that was caught.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Signal {
    pub number: i32,
    /// An interrupt that was typed at the terminal. **The terminal sends
    /// that to every program in its foreground,** so to the one that a run
    /// started too. Many programs take a second interrupt as the order to
    /// stop at once and leave their work undone, so it is not sent twice.
    pub typed: bool,
}

/// The signals that come, in their order.
pub struct Signals(OwnedFd);

/// Catch the three signals from here on. Once for a process.
pub fn catch() -> io::Result<Signals> {
    let (reads, writes) = std::io::pipe()?;
    // A handler never waits: were the pipe full, thousands of signals wait
    // to be read already.
    rustix::io::ioctl_fionbio(&writes, true)?;
    WRITES_TO.store(OwnedFd::from(writes).into_raw_fd(), Ordering::SeqCst);
    for signal in CAUGHT {
        // SAFETY: `sigaction` reads and writes the two structures it is
        // given, which are whole. The handler is safe in a signal: it calls
        // `write` alone, and leaves `errno` as it was.
        unsafe {
            let mut was: libc::sigaction = std::mem::zeroed();
            if libc::sigaction(signal, std::ptr::null(), &mut was) != 0 {
                return Err(io::Error::last_os_error());
            }
            if was.sa_sigaction == libc::SIG_IGN {
                continue;
            }
            let mut now: libc::sigaction = std::mem::zeroed();
            now.sa_sigaction = caught as *const () as libc::sighandler_t;
            now.sa_flags = libc::SA_SIGINFO | libc::SA_RESTART;
            libc::sigemptyset(&mut now.sa_mask);
            if libc::sigaction(signal, &now, std::ptr::null_mut()) != 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }
    Ok(Signals(reads.into()))
}

/// The handler: one byte down the pipe.
extern "C" fn caught(number: libc::c_int, info: *mut libc::siginfo_t, _: *mut libc::c_void) {
    // SAFETY: the system gives a handler that asks for it (SA_SIGINFO) a
    // whole `siginfo_t`. `write` may be called in a handler, on one byte of
    // this function's own. `errno` is this thread's, and is put back.
    unsafe {
        let errno = errno_at();
        let was = *errno;
        let by_the_system = !info.is_null() && sent_by_the_system(&*info);
        let byte = number as u8 | if by_the_system { BY_THE_SYSTEM } else { 0 };
        let to = WRITES_TO.load(Ordering::SeqCst);
        libc::write(to, (&raw const byte).cast(), 1);
        *errno = was;
    }
}

#[cfg(target_os = "linux")]
unsafe fn errno_at() -> *mut libc::c_int {
    unsafe { libc::__errno_location() }
}

#[cfg(not(target_os = "linux"))]
unsafe fn errno_at() -> *mut libc::c_int {
    unsafe { libc::__error() }
}

/// Whether the system sent the signal, and no program: Linux says so.
#[cfg(target_os = "linux")]
fn sent_by_the_system(info: &libc::siginfo_t) -> bool {
    info.si_code == libc::SI_KERNEL
}

/// macOS does not say so. It names the program that sent a signal, and none
/// for a key at a terminal: [`Signals::next`] asks more.
#[cfg(not(target_os = "linux"))]
fn sent_by_the_system(info: &libc::siginfo_t) -> bool {
    // SAFETY: the field is read of a whole `siginfo_t`.
    unsafe { info.si_pid() == 0 }
}

impl Signals {
    /// The next signal: this waits for it. `None` where there will be none.
    pub fn next(&self) -> Option<Signal> {
        let mut byte = [0u8; 1];
        loop {
            match rustix::io::read(&self.0, &mut byte) {
                Ok(1) => break,
                Err(rustix::io::Errno::INTR) => continue,
                _ => return None,
            }
        }
        let number = i32::from(byte[0] & !BY_THE_SYSTEM);
        let by_the_system = byte[0] & BY_THE_SYSTEM != 0;
        Some(Signal {
            number,
            typed: number == libc::SIGINT
                && by_the_system
                && (cfg!(target_os = "linux") || in_the_foreground()),
        })
    }
}

/// Whether this process is in the foreground of its terminal, so that a key
/// pressed there reaches it.
fn in_the_foreground() -> bool {
    std::fs::File::open("/dev/tty")
        .ok()
        .and_then(|terminal| rustix::termios::tcgetpgrp(terminal).ok())
        .is_some_and(|foreground| foreground == rustix::process::getpgrp())
}

/// A program that signals are passed on to, for as long as it runs.
#[derive(Default)]
pub struct Program(Mutex<Stands>);

/// How a [`Program`] stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Stands {
    #[default]
    NotStarted,
    Runs(u32),
    Ended,
}

/// What became of a signal ([`Program::takes`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Taken {
    /// The program has it: it was passed on, or the terminal sent it there.
    ByTheProgram,
    /// No program runs that could have it: it is for the command itself.
    ByNone,
}

impl Program {
    /// Start the program that `command` is.
    pub fn starts(&self, command: &mut Command) -> io::Result<Child> {
        let mut stands = self.stands();
        let child = command.spawn()?;
        *stands = Stands::Runs(child.id());
        Ok(child)
    }

    /// Wait until `child`, which this started, has ended. The system keeps
    /// its number for it until it is waited for, and nothing is sent to that
    /// number after: so no signal reaches a program that was given the same
    /// number since.
    pub fn ends(&self, child: &mut Child) -> io::Result<ExitStatus> {
        use rustix::process::{Pid, WaitId, WaitIdOptions, waitid};
        if let Some(pid) = i32::try_from(child.id()).ok().and_then(Pid::from_raw) {
            let ended = WaitIdOptions::EXITED | WaitIdOptions::NOWAIT;
            while matches!(
                waitid(WaitId::Pid(pid), ended),
                Err(rustix::io::Errno::INTR)
            ) {}
        }
        *self.stands() = Stands::Ended;
        child.wait()
    }

    /// Pass `signal` on, where the program runs. One that was typed is there
    /// already, unless the program was being started as it came: then it may
    /// have missed it, and has it from here.
    pub fn takes(&self, signal: Signal) -> Taken {
        let (stands, was_starting) = match self.0.try_lock() {
            Ok(stands) => (stands, false),
            Err(_) => (self.stands(), true),
        };
        match *stands {
            Stands::Runs(pid) => {
                if !signal.typed || was_starting {
                    send(pid, signal.number);
                }
                Taken::ByTheProgram
            }
            Stands::NotStarted | Stands::Ended => Taken::ByNone,
        }
    }

    fn stands(&self) -> MutexGuard<'_, Stands> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Send the signal `number` to the process `pid`.
fn send(pid: u32, number: i32) {
    if let (Some(pid), Some(signal)) = (
        i32::try_from(pid)
            .ok()
            .and_then(rustix::process::Pid::from_raw),
        rustix::process::Signal::from_named_raw(number),
    ) {
        let _ = rustix::process::kill_process(pid, signal);
    }
}

/// The exit code of a command that the signal `number` ended, as a shell
/// says it.
pub fn exit_code(number: i32) -> i32 {
    128 + number
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What this process does with a signal is one thing for all of its
    /// tests, and a program that it starts begins with it: so these take
    /// turns.
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

    /// The turn, with each signal as a program finds it that a person
    /// starts. Tests are run in the background too, where a shell has the
    /// interrupt ignored, and `nohup` the hang-up.
    fn a_turn() -> MutexGuard<'static, ()> {
        let turn = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
        for signal in CAUGHT {
            // SAFETY: it sets what the process does with a signal, and no
            // more.
            unsafe { libc::signal(signal, libc::SIG_DFL) };
        }
        turn
    }

    /// Each of the three is caught once, in its order, and says which it
    /// is; and one that a program sent is not taken for a key that was
    /// typed. One that is ignored stays ignored.
    #[test]
    fn a_signal_is_read_and_one_that_was_ignored_stays_so() {
        let _turn = a_turn();
        // The hang-up is ignored for this process, as under `nohup`.
        // SAFETY: it sets what the process does with a signal, and no more.
        unsafe { libc::signal(libc::SIGHUP, libc::SIG_IGN) };
        let signals = catch().unwrap();
        for number in [libc::SIGTERM, libc::SIGHUP, libc::SIGINT, libc::SIGTERM] {
            // SAFETY: a signal to this process, which catches or ignores it.
            unsafe { libc::raise(number) };
        }
        for number in [libc::SIGTERM, libc::SIGINT, libc::SIGTERM] {
            let typed = false;
            assert_eq!(signals.next(), Some(Signal { number, typed }));
        }
        assert_eq!(exit_code(libc::SIGTERM), 143);
        // SAFETY: as it was.
        unsafe { libc::signal(libc::SIGHUP, libc::SIG_DFL) };
    }

    /// A signal goes to the program while it runs, and to none before it
    /// starts and after it ended. One that was typed is not sent twice.
    #[test]
    fn a_signal_goes_to_the_program_while_it_runs() {
        use std::io::{BufRead, BufReader};
        let _turn = a_turn();
        let sent = |number| Signal {
            number,
            typed: false,
        };
        let program = Program::default();
        assert_eq!(program.takes(sent(libc::SIGTERM)), Taken::ByNone);
        let mut command = Command::new("/bin/sh");
        command
            .args([
                "-c",
                "trap 'echo int' INT; trap 'echo hup' HUP; trap 'echo term; exit 7' TERM; echo \
                 ready; while :; do /bin/sleep 0.05; done",
            ])
            .stdout(std::process::Stdio::piped());
        let mut child = program.starts(&mut command).unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let mut says = || lines.next().unwrap().unwrap();
        assert_eq!(says(), "ready");
        let typed = Signal {
            number: libc::SIGINT,
            typed: true,
        };
        assert_eq!(program.takes(typed), Taken::ByTheProgram);
        assert_eq!(program.takes(sent(libc::SIGHUP)), Taken::ByTheProgram);
        // The one that was typed was not sent: this is the first it says.
        assert_eq!(says(), "hup");
        assert_eq!(program.takes(sent(libc::SIGINT)), Taken::ByTheProgram);
        assert_eq!(says(), "int");
        assert_eq!(program.takes(sent(libc::SIGTERM)), Taken::ByTheProgram);
        assert_eq!(says(), "term");
        assert_eq!(program.ends(&mut child).unwrap().code(), Some(7));
        assert_eq!(program.takes(sent(libc::SIGTERM)), Taken::ByNone);
        let not_there = &mut Command::new("/no/such/program");
        let program = Program::default();
        assert!(program.starts(not_there).is_err());
        assert_eq!(program.takes(sent(libc::SIGTERM)), Taken::ByNone);
    }
}
