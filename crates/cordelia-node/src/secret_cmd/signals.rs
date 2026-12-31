//! The signals that would end a command, caught: an interrupt, a quit, a
//! terminate, a hang-up, the two that are for a program's own use, and the
//! alarm (decision 2026-12-22 (secrets), rule 4).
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

/// The signals that are caught: each that a program sends another, and that
/// ends one that does not catch it. A run that ended by one would leave its
/// program running, with a value and with nothing to read what it writes.
const CAUGHT: [libc::c_int; 7] = [
    libc::SIGINT,
    libc::SIGQUIT,
    libc::SIGTERM,
    libc::SIGHUP,
    libc::SIGUSR1,
    libc::SIGUSR2,
    libc::SIGALRM,
];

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
    /// An interrupt or a quit that was typed at the terminal. **The terminal
    /// sends that to every program in its foreground,** so to the one that a
    /// run started too. Many programs take a second interrupt as the order
    /// to stop at once and leave their work undone, so it is not sent twice.
    pub typed: bool,
}

/// The signals that come, in their order.
pub struct Signals(OwnedFd);

/// Catch the signals from here on. Once for a process.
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

/// Have the system's alarm end this process after `seconds`, whatever it waits for then:
/// also where the alarm was ignored or held back in the program that started this one.
pub fn ends_this_process_after(seconds: u64) {
    // SAFETY: each call is given a signal's number, or a set of signals that is whole and
    // lives to the end of it. They set what this process does with its alarm, and no more.
    unsafe {
        libc::signal(libc::SIGALRM, libc::SIG_DFL);
        let mut alarm: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut alarm);
        libc::sigaddset(&mut alarm, libc::SIGALRM);
        libc::pthread_sigmask(libc::SIG_UNBLOCK, &alarm, std::ptr::null_mut());
        libc::alarm(seconds as libc::c_uint);
    }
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

/// macOS does not say so. For a key at a terminal it names the program that
/// drives the terminal, as it names any that sends a signal (seen on macOS
/// 27.2.1): [`Signals::next`] goes by where this process stands.
#[cfg(not(target_os = "linux"))]
fn sent_by_the_system(_: &libc::siginfo_t) -> bool {
    false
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
            typed: matches!(number, libc::SIGINT | libc::SIGQUIT)
                && match cfg!(target_os = "linux") {
                    true => by_the_system,
                    // Nothing tells the two apart there, so in the foreground of
                    // a terminal it counts as typed. *Cost:* one that a program
                    // sends to this process there is not passed on. A terminate
                    // is.
                    false => in_the_foreground(),
                },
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

/// Why a program was not started ([`Program::starts`]).
#[derive(Debug)]
pub enum NotStarted {
    /// The system did not start it.
    Because(io::Error),
    /// A signal came first, which no program took ([`Taken::ByNone`]).
    Stopped,
}

impl Program {
    /// Start the program that `command` is, unless a signal has come that
    /// ends the command itself: whoever took that signal ends this process,
    /// and a program that was started meanwhile would run on without it.
    pub fn starts(&self, command: &mut Command) -> Result<Child, NotStarted> {
        let mut stands = self.stands();
        if *stands != Stands::NotStarted {
            return Err(NotStarted::Stopped);
        }
        let child = command.spawn().map_err(NotStarted::Because)?;
        *stands = Stands::Runs(child.id());
        Ok(child)
    }

    /// Wait until `child`, which this started, has ended.
    pub fn ends(&self, child: &mut Child) -> io::Result<ExitStatus> {
        use rustix::process::{Pid, WaitId, WaitIdOptions, waitid};
        let pid = i32::try_from(child.id()).ok().and_then(Pid::from_raw);
        let has_ended = || {
            let ended = WaitIdOptions::EXITED | WaitIdOptions::NOWAIT;
            while let Some(pid) = pid
                && let Err(rustix::io::Errno::INTR) = waitid(WaitId::Pid(pid), ended)
            {}
        };
        self.ends_by(has_ended, || child.wait())
    }

    /// [`Self::ends`], by its two steps. `has_ended` waits until the program
    /// has ended, and leaves it its number. `lets_go` frees the number, which
    /// the system may then give to another program. **Between them nothing
    /// more is sent to it:** so no signal reaches that other one.
    fn ends_by<T>(&self, has_ended: impl FnOnce(), lets_go: impl FnOnce() -> T) -> T {
        has_ended();
        *self.stands() = Stands::Ended;
        lets_go()
    }

    /// Pass `signal` on, where the program runs. One that was typed is there
    /// already, unless the program was being started as it came: then it may
    /// have missed it, and has it from here. Where none runs, none is started
    /// after this either.
    pub fn takes(&self, signal: Signal) -> Taken {
        let (mut stands, was_starting) = match self.0.try_lock() {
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
            Stands::NotStarted | Stands::Ended => {
                *stands = Stands::Ended;
                Taken::ByNone
            }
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

    /// A shell script that a test runs, and the lines that it says. It is ended
    /// with the test, so one that waits for ever leaves nothing behind.
    struct Script {
        child: Child,
        lines: std::sync::mpsc::Receiver<String>,
    }

    impl Script {
        fn of(script: &str) -> Command {
            let mut command = Command::new("/bin/sh");
            command
                .args(["-c", script])
                .stdout(std::process::Stdio::piped());
            command
        }

        fn started(mut child: Child) -> Self {
            use std::io::{BufRead, BufReader};
            let (says, lines) = std::sync::mpsc::channel();
            let out = BufReader::new(child.stdout.take().unwrap());
            std::thread::spawn(move || {
                for line in out.lines().map_while(Result::ok) {
                    let _ = says.send(line);
                }
            });
            Self { child, lines }
        }

        /// The next line that it says, within ten seconds.
        fn says(&self) -> String {
            let limit = std::time::Duration::from_secs(10);
            self.lines.recv_timeout(limit).expect("it says nothing")
        }
    }

    impl Drop for Script {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    /// Each is caught once, in its order, and says which it is; and one that a
    /// program sent is not taken for a key that was typed. One that is ignored stays ignored.
    #[test]
    fn a_signal_is_read_and_one_that_was_ignored_stays_so() {
        let _turn = a_turn();
        // The hang-up is ignored for this process, as under `nohup`.
        // SAFETY: it sets what the process does with a signal, and no more.
        unsafe { libc::signal(libc::SIGHUP, libc::SIG_IGN) };
        let signals = catch().unwrap();
        for number in CAUGHT {
            // SAFETY: a signal to this process, which catches or ignores it.
            unsafe { libc::raise(number) };
        }
        for number in CAUGHT.into_iter().filter(|n| *n != libc::SIGHUP) {
            // Where nothing tells the two apart, it goes by the terminal that the
            // tests are run at.
            let typed = !cfg!(target_os = "linux")
                && matches!(number, libc::SIGINT | libc::SIGQUIT)
                && in_the_foreground();
            assert_eq!(signals.next(), Some(Signal { number, typed }));
        }
        assert_eq!(exit_code(libc::SIGTERM), 143);
        // SAFETY: as it was.
        unsafe { libc::signal(libc::SIGHUP, libc::SIG_DFL) };
    }

    /// A signal goes to the program while it runs, and to none after it ended.
    /// One that was typed is not sent twice.
    #[test]
    fn a_signal_goes_to_the_program_while_it_runs() {
        let _turn = a_turn();
        let sent = |number| Signal {
            number,
            typed: false,
        };
        let program = Program::default();
        let mut command = Script::of(
            "trap 'echo int' INT; trap 'echo hup' HUP; trap 'echo term; exit 7' TERM; echo ready; \
             while :; do /bin/sleep 0.05; done",
        );
        let mut script = Script::started(program.starts(&mut command).unwrap());
        assert_eq!(script.says(), "ready");
        let typed = Signal {
            number: libc::SIGINT,
            typed: true,
        };
        assert_eq!(program.takes(typed), Taken::ByTheProgram);
        assert_eq!(program.takes(sent(libc::SIGHUP)), Taken::ByTheProgram);
        // The one that was typed was not sent: this is the first it says.
        assert_eq!(script.says(), "hup");
        assert_eq!(program.takes(sent(libc::SIGINT)), Taken::ByTheProgram);
        assert_eq!(script.says(), "int");
        assert_eq!(program.takes(sent(libc::SIGTERM)), Taken::ByTheProgram);
        assert_eq!(script.says(), "term");
        assert_eq!(program.ends(&mut script.child).unwrap().code(), Some(7));
        assert_eq!(program.takes(sent(libc::SIGTERM)), Taken::ByNone);
        let not_there = &mut Command::new("/no/such/program");
        let program = Program::default();
        let why = program.starts(not_there).unwrap_err();
        assert!(matches!(why, NotStarted::Because(_)), "{why:?}");
        assert_eq!(program.takes(sent(libc::SIGTERM)), Taken::ByNone);
    }

    /// **A signal that comes before the program starts keeps it from
    /// starting:** it ends the command, and a program that was started in
    /// that moment would run on, with a value and with nobody to read it.
    #[test]
    fn a_program_is_not_started_once_a_signal_has_come() {
        let dir = tempfile::tempdir().unwrap();
        let mark = dir.path().join("started");
        let program = Program::default();
        let signal = Signal {
            number: libc::SIGTERM,
            typed: false,
        };
        assert_eq!(program.takes(signal), Taken::ByNone);
        let started = program.starts(Command::new("/usr/bin/touch").arg(&mark));
        assert!(matches!(started, Err(NotStarted::Stopped)), "{started:?}");
        assert!(!mark.exists());
    }

    /// **An interrupt that is typed while the program starts is sent on:**
    /// the terminal may have sent it before the program was there. The start
    /// is held here at its middle, where the lock is.
    #[test]
    fn an_interrupt_typed_while_the_program_starts_is_sent_on() {
        let _turn = a_turn();
        let program = Program::default();
        let mut stands = program.stands();
        let mut command = Script::of(
            "trap 'echo int; exit 3' INT; echo ready; while :; do /bin/sleep 0.05; done",
        );
        let mut script = Script::started(command.spawn().unwrap());
        assert_eq!(script.says(), "ready");
        std::thread::scope(|scope| {
            let (asks, asked) = std::sync::mpsc::channel();
            let program = &program;
            let taken = scope.spawn(move || {
                asks.send(()).unwrap();
                program.takes(Signal {
                    number: libc::SIGINT,
                    typed: true,
                })
            });
            asked.recv().unwrap();
            // It has found the lock taken by now, and waits for it.
            std::thread::sleep(std::time::Duration::from_millis(300));
            assert!(!taken.is_finished());
            *stands = Stands::Runs(script.child.id());
            drop(stands);
            assert_eq!(taken.join().unwrap(), Taken::ByTheProgram);
        });
        assert_eq!(script.says(), "int");
        assert_eq!(script.child.wait().unwrap().code(), Some(3));
    }

    /// **Nothing is sent to a program's number once the system may give it to
    /// another:** a program that ended is marked so before its number is
    /// freed, and not before it has ended.
    #[test]
    fn nothing_is_sent_to_a_number_that_was_freed() {
        let program = Program::default();
        let mut child = program
            .starts(Command::new("/bin/sleep").arg("600"))
            .unwrap();
        let signal = Signal {
            number: libc::SIGTERM,
            typed: false,
        };
        let ended = program.ends_by(
            || assert_eq!(program.takes(signal), Taken::ByTheProgram),
            || {
                // Its number is still its own here, and is not after.
                assert_eq!(program.takes(signal), Taken::ByNone);
                child.wait()
            },
        );
        assert_eq!(ended.unwrap().code(), None, "the first signal ended it");
        assert_eq!(program.takes(signal), Taken::ByNone);
    }
}
