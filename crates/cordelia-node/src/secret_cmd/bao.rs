//! The program `bao`, in a closed form (decision 2026-12-22 (secrets), rule
//! 3): the one way that Cordelia reads a vault.
//!
//! **Cordelia has no HTTP, TLS or redirect code of its own for a vault.**
//! It runs OpenBao's own program, from the full path that the login was
//! made with and never from the PATH, in an environment that is cleared
//! first ([`Vault::environment`]). So nothing in the environment of an
//! agent, and no file in its home, sends a login elsewhere: no proxy, no
//! roots, no other token, and no variable of `bao`'s or of Vault's. The token
//! and the CA's certificates are given to it as the bytes that were checked,
//! and not as files that could be others by then.
//!
//! What it answers is read here and nowhere else, up to a bound, into
//! memory that is overwritten when it is dropped. What it says of an error
//! is matched by a few known words ([`why_not`]), and is never passed on.

use std::ffi::{OsStr, OsString};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use cordelia_core::protocol::{SECRET_ANSWER_MAX_BYTES, SECRET_BAO_TIMEOUT_SECS};
use cordelia_core::secrets::{Reference, VaultName};
use ring::digest;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use zeroize::Zeroizing;

use super::answer::{Looked, Mount, NoValue, SecretValue, looked_up, mount_in, value_in};
use super::places::{NotRead, read_a_file};
use super::refusal::Refusal;

/// A vault's token: bytes that are overwritten when it is dropped, and that
/// go to `bao` in its environment. Only what can be one is one: letters,
/// digits and marks of ASCII, with no space.
pub struct Token(Zeroizing<Vec<u8>>);

impl Token {
    /// The token that these bytes are, all of them.
    pub fn of(bytes: Zeroizing<Vec<u8>>) -> Option<Self> {
        (!bytes.is_empty() && bytes.iter().all(u8::is_ascii_graphic)).then_some(Self(bytes))
    }

    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Its bytes are overwritten here. A test counts it, since nobody can read the
/// memory of a run to see.
#[cfg(test)]
impl Drop for Token {
    fn drop(&mut self) {
        tests::TOKENS_ENDED.with(|ended| ended.set(ended.get() + 1));
    }
}

/// A token is not shown, wherever something that has one is printed.
impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Token(not shown)")
    }
}

/// The certificates of a vault's own CA: the bytes of the file, read once.
/// The login is bound to their hash, and `bao` is given the same bytes, so a
/// file that is changed in between changes nothing. `bao` trusts them beside
/// the system's roots, and not in their place.
#[derive(Clone, PartialEq, Eq)]
pub struct Ca {
    pub file: PathBuf,
    bytes: Vec<u8>,
}

impl std::fmt::Debug for Ca {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Ca({})", self.file.display())
    }
}

impl Ca {
    /// Read the file `ca_cert` of a vault. A link is followed: what it leads
    /// to is what is read, hashed and used.
    pub fn read(vault: &VaultName, file: &Path) -> Result<Self, Refusal> {
        let (vault, at) = (vault.clone(), file.to_path_buf());
        match read_a_file(file, 0) {
            Ok(bytes) if !bytes.contains(&0) => Ok(Self {
                file: at,
                bytes: bytes.to_vec(),
            }),
            Err(NotRead::TooLong) => Err(Refusal::CaCertTooLong { vault, file: at }),
            _ => Err(Refusal::CaCertNotRead { vault, file: at }),
        }
    }

    pub fn hash(&self) -> [u8; 32] {
        let hash = digest::digest(&digest::SHA256, &self.bytes);
        hash.as_ref().try_into().expect("SHA-256 is 32 bytes")
    }
}

/// A vault, and the program that reads it: all that a call of `bao` is made
/// from, but the token. Whoever makes one has checked its parts: from the
/// configuration, at a login, or from the login and its binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vault {
    pub name: VaultName,
    pub address: String,
    pub namespace: Option<String>,
    pub ca_cert: Option<Ca>,
    /// The full path of the program.
    pub bao: PathBuf,
}

/// A vault, and the token of a login there: the bytes that were checked, and
/// that `bao` is given.
#[derive(Debug)]
pub struct LoggedIn {
    pub vault: Vault,
    pub token: Token,
}

/// What a call of `bao` ended with: its exit code, where it was not
/// stopped, and what it wrote.
struct Ended {
    code: Option<i32>,
    out: Zeroizing<Vec<u8>>,
    err: Zeroizing<Vec<u8>>,
}

/// Why a call of `bao` gave no end of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NotEnded {
    /// The program could not be started.
    NotRun,
    /// It was still running when its time was up, and was stopped.
    OutOfTime,
    /// It wrote more than is read, and was stopped.
    TooMuch,
}

impl Vault {
    /// The whole environment of `bao` (rule 3): this list, and nothing else.
    fn environment(&self, token: Option<&Token>) -> Vec<(&'static str, OsString)> {
        let mut all: Vec<(&'static str, OsString)> = vec![
            // No folder, so nothing under it can be read or written: no
            // `~/.vault-token`, and no `~/.bao` that names a token helper.
            ("HOME", "/dev/null".into()),
            // No configuration file, so none names a token helper either.
            ("BAO_CONFIG_PATH", "/dev/null".into()),
            ("BAO_ADDR", self.address.clone().into()),
            // `bao` goes where a vault sends it, once, unless this is set.
            ("BAO_DISABLE_REDIRECTS", "true".into()),
        ];
        if let Some(token) = token {
            all.push(("BAO_TOKEN", OsStr::from_bytes(token.bytes()).into()));
        }
        if let Some(namespace) = &self.namespace {
            all.push(("BAO_NAMESPACE", namespace.clone().into()));
        }
        if let Some(ca) = &self.ca_cert {
            all.push(("BAO_CACERT_BYTES", OsStr::from_bytes(&ca.bytes).into()));
        }
        all
    }

    /// `bao`, to be run with `args`: from its full path, in its closed
    /// environment, and at the root of the system, so that no path leads to
    /// what an agent's folder has.
    fn command(&self, token: Option<&Token>, args: &[&str]) -> Result<Command, Refusal> {
        if !self.bao.is_absolute() {
            return Err(self.not_run());
        }
        let mut command = Command::new(&self.bao);
        command
            .args(args)
            .env_clear()
            .envs(self.environment(token))
            .current_dir("/");
        Ok(command)
    }

    /// `bao login`, which asks for a token at the terminal, checks it at the
    /// vault, stores nothing, and writes it to its standard output (rule 2).
    /// Its input and its errors are the terminal's.
    pub fn asks_for_a_token(&self) -> Result<Command, Refusal> {
        let mut command = self.command(None, &["login", "-token-only"])?;
        command.stdout(Stdio::piped());
        Ok(command)
    }

    /// The words of a refusal of this vault's, but those of a path in it.
    fn refusal(&self, why: Why, code: Option<i32>) -> Refusal {
        let vault = self.name.clone();
        let address = self.address.clone();
        match why {
            Why::OutOfReach => self.out_of_reach(),
            Why::Certificate => Refusal::Certificate(vault),
            Why::CertificateEnded => Refusal::CertificateEnded(vault),
            Why::CertificateOfAnother => Refusal::CertificateOfAnother { vault, address },
            Why::SentElsewhere => Refusal::SentElsewhere { vault, address },
            Why::Sealed => Refusal::Sealed(vault),
            Why::LoginEnded => Refusal::EndedAtTheVault(vault),
            Why::NoSuchNamespace => self.no_such_namespace(),
            Why::NotAVault => Refusal::NotAVault { vault, address },
            Why::PathRefused
            | Why::NoSuchMount
            | Why::LoginOrMount
            | Why::NothingThere
            | Why::NotKnown => Refusal::Failed {
                vault,
                status: self.status_command(),
                code,
            },
        }
    }

    /// The command that asks a vault how it is, as a person runs it: with
    /// what this vault needs to be reached.
    fn status_command(&self) -> String {
        let mut command = format!("BAO_ADDR={}", self.address);
        if let Some(namespace) = &self.namespace {
            command.push_str(&format!(" BAO_NAMESPACE={namespace}"));
        }
        if let Some(ca) = &self.ca_cert {
            command.push_str(&format!(" BAO_CACERT='{}'", ca.file.display()));
        }
        format!("{command} '{}' status", self.bao.display())
    }

    fn no_such_namespace(&self) -> Refusal {
        Refusal::NoSuchNamespace {
            vault: self.name.clone(),
            namespace: self.namespace.clone(),
        }
    }

    pub fn not_run(&self) -> Refusal {
        Refusal::BaoNotRun {
            vault: self.name.clone(),
            bao: self.bao.clone(),
        }
    }

    fn not_understood(&self) -> Refusal {
        Refusal::NotUnderstood {
            vault: self.name.clone(),
            bao: self.bao.clone(),
        }
    }

    fn out_of_reach(&self) -> Refusal {
        Refusal::OutOfReach {
            vault: self.name.clone(),
            address: self.address.clone(),
        }
    }
}

impl LoggedIn {
    /// Read the value at `at` (rule 3). `--` ends the options, so the path
    /// is never read as one.
    pub fn read(&self, at: &Reference) -> Result<SecretValue, Refusal> {
        let mount = format!("-mount={}", at.mount());
        let args = ["kv", "get", "-format=json", &mount, "--", at.path()];
        let ended = match self.ended(&args)? {
            Err(NotEnded::TooMuch) => return Err(Refusal::TooLong(at.clone())),
            ended => self.in_words(ended)?,
        };
        let not = |why: NoValue| match why {
            NoValue::NotUnderstood => self.vault.not_understood(),
            NoValue::NotVersion2 => self.by_its_mount(at, not_version_2(at, None)),
            why => why.at(at),
        };
        match ended.code {
            Some(0) => value_in(&ended.out, at.field()).map_err(not),
            code => Err(match why_not(&ended.err) {
                Why::PathRefused | Why::NoSuchMount => Refusal::PathRefused(at.clone()),
                Why::NothingThere => self.by_its_mount(at, Refusal::NothingThere(at.clone())),
                Why::LoginOrMount => Refusal::LoginOrMountRefused(at.clone()),
                why => self.vault.refusal(why, code),
            }),
        }
    }

    /// Why there is no value at `at`, by what its mount is: `bao` says the
    /// same of a path with nothing there, of one in a mount that has no
    /// values, and of a namespace that is gone. `otherwise` where the mount is
    /// as it should be, or where the vault does not say.
    fn by_its_mount(&self, at: &Reference, otherwise: Refusal) -> Refusal {
        let mount = format!("sys/internal/ui/mounts/{}", at.mount());
        let args = ["read", "-format=json", "--", &mount];
        let Ok(Ok(ended)) = self.ended(&args) else {
            return otherwise;
        };
        let nothing_there = || why_not(&ended.err) == Why::NothingThere;
        match (ended.code, mount_in(&ended.out)) {
            (Some(0), Some(Mount::KvVersion1)) => not_version_2(at, Some("kv")),
            (Some(0), Some(Mount::Other(kind))) => not_version_2(at, Some(kind)),
            (Some(0), Some(Mount::NotKnown)) => not_version_2(at, None),
            (Some(2), _) if self.vault.namespace.is_some() && nothing_there() => {
                self.vault.no_such_namespace()
            }
            _ => otherwise,
        }
    }

    /// What the vault says of the login's own token (rule 2).
    pub fn looks_up(&self) -> Result<Looked, Refusal> {
        let args = ["token", "lookup", "-format=json"];
        let ended = self.in_words(self.ended(&args)?)?;
        match ended.code {
            // What it says where the vault's answer was to go elsewhere, and
            // it did not go.
            Some(0) if ended.out.trim_ascii() == b"null" => {
                Err(self.vault.refusal(Why::SentElsewhere, ended.code))
            }
            Some(0) => looked_up(&ended.out).ok_or_else(|| self.vault.not_understood()),
            code => Err(self.vault.refusal(why_not(&ended.err), code)),
        }
    }

    /// End the login's own token at the vault, and see that it has ended
    /// (rule 2): **only a revoke that went through, and a lookup after it that
    /// is refused with a 403, are an end.** `bao` takes any answer from 200 to
    /// 399 for a revoke that went through, a sign-in page's among them. And a
    /// 403 to the revoke is also the answer to a token that may not end
    /// itself, and that of a proxy. In every other case the token may still
    /// work, and this says what stood against it.
    pub fn is_ended(&self) -> Result<(), Refusal> {
        let ended = self.in_words(self.ended(&["token", "revoke", "-self"])?)?;
        if ended.code != Some(0) {
            return Err(self.vault.refusal(why_not(&ended.err), ended.code));
        }
        match self.looks_up() {
            Err(Refusal::EndedAtTheVault(_)) => Ok(()),
            Err(why) => Err(why),
            Ok(_) => Err(self.vault.not_understood()),
        }
    }

    /// Run `bao` with `args` and with no input, for at most
    /// `SECRET_BAO_TIMEOUT_SECS`.
    fn ended(&self, args: &[&str]) -> Result<Result<Ended, NotEnded>, Refusal> {
        let command = self.vault.command(Some(&self.token), args)?;
        let limit = Duration::from_secs(SECRET_BAO_TIMEOUT_SECS);
        Ok(run_within(command, limit, SECRET_ANSWER_MAX_BYTES))
    }

    fn in_words(&self, ended: Result<Ended, NotEnded>) -> Result<Ended, Refusal> {
        ended.map_err(|why| match why {
            NotEnded::NotRun => self.vault.not_run(),
            NotEnded::OutOfTime => self.vault.out_of_reach(),
            NotEnded::TooMuch => self.vault.not_understood(),
        })
    }
}

fn not_version_2(at: &Reference, kind: Option<&'static str>) -> Refusal {
    Refusal::NotKvVersion2 {
        at: at.clone(),
        kind,
    }
}

/// Why `bao` failed, by the few words of its that are known (rule 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Why {
    OutOfReach,
    /// The certificate is of a CA that is not trusted here.
    Certificate,
    /// It has ended, or has not begun.
    CertificateEnded,
    /// It is for another name or address.
    CertificateOfAnother,
    SentElsewhere,
    Sealed,
    NoSuchNamespace,
    /// There is nothing where every vault has a route.
    NotAVault,
    /// The vault took the token for none of its own, at a route that every
    /// login reaches: `secret login` keeps none that does not.
    LoginEnded,
    /// The vault refused at the lookup of the mount, with no words that say
    /// why. OpenBao 2.7.4 does so for a login that has ended. Another
    /// version may do so for a mount that is not there, so both are said.
    LoginOrMount,
    /// The login's policy does not reach the path.
    PathRefused,
    /// The mount is not there, or the login reaches nothing in it.
    NoSuchMount,
    NothingThere,
    NotKnown,
}

/// Read why `bao` failed out of what it wrote to its errors. Each of its
/// errors ends it with the same exit code, 2, so the words are all there
/// is. They were seen of OpenBao 2.7.4, and CI holds them to that version
/// (`secrets_openbao.rs`).
fn why_not(err: &[u8]) -> Why {
    let said = |words: &str| err.windows(words.len()).any(|at| at == words.as_bytes());
    // Before a path is read, its mount is looked up there.
    let at_the_mount = said("/v1/sys/internal/ui/mounts/");
    // The token's own routes: a lookup, and its end.
    let at_the_token = said("/v1/auth/token/");
    if said("Code: 503.") && said("Vault is sealed") {
        Why::Sealed
    } else if said("Code: 403.") && said("preflight capability check returned 403") {
        Why::NoSuchMount
    } else if said("Code: 403.") && at_the_token {
        Why::LoginEnded
    } else if said("Code: 403.") && at_the_mount {
        Why::LoginOrMount
    } else if said("Code: 403.") {
        Why::PathRefused
    } else if said("Code: 404.") && said("namespace not found") {
        Why::NoSuchNamespace
    } else if said("Code: 404.") && at_the_token {
        // Every vault has the token's own routes.
        Why::NotAVault
    } else if err.starts_with(b"No value found at ") {
        Why::NothingThere
    } else if said("x509: certificate has expired or is not yet valid") {
        Why::CertificateEnded
    } else if said("x509: certificate is valid for ")
        || said("x509: certificate is not valid for any names")
        || said("x509: cannot validate certificate for ")
    {
        Why::CertificateOfAnother
    } else if said("tls: failed to verify certificate") || said("x509: ") {
        Why::Certificate
    } else if said("nil response from pre-flight request") {
        // What it says of a redirect that it may not follow.
        Why::SentElsewhere
    } else if said("Get \"http") || said("Put \"http") {
        // Go's words for a request that had no answer: no such host, a
        // refused connection, a connection cut short.
        Why::OutOfReach
    } else {
        Why::NotKnown
    }
}

/// A program that is stopped and waited for when this is dropped, however
/// its reading ended.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// One of the program's two outputs, read into memory that is taken once,
/// at its most and a byte more, so that it never moves.
struct Reads<F> {
    from: Option<F>,
    into: Zeroizing<Vec<u8>>,
    long: usize,
}

impl<F: AsFd> Reads<F> {
    fn of(from: F, most: usize) -> Self {
        Self {
            from: Some(from),
            into: Zeroizing::new(vec![0; most + 1]),
            long: 0,
        }
    }

    /// Read what is there, once: `false` where that is more than is taken.
    fn takes_in(&mut self) -> bool {
        let Some(from) = &self.from else {
            return true;
        };
        match rustix::io::read(from, &mut self.into[self.long..]) {
            Ok(0) => self.from = None,
            Ok(n) => self.long += n,
            Err(rustix::io::Errno::INTR | rustix::io::Errno::AGAIN) => {}
            Err(_) => self.from = None,
        }
        self.long < self.into.len()
    }

    fn all(mut self) -> Zeroizing<Vec<u8>> {
        self.into.truncate(self.long);
        self.into
    }
}

/// Run `command` with no input until it ends by itself, for `limit` at
/// most, reading at most `most` bytes of each of its outputs.
fn run_within(mut command: Command, limit: Duration, most: usize) -> Result<Ended, NotEnded> {
    let until = Instant::now() + limit;
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut running = Running(command.spawn().map_err(|_| NotEnded::NotRun)?);
    let (Some(out), Some(err)) = (running.0.stdout.take(), running.0.stderr.take()) else {
        return Err(NotEnded::NotRun);
    };
    let (mut out, mut err) = (Reads::of(out, most), Reads::of(err, most));
    while out.from.is_some() || err.from.is_some() {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(NotEnded::OutOfTime);
        }
        let open: Vec<BorrowedFd<'_>> = [
            out.from.as_ref().map(AsFd::as_fd),
            err.from.as_ref().map(AsFd::as_fd),
        ]
        .into_iter()
        .flatten()
        .collect();
        let mut asked: Vec<PollFd<'_>> = open
            .iter()
            .map(|fd| PollFd::new(fd, PollFlags::IN))
            .collect();
        let wait = Timespec {
            tv_sec: left.as_secs().try_into().unwrap_or(0),
            tv_nsec: left.subsec_nanos().into(),
        };
        match poll(&mut asked, Some(&wait)) {
            Ok(_) => {}
            Err(rustix::io::Errno::INTR) => continue,
            Err(_) => return Err(NotEnded::NotRun),
        }
        let mut ready = asked.iter().map(|fd| !fd.revents().is_empty());
        let out_ready = out.from.is_some() && ready.next().unwrap_or(false);
        let err_ready = err.from.is_some() && ready.next().unwrap_or(false);
        if (out_ready && !out.takes_in()) || (err_ready && !err.takes_in()) {
            return Err(NotEnded::TooMuch);
        }
    }
    // Both outputs are closed: it ends in a moment, or it is stopped.
    loop {
        match running.0.try_wait() {
            Ok(Some(status)) => {
                return Ok(Ended {
                    code: status.code(),
                    out: out.all(),
                    err: err.all(),
                });
            }
            Ok(None) if Instant::now() < until => std::thread::sleep(Duration::from_millis(2)),
            Ok(None) => return Err(NotEnded::OutOfTime),
            Err(_) => return Err(NotEnded::NotRun),
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::super::places::Places;
    use super::*;

    thread_local! {
        /// How many tokens this thread has overwritten.
        pub static TOKENS_ENDED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    /// The token that a login has here.
    pub fn token(bytes: &[u8]) -> Token {
        Token::of(Zeroizing::new(bytes.to_vec())).unwrap()
    }

    /// A program in the place of `bao`, in a folder of its own. It writes
    /// down its arguments, its whole environment and the folder it runs in,
    /// and answers what the test set.
    pub struct StandIn {
        pub dir: tempfile::TempDir,
    }

    impl StandIn {
        /// One that answers `out` and `err`, and ends with `code`.
        pub fn answering(out: &str, err: &str, code: i32) -> Self {
            let it = Self {
                dir: tempfile::tempdir().unwrap(),
            };
            it.answers(out, err, code);
            let at = it.dir.path().display();
            // The environment as it was given, before the shell adds to it.
            let environment = match cfg!(target_os = "linux") {
                true => format!("/bin/cat /proc/$$/environ > '{at}/env'"),
                false => format!("/usr/bin/env | /usr/bin/tr '\\n' '\\0' > '{at}/env'"),
            };
            it.is(&format!(
                "{environment}\nfor a in \"$@\"; do printf '%s\\0' \"$a\"; done > '{at}/args'\n\
                 pwd -P > '{at}/cwd'\n/bin/cat '{at}/out'\n/bin/cat '{at}/err' >&2\n\
                 exit \"$(/bin/cat '{at}/code')\""
            ));
            it
        }

        /// Make it the shell script `script`. Another process writes it: a
        /// test beside this one that forks while it is open for writing
        /// would keep the system from running it.
        pub fn is(&self, script: &str) {
            use std::io::Write;
            let program = self.bao();
            let mut writes = Command::new("/bin/sh")
                .args(["-c", "/bin/cat > \"$0\" && /bin/chmod 755 \"$0\""])
                .arg(&program)
                .stdin(Stdio::piped())
                .spawn()
                .unwrap();
            let mut input = writes.stdin.take().unwrap();
            input
                .write_all(format!("#!/bin/sh\n{script}\n").as_bytes())
                .unwrap();
            drop(input);
            assert!(writes.wait().unwrap().success());
        }

        pub fn answers(&self, out: &str, err: &str, code: i32) {
            for (name, text) in [("out", out), ("err", err), ("code", &code.to_string())] {
                std::fs::write(self.dir.path().join(name), text).unwrap();
            }
        }

        pub fn bao(&self) -> PathBuf {
            self.dir.path().join("bao")
        }

        /// The places of a data directory beside it.
        pub fn places(&self) -> Places {
            let data = self.dir.path().join("data");
            std::fs::create_dir_all(&data).unwrap();
            Places::of(&data).unwrap()
        }

        /// A login to a vault that it reads, with every setting.
        pub fn logged_in(&self) -> LoggedIn {
            let name = VaultName::of("work").unwrap();
            let ca = self.dir.path().join("ca.pem");
            std::fs::write(&ca, "a certificate\nof two lines").unwrap();
            LoggedIn {
                vault: Vault {
                    ca_cert: Some(Ca::read(&name, &ca).unwrap()),
                    name,
                    address: "https://vault.example.org:8200".into(),
                    namespace: Some("team/one".into()),
                    bao: self.bao(),
                },
                token: token(b"s.InventedTokenInvented01"),
            }
        }

        fn written(&self, name: &str) -> Vec<String> {
            let text = std::fs::read_to_string(self.dir.path().join(name)).unwrap();
            text.split_terminator('\0').map(String::from).collect()
        }

        pub fn arguments(&self) -> Vec<String> {
            self.written("args")
        }

        pub fn environment(&self) -> Vec<String> {
            let mut all = self.written("env");
            if !cfg!(target_os = "linux") {
                // The shell's own, where the environment is read after it
                // started.
                all.retain(|var| {
                    !["PWD=", "OLDPWD=", "SHLVL=", "_="]
                        .iter()
                        .any(|own| var.starts_with(own))
                });
            }
            all.sort();
            all
        }

        pub fn ran_in(&self) -> String {
            let text = std::fs::read_to_string(self.dir.path().join("cwd")).unwrap();
            text.trim_end().into()
        }
    }

    pub fn github() -> Reference {
        Reference::of("work", "secret", "team/github", "token").unwrap()
    }

    pub const READ: &str = r#"{"data": {"data": {"token": "invented-value-0001"},
        "metadata": {"version": 3}}}"#;

    /// **`bao` runs with this environment and no other variable** (rule 3),
    /// though the test's own has many; with `--` before the path; with no
    /// home; and not where the command was run. A namespace and a CA are
    /// given where they are set, and not where they are not. The login's
    /// prompt has no token.
    #[test]
    fn bao_runs_in_a_closed_environment_with_its_options_ended() {
        let stand_in = StandIn::answering(READ, "", 0);
        let mut login = stand_in.logged_in();
        let value = login.read(&github()).unwrap();
        assert_eq!(value.bytes(), b"invented-value-0001");
        assert!(std::env::vars_os().count() > 5, "the test has variables");

        let always = [
            "BAO_ADDR=https://vault.example.org:8200",
            "BAO_CONFIG_PATH=/dev/null",
            "BAO_DISABLE_REDIRECTS=true",
            "BAO_TOKEN=s.InventedTokenInvented01",
            "HOME=/dev/null",
        ];
        let mut with_all = always.to_vec();
        with_all.extend([
            "BAO_CACERT_BYTES=a certificate\nof two lines",
            "BAO_NAMESPACE=team/one",
        ]);
        with_all.sort();
        assert_eq!(stand_in.environment(), with_all);
        let read = [
            "kv",
            "get",
            "-format=json",
            "-mount=secret",
            "--",
            "team/github",
        ];
        assert_eq!(stand_in.arguments(), read);
        assert_eq!(stand_in.ran_in(), "/");

        login.vault.namespace = None;
        login.vault.ca_cert = None;
        login.read(&github()).unwrap();
        assert_eq!(stand_in.environment(), always);

        // The other calls that Cordelia makes by itself.
        assert_eq!(
            login.looks_up().unwrap_err(),
            login.vault.not_understood(),
            "an answer that is no lookup"
        );
        assert_eq!(stand_in.arguments(), ["token", "lookup", "-format=json"]);
        assert_eq!(stand_in.environment(), always);

        let mut asks = login.vault.asks_for_a_token().unwrap();
        assert!(asks.status().unwrap().success());
        assert_eq!(stand_in.arguments(), ["login", "-token-only"]);
        let without: Vec<&str> = always
            .into_iter()
            .filter(|var| !var.starts_with("BAO_TOKEN="))
            .collect();
        assert_eq!(stand_in.environment(), without);
    }

    /// The program is run from its full path, and is never looked for on the
    /// PATH (rule 3). One that is not there is said to be.
    #[test]
    fn bao_is_never_looked_for_on_the_path() {
        let stand_in = StandIn::answering(READ, "", 0);
        let with = |bao: PathBuf| {
            let mut login = stand_in.logged_in();
            login.vault.bao = bao;
            login
        };
        for not_there in ["bao", "./bao", "sh", "/no/such/folder/bao"] {
            let login = with(not_there.into());
            let refused = login.read(&github()).err();
            assert_eq!(refused, Some(login.vault.not_run()), "{not_there}");
        }
        // A file that nobody may run.
        let login = with(stand_in.dir.path().join("out"));
        assert_eq!(login.read(&github()).err(), Some(login.vault.not_run()));
    }

    /// Only what can be a token is one: nothing with a space, a line end or a
    /// zero byte in it, which no variable can hold or no vault makes. And
    /// what is printed of one is not what it is.
    #[test]
    fn a_token_is_plain_text_and_is_not_shown() {
        let of = |bytes: &[u8]| Token::of(Zeroizing::new(bytes.to_vec()));
        assert!(of(b"s.InventedTokenInvented01").is_some());
        assert!(of(b"b.AAAAAQLrwMPlV7sJUF_dkpKnD1-78q=").is_some());
        for none in [
            &b""[..],
            b" ",
            b"a b",
            b"a\n",
            b"a\0b",
            b"a\x1bb",
            "\u{e9}".as_bytes(),
        ] {
            assert!(of(none).is_none(), "{none:?}");
        }
        let shown = format!("{:?}", StandIn::answering("", "", 0).logged_in());
        assert!(!shown.contains("Invented"), "{shown}");
    }

    /// The words of `bao` 2.7.4 for each way that it fails, as they were
    /// seen against its dev server, and what each is taken for (rule 6). A
    /// name in them that looks like another's words changes nothing.
    #[test]
    fn each_way_that_bao_fails_is_told_apart_by_its_known_words() {
        let api = |method: &str, path: &str, code: u16, errors: &str| {
            format!(
                "Error making API request.\n\nURL: {method} https://vault.example.org:8200/v1/\
                 {path}\nCode: {code}. Errors:\n\n{errors}\n"
            )
        };
        let mount = "sys/internal/ui/mounts/secret";
        let denied = "* 1 error occurred:\n\t* permission denied\n\n";
        let preflight = "* preflight capability check returned 403, please ensure client's \
                         policies grant access to path \"secret/\"";
        let at = github();
        let stand_in = StandIn::answering("", "", 2);
        let mut login = stand_in.logged_in();
        let vault = login.vault.clone();
        let name = vault.name.clone();
        let failed = |code| Refusal::Failed {
            vault: name.clone(),
            status: format!(
                "BAO_ADDR=https://vault.example.org:8200 BAO_NAMESPACE=team/one \
                 BAO_CACERT='{}' '{}' status",
                stand_in.dir.path().join("ca.pem").display(),
                stand_in.bao().display()
            ),
            code: Some(code),
        };
        let get = |rest: &str| format!("Get \"https://vault.example.org:8200/v1/{mount}\": {rest}");
        for (err, refusal) in [
            (
                format!(
                    "Error reading secret/data/team/github: {}",
                    api("GET", "secret/data/team/github", 403, denied)
                ),
                Refusal::PathRefused(at.clone()),
            ),
            (
                api("GET", mount, 403, preflight),
                Refusal::PathRefused(at.clone()),
            ),
            // An ended login, by 2.7.4; and words that no version is known
            // to say there. Neither is said as if it were sure.
            (
                api("GET", mount, 403, "* permission denied"),
                Refusal::LoginOrMountRefused(at.clone()),
            ),
            (
                api("GET", mount, 403, "* no such mount, or so it seems"),
                Refusal::LoginOrMountRefused(at.clone()),
            ),
            (
                api("GET", mount, 503, "* Vault is sealed"),
                Refusal::Sealed(name.clone()),
            ),
            (
                get("dial tcp 192.0.2.7:8200: connect: connection refused"),
                vault.out_of_reach(),
            ),
            (
                get("dial tcp: lookup vault.example.org on 127.0.0.53:53: no such host"),
                vault.out_of_reach(),
            ),
            (
                get("http: server gave HTTP response to HTTPS client"),
                vault.out_of_reach(),
            ),
            (
                get(
                    "tls: failed to verify certificate: x509: certificate signed by unknown \
                     authority",
                ),
                Refusal::Certificate(name.clone()),
            ),
            (
                get(
                    "tls: failed to verify certificate: x509: certificate has expired or is \
                     not yet valid: current time 2026-12-24T20:00:00Z is after \
                     2026-12-23T20:00:00Z",
                ),
                Refusal::CertificateEnded(name.clone()),
            ),
            (
                get(
                    "tls: failed to verify certificate: x509: certificate is valid for \
                     other.example.org, not vault.example.org",
                ),
                Refusal::CertificateOfAnother {
                    vault: name.clone(),
                    address: vault.address.clone(),
                },
            ),
            (
                get(
                    "tls: failed to verify certificate: x509: cannot validate certificate for \
                     192.0.2.7 because it doesn't contain any IP SANs",
                ),
                Refusal::CertificateOfAnother {
                    vault: name.clone(),
                    address: vault.address.clone(),
                },
            ),
            (
                "nil response from pre-flight request\n".into(),
                Refusal::SentElsewhere {
                    vault: name.clone(),
                    address: vault.address.clone(),
                },
            ),
            (api("GET", mount, 500, "* internal error"), failed(2)),
            ("something that no version said\n".into(), failed(2)),
            (String::new(), failed(2)),
        ] {
            stand_in.answers("", &err, 2);
            assert_eq!(login.read(&at).err(), Some(refusal), "{err}");
        }
        // The token's own routes: a lookup and its end, of a login that the
        // vault does not take.
        for route in ["lookup-self", "revoke-self"] {
            let path = format!("auth/token/{route}");
            stand_in.answers("", &api("GET", &path, 403, "* permission denied"), 2);
            let ended = Refusal::EndedAtTheVault(name.clone());
            assert_eq!(login.looks_up().err(), Some(ended.clone()));
            assert_eq!(login.is_ended().err(), Some(ended));
        }
        // An exit code of 0 is an answer, whatever is written beside it; and
        // another code is none.
        stand_in.answers(READ, "WARNING! No value found at somewhere\n", 0);
        assert!(login.read(&at).is_ok());
        stand_in.answers(READ, "", 1);
        assert_eq!(login.read(&at).err(), Some(failed(1)));
        // Of a vault with neither a namespace nor a CA, the command that asks
        // it how it is names neither.
        login.vault.namespace = None;
        login.vault.ca_cert = None;
        let status = login.vault.status_command();
        assert!(
            status.starts_with("BAO_ADDR=https://vault.example.org:8200 '/"),
            "{status}"
        );
    }

    /// **A login has ended only where the revoke went through and a lookup
    /// after it is refused with a 403** (rule 2). `bao` ends with 0 for any
    /// answer from 200 to 399, a sign-in page's among them; and a 403 is also
    /// the answer to a token that may not end itself, and that of a proxy.
    #[test]
    fn a_login_has_ended_only_where_it_was_seen_to() {
        let stand_in = StandIn::answering("", "", 0);
        let login = stand_in.logged_in();
        let at = stand_in.dir.path().display().to_string();
        let refused = |route: &str, code: u16| {
            format!(
                "Error: Error making API request.\n\nURL: PUT \
                 https://vault.example.org:8200/v1/auth/token/{route}\nCode: {code}. \
                 Errors:\n\n* permission denied\n"
            )
        };
        let lookup = r#"{"data": {"accessor": "a", "orphan": true, "policies": [], "ttl": 1,
            "type": "service"}}"#;
        let ends = |revoke: (&str, i32), lookup: (&str, &str, i32)| {
            std::fs::write(format!("{at}/revoke.err"), revoke.0).unwrap();
            std::fs::write(format!("{at}/lookup.out"), lookup.0).unwrap();
            std::fs::write(format!("{at}/lookup.err"), lookup.1).unwrap();
            stand_in.is(&format!(
                "case \"$2\" in revoke) /bin/cat '{at}/revoke.err' >&2; exit {};; *) /bin/cat \
                 '{at}/lookup.out'; /bin/cat '{at}/lookup.err' >&2; exit {};; esac",
                revoke.1, lookup.2
            ));
            login.is_ended()
        };
        let gone = &refused("lookup-self", 403);
        assert_eq!(ends(("", 0), ("", gone, 2)), Ok(()));
        // The revoke went through, by its exit code: a standby's 307, a
        // sign-in page, or a server of any other kind.
        for lookup in [
            (lookup, "", 0),
            ("<html>Sign in</html>", "", 0),
            ("", "nil response from pre-flight request", 2),
            ("", &refused("lookup-self", 502), 2),
            ("", "Get \"https://vault.example.org:8200/v1/auth\": EOF", 2),
            ("", "", 2),
        ] {
            assert!(ends(("", 0), lookup).is_err(), "{lookup:?}");
        }
        // It did not, and the lookup says the same as of one that ended.
        for revoke in [refused("revoke-self", 403), refused("revoke-self", 429)] {
            assert!(ends((&revoke, 2), ("", gone, 2)).is_err(), "{revoke}");
        }
    }

    /// Where there is no value, the mount is asked what it is: a mount of KV
    /// version 1, one that is no KV, and a namespace that is gone are told
    /// from a path with nothing there (rule 6). And where the vault does not
    /// say, no reason is made up.
    #[test]
    fn a_mount_that_has_no_such_values_is_said_for_what_it_is() {
        let stand_in = StandIn::answering("", "", 0);
        let mut login = stand_in.logged_in();
        let at = stand_in.dir.path().display().to_string();
        let mount = |kind: &str, version: &str| {
            format!(r#"{{"data": {{"type": "{kind}", "options": {version}}}}}"#)
        };
        let of = |kind| Refusal::NotKvVersion2 { at: github(), kind };
        let nothing = Refusal::NothingThere(github());
        let version_1 = r#"{"data": {"token": "invented"}}"#;
        let none = "No value found at x\n";
        for (read, says, refusal) in [
            (
                (version_1, "", 0),
                (mount("kv", r#"{"version": "1"}"#), 0),
                of(Some("kv")),
            ),
            (
                (version_1, "", 0),
                (mount("transit", "null"), 0),
                of(Some("transit")),
            ),
            ((version_1, "", 0), (String::new(), 2), of(None)),
            (
                ("", none, 2),
                (mount("kv", r#"{"version": "2"}"#), 0),
                nothing.clone(),
            ),
            (("", none, 2), (mount("kv", "null"), 0), of(Some("kv"))),
            (("", none, 2), (mount("pki", "null"), 0), of(Some("pki"))),
            (("", none, 2), ("<html>".into(), 0), nothing.clone()),
        ] {
            stand_in.is(&format!(
                "case \"$1\" in kv) printf %s '{}'; printf %s '{}' >&2; exit {};; *) echo \"$*\" > \
                 '{at}/asked'; printf %s '{}'; exit {};; esac",
                read.0, read.1, read.2, says.0, says.1
            ));
            assert_eq!(
                login.read(&github()).err(),
                Some(refusal),
                "{read:?} {says:?}"
            );
            let asked = std::fs::read_to_string(format!("{at}/asked")).unwrap();
            assert_eq!(
                asked,
                "read -format=json -- sys/internal/ui/mounts/secret\n"
            );
        }
        // As 2.7.4 answers in a namespace that is gone: the same words for
        // each. Without a namespace it is a path with nothing there.
        stand_in.is(&format!("echo '{}' >&2; exit 2", none.trim_end()));
        let gone = Refusal::NoSuchNamespace {
            vault: login.vault.name.clone(),
            namespace: Some("team/one".into()),
        };
        assert_eq!(login.read(&github()).err(), Some(gone.clone()));
        login.vault.namespace = None;
        assert_eq!(login.read(&github()).err(), Some(nothing));
        login.vault.namespace = Some("team/one".into());
        stand_in.answers("", "", 0);
        stand_in.is(
            "printf 'Error making API request.\\nCode: 404. Errors:\\n* namespace not \
             found\\n' >&2; exit 2",
        );
        assert_eq!(login.looks_up().err(), Some(gone));

        // What answers at the address is no vault, or sends `bao` elsewhere:
        // then the lookup of 2.7.4 ends with 0, and says `null`.
        let (vault, address) = (login.vault.name.clone(), login.vault.address.clone());
        stand_in.is(
            "printf 'Error looking up token: Error making API request.\\n\\nURL: GET \
             https://vault.example.org:8200/v1/auth/token/lookup-self\\nCode: 404. \
             Errors:\\n\\n' >&2; exit 2",
        );
        let no_vault = Refusal::NotAVault {
            vault: vault.clone(),
            address: address.clone(),
        };
        assert_eq!(login.looks_up().err(), Some(no_vault));
        stand_in.is("echo null");
        let elsewhere = Refusal::SentElsewhere { vault, address };
        assert_eq!(login.looks_up().err(), Some(elsewhere));
    }

    /// **No refusal says anything that `bao` wrote,** whatever that was: a
    /// value in its output, or in its errors, is in none of its words.
    #[test]
    fn no_refusal_says_what_bao_wrote() {
        let value = "invented-value-0001";
        let stand_in = StandIn::answering("", "", 0);
        let login = stand_in.logged_in();
        let quoted = format!("\"{value}\"");
        for (out, err, code) in [
            (quoted.as_str(), value, 0),
            (quoted.as_str(), value, 2),
            (value, "", 0),
            (&format!("{{\"data\": {quoted}}}"), "", 0),
            (
                &format!("{{\"data\": {{\"data\": {quoted}, \"metadata\": {{\"version\": 1}}}}}}"),
                "",
                0,
            ),
            (
                &format!(
                    "{{\"data\": {{\"data\": {{\"token\": [{quoted}]}}, \"metadata\": \
                     {{\"version\": 1}}}}}}"
                ),
                "",
                0,
            ),
            (&format!("{{\"data\": {{\"type\": {quoted}}}}}"), "", 0),
            ("", &format!("Code: 403. {value}"), 2),
            ("", &format!("Get \"http {value}"), 2),
        ] {
            stand_in.answers(out, err, code);
            for refused in [
                login.read(&github()).err(),
                login.looks_up().err(),
                login.is_ended().err(),
            ]
            .into_iter()
            .flatten()
            {
                let said = format!("{refused} {refused:?}");
                assert!(!said.contains("invented"), "{out} {err}: {said}");
            }
        }
    }

    /// A program that does not end is stopped when its time is up, and one
    /// that writes past the bound, to either output, is stopped there (rule
    /// 3). What it wrote before is not taken.
    #[test]
    fn a_bao_that_waits_or_writes_too_much_is_stopped() {
        let stand_in = StandIn::answering("", "", 0);
        let at = stand_in.dir.path().display().to_string();
        let run = |script: &str, limit: Duration, most: usize| {
            stand_in.is(script);
            let began = Instant::now();
            let ended = run_within(Command::new(stand_in.bao()), limit, most);
            (
                ended.map(|e| (e.code, e.out.to_vec(), e.err.to_vec())),
                began.elapsed(),
            )
        };
        let (short, long) = (Duration::from_millis(400), Duration::from_secs(30));
        for waits in [
            // With its outputs open, with them closed, and with one open.
            "echo a; exec /bin/sleep 60".to_string(),
            "echo a; exec /bin/sleep 60 >&- 2>&-".into(),
            "echo a; exec /bin/sleep 60 >&-".into(),
        ] {
            let pid = format!("echo $$ > '{at}/pid'; {waits}");
            let (ended, took) = run(&pid, short, 100);
            assert_eq!(ended, Err(NotEnded::OutOfTime), "{waits}");
            assert!(took >= short && took < long, "{waits}: {took:?}");
            let pid = std::fs::read_to_string(stand_in.dir.path().join("pid")).unwrap();
            let pid = rustix::process::Pid::from_raw(pid.trim().parse().unwrap()).unwrap();
            assert!(
                rustix::process::test_kill_process(pid).is_err(),
                "{waits}: it still runs"
            );
        }
        let (ended, took) = run("exec /usr/bin/yes", long, 1000);
        assert_eq!(ended, Err(NotEnded::TooMuch));
        assert!(took < long);
        let (ended, _) = run("exec /usr/bin/yes >&2", long, 1000);
        assert_eq!(ended, Err(NotEnded::TooMuch));
        // The bound itself is taken, on each output, and its exit code.
        let (ended, _) = run("printf 12345; printf abcde >&2; exit 3", long, 5);
        assert_eq!(ended, Ok((Some(3), b"12345".to_vec(), b"abcde".to_vec())));
        let (ended, _) = run("printf 123456", long, 5);
        assert_eq!(ended, Err(NotEnded::TooMuch));
        // It has no input to wait for.
        let (ended, _) = run("/bin/cat; echo done", long, 100);
        assert_eq!(ended, Ok((Some(0), b"done\n".to_vec(), Vec::new())));
        let (ended, _) = run("kill -9 $$", long, 100);
        assert_eq!(ended, Ok((None, Vec::new(), Vec::new())));
    }
}
