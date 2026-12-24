//! The program `bao`, in a closed form (decision 2026-12-22 (secrets), rule
//! 3): the one way that Cordelia reads a vault.
//!
//! **Cordelia has no HTTP, TLS or redirect code of its own for a vault.**
//! It runs OpenBao's own program, from the full path that the login was
//! made with and never from the PATH, in an environment that is cleared
//! first ([`Vault::environment`]). So nothing in the environment of an
//! agent, and no file in its home, sends a login elsewhere: no proxy, no
//! roots, no token, and no variable of `bao`'s or of Vault's.
//!
//! What it answers is read here and nowhere else, up to a bound, into
//! memory that is overwritten when it is dropped. What it says of an error
//! is matched by a few known words ([`why_not`]), and is never passed on.

use std::ffi::OsString;
use std::io;
use std::os::fd::{AsFd, BorrowedFd};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use cordelia_core::protocol::{SECRET_ANSWER_MAX_BYTES, SECRET_BAO_TIMEOUT_SECS};
use cordelia_core::secrets::{Reference, VaultName};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use zeroize::Zeroizing;

use super::answer::{Looked, SecretValue, looked_up, value_in};
use super::refusal::Refusal;

/// Where the logins of a device's vaults are: the folder `secrets` of its
/// data directory, mode 0700.
#[derive(Debug, Clone)]
pub struct Places(PathBuf);

impl Places {
    /// The places in the data directory `data_dir`. The path is made a full
    /// one: `bao` runs in a folder of its own, where a relative one would
    /// lead elsewhere.
    pub fn of(data_dir: &Path) -> io::Result<Self> {
        Ok(Self(std::path::absolute(data_dir)?.join("secrets")))
    }

    /// The vault's own token file, which `bao login` writes.
    pub fn token(&self, vault: &VaultName) -> PathBuf {
        self.0.join(format!("{vault}.token"))
    }

    /// What the login was made with.
    pub fn login(&self, vault: &VaultName) -> PathBuf {
        self.0.join(format!("{vault}.login"))
    }

    /// The empty folder that is the program's `HOME`.
    pub fn home(&self) -> PathBuf {
        self.0.join("home")
    }

    /// See that the program's `HOME` is there, is a folder of its own, mode
    /// 0700, and has nothing in it (rule 3). `bao` reads `~/.vault-token`,
    /// and a file there that names a token helper.
    pub fn with_an_empty_home(&self) -> Result<PathBuf, Refusal> {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let home = self.home();
        for folder in [&self.0, &home] {
            let made = std::fs::DirBuilder::new().mode(0o700).create(folder);
            match made {
                Err(e) if e.kind() != io::ErrorKind::AlreadyExists => {
                    return Err(Refusal::NoFolder(folder.clone()));
                }
                _ => {}
            }
        }
        // Not through a link: what it leads to is somebody else's choice.
        let found =
            std::fs::symlink_metadata(&home).map_err(|_| Refusal::NoFolder(home.clone()))?;
        if !found.is_dir() {
            return Err(Refusal::HomeNotEmpty(home));
        }
        let mut inside = std::fs::read_dir(&home).map_err(|_| Refusal::NoFolder(home.clone()))?;
        if inside.next().is_some() {
            return Err(Refusal::HomeNotEmpty(home));
        }
        if found.permissions().mode() & 0o777 != 0o700 {
            std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700))
                .map_err(|_| Refusal::NoFolder(home.clone()))?;
        }
        Ok(home)
    }
}

/// A vault, and the program that reads it: all that a call of `bao` is made
/// from. Whoever makes one has checked its parts: from the configuration,
/// at a login, or from the login and its binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vault {
    pub name: VaultName,
    pub address: String,
    pub namespace: Option<String>,
    pub ca_cert: Option<PathBuf>,
    /// The full path of the program.
    pub bao: PathBuf,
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
    fn environment(&self, places: &Places) -> Vec<(&'static str, OsString)> {
        let mut all: Vec<(&'static str, OsString)> = vec![
            // An empty folder: so no `~/.vault-token` is read.
            ("HOME", places.home().into()),
            // No configuration file, so none names a token helper.
            ("BAO_CONFIG_PATH", "/dev/null".into()),
            ("BAO_TOKEN_PATH", places.token(&self.name).into()),
            ("BAO_ADDR", self.address.clone().into()),
            // `bao` goes where a vault sends it, once, unless this is set.
            ("BAO_DISABLE_REDIRECTS", "true".into()),
        ];
        if let Some(namespace) = &self.namespace {
            all.push(("BAO_NAMESPACE", namespace.clone().into()));
        }
        if let Some(ca_cert) = &self.ca_cert {
            all.push(("BAO_CACERT", ca_cert.clone().into()));
        }
        all
    }

    /// `bao`, to be run with `args`: from its full path, in its closed
    /// environment, and in its empty home, so that no path leads to what an
    /// agent's folder has.
    pub fn command(&self, places: &Places, args: &[&str]) -> Result<Command, Refusal> {
        if !self.bao.is_absolute() {
            return Err(self.not_run());
        }
        let home = places.with_an_empty_home()?;
        let mut command = Command::new(&self.bao);
        command
            .args(args)
            .env_clear()
            .envs(self.environment(places))
            .current_dir(home);
        Ok(command)
    }

    /// Read the value at `at` (rule 3). `--` ends the options, so the path
    /// is never read as one.
    pub fn read(&self, places: &Places, at: &Reference) -> Result<SecretValue, Refusal> {
        let mount = format!("-mount={}", at.mount());
        let args = ["kv", "get", "-format=json", &mount, "--", at.path()];
        let ended = match self.ended(places, &args)? {
            Err(NotEnded::TooMuch) => return Err(Refusal::TooLong(at.clone())),
            ended => self.in_words(ended)?,
        };
        match ended.code {
            Some(0) => {
                value_in(&ended.out, at.field()).map_err(|why| why.at(at, self.not_understood()))
            }
            code => Err(match why_not(&ended.err) {
                Why::PathRefused | Why::NoSuchMount => Refusal::PathRefused(at.clone()),
                Why::NothingThere => Refusal::NothingThere(at.clone()),
                Why::LoginOrMount => Refusal::LoginOrMountRefused(at.clone()),
                why => self.refusal(why, code),
            }),
        }
    }

    /// What the vault says of the login's own token (rule 2).
    pub fn looks_up(&self, places: &Places) -> Result<Looked, Refusal> {
        let args = ["token", "lookup", "-format=json"];
        let ended = self.in_words(self.ended(places, &args)?)?;
        match ended.code {
            Some(0) => looked_up(&ended.out).ok_or_else(|| self.not_understood()),
            code => Err(self.refusal(why_not(&ended.err), code)),
        }
    }

    /// End the login's own token at the vault (rule 2).
    pub fn revokes(&self, places: &Places) -> Result<(), Refusal> {
        let ended = self.in_words(self.ended(places, &["token", "revoke", "-self"])?)?;
        match ended.code {
            Some(0) => Ok(()),
            code => Err(self.refusal(why_not(&ended.err), code)),
        }
    }

    /// Run `bao` with `args` and with no input, for at most
    /// `SECRET_BAO_TIMEOUT_SECS`.
    fn ended(&self, places: &Places, args: &[&str]) -> Result<Result<Ended, NotEnded>, Refusal> {
        let command = self.command(places, args)?;
        let limit = Duration::from_secs(SECRET_BAO_TIMEOUT_SECS);
        Ok(run_within(command, limit, SECRET_ANSWER_MAX_BYTES))
    }

    fn in_words(&self, ended: Result<Ended, NotEnded>) -> Result<Ended, Refusal> {
        ended.map_err(|why| match why {
            NotEnded::NotRun => self.not_run(),
            NotEnded::OutOfTime => self.out_of_reach(),
            NotEnded::TooMuch => self.not_understood(),
        })
    }

    fn refusal(&self, why: Why, code: Option<i32>) -> Refusal {
        let vault = self.name.clone();
        match why {
            Why::OutOfReach => self.out_of_reach(),
            Why::Certificate => Refusal::Certificate(vault),
            Why::SentElsewhere => Refusal::SentElsewhere {
                vault,
                address: self.address.clone(),
            },
            Why::Sealed => Refusal::Sealed(vault),
            Why::LoginEnded => Refusal::EndedAtTheVault(vault),
            Why::PathRefused
            | Why::NoSuchMount
            | Why::LoginOrMount
            | Why::NothingThere
            | Why::NotKnown => Refusal::Failed {
                vault,
                address: self.address.clone(),
                bao: self.bao.clone(),
                code,
            },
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

/// Why `bao` failed, by the few words of its that are known (rule 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Why {
    OutOfReach,
    Certificate,
    SentElsewhere,
    Sealed,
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
    } else if err.starts_with(b"No value found at ") {
        Why::NothingThere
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
    use super::*;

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

        /// A vault that it reads, with every setting.
        pub fn vault(&self) -> Vault {
            Vault {
                name: VaultName::of("work").unwrap(),
                address: "https://vault.example.org:8200".into(),
                namespace: Some("team/one".into()),
                ca_cert: Some("/etc/ca.pem".into()),
                bao: self.bao(),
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
    /// though the test's own has many; with `--` before the path; and in
    /// its empty home. A namespace and a CA file are named where they are
    /// set, and not where they are not.
    #[test]
    fn bao_runs_in_a_closed_environment_with_its_options_ended() {
        let stand_in = StandIn::answering(READ, "", 0);
        let places = stand_in.places();
        let mut vault = stand_in.vault();
        let value = vault.read(&places, &github()).unwrap();
        assert_eq!(value.bytes(), b"invented-value-0001");
        assert!(std::env::vars_os().count() > 5, "the test has variables");

        let secrets = stand_in.dir.path().join("data/secrets");
        let secrets = secrets.display();
        let always = [
            "BAO_ADDR=https://vault.example.org:8200".to_string(),
            "BAO_CONFIG_PATH=/dev/null".into(),
            "BAO_DISABLE_REDIRECTS=true".into(),
            format!("BAO_TOKEN_PATH={secrets}/work.token"),
            format!("HOME={secrets}/home"),
        ];
        let mut with_all = always.to_vec();
        with_all.extend([
            "BAO_CACERT=/etc/ca.pem".into(),
            "BAO_NAMESPACE=team/one".into(),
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
        assert_eq!(
            stand_in.ran_in(),
            places.home().canonicalize().unwrap().to_str().unwrap()
        );

        vault.namespace = None;
        vault.ca_cert = None;
        vault.read(&places, &github()).unwrap();
        let mut always = always.to_vec();
        always.sort();
        assert_eq!(stand_in.environment(), always);

        // The other two calls that Cordelia makes by itself.
        assert!(vault.revokes(&places).is_ok());
        assert_eq!(stand_in.arguments(), ["token", "revoke", "-self"]);
        assert_eq!(stand_in.environment(), always);
        assert_eq!(
            vault.looks_up(&places).unwrap_err(),
            vault.not_understood(),
            "an answer that is no lookup"
        );
        assert_eq!(stand_in.arguments(), ["token", "lookup", "-format=json"]);
        assert_eq!(stand_in.environment(), always);
    }

    /// The program's home is made, mode 0700, and is empty: where anything
    /// is in it, or it is a link, or it is no folder, nothing runs (rule 3).
    #[test]
    fn bao_does_not_run_where_its_home_holds_anything() {
        use std::os::unix::fs::PermissionsExt;
        let stand_in = StandIn::answering(READ, "", 0);
        let (places, vault) = (stand_in.places(), stand_in.vault());
        vault.read(&places, &github()).unwrap();
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&places.home()), 0o700);
        assert_eq!(mode(places.home().parent().unwrap()), 0o700);
        std::fs::set_permissions(places.home(), std::fs::Permissions::from_mode(0o755)).unwrap();
        vault.read(&places, &github()).unwrap();
        assert_eq!(mode(&places.home()), 0o700);

        let refused = |why: &str| {
            std::fs::remove_file(stand_in.dir.path().join("args")).unwrap();
            let refused = vault.read(&places, &github()).err();
            assert_eq!(refused, Some(Refusal::HomeNotEmpty(places.home())), "{why}");
            assert!(!stand_in.dir.path().join("args").exists(), "{why}: it ran");
            std::fs::write(stand_in.dir.path().join("args"), "").unwrap();
        };
        for name in [".bao", ".vault-token", "a"] {
            std::fs::write(places.home().join(name), "").unwrap();
            refused(name);
            std::fs::remove_file(places.home().join(name)).unwrap();
        }
        std::fs::create_dir(places.home().join("Library")).unwrap();
        refused("a folder in it");
        std::fs::remove_dir(places.home().join("Library")).unwrap();
        // A link to an empty folder is refused too: it is not this one's.
        std::fs::remove_dir(places.home()).unwrap();
        let elsewhere = stand_in.dir.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, places.home()).unwrap();
        refused("a link");
        std::fs::remove_file(places.home()).unwrap();
        std::fs::write(places.home(), "").unwrap();
        refused("a file");
        std::fs::remove_file(places.home()).unwrap();
        // Once it is empty again, or gone, the same read runs.
        vault.read(&places, &github()).unwrap();
    }

    /// The program is run from its full path, and is never looked for on the
    /// PATH (rule 3). One that is not there is said to be.
    #[test]
    fn bao_is_never_looked_for_on_the_path() {
        let stand_in = StandIn::answering(READ, "", 0);
        let places = stand_in.places();
        for not_there in ["bao", "./bao", "sh", "/no/such/folder/bao"] {
            let vault = Vault {
                bao: not_there.into(),
                ..stand_in.vault()
            };
            assert_eq!(
                vault.read(&places, &github()).err(),
                Some(vault.not_run()),
                "{not_there}"
            );
        }
        // A file that nobody may run.
        let vault = Vault {
            bao: stand_in.dir.path().join("out"),
            ..stand_in.vault()
        };
        assert_eq!(vault.read(&places, &github()).err(), Some(vault.not_run()));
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
        let (places, vault) = (stand_in.places(), stand_in.vault());
        let name = vault.name.clone();
        let failed = |code| Refusal::Failed {
            vault: name.clone(),
            address: vault.address.clone(),
            bao: vault.bao.clone(),
            code: Some(code),
        };
        let get = |rest: &str| format!("Get \"https://vault.example.org:8200/v1/{mount}\": {rest}");
        for (err, refusal) in [
            (
                "No value found at secret/data/team/github\n".to_string(),
                Refusal::NothingThere(at.clone()),
            ),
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
            assert_eq!(vault.read(&places, &at).err(), Some(refusal), "{err}");
        }
        // The token's own routes: a lookup and its end, of a login that the
        // vault does not take.
        for route in ["lookup-self", "revoke-self"] {
            let path = format!("auth/token/{route}");
            stand_in.answers("", &api("GET", &path, 403, "* permission denied"), 2);
            let ended = Refusal::EndedAtTheVault(name.clone());
            assert_eq!(vault.looks_up(&places).err(), Some(ended.clone()));
            assert_eq!(vault.revokes(&places).err(), Some(ended));
        }
        // An exit code of 0 is an answer, whatever is written beside it; and
        // another code is none.
        stand_in.answers(READ, "WARNING! No value found at somewhere\n", 0);
        assert!(vault.read(&places, &at).is_ok());
        stand_in.answers(READ, "", 1);
        assert_eq!(vault.read(&places, &at).err(), Some(failed(1)));
    }

    /// **No refusal says anything that `bao` wrote,** whatever that was: a
    /// value in its output, or in its errors, is in none of its words.
    #[test]
    fn no_refusal_says_what_bao_wrote() {
        let value = "invented-value-0001";
        let stand_in = StandIn::answering("", "", 0);
        let (places, vault) = (stand_in.places(), stand_in.vault());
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
                vault.read(&places, &github()).err(),
                vault.looks_up(&places).err(),
                if code == 0 {
                    None
                } else {
                    vault.revokes(&places).err()
                },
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
