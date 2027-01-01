//! Where a device keeps its logins to vaults: the folder `secrets` of its
//! data directory (decision 2026-12-22 (secrets), rule 2).
//!
//! **The folder is this user's alone, or it is not used** ([`Places::checked`]):
//! a folder and no link, the user's own, and open to nobody else. Whoever can
//! write there can put a login of their own in it, which names a program of
//! their own. A folder that came with a repository is most often open to
//! others, since git keeps no modes of folders. But one that is made under a
//! umask of 077 is not, and neither is one out of an archive that keeps them.

use std::fs::{File, OpenOptions, TryLockError};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use cordelia_core::protocol::{SECRET_CHIP_AGAIN_MS, SECRET_VALUE_MAX_BYTES};
use cordelia_core::secrets::VaultName;
use zeroize::Zeroizing;

use super::refusal::{NotOurs, Refusal};

/// The places of a device's logins.
#[derive(Debug, Clone)]
pub struct Places(PathBuf);

/// The turn at the chip did not come ([`Places::turn_at_the_chip`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoTurn;

/// The file at `path`, to lock: it is made where it is not there, and nothing is written to it.
fn to_lock(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
}

/// Why a file was not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotRead {
    NotThere,
    ALink,
    /// A folder, a pipe, or anything else that is no file.
    NotAFile,
    /// This user may not read it.
    NotAllowed,
    TooLong,
    /// The system could not read it, for any other reason.
    Failed,
}

impl Places {
    /// The places in the data directory `data_dir`, by a full path: so what
    /// is shown to a person says where it is.
    pub fn of(data_dir: &Path) -> io::Result<Self> {
        Ok(Self(std::path::absolute(data_dir)?.join("secrets")))
    }

    pub fn folder(&self) -> &Path {
        &self.0
    }

    /// The token of a login.
    pub fn token(&self, vault: &VaultName) -> PathBuf {
        self.0.join(format!("{vault}.token"))
    }

    /// What the login was made with.
    pub fn login(&self, vault: &VaultName) -> PathBuf {
        self.0.join(format!("{vault}.login"))
    }

    /// Whether they are where a device has them unless it is told otherwise:
    /// in `.cordelia` in this user's home, by the system's own list of users.
    /// `HOME` does not count, since whoever hands an agent an environment sets
    /// that too.
    pub fn are_the_usual(&self) -> bool {
        home_of_this_user().is_some_and(|home| self.0 == home.join(".cordelia/secrets"))
    }

    /// The key of the leak check (rule 7).
    pub fn check_key(&self) -> PathBuf {
        self.0.join("check.key")
    }

    /// Make the folder where it is not there yet, and see that it is this
    /// user's alone.
    pub fn made(&self) -> Result<(), Refusal> {
        match std::fs::DirBuilder::new().mode(0o700).create(&self.0) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => {
                Err(Refusal::NoFolder(self.0.clone()))
            }
            _ => self.checked(),
        }
    }

    /// See that the folder is this user's alone, where it is there. Nothing in
    /// it is read before this has said so.
    pub fn checked(&self) -> Result<(), Refusal> {
        let not = |why| {
            Err(Refusal::FolderNotOurs {
                folder: self.0.clone(),
                why,
            })
        };
        let found = match std::fs::symlink_metadata(&self.0) {
            Ok(found) => found,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(_) => return Err(Refusal::NoFolder(self.0.clone())),
        };
        if found.is_symlink() {
            return not(NotOurs::ALink);
        }
        if !found.is_dir() {
            return not(NotOurs::NotAFolder);
        }
        if found.uid() != rustix::process::geteuid().as_raw() {
            return not(NotOurs::AnotherUsers);
        }
        if found.permissions().mode() & 0o077 != 0 {
            return not(NotOurs::OpenToOthers);
        }
        Ok(())
    }

    /// Take the lock on the login to `vault`, for as long as the file that is
    /// given back is held: `login` and `logout` each have it from their first
    /// question to their end, so that neither works on files that another
    /// changes. The system lets it go when the process ends, however it ends.
    ///
    /// The folder is made here, where it is not there yet.
    pub fn locked(&self, vault: &VaultName) -> Result<File, Refusal> {
        self.made()?;
        let path = self.0.join(format!("{vault}.lock"));
        let file = to_lock(&path).map_err(|_| Refusal::NoFolder(path.clone()))?;
        match file.try_lock() {
            Ok(()) => Ok(file),
            Err(TryLockError::WouldBlock) => Err(Refusal::Busy(vault.clone())),
            Err(TryLockError::Error(_)) => Err(Refusal::NoFolder(path)),
        }
    }

    /// Wait for the turn of this command at the device's chip, `at_most` so long, and have it
    /// for as long as what is given back is held (decision 2026-12-22 (native lock), rule 2).
    /// The system lets it go when the process ends, however it ends. `has_to_wait` is called
    /// once, where another has it.
    ///
    /// **Where there can be no such file, nobody waits:** it keeps nothing secret, and a run is
    /// not to fail since its disk is full.
    pub fn turn_at_the_chip(
        &self,
        at_most: Duration,
        has_to_wait: impl FnOnce(),
    ) -> Result<Option<File>, NoTurn> {
        let file = self.made().ok().and_then(|()| to_lock(&self.turn()).ok());
        let Some(file) = file else {
            return Ok(None);
        };
        let (began, mut has_to_wait) = (Instant::now(), Some(has_to_wait));
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(Some(file)),
                Err(TryLockError::WouldBlock) if began.elapsed() >= at_most => return Err(NoTurn),
                Err(TryLockError::WouldBlock) => {
                    if let Some(says) = has_to_wait.take() {
                        says();
                    }
                    std::thread::sleep(Duration::from_millis(SECRET_CHIP_AGAIN_MS));
                }
                Err(TryLockError::Error(_)) => return Ok(None),
            }
        }
    }

    /// The file whose lock is the turn at the chip. No vault has one of this name: those of a
    /// vault end otherwise.
    fn turn(&self) -> PathBuf {
        self.0.join("chip.turn")
    }

    /// Put a file with `bytes` at `path`: a new one, mode 0600, moved into its
    /// place whole. Nothing is written through a link, and no file that was
    /// there before is written to, whatever its mode.
    pub fn puts(&self, path: &Path, bytes: &[u8]) -> Result<(), Refusal> {
        let new = beside(path);
        let _ = std::fs::remove_file(&new);
        let put = || -> io::Result<()> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&new)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            std::fs::rename(&new, path)
        };
        put().map_err(|_| {
            let _ = std::fs::remove_file(&new);
            Refusal::NoFolder(path.into())
        })
    }

    /// Take away the files of the login to `vault`, whatever is at their
    /// paths: a link goes, and what it leads to stays. The first path that
    /// something is still at, where one is.
    pub fn forgets(&self, vault: &VaultName) -> Result<(), PathBuf> {
        // The token first: without it the other file is worth nothing. And a
        // new one of either, where a login was killed as it wrote it.
        let (token, login) = (self.token(vault), self.login(vault));
        let paths = [beside(&token), beside(&login), token, login];
        for path in &paths {
            let _ = std::fs::remove_file(path);
        }
        let is_there = |path: &PathBuf| std::fs::symlink_metadata(path).is_ok();
        paths.into_iter().find(is_there).map_or(Ok(()), Err)
    }
}

/// The home of this user, as the system's list of users has it.
fn home_of_this_user() -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let mut text = vec![0 as libc::c_char; 16 * 1024];
    let mut found = std::ptr::null_mut();
    // SAFETY: `getpwuid_r` writes the entry and its texts to the two that it
    // is given, whose lengths are true, and points `found` at the entry, or at
    // nothing. The home is a C string in `text`, which lives to the end.
    unsafe {
        let mut entry: libc::passwd = std::mem::zeroed();
        let id = libc::geteuid();
        let code = libc::getpwuid_r(id, &mut entry, text.as_mut_ptr(), text.len(), &mut found);
        if code != 0 || found.is_null() || entry.pw_dir.is_null() {
            return None;
        }
        let home = std::ffi::CStr::from_ptr(entry.pw_dir);
        Some(std::ffi::OsStr::from_bytes(home.to_bytes()).into())
    }
}

/// Where a file is written before it is moved to `path`.
fn beside(path: &Path) -> PathBuf {
    let mut new = path.as_os_str().to_owned();
    new.push(".new");
    new.into()
}

/// Read a file of a login. **A link is never read through** (rule 2).
pub fn read(path: &Path) -> Result<Zeroizing<Vec<u8>>, NotRead> {
    let found = std::fs::symlink_metadata(path).map_err(|e| not_read(&e))?;
    if found.is_symlink() {
        return Err(NotRead::ALink);
    }
    read_a_file(path, libc::O_NOFOLLOW)
}

/// Read the file at `path`, up to `SECRET_VALUE_MAX_BYTES`, opened with
/// `flags`: a file, and nothing else. A pipe is not waited for.
pub fn read_a_file(path: &Path, flags: libc::c_int) -> Result<Zeroizing<Vec<u8>>, NotRead> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(flags | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| not_read(&e))?;
    // What was opened, and not what is at the path now.
    if !file.metadata().is_ok_and(|found| found.is_file()) {
        return Err(NotRead::NotAFile);
    }
    all_of(file, SECRET_VALUE_MAX_BYTES)
}

fn not_read(e: &io::Error) -> NotRead {
    match e.kind() {
        io::ErrorKind::NotFound => NotRead::NotThere,
        io::ErrorKind::PermissionDenied => NotRead::NotAllowed,
        _ if e.raw_os_error() == Some(libc::ELOOP) => NotRead::ALink,
        _ => NotRead::Failed,
    }
}

/// All that `from` gives, up to `most` bytes, in memory that is taken once.
pub fn all_of(mut from: impl Read, most: usize) -> Result<Zeroizing<Vec<u8>>, NotRead> {
    let mut text = Zeroizing::new(vec![0u8; most + 1]);
    let mut long = 0;
    while long < text.len() {
        match from.read(&mut text[long..]) {
            Ok(0) => break,
            Ok(n) => long += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return Err(NotRead::Failed),
        }
    }
    if long > most {
        return Err(NotRead::TooLong);
    }
    text.truncate(long);
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn work() -> VaultName {
        VaultName::of("work").unwrap()
    }

    fn mode(path: &Path) -> u32 {
        let found = std::fs::symlink_metadata(path).unwrap();
        found.permissions().mode() & 0o777
    }

    /// The usual place is in this user's home by the system's list of users,
    /// and not by `HOME`, which this test cannot change: the test of a run does.
    #[test]
    fn the_usual_place_is_in_the_home_that_the_system_knows() {
        let home = home_of_this_user().unwrap();
        assert!(home.is_absolute(), "{home:?}");
        let at = |path: &Path| Places::of(path).unwrap().are_the_usual();
        assert!(at(&home.join(".cordelia")));
        assert!(!at(&home));
        assert!(!at(&home.join("project/.cordelia")));
        assert!(!at(Path::new("/tmp/.cordelia")));
    }

    /// **The folder of the logins is a folder and no link, this user's own,
    /// and open to nobody else** (rule 2): one that is not is refused, and is
    /// left as it is. One that is made here is all of that.
    #[test]
    fn the_folder_of_the_logins_is_this_users_alone() {
        let dir = tempfile::tempdir().unwrap();
        let places = Places::of(dir.path()).unwrap();
        assert_eq!(places.checked(), Ok(()), "there is none yet");
        let folder = places.folder().to_path_buf();
        assert!(!folder.exists());
        drop(places.locked(&work()).unwrap());
        assert_eq!(mode(&folder), 0o700);
        assert_eq!(places.checked(), Ok(()));

        let refused = |not_ours| {
            let refusal = Refusal::FolderNotOurs {
                folder: folder.clone(),
                why: not_ours,
            };
            assert_eq!(places.checked(), Err(refusal.clone()));
            assert_eq!(places.locked(&work()).err(), Some(refusal));
        };
        for open in [0o755, 0o750, 0o705, 0o710, 0o701, 0o777, 0o770, 0o720] {
            std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(open)).unwrap();
            refused(NotOurs::OpenToOthers);
            assert_eq!(mode(&folder), open, "it is left as it is");
        }
        std::fs::remove_dir_all(&folder).unwrap();

        let elsewhere = dir.path().join("elsewhere");
        let private = std::fs::DirBuilder::new().mode(0o700).create(&elsewhere);
        private.unwrap();
        for leads_to in [&elsewhere, &dir.path().join("nothing")] {
            symlink(leads_to, &folder).unwrap();
            refused(NotOurs::ALink);
            std::fs::remove_file(&folder).unwrap();
        }
        std::fs::write(&folder, "").unwrap();
        refused(NotOurs::NotAFolder);
        assert_eq!(std::fs::read_dir(elsewhere).unwrap().count(), 0);
    }

    /// The folder of another user is refused, whatever its mode: this is
    /// seen of root's, where the test is not run as root.
    #[test]
    fn the_folder_of_another_user_is_refused() {
        let roots = Path::new("/root");
        let own = rustix::process::geteuid().as_raw();
        if !std::fs::symlink_metadata(roots).is_ok_and(|found| found.uid() != own) {
            eprintln!("there is no folder of root's here: this test did not run");
            return;
        }
        let refusal = Refusal::FolderNotOurs {
            folder: roots.into(),
            why: NotOurs::AnotherUsers,
        };
        assert_eq!(Places(roots.into()).checked(), Err(refusal));
    }

    /// One login or logout of a vault at a time: another is refused while the
    /// lock is held, and not after. Another vault's is its own.
    #[test]
    fn one_login_or_logout_of_a_vault_at_a_time() {
        let dir = tempfile::tempdir().unwrap();
        let places = Places::of(dir.path()).unwrap();
        let held = places.locked(&work()).unwrap();
        assert_eq!(places.locked(&work()).err(), Some(Refusal::Busy(work())));
        assert!(places.locked(&VaultName::of("home").unwrap()).is_ok());
        // Let go by hand: the lock is of the open file, and a program that a test
        // beside this one is starting holds a copy of it for a moment.
        held.unlock().unwrap();
        drop(held);
        assert!(places.locked(&work()).is_ok());
        // Not through a link.
        let lock = places.folder().join("work.lock");
        std::fs::remove_file(&lock).unwrap();
        symlink(dir.path().join("elsewhere"), &lock).unwrap();
        assert!(places.locked(&work()).is_err());
        assert!(!dir.path().join("elsewhere").exists());
    }

    /// **One command has the turn at the chip, and the others wait for it** (decision 2026-12-22
    /// (native lock), rule 2), for so long at most. Each that waits is told so once. Where the
    /// folder is not one to use, nobody waits, and nothing is made there.
    #[test]
    fn one_command_has_the_turn_at_the_chip_and_the_others_wait() {
        let dir = tempfile::tempdir().unwrap();
        let places = Places::of(dir.path()).unwrap();
        let soon = Duration::from_secs(30);
        let first = places.turn_at_the_chip(soon, || panic!("nobody has it"));
        let first = first.unwrap().expect("a turn");
        assert_eq!(mode(&places.turn()), 0o600);

        let mut told = 0;
        let at_most = Duration::from_millis(2 * SECRET_CHIP_AGAIN_MS);
        let began = Instant::now();
        let second = places.turn_at_the_chip(at_most, || told += 1);
        assert_eq!((second.err(), told), (Some(NoTurn), 1));
        assert!(began.elapsed() >= at_most);
        // That of a vault is another lock.
        assert!(places.locked(&VaultName::of("chip").unwrap()).is_ok());

        std::thread::scope(|all| {
            let (says, waits) = std::sync::mpsc::channel();
            let places = &places;
            let second = all.spawn(move || {
                let turn = places.turn_at_the_chip(soon, || says.send(()).unwrap());
                turn.unwrap().is_some()
            });
            waits.recv().unwrap();
            // By hand, as in the test before this one.
            first.unlock().unwrap();
            assert!(second.join().unwrap());
        });

        let folder = places.folder().to_path_buf();
        std::fs::remove_dir_all(&folder).unwrap();
        let elsewhere = dir.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        symlink(&elsewhere, &folder).unwrap();
        let none = places.turn_at_the_chip(soon, || panic!("nobody has it"));
        assert!(none.unwrap().is_none());
        assert_eq!(std::fs::read_dir(elsewhere).unwrap().count(), 0);
    }

    /// **A file of a login is a new one, this user's alone, whatever was at its
    /// path or at the one beside it** (rule 2): a link there is not written
    /// through, and a file there is not written to.
    #[test]
    fn a_login_is_never_written_through_what_was_there() {
        let dir = tempfile::tempdir().unwrap();
        let places = Places::of(dir.path()).unwrap();
        drop(places.locked(&work()).unwrap());
        let token = places.token(&work());
        let new = beside(&token);
        assert_eq!(new, places.folder().join("work.token.new"));
        let shared = dir.path().join("shared");
        std::fs::write(&shared, "as it was").unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o666)).unwrap();
        for path in [&token, &new] {
            for by_a_link in [true, false] {
                match by_a_link {
                    true => symlink(&shared, path).unwrap(),
                    false => std::fs::hard_link(&shared, path).unwrap(),
                }
                places.puts(&token, b"invented").unwrap();
                assert_eq!(std::fs::read(&token).unwrap(), b"invented");
                assert_eq!(mode(&token), 0o600);
                assert!(std::fs::symlink_metadata(&token).unwrap().is_file());
                assert_eq!(std::fs::read(&shared).unwrap(), b"as it was");
                assert!(std::fs::symlink_metadata(&new).is_err(), "nothing is left");
                std::fs::remove_file(&token).unwrap();
            }
        }
        // And what a login that was killed left beside it goes with the rest.
        for path in [&token, &new] {
            std::fs::write(path, "invented").unwrap();
        }
        assert_eq!(places.forgets(&work()), Ok(()));
        assert!(!token.exists() && !new.exists());
        std::fs::create_dir(places.login(&work())).unwrap();
        assert_eq!(places.forgets(&work()), Err(places.login(&work())));
    }

    /// A file is read, and nothing else is: not a link, a folder or a pipe,
    /// which would be waited for; nor one that is too long, or that this user
    /// may not read. Each is told apart.
    #[test]
    fn a_file_is_read_and_nothing_else_is() {
        let dir = tempfile::tempdir().unwrap();
        let at = |name: &str| dir.path().join(name);
        std::fs::write(at("file"), "invented").unwrap();
        assert_eq!(read(&at("file")).unwrap().as_slice(), b"invented");
        assert_eq!(read(&at("none")), Err(NotRead::NotThere));
        symlink(at("file"), at("link")).unwrap();
        assert_eq!(read(&at("link")), Err(NotRead::ALink));
        // Opened by what follows none, though it was no link a moment ago.
        let opened = read_a_file(&at("link"), libc::O_NOFOLLOW);
        assert_eq!(opened, Err(NotRead::ALink));
        assert!(read_a_file(&at("link"), 0).is_ok());
        assert_eq!(read(dir.path()), Err(NotRead::NotAFile));
        let made = std::process::Command::new("mkfifo")
            .arg(at("pipe"))
            .status();
        assert!(made.unwrap().success());
        assert_eq!(read(&at("pipe")), Err(NotRead::NotAFile));
        std::fs::write(at("long"), vec![b'a'; SECRET_VALUE_MAX_BYTES]).unwrap();
        assert!(read(&at("long")).is_ok());
        std::fs::write(at("long"), vec![b'a'; SECRET_VALUE_MAX_BYTES + 1]).unwrap();
        assert_eq!(read(&at("long")), Err(NotRead::TooLong));
        if !rustix::process::geteuid().is_root() {
            std::fs::set_permissions(at("file"), std::fs::Permissions::from_mode(0o000)).unwrap();
            assert_eq!(read(&at("file")), Err(NotRead::NotAllowed));
        }
    }
}
