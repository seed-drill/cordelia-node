//! A person's node cuts its own log where launchd writes it (issue #394).
//!
//! On macOS the installer's plist has launchd send the node's output to
//! `<data directory>/logs/cordelia.log` ([`log_file`]), in append mode, and
//! nothing else ever cuts that file. So the node cuts it:
//!
//! - **The rule.** Where the node's standard output is that file, the node
//!   looks at the file's size after each line of its log. Once the file
//!   holds [`LOG_CUT_BYTES`] or more, the node renames it to
//!   `cordelia.log.1`, in place of the one before, opens a new
//!   `cordelia.log`, and points its standard output there, and its
//!   standard error too where that was the same file ([`cut`]).
//! - **Only that file.** "That file" is the same file, by device and inode,
//!   as the path when the node starts, and again at each cut. Under
//!   systemd the output is the journal, and a node run by hand writes to a
//!   terminal or where it was sent: neither is cut. Linux keeps the
//!   journal's own limits.
//! - **No line is lost.** The cut is made under the lock of the log's
//!   writer, between two lines. A line written to the standard error
//!   outside the log (a panic's words) goes to one file or the other.
//! - **A cut that fails** stops the cutting. The output goes on into the
//!   file it went to, and the log says why, once. The node cuts nothing
//!   more until it starts again.
//! - **The cost:** at most about twice [`LOG_CUT_BYTES`] on the disk: the
//!   file, and the one before it. A file that was larger before this
//!   version is kept whole as `cordelia.log.1`, until the next cut.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use cordelia_core::protocol::LOG_CUT_BYTES;

/// The log's file in the data directory `data_dir`: the one the
/// installer's plist names for the node's output on macOS.
pub(crate) fn log_file(data_dir: &Path) -> PathBuf {
    data_dir.join("logs").join("cordelia.log")
}

/// The file a cut keeps: `<log>.1`.
fn kept(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".1");
    PathBuf::from(name)
}

/// Whether `fd` is the regular file at `path`: the same device and inode.
fn is_the_file(fd: BorrowedFd<'_>, path: &Path) -> bool {
    let Ok(of_fd) = fd.try_clone_to_owned().map(File::from) else {
        return false;
    };
    let (Ok(of_fd), Ok(at_path)) = (of_fd.metadata(), std::fs::metadata(path)) else {
        return false;
    };
    of_fd.file_type().is_file() && of_fd.dev() == at_path.dev() && of_fd.ino() == at_path.ino()
}

/// Whether the file of `fd` holds `limit` bytes or more.
fn full(fd: BorrowedFd<'_>, limit: u64) -> io::Result<bool> {
    let size = rustix::fs::fstat(fd)?.st_size;
    Ok(u64::try_from(size).unwrap_or(0) >= limit)
}

/// Open the log's file at `path` as launchd does, to add to its end, and
/// make it if it is not there: its owner's alone, as the data directory is.
fn open_log(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .open(path)
}

/// Cut the log at `path`: rename it to `<path>.1`, in place of the one
/// before, open a new file at `path`, and give it to `point_at`, which
/// sends there what went to the old one. Where a step fails, what was
/// sent to the old file still goes there, under its new name.
fn cut(path: &Path, point_at: impl FnOnce(&File) -> io::Result<()>) -> io::Result<()> {
    std::fs::rename(path, kept(path))?;
    point_at(&open_log(path)?)
}

/// The writer of a node's log: its standard output, cut where that is the
/// log's file ([`NodeLog::cut_at`]). Each line is written whole, then the
/// file's size is looked at.
pub(crate) struct NodeLog {
    /// The log's file, while the node cuts it.
    cutting: Option<PathBuf>,
    /// Whether the standard error is that file too.
    stderr_too: bool,
    limit: u64,
}

impl NodeLog {
    /// The log of a node whose data directory is `data_dir`: cut where its
    /// standard output is [`log_file`] there, and otherwise written as it
    /// is.
    pub(crate) fn cut_at(data_dir: &Path) -> Self {
        let path = log_file(data_dir);
        let cuts = is_the_file(io::stdout().as_fd(), &path);
        Self {
            stderr_too: cuts && is_the_file(io::stderr().as_fd(), &path),
            cutting: cuts.then_some(path),
            limit: LOG_CUT_BYTES,
        }
    }

    /// After a line: cut the file where it is full, and still the log's
    /// file. A cut that fails stops the cutting, and says so.
    fn after_a_line(&mut self) {
        let Some(path) = &self.cutting else {
            return;
        };
        let stdout = io::stdout();
        let tried = match full(stdout.as_fd(), self.limit) {
            Ok(false) => return,
            Ok(true) if !is_the_file(stdout.as_fd(), path) => Err(io::Error::other(
                "the output is no longer the file at that path",
            )),
            Ok(true) => cut(path, |new| {
                rustix::stdio::dup2_stdout(new)?;
                if self.stderr_too {
                    rustix::stdio::dup2_stderr(new)?;
                }
                Ok(())
            }),
            Err(e) => Err(e),
        };
        if let Err(e) = tried {
            let says = format!(
                "The log {} could not be cut: {e}. It is not cut again until the node starts again.\n",
                path.display()
            );
            self.cutting = None;
            let _ = stdout.lock().write_all(says.as_bytes());
        }
    }
}

impl Write for NodeLog {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut out = io::stdout().lock();
        out.write_all(buf)?;
        out.flush()?;
        drop(out);
        self.after_a_line();
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        io::stdout().flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::OwnedFd;

    /// A log's file in a directory of the test's own, written through a
    /// descriptor that stands for the node's output, as launchd opens it.
    struct Log {
        _dir: tempfile::TempDir,
        path: PathBuf,
        out: OwnedFd,
    }

    fn a_log() -> Log {
        let dir = tempfile::tempdir().unwrap();
        let path = log_file(dir.path());
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let out = OwnedFd::from(open_log(&path).unwrap());
        Log {
            _dir: dir,
            path,
            out,
        }
    }

    impl Log {
        fn writes(&self, text: &str) {
            let written = rustix::io::write(&self.out, text.as_bytes()).unwrap();
            assert_eq!(written, text.len());
        }

        /// A cut as the node makes one, at `limit`: where the file is full,
        /// and is still the one at the path, the output is pointed at the
        /// new file. Says whether it cut.
        fn cuts_at(&mut self, limit: u64) -> io::Result<bool> {
            if !full(self.out.as_fd(), limit)? || !is_the_file(self.out.as_fd(), &self.path) {
                return Ok(false);
            }
            let out = &mut self.out;
            cut(&self.path, |new| Ok(rustix::io::dup2(new, out)?))?;
            Ok(true)
        }

        fn text(&self) -> String {
            std::fs::read_to_string(&self.path).unwrap()
        }

        fn kept(&self) -> String {
            std::fs::read_to_string(kept(&self.path)).unwrap()
        }
    }

    /// A log under the limit is not cut. One at it is renamed to
    /// `cordelia.log.1`, and what is written after goes to a new
    /// `cordelia.log` from its start, through the same descriptor. A
    /// second cut keeps only the file before it.
    #[test]
    fn a_full_log_is_cut_and_the_output_goes_on_in_a_new_file() {
        let mut log = a_log();
        log.writes("one\n");
        assert!(!log.cuts_at(8).unwrap());
        log.writes("two\n");
        assert!(log.cuts_at(8).unwrap());
        assert_eq!(log.kept(), "one\ntwo\n");
        assert_eq!(log.text(), "");
        log.writes("three\n");
        assert_eq!(log.text(), "three\n");
        assert_eq!(std::fs::metadata(&log.path).unwrap().len(), 6, "no hole");

        log.writes("four\n");
        assert!(log.cuts_at(8).unwrap());
        assert_eq!(log.kept(), "three\nfour\n");
        log.writes("five\n");
        assert_eq!(log.text(), "five\n");
        let mut names: Vec<String> = std::fs::read_dir(log.path.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(names, ["cordelia.log", "cordelia.log.1"]);
    }

    /// The new file is its owner's alone, as launchd's is under a data
    /// directory of mode 700.
    #[test]
    fn the_new_file_is_its_owners_alone() {
        use std::os::unix::fs::PermissionsExt;
        let mut log = a_log();
        log.writes("one two\n");
        assert!(log.cuts_at(4).unwrap());
        let mode = std::fs::metadata(&log.path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    /// Output that is not the file at the log's path is never cut: another
    /// file, a file moved from that path, a pipe, and no file at all.
    #[test]
    fn output_that_is_not_the_logs_file_is_not_cut() {
        let log = a_log();
        let other = tempfile::NamedTempFile::new().unwrap();
        assert!(!is_the_file(other.as_file().as_fd(), &log.path));
        assert!(is_the_file(log.out.as_fd(), &log.path));

        std::fs::rename(&log.path, kept(&log.path)).unwrap();
        assert!(!is_the_file(log.out.as_fd(), &log.path), "moved from");
        std::fs::write(&log.path, "").unwrap();
        assert!(
            !is_the_file(log.out.as_fd(), &log.path),
            "another at the path"
        );

        let (reader, _writer) = std::io::pipe().unwrap();
        assert!(!is_the_file(reader.as_fd(), &log.path), "a pipe");
        assert!(!is_the_file(
            log.out.as_fd(),
            &log.path.with_extension("none")
        ));
    }

    /// A cut that fails changes nothing, or leaves the output going into
    /// the file it went to: a cut whose rename is refused (a directory is in
    /// the way), and one whose output cannot be pointed at the new file.
    #[test]
    fn a_cut_that_fails_loses_nothing() {
        let log = a_log();
        log.writes("one\n");
        std::fs::create_dir(kept(&log.path)).unwrap();
        assert!(cut(&log.path, |_| Ok(())).is_err());
        log.writes("two\n");
        assert_eq!(log.text(), "one\ntwo\n");

        let log = a_log();
        log.writes("one\n");
        let refused = cut(&log.path, |_| Err(io::Error::other("refused")));
        assert_eq!(refused.unwrap_err().to_string(), "refused");
        log.writes("two\n");
        assert_eq!(log.kept(), "one\ntwo\n");
    }

    /// The node's own log looks at its output only where that is the log's
    /// file in the data directory: a test's output is not.
    #[test]
    fn a_node_whose_output_is_not_its_logs_file_cuts_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let log = NodeLog::cut_at(dir.path());
        assert!(log.cutting.is_none() && !log.stderr_too);
        assert_eq!(log.limit, LOG_CUT_BYTES);
        assert_eq!(
            log_file(Path::new("/home/a/.cordelia")),
            Path::new("/home/a/.cordelia/logs/cordelia.log")
        );
    }
}
