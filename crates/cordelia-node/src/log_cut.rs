//! A person's node cuts its own log where launchd writes it (issue #394).
//!
//! On macOS the installer's plist has launchd send the node's output to
//! `<data directory>/logs/cordelia.log` ([`log_file`]), in append mode, and
//! nothing else ever cuts that file. So the node cuts it:
//!
//! - **The rule.** Where the node's standard output is that file, the node
//!   looks at the file's size when it starts, and after each line of its
//!   log. Once the file holds [`LOG_CUT_BYTES`] or more, the node makes a
//!   new file beside it, renames the log to `cordelia.log.1`, in place of
//!   the one before, renames the new file to `cordelia.log`, and points its
//!   standard output there, and its standard error too where that was the
//!   same file ([`cut`]).
//! - **Only that file.** "That file" is the same file, by device and inode,
//!   as the one at the path, which is no link, when the node starts and
//!   again at each cut. Under systemd the output is the journal, and a
//!   node run by hand writes to a terminal or where it was sent: neither
//!   is cut. Linux keeps the journal's own limits.
//! - **No line of the log is lost.** The cut is made under the lock of the
//!   log's writer, between two lines. What is written to the standard
//!   error outside the log, such as a panic's words, does not wait for
//!   that lock: a cut can come between two of its writes, and part of it
//!   is then in each file.
//! - **A cut that fails** is undone: the log is at its path, and the output
//!   goes on into it. The log says why, once, and the node cuts nothing
//!   more until it starts again.
//! - **The cost:** at most about twice [`LOG_CUT_BYTES`] on the disk: the
//!   file, and the one before it. A file that was larger before this
//!   version is kept whole as `cordelia.log.1`, until the next cut.

use std::fs::File;
use std::io::{self, Write};
use std::os::fd::BorrowedFd;
use std::path::{Path, PathBuf};

use cordelia_core::protocol::LOG_CUT_BYTES;
use rustix::fs::{FileType, Mode, OFlags};

/// The log's file in the data directory `data_dir`: the one the
/// installer's plist names for the node's output on macOS.
pub(crate) fn log_file(data_dir: &Path) -> PathBuf {
    data_dir.join("logs").join("cordelia.log")
}

/// The file at `path`, with `ending` after its name.
fn beside(path: &Path, ending: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(ending);
    PathBuf::from(name)
}

/// The file a cut keeps: `<log>.1`.
fn kept(path: &Path) -> PathBuf {
    beside(path, ".1")
}

/// Whether `fd` is the regular file at `path`: the same device and inode.
/// A link at `path` is not the file. Nothing at `path` is not the file;
/// any other error is said.
fn is_the_file(fd: BorrowedFd<'_>, path: &Path) -> io::Result<bool> {
    let of_fd = rustix::fs::fstat(fd)?;
    let at_path = match rustix::fs::lstat(path) {
        Ok(at_path) => at_path,
        Err(rustix::io::Errno::NOENT) => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    Ok(
        FileType::from_raw_mode(of_fd.st_mode) == FileType::RegularFile
            && of_fd.st_dev == at_path.st_dev
            && of_fd.st_ino == at_path.st_ino,
    )
}

/// Whether the file of `fd` holds `limit` bytes or more.
fn full(fd: BorrowedFd<'_>, limit: u64) -> io::Result<bool> {
    let size = rustix::fs::fstat(fd)?.st_size;
    Ok(u64::try_from(size).unwrap_or(0) >= limit)
}

/// Make the new file at `path`, to add to its end as launchd does: its
/// owner's alone, as the data directory is. It must not be there, and a
/// link there is not followed.
fn open_new(path: &Path) -> io::Result<File> {
    let flags = OFlags::WRONLY
        | OFlags::APPEND
        | OFlags::CREATE
        | OFlags::EXCL
        | OFlags::NOFOLLOW
        | OFlags::CLOEXEC;
    Ok(File::from(rustix::fs::open(
        path,
        flags,
        Mode::RUSR | Mode::WUSR,
    )?))
}

/// Cut the log at `path`. The new file is made first, as `<path>.new`.
/// Then the log is renamed to `<path>.1`, in place of the one before, the
/// new file is renamed to `path`, and `point_at` sends there what went to
/// the old one.
///
/// Where a step fails, the steps before it are undone: the log is at
/// `path`, and what was sent to it still goes there. Only the `.1` before
/// is gone, where the log was renamed over it.
fn cut(path: &Path, point_at: impl FnOnce(&File) -> io::Result<()>) -> io::Result<()> {
    let (new_path, kept_path) = (beside(path, ".new"), kept(path));
    // One that a cut stopped part way left.
    let _ = std::fs::remove_file(&new_path);
    let new = open_new(&new_path)?;
    if let Err(e) = std::fs::rename(path, &kept_path) {
        let _ = std::fs::remove_file(&new_path);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&new_path, path) {
        let _ = std::fs::rename(&kept_path, path);
        let _ = std::fs::remove_file(&new_path);
        return Err(e);
    }
    if let Err(e) = point_at(&new) {
        let _ = std::fs::rename(&kept_path, path);
        return Err(e);
    }
    Ok(())
}

/// Where a node's log goes: its standard output, and its standard error
/// where that is the same file ([`Stdio`]). The tests put descriptors of
/// their own in its place.
pub(crate) trait Output {
    /// The output, to look at.
    fn out(&self) -> BorrowedFd<'_>;
    /// The errors, to look at.
    fn err(&self) -> BorrowedFd<'_>;
    /// Write `line` whole to the output.
    fn write_line(&mut self, line: &[u8]) -> io::Result<()>;
    /// Point the output at `new`, and the errors with it where
    /// `errors_too`: both, or neither.
    fn point_at(&mut self, new: &File, errors_too: bool) -> io::Result<()>;
}

/// The node's own standard output and error. What is written here is the
/// log's lines, whose fields are escaped where they are made
/// (`main.rs`, `FieldsShown`).
pub(crate) struct Stdio;

#[allow(clippy::disallowed_methods)]
impl Output for Stdio {
    fn out(&self) -> BorrowedFd<'_> {
        rustix::stdio::stdout()
    }

    fn err(&self) -> BorrowedFd<'_> {
        rustix::stdio::stderr()
    }

    fn write_line(&mut self, line: &[u8]) -> io::Result<()> {
        let mut out = io::stdout().lock();
        out.write_all(line)?;
        out.flush()
    }

    /// Under the lock of the standard output, so that nothing else the
    /// node prints there is written in the middle of a cut.
    fn point_at(&mut self, new: &File, errors_too: bool) -> io::Result<()> {
        let _held = io::stdout().lock();
        if !errors_too {
            return Ok(rustix::stdio::dup2_stdout(new)?);
        }
        let was = rustix::io::fcntl_dupfd_cloexec(self.out(), 0)?;
        rustix::stdio::dup2_stdout(new)?;
        if let Err(e) = rustix::stdio::dup2_stderr(new) {
            let _ = rustix::stdio::dup2_stdout(&was);
            return Err(e.into());
        }
        Ok(())
    }
}

/// The writer of a node's log: its output, cut where that is the log's
/// file ([`NodeLog::cut_at`]). Each line is written whole, then the file's
/// size is looked at.
pub(crate) struct NodeLog<O = Stdio> {
    output: O,
    /// The log's file, while the node cuts it.
    cutting: Option<PathBuf>,
    /// Whether the errors are that file too.
    errors_too: bool,
    limit: u64,
}

impl NodeLog {
    /// The log of a node whose data directory is `data_dir`: cut where its
    /// standard output is [`log_file`] there, and otherwise written as it
    /// is.
    pub(crate) fn cut_at(data_dir: &Path) -> Self {
        NodeLog::over(Stdio, log_file(data_dir), LOG_CUT_BYTES)
    }
}

impl<O: Output> NodeLog<O> {
    /// The log written to `output`, cut at `limit` where `output` is the
    /// file at `path`. A file that is full already is cut now: a node that
    /// stops before its first line, as one that is started again and again
    /// does, still cuts it.
    fn over(output: O, path: PathBuf, limit: u64) -> Self {
        let mut log = Self {
            output,
            cutting: None,
            errors_too: false,
            limit,
        };
        match is_the_file(log.output.out(), &path) {
            Ok(false) => {}
            Ok(true) => {
                // Where it cannot be told, the errors stay where they go.
                log.errors_too = is_the_file(log.output.err(), &path).unwrap_or(false);
                log.cutting = Some(path);
                log.after_a_line();
            }
            Err(e) => log.stops_cutting(&path, &e),
        }
        log
    }

    /// After a line: cut the file where it is full, and still the log's
    /// file. A cut that fails stops the cutting, and says so.
    fn after_a_line(&mut self) {
        let Some(path) = self.cutting.take() else {
            return;
        };
        match self.cut_if_full(&path) {
            Ok(()) => self.cutting = Some(path),
            Err(e) => self.stops_cutting(&path, &e),
        }
    }

    fn cut_if_full(&mut self, path: &Path) -> io::Result<()> {
        if !full(self.output.out(), self.limit)? {
            return Ok(());
        }
        if !is_the_file(self.output.out(), path)? {
            return Err(io::Error::other(
                "the output is no longer the file at that path",
            ));
        }
        let (output, errors_too) = (&mut self.output, self.errors_too);
        cut(path, |new| output.point_at(new, errors_too))
    }

    /// Say, in the log, that the log at `path` is not cut, and why.
    fn stops_cutting(&mut self, path: &Path, e: &io::Error) {
        let says = format!(
            "The log {} could not be cut: {e}. It is not cut again until the node starts again.\n",
            path.display()
        );
        let _ = self.output.write_line(says.as_bytes());
    }
}

impl<O: Output> Write for NodeLog<O> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.output.write_line(buf)?;
        self.after_a_line();
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::{AsFd, OwnedFd};

    /// Descriptors of the test's own in place of the node's output and
    /// errors, both opened on the log's file as launchd opens it. Where
    /// `refuses`, they cannot be pointed at a new file.
    struct Out {
        out: OwnedFd,
        err: OwnedFd,
        refuses: bool,
    }

    impl Output for Out {
        fn out(&self) -> BorrowedFd<'_> {
            self.out.as_fd()
        }

        fn err(&self) -> BorrowedFd<'_> {
            self.err.as_fd()
        }

        fn write_line(&mut self, line: &[u8]) -> io::Result<()> {
            assert_eq!(rustix::io::write(&self.out, line)?, line.len());
            Ok(())
        }

        fn point_at(&mut self, new: &File, errors_too: bool) -> io::Result<()> {
            if self.refuses {
                return Err(io::Error::other("refused"));
            }
            rustix::io::dup2(new, &mut self.out)?;
            if errors_too {
                rustix::io::dup2(new, &mut self.err)?;
            }
            Ok(())
        }
    }

    /// A data directory of the test's own, with the log's file in it, as
    /// launchd makes it, holding `text`.
    struct Dir {
        _dir: tempfile::TempDir,
        path: PathBuf,
    }

    fn a_dir(text: &str) -> Dir {
        let dir = tempfile::tempdir().unwrap();
        let path = log_file(dir.path());
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, text).unwrap();
        Dir { _dir: dir, path }
    }

    impl Dir {
        /// Descriptors on the log's file, in append mode, as launchd opens
        /// it for the node's output and errors.
        fn out(&self) -> Out {
            let open = || {
                let file = std::fs::OpenOptions::new()
                    .append(true)
                    .open(&self.path)
                    .unwrap();
                OwnedFd::from(file)
            };
            Out {
                out: open(),
                err: open(),
                refuses: false,
            }
        }

        /// The node's log written to [`Self::out`], cut at `limit`.
        fn log(&self, limit: u64) -> NodeLog<Out> {
            NodeLog::over(self.out(), self.path.clone(), limit)
        }

        fn text(&self) -> String {
            std::fs::read_to_string(&self.path).unwrap()
        }

        fn kept(&self) -> String {
            std::fs::read_to_string(kept(&self.path)).unwrap()
        }

        fn names(&self) -> Vec<String> {
            let mut names: Vec<String> = std::fs::read_dir(self.path.parent().unwrap())
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        }
    }

    fn says_it_stops(path: &Path, why: &str) -> String {
        format!(
            "The log {} could not be cut: {why}. It is not cut again until the node starts again.\n",
            path.display()
        )
    }

    /// A log under the limit is not cut. One at it is renamed to
    /// `cordelia.log.1` after the line, and what is written after goes to
    /// a new `cordelia.log` from its start, through the same output, and
    /// the errors with it. A second cut keeps only the file before it, and
    /// nothing else is left beside them.
    #[test]
    fn a_full_log_is_cut_and_the_output_goes_on_in_a_new_file() {
        let dir = a_dir("");
        let mut log = dir.log(8);
        assert!(log.errors_too);
        log.write_all(b"one\n").unwrap();
        assert_eq!(dir.names(), ["cordelia.log"]);
        log.write_all(b"two\n").unwrap();
        assert_eq!(dir.kept(), "one\ntwo\n");
        assert_eq!(dir.text(), "");
        log.write_all(b"three\n").unwrap();
        rustix::io::write(&log.output.err, b"an error\n").unwrap();
        assert_eq!(dir.text(), "three\nan error\n");

        log.write_all(b"four\n").unwrap();
        assert_eq!(dir.kept(), "three\nan error\nfour\n");
        log.write_all(b"five\n").unwrap();
        assert_eq!(dir.text(), "five\n");
        assert_eq!(dir.names(), ["cordelia.log", "cordelia.log.1"]);
        assert!(log.cutting.is_some());
    }

    /// A log full when the node starts is cut then, before its first line.
    #[test]
    fn a_log_full_at_the_start_is_cut_at_once() {
        let dir = a_dir("from an earlier version\n");
        let mut log = dir.log(8);
        assert_eq!(dir.kept(), "from an earlier version\n");
        assert_eq!(dir.text(), "");
        log.write_all(b"one\n").unwrap();
        assert_eq!(dir.text(), "one\n");
    }

    /// The new file is its owner's alone, as launchd's is under a data
    /// directory of mode 700.
    #[test]
    fn the_new_file_is_its_owners_alone() {
        use std::os::unix::fs::PermissionsExt;
        let dir = a_dir("one two\n");
        let _log = dir.log(4);
        let mode = std::fs::metadata(&dir.path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    /// Output that is not the file at the log's path is never cut: another
    /// file, a file moved from that path, another file at the path, a link
    /// there to the file, a pipe, and no file at all. An error other than
    /// "no file there" is said.
    #[test]
    fn output_that_is_not_the_logs_file_is_not_cut() {
        let dir = a_dir("");
        let out = dir.out();
        let other = tempfile::NamedTempFile::new().unwrap();
        assert!(!is_the_file(other.as_file().as_fd(), &dir.path).unwrap());
        assert!(is_the_file(out.out(), &dir.path).unwrap());

        let elsewhere = dir.path.with_file_name("elsewhere.log");
        std::fs::rename(&dir.path, &elsewhere).unwrap();
        assert!(!is_the_file(out.out(), &dir.path).unwrap(), "moved from");
        std::os::unix::fs::symlink(&elsewhere, &dir.path).unwrap();
        assert!(!is_the_file(out.out(), &dir.path).unwrap(), "a link");
        std::fs::remove_file(&dir.path).unwrap();
        std::fs::write(&dir.path, "").unwrap();
        assert!(!is_the_file(out.out(), &dir.path).unwrap(), "another");

        let (reader, _writer) = std::io::pipe().unwrap();
        assert!(!is_the_file(reader.as_fd(), &dir.path).unwrap(), "a pipe");
        let none = dir.path.with_extension("none");
        assert!(!is_the_file(out.out(), &none).unwrap());

        let under_a_file = dir.path.join("cordelia.log");
        let said = is_the_file(out.out(), &under_a_file).unwrap_err();
        assert_eq!(said.kind(), io::ErrorKind::NotADirectory);
    }

    /// A node whose output is not the log's file cuts nothing, however
    /// much it writes. One that cannot tell says why, once.
    #[test]
    fn a_log_that_is_not_the_logs_file_is_not_cut() {
        let dir = a_dir("");
        let mut log = NodeLog::over(dir.out(), dir.path.with_extension("none"), 4);
        assert!(log.cutting.is_none());
        log.write_all(b"one two three\n").unwrap();
        assert_eq!(dir.names(), ["cordelia.log"]);

        let under_a_file = dir.path.join("cordelia.log");
        let log = NodeLog::over(dir.out(), under_a_file.clone(), 4);
        assert!(log.cutting.is_none());
        let why = io::Error::from(rustix::io::Errno::NOTDIR).to_string();
        assert_eq!(
            dir.text(),
            format!("one two three\n{}", says_it_stops(&under_a_file, &why))
        );
    }

    /// A log moved from its path while the node writes is not cut once it
    /// is full: the log says so, once, after the line, and goes on into the
    /// file where it is.
    #[test]
    fn a_log_moved_away_is_not_cut_and_says_so() {
        let dir = a_dir("");
        let mut log = dir.log(8);
        let elsewhere = dir.path.with_file_name("elsewhere.log");
        std::fs::rename(&dir.path, &elsewhere).unwrap();
        log.write_all(b"one two\n").unwrap();
        log.write_all(b"three\n").unwrap();
        assert!(log.cutting.is_none());
        let said = says_it_stops(&dir.path, "the output is no longer the file at that path");
        assert_eq!(
            std::fs::read_to_string(&elsewhere).unwrap(),
            format!("one two\n{said}three\n")
        );
        assert_eq!(dir.names(), ["elsewhere.log"]);
    }

    /// A cut whose output cannot be pointed at the new file is undone: the
    /// log is at its path, with every line, and the output goes on into
    /// it. The log says why, once, and is not cut again.
    #[test]
    fn a_cut_that_fails_is_undone_and_says_so() {
        let dir = a_dir("");
        let mut log = dir.log(8);
        log.output.refuses = true;
        log.write_all(b"one two\n").unwrap();
        log.write_all(b"three\n").unwrap();
        assert!(log.cutting.is_none());
        assert_eq!(
            dir.text(),
            format!("one two\n{}three\n", says_it_stops(&dir.path, "refused"))
        );
        assert_eq!(dir.names(), ["cordelia.log"]);
    }

    /// A cut whose new file cannot be made changes nothing: something that
    /// is no file is in the way of `cordelia.log.new`. One whose rename is
    /// refused, as something is in the way of `cordelia.log.1`, takes away
    /// the new file it made. In neither is the output pointed anywhere.
    #[test]
    fn a_cut_that_cannot_begin_changes_nothing() {
        let dir = a_dir("one\n");
        std::fs::create_dir(beside(&dir.path, ".new")).unwrap();
        let refused = cut(&dir.path, |_| panic!("pointed at a new file"));
        assert_eq!(refused.unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(dir.text(), "one\n");
        assert_eq!(dir.names(), ["cordelia.log", "cordelia.log.new"]);

        let dir = a_dir("one\n");
        std::fs::create_dir(kept(&dir.path)).unwrap();
        std::fs::write(kept(&dir.path).join("in the way"), "").unwrap();
        assert!(cut(&dir.path, |_| panic!("pointed at a new file")).is_err());
        assert_eq!(dir.text(), "one\n");
        assert_eq!(dir.names(), ["cordelia.log", "cordelia.log.1"]);
    }

    /// A new file left by a cut stopped part way is made again, and a link
    /// in its place is not followed.
    #[test]
    fn a_new_file_left_before_is_made_again() {
        let dir = a_dir("one two\n");
        let target = dir.path.with_file_name("target");
        std::fs::write(&target, "kept\n").unwrap();
        std::os::unix::fs::symlink(&target, beside(&dir.path, ".new")).unwrap();
        let mut log = dir.log(4);
        assert_eq!(dir.kept(), "one two\n");
        log.write_all(b"x\n").unwrap();
        assert_eq!(dir.text(), "x\n");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "kept\n");
        assert!(
            std::fs::symlink_metadata(&dir.path)
                .unwrap()
                .file_type()
                .is_file()
        );
    }

    /// The node's own log looks at its output only where that is the log's
    /// file in the data directory: a test's output is not.
    #[test]
    fn a_node_whose_output_is_not_its_logs_file_cuts_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let log = NodeLog::cut_at(dir.path());
        assert!(log.cutting.is_none() && !log.errors_too);
        assert_eq!(log.limit, LOG_CUT_BYTES);
        assert_eq!(
            log_file(Path::new("/home/a/.cordelia")),
            Path::new("/home/a/.cordelia/logs/cordelia.log")
        );
    }
}
