//! One copy of the database before an upgrade changes it (decision
//! 2026-12-24 (a copy before a step)).
//!
//! An older version refuses a database that a newer one has changed. So the
//! node, and no command, keeps a copy from before the schema's steps
//! ([`init_db`]), and a person can go back with it.
//!
//! - **One file beside the database,** `cordelia.db.before-<version>`: the
//!   version is the one that took the steps. No device knows which version
//!   ran there before it. A file whose name is anything else is no copy, and
//!   is not shown, not counted and not deleted ([`is_a_version`]).
//! - **It has that name only while it is whole.** While it is made, and once
//!   it is to go, `.part` stands after the name. What a node that was stopped
//!   leaves so goes at the next start, with what SQLite had beside it.
//! - **The file's own time says when its 7 days began** ([`look`]). It is the
//!   start of 1970 until another node has agreed to a time, so a clock that
//!   was wrong when the copy was made counts for nothing.
//! - **What takes something away deletes it** ([`taken_away`], rule 3).

use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use cordelia_core::flush::{flush, flush_names};
use cordelia_core::protocol::COPY_BEFORE_A_STEP_SECS;
use rusqlite::{Connection, OpenFlags};

use crate::{StorageError, schema};

/// What stands after the name of a copy that is not whole.
const PART: &str = ".part";

/// Every ending that a part leaves: its own, and those of the files that
/// SQLite keeps beside a database.
const PARTS: [&str; 4] = [PART, ".part-journal", ".part-wal", ".part-shm"];

/// The copy beside a database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Copy {
    pub path: PathBuf,
    /// The version that changed the database: the copy is from before it.
    pub before: String,
    /// When its 7 days end, in seconds; `None` until another node has agreed
    /// to a time.
    pub until: Option<i64>,
}

/// The copy beside the database at `db`, where there is one.
pub fn copy(db: &Path) -> Option<Copy> {
    let (path, before) = beside(db, &[""]).into_iter().next()?;
    let time = path.metadata().and_then(|is| is.modified()).ok()?;
    let secs = time.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let since = i64::try_from(secs).ok().filter(|secs| *secs > 0);
    let until = since.map(|since| since + COPY_BEFORE_A_STEP_SECS);
    Some(Copy {
        path,
        before,
        until,
    })
}

/// Each file beside the database at `db` whose name is exactly the
/// database's, `.before-`, a version and one of `endings`, with that version.
fn beside(db: &Path, endings: &[&str]) -> Vec<(PathBuf, String)> {
    let Ok(db) = db.canonicalize() else {
        return Vec::new();
    };
    let (Some(dir), Some(name)) = (db.parent(), db.file_name()) else {
        return Vec::new();
    };
    let begins = format!("{}.before-", name.to_string_lossy());
    let files = std::fs::read_dir(dir).into_iter().flatten().flatten();
    files
        .filter_map(|file| {
            let name = file.file_name();
            let rest = name.to_str()?.strip_prefix(&begins)?;
            let of = |ending: &&str| rest.strip_suffix(*ending).filter(|text| is_a_version(text));
            Some((file.path(), endings.iter().find_map(of)?.to_string()))
        })
        .collect()
}

/// Whether `text` is a version as Cordelia's are: three numbers, and where it
/// is a pre-release a word after them, with a number or none (`0.2.0-beta.2`).
/// `.part` after one is none, and nor is a date that a person put there.
fn is_a_version(text: &str) -> bool {
    let number = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    let (numbers, pre) = text.split_once('-').unwrap_or((text, "release"));
    let (word, of_it) = pre.split_once('.').unwrap_or((pre, "0"));
    numbers.split('.').count() == 3
        && numbers.split('.').all(number)
        && !word.is_empty()
        && word.bytes().all(|b| b.is_ascii_lowercase())
        && number(of_it)
}

/// `path` with `ending` after its name.
fn with(path: &Path, ending: &str) -> PathBuf {
    let mut with = path.to_path_buf();
    with.as_mut_os_string().push(ending);
    with
}

/// Write zeros over the file at `path`, and delete it.
fn wipe(path: &Path) {
    let zeros = || -> std::io::Result<()> {
        let mut file = std::fs::OpenOptions::new().write(true).open(path)?;
        let bytes = file.metadata()?.len();
        std::io::copy(&mut std::io::repeat(0).take(bytes), &mut file)?;
        flush(&file)
    };
    let written = zeros();
    if let Err(e) = std::fs::remove_file(path).and(written) {
        tracing::warn!(error = %e, "a copy of the database did not go as it should");
    }
}

/// Delete the copy beside the database at `db`. Says whether there was one.
/// It is a part from the first moment, so a node that is stopped meanwhile
/// leaves no copy that is half zeros; where it cannot be renamed, it goes
/// under its own name.
fn delete(db: &Path) -> bool {
    let copies = beside(db, &[""]);
    for (path, _) in &copies {
        let part = with(path, PART);
        match std::fs::rename(path, &part) {
            Ok(()) => wipe(&part),
            Err(_) => wipe(path),
        }
    }
    !copies.is_empty()
}

/// Delete what is left of a copy that was not whole, or was to go.
fn delete_parts(db: &Path) {
    beside(db, &PARTS).iter().for_each(|(part, _)| wipe(part));
}

/// Rule 3: something is taken away from this device, on a person's word or
/// by a change of their devices, so the copy that still has it goes, at once
/// and before that act is committed. (`cordelia secret set` and `rm` commit
/// first: an act of theirs that fails leaves a value that stands nowhere else
/// as it was, and all that belongs to it.) Each act that takes something away
/// calls this, as `what_takes_something_away_is_listed` (cordelia-api) lists
/// them. Nothing is done where there is no copy.
pub fn taken_away(conn: &Connection) {
    if delete(&database_of(conn)) {
        tracing::info!("the copy of the database went: something was taken away");
    }
}

/// Rule 2: whether the copy beside the database at `db` is to go, which the
/// node asks at each tick of its governor. It goes 7 days after `now` first
/// came, the time that another node agreed to (decision 2026-12-23
/// (forgetting), rule 1). And it goes as soon as the volume has less room than
/// the database's size: the room is the store's before it is the copy's.
pub fn look(db: &Path, now: Option<i64>) {
    look_with(db, now, free(db));
}

/// [`look`], where the volume has `free` bytes.
fn look_with(db: &Path, now: Option<i64>, free: u64) {
    let Some(copy) = copy(db) else {
        return;
    };
    let why = match (now, copy.until) {
        _ if free < size(db) => "the disk has little room left",
        (Some(now), Some(until)) if until <= now => "its 7 days are up",
        (Some(now), until) => {
            // Its days begin now, where they have not, and again where they
            // began later than now: a node with a wrong clock had agreed.
            if until.is_none_or(|until| until > now + COPY_BEFORE_A_STEP_SECS)
                && let Err(e) = dated(&copy.path, now)
            {
                tracing::warn!(error = %e, "could not date the copy of the database: it stays");
            }
            return;
        }
        (None, _) => return,
    };
    delete(db);
    tracing::info!("the copy of the database went: {why}");
}

/// How many bytes a node can still write on the volume of the database at
/// `db`. A volume that does not say is taken to have room.
fn free(db: &Path) -> u64 {
    let dir = db.parent().unwrap_or(db);
    rustix::fs::statvfs(dir).map_or(u64::MAX, |is| is.f_bavail.saturating_mul(is.f_frsize))
}

/// How many bytes the database at `db` has, with its write-ahead log: what
/// stands in that is written into the database later.
fn size(db: &Path) -> u64 {
    let bytes = |path: &Path| path.metadata().map_or(0, |is| is.len());
    bytes(db) + bytes(&with(db, "-wal"))
}

/// Give the file at `path` the time `at`, in seconds, on the disk.
fn dated(path: &Path, at: i64) -> std::io::Result<()> {
    let file = std::fs::OpenOptions::new().write(true).open(path)?;
    file.set_modified(UNIX_EPOCH + Duration::from_secs(at.unsigned_abs()))?;
    flush(&file)
}

/// The file that `conn` has open: no path for a database in memory, which has
/// nothing beside it.
fn database_of(conn: &Connection) -> PathBuf {
    PathBuf::from(conn.path().unwrap_or_default())
}

/// Run `init_db`, [`schema::init_db_with`], as the node of `version` does when
/// it starts: where it changes a database, a copy is made (rule 1).
///
/// **The copy is made once the steps are taken, and before they are
/// committed.** Until then every other connection sees the database as it was.
/// So a step that fails makes no copy, the steps have their room before the
/// copy takes any, and a database that was changed had its copy first.
///
/// **The upgrade does not wait for a copy.** Where the steps, or their commit,
/// have no room beside one, it goes, and they are run again without.
pub(crate) fn init_db(
    conn: &Connection,
    version: &str,
    init_db: impl Fn(&Connection, &dyn Fn(u32)) -> Result<(), StorageError>,
) -> Result<(), StorageError> {
    let db = database_of(conn);
    delete_parts(&db);
    let done = init_db(conn, &|step| {
        delete(&db);
        if let Err(e) = make(&db, version, step, free(&db)) {
            delete_parts(&db);
            tracing::warn!(
                error = %e,
                "could not make a copy of the database from before this version: there is none, \
                 and the upgrade goes on"
            );
        }
    });
    if matches!(done, Err(StorageError::StepFailed { .. })) && delete(&db) {
        tracing::warn!("no room beside the copy of the database: it went, and the steps run again");
        return init_db(conn, &|_| {});
    }
    done
}

/// The mark that has macOS leave a file out of its backups, wherever the file
/// is moved to and whatever it is called: what `tmutil addexclusion` sets.
/// Its value is the text `com.apple.backupd`, as a binary property list.
#[cfg(any(target_os = "macos", test))]
const NO_BACKUP: (&str, &[u8; 61]) = (
    "com.apple.metadata:com_apple_backup_excludeItem",
    b"bplist00\x5f\x10\x11com.apple.backupd\x08\0\0\0\0\0\0\x01\x01\0\0\0\0\0\0\0\x01\
      \0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x1c",
);

/// Leave the file at `path` out of the backups that macOS makes by itself. A
/// backup keeps a file for months after it was deleted here, so what the copy
/// holds would outlive the act that took it away (rule 3). Other systems make
/// no backup by themselves.
fn left_out_of_backups(path: &Path) -> std::io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        let (name, value) = NO_BACKUP;
        rustix::fs::setxattr(path, name, value, rustix::fs::XattrFlags::empty())?;
    }
    let _ = path;
    Ok(())
}

/// Make the copy of the database at `db`, whose last commit left it at `step`,
/// on a volume with `free` bytes: its owner's alone from its first byte, read
/// back whole, and on the disk before it has its name.
fn make(db: &Path, version: &str, step: u32, free: u64) -> Result<(), StorageError> {
    if free / 2 < size(db) {
        return Err(std::io::Error::other("the disk has less room than for two").into());
    }
    tracing::info!("copying the database as it was: a large one takes a while");
    let path = with(db, &format!(".before-{version}"));
    let part = with(&path, PART);
    crate::db::make_private(&part)?;
    if let Err(e) = left_out_of_backups(&part) {
        tracing::warn!(error = %e, "a backup of this machine can hold the copy of the database");
    }
    let reading = |db| Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY);
    reading(db)?.execute("VACUUM INTO ?1", [part.to_string_lossy()])?;
    // A relay that goes back is behind what its devices know it to hold. With a
    // new mark for each channel they ask for it from its start (decision
    // 2026-10-04 §16), and nobody has to remember that. A device has no row.
    Connection::open(&part)?.execute("UPDATE relay_channels SET mark = randomblob(8)", [])?;
    let made = reading(&part)?;
    let says: String = made.query_row("PRAGMA quick_check(1)", [], |row| row.get(0))?;
    if says != "ok" || schema::version_of(&made)? != step {
        return Err(std::io::Error::other(format!("the copy is not whole: {says}")).into());
    }
    drop(made);
    dated(&part, 0)?;
    std::fs::rename(&part, &path)?;
    // It is in its place: nothing more is to be done where this fails.
    let _ = flush_names(db.parent().unwrap_or(db));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{open, open_as, open_at_start, waits_for_a_step};
    use crate::meta;
    use crate::schema::{ALPHA_23_VERSION, SCHEMA_VERSION, init_db_as_alpha_23, version_of};

    const DAY: i64 = 24 * 60 * 60;
    const NOW: i64 = 1_798_000_000;

    /// A database as alpha.23 left it, with a setting `kept` of `value`.
    fn as_alpha_23(dir: &Path, value: &str) -> PathBuf {
        let db = dir.join("cordelia.db");
        let conn = Connection::open(&db).unwrap();
        init_db_as_alpha_23(&conn).unwrap();
        meta::set(&conn, "kept", value).unwrap();
        db
    }

    /// The step a database is at, and its setting `kept`.
    fn holds(db: &Path) -> (u32, Option<String>) {
        let conn = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        (
            version_of(&conn).unwrap(),
            meta::get(&conn, "kept").unwrap(),
        )
    }

    /// Every file in `dir` with a copy's name, whole or not.
    fn names(dir: &Path) -> Vec<String> {
        let all = std::fs::read_dir(dir).unwrap();
        let mut found: Vec<String> = all
            .map(|file| file.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.contains(".before-"))
            .collect();
        found.sort();
        found
    }

    /// A copy planted beside `db`, as this version leaves one, and a second
    /// name for its file, which shows what became of it.
    fn planted(db: &Path) -> PathBuf {
        let copy = db.with_file_name("cordelia.db.before-9.9.9");
        std::fs::write(&copy, "what the device had").unwrap();
        dated(&copy, 0).unwrap();
        let other = db.with_file_name("another-name");
        let _ = std::fs::remove_file(&other);
        std::fs::hard_link(&copy, &other).unwrap();
        other
    }

    /// Rule 1: a start that steps the database keeps one copy of it, whole and
    /// its owner's alone, in the place of any before. One that steps nothing
    /// makes none, and neither does a new database, a relay's or a person's.
    #[test]
    fn a_step_makes_one_copy_and_a_start_with_no_step_makes_none() {
        let dir = tempfile::tempdir().unwrap();
        for personal in [true, false] {
            let dir = dir.path().join(format!("{personal}"));
            std::fs::create_dir(&dir).unwrap();
            let db = as_alpha_23(&dir, "from before");
            std::fs::write(dir.join("cordelia.db.before-1.0.0"), "older").unwrap();
            assert!(waits_for_a_step(&db));
            assert_eq!((holds(&db).0, names(&dir).len()), (ALPHA_23_VERSION, 1));

            let conn = open_at_start(&db, personal, "9.9.9-beta.2").unwrap();
            meta::set(&conn, "kept", "from after").unwrap();
            assert_eq!(names(&dir), ["cordelia.db.before-9.9.9-beta.2"]);
            let made = copy(&db).unwrap();
            assert_eq!((made.before.as_str(), made.until), ("9.9.9-beta.2", None));
            let before = Some("from before".to_string());
            assert_eq!(holds(&made.path), (ALPHA_23_VERSION, before));
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = made.path.metadata().unwrap().permissions().mode();
                assert_eq!(mode & 0o777, 0o600);
            }
            drop(conn);

            // With no step to come.
            assert!(!waits_for_a_step(&db) && delete(&db));
            drop(open_at_start(&db, personal, "9.9.10").unwrap());
            let new = dir.join("new.db");
            assert!(!waits_for_a_step(&new));
            drop(open_at_start(&new, personal, "9.9.9").unwrap());
            assert!(names(&dir).is_empty());
        }
    }

    /// The mark that has macOS leave the copy out of its backups is a binary
    /// property list of one text, and the copy has it under its own name.
    #[test]
    fn the_copy_is_left_out_of_the_backups_of_a_mac() {
        let (_, value) = NO_BACKUP;
        let (head, rest) = value.split_at(8);
        let (text, rest) = rest.split_at(3 + 17);
        assert_eq!(
            (head, &text[3..]),
            (&b"bplist00"[..], &b"com.apple.backupd"[..])
        );
        // A text of 17 letters, and where it stands: 8 bytes from the start,
        // with the table of places after it, at 28.
        assert_eq!((&text[..3], rest[0]), (&[0x5f, 0x10, 17][..], 8));
        assert_eq!(rest[rest.len() - 1], 28);

        #[cfg(target_os = "macos")]
        {
            let dir = tempfile::tempdir().unwrap();
            let db = as_alpha_23(dir.path(), "from before");
            drop(open_at_start(&db, true, "9.9.9").unwrap());
            let made = copy(&db).unwrap().path;
            // Read back from the file. `tmutil isexcluded` would say yes of any
            // file here: macOS leaves its folder for temporary files out of a
            // backup, marked or not.
            let mut read = [0u8; 128];
            let bytes = rustix::fs::getxattr(&made, NO_BACKUP.0, &mut read[..]).unwrap();
            assert_eq!(&read[..bytes], NO_BACKUP.1);
        }
    }

    /// A relay's copy has a new mark for each channel, so that a relay that goes
    /// back is sent what it lacks (decision 2026-10-04 §16). The rest of the
    /// row, and the marks in the database itself, are as they were.
    #[test]
    fn the_copy_gives_each_channel_of_a_relay_a_new_mark() {
        let dir = tempfile::tempdir().unwrap();
        let db = as_alpha_23(dir.path(), "a relay's");
        Connection::open(&db)
            .unwrap()
            .execute_batch(
                "INSERT INTO relay_channels (channel_id, held_since, used_at, bytes, mark)
                 VALUES (randomblob(32), 5, 6, 7, x'0102030405060708'),
                        (randomblob(32), 8, 9, 10, x'1112131415161718')",
            )
            .unwrap();
        type Row = (Vec<u8>, i64, i64, i64);
        let rows = |db: &Path| -> Vec<(Row, Vec<u8>)> {
            let conn = Connection::open(db).unwrap();
            let sql = "SELECT channel_id, held_since, used_at, bytes, mark
                       FROM relay_channels ORDER BY held_since";
            let mut all = conn.prepare(sql).unwrap();
            all.query_map([], |row| {
                let of = (row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?);
                Ok((of, row.get(4)?))
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
        };
        let before = rows(&db);
        assert_eq!(before.len(), 2);
        drop(open_at_start(&db, false, "9.9.9").unwrap());
        assert_eq!(rows(&db), before);
        let copied = rows(&copy(&db).unwrap().path);
        for (copied, before) in copied.iter().zip(&before) {
            assert_eq!(copied.0, before.0);
            assert_ne!(copied.1, before.1);
        }
        assert_eq!(copied.len(), 2);
        assert_ne!(copied[0].1, copied[1].1);
    }

    /// The version that this program's copy is named by is one that the program
    /// knows again.
    #[test]
    fn this_programs_version_is_a_version() {
        for version in [
            env!("CARGO_PKG_VERSION"),
            "0.2.0",
            "1.10.0-rc",
            "0.2.0-beta.2",
        ] {
            assert!(is_a_version(version), "{version}");
        }
        for other in [
            "",
            "0.2",
            "0.2.0-",
            "0.2.0-beta.2.1",
            "0.2.0-7",
            "2026-12-20",
            "0..1",
        ] {
            assert!(!is_a_version(other), "{other}");
        }
    }

    /// Nothing but a whole copy is ever taken for one: not what SQLite leaves
    /// beside a part when a node is killed as it copies, nor a file that a
    /// person put there. Those that are left of a part go at the next start, and
    /// a person's own stay, whatever is taken away.
    #[test]
    fn only_a_file_with_a_copys_exact_name_is_a_copy() {
        let dir = tempfile::tempdir().unwrap();
        let db = as_alpha_23(dir.path(), "from before");
        let a_persons = [
            "2026-12-20",
            "9.9.9.bak",
            "9.9.9.partly",
            "beta.2",
            "9.9.9-beta.2.part.old",
        ];
        let of = |rest: &str| dir.path().join(format!("cordelia.db.before-{rest}"));
        for rest in a_persons {
            std::fs::write(of(rest), "a person's own").unwrap();
        }
        let own = names(dir.path());
        for version in ["9.9.9", "9.9.9-beta.2"] {
            for ending in [".part", ".part-journal", ".part-wal", ".part-shm"] {
                std::fs::write(of(&format!("{version}{ending}")), "a part").unwrap();
                assert_eq!(copy(&db), None, "{version}{ending}");
            }
        }
        look_with(&db, Some(NOW), 0);
        assert!(!delete(&db));
        assert_eq!(names(dir.path()).len(), own.len() + 8);

        let conn = open_at_start(&db, true, "9.9.9").unwrap();
        taken_away(&conn);
        assert_eq!(names(dir.path()), own);
    }

    /// Rule 1: a copy is of the database as it is when the steps are taken. One
    /// that a start left which was cut short before its commit is replaced, so
    /// what was taken away since stands in none.
    #[test]
    fn a_copy_that_was_there_is_replaced_by_one_of_the_database_as_it_is() {
        let dir = tempfile::tempdir().unwrap();
        let db = as_alpha_23(dir.path(), "a text of memory");
        let conn = Connection::open(&db).unwrap();
        // The copy is made, and the node is stopped before the commit.
        let stopped = init_db(&conn, "9.9.9", |conn, keep| {
            schema::init_db_with(conn, &|step| {
                keep(step);
                conn.execute_batch("ROLLBACK").unwrap();
            })
        });
        assert!(stopped.is_err());
        let text = Some("a text of memory".to_string());
        assert_eq!(holds(&copy(&db).unwrap().path), (ALPHA_23_VERSION, text));
        assert_eq!(holds(&db).0, ALPHA_23_VERSION);

        // An earlier version runs on, and takes the text away.
        meta::set(&conn, "kept", "gone").unwrap();
        drop(conn);
        drop(open_at_start(&db, true, "9.9.9").unwrap());
        let gone = Some("gone".to_string());
        assert_eq!(holds(&copy(&db).unwrap().path), (ALPHA_23_VERSION, gone));
    }

    /// Rule 1: a step that fails makes no copy.
    #[test]
    fn a_step_that_fails_makes_no_copy() {
        let dir = tempfile::tempdir().unwrap();
        let db = as_alpha_23(dir.path(), "from before");
        let conn = Connection::open(&db).unwrap();
        // What step 40 makes is there already.
        conn.execute_batch("CREATE TABLE shared_anew_offers_of_each (stopped)")
            .unwrap();
        assert!(open_at_start(&db, true, "9.9.9").is_err());
        assert_eq!(
            (holds(&db).0, names(dir.path()).len()),
            (ALPHA_23_VERSION, 0)
        );
    }

    /// The upgrade does not wait for a copy: none is made where the volume has
    /// less room than twice the database's size, and where one cannot be made.
    /// Where the commit has no room beside it, it goes, and the steps are taken
    /// without one.
    #[test]
    fn an_upgrade_goes_on_without_a_copy_where_there_is_no_room_for_one() {
        let dir = tempfile::tempdir().unwrap();
        let db = as_alpha_23(dir.path(), "from before");
        let twice = 2 * size(&db);
        let refused = make(&db, "9.9.9", ALPHA_23_VERSION, twice - 1).unwrap_err();
        assert!(
            refused.to_string().contains("less room than for two"),
            "{refused}"
        );
        assert!(names(dir.path()).is_empty());
        make(&db, "9.9.9", ALPHA_23_VERSION, twice).unwrap();
        assert!(copy(&db).is_some());

        // Room for the copy or for the commit, and not for both: SQLite then
        // undoes the whole.
        let conn = Connection::open(&db).unwrap();
        init_db(&conn, "9.9.9", |conn, keep| {
            let no_room_beside_one = |step| {
                keep(step);
                if copy(&db).is_some() {
                    conn.execute_batch("ROLLBACK").unwrap();
                }
            };
            let full = |_| StorageError::StepFailed {
                step: SCHEMA_VERSION,
                why: "database or disk is full".into(),
            };
            schema::init_db_with(conn, &no_room_beside_one).map_err(full)
        })
        .unwrap();
        assert_eq!((holds(&db).0, names(dir.path()).len()), (SCHEMA_VERSION, 0));
        drop(conn);

        // Something is in the place of the part.
        let other = tempfile::tempdir().unwrap();
        let db = as_alpha_23(other.path(), "from before");
        std::fs::create_dir_all(other.path().join("cordelia.db.before-9.9.9.part/x")).unwrap();
        drop(open_at_start(&db, true, "9.9.9").unwrap());
        assert_eq!((holds(&db).0, copy(&db)), (SCHEMA_VERSION, None));
    }

    /// Rule 2: the copy goes as soon as the volume has less room than the
    /// database's size, whether or not its days began, and stays where it has
    /// as much.
    #[test]
    fn the_copy_goes_where_the_disk_has_little_room() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("cordelia.db");
        let _conn = open(&db).unwrap();
        for now in [None, Some(NOW)] {
            planted(&db);
            look_with(&db, now, size(&db));
            assert!(copy(&db).is_some());
            look_with(&db, now, size(&db) - 1);
            assert_eq!(copy(&db), None);
        }
        // What stands in its log counts too.
        let without = std::fs::metadata(&db).unwrap().len();
        std::fs::write(with(&db, "-wal"), vec![0; 5000]).unwrap();
        assert_eq!(size(&db), without + 5000);
        // This volume has room, and says so.
        assert!(free(&db) > size(&db) && free(&db) < u64::MAX);
    }

    /// Where the copy cannot be renamed before it goes, it goes under its own
    /// name, with zeros over it.
    #[test]
    fn a_copy_that_cannot_be_renamed_goes_all_the_same() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("cordelia.db");
        let conn = open(&db).unwrap();
        let other = planted(&db);
        std::fs::create_dir(dir.path().join("cordelia.db.before-9.9.9.part")).unwrap();
        taken_away(&conn);
        assert_eq!(copy(&db), None);
        assert!(std::fs::read(other).unwrap().iter().all(|byte| *byte == 0));
    }

    /// Rule 2: the 7 days begin at the first time that another node agrees to,
    /// whatever the clock said as the copy was made, and go by such a time
    /// alone. With none, the copy stays.
    #[test]
    fn the_copy_goes_after_7_days_by_a_time_that_another_node_agreed_to() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("cordelia.db");
        drop(open(&db).unwrap());
        let other = planted(&db);
        let until = |now: Option<i64>| {
            look(&db, now);
            copy(&db).map(|copy| copy.until)
        };
        let week = |from: i64| Some(Some(from + 7 * DAY));
        assert_eq!(until(None), Some(None));
        assert_eq!(until(Some(NOW)), week(NOW));
        // Whatever this device's own clock says: it is not asked.
        assert_eq!(until(None), week(NOW));
        assert_eq!(until(Some(NOW + 7 * DAY - 1)), week(NOW));
        // A node with a clock that is years ahead had agreed: it counts again.
        let then = NOW - 900 * DAY;
        assert_eq!(until(Some(then)), week(then));
        assert_eq!(until(Some(then + 7 * DAY - 1)), week(then));
        assert_eq!(until(Some(then + 7 * DAY)), None);
        assert!(names(dir.path()).is_empty());
        assert!(std::fs::read(other).unwrap().iter().all(|byte| *byte == 0));
    }

    /// Rule 3, where each act comes through: a change of the person's devices
    /// that the device applies, a phrase that it leaves, a name that it holds
    /// no longer, and a shared channel that was dropped or moved from. Zeros
    /// stand over all of the copy. What takes nothing away leaves it.
    #[test]
    fn what_takes_something_away_writes_zeros_over_the_copy_and_deletes_it() {
        use crate::person::{apply_secret, drop_name, forget_secrets, hold_name};
        use crate::shared::{Came, State, hold, set_state};
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("cordelia.db");
        let conn = open_as(&db, true).unwrap();
        hold_name(&conn, "lab", &[1; 32], NOW).unwrap();
        let id = hold(&conn, &[2; 32], &[3; 65], "review", Came::Made, NOW).unwrap();

        type Act<'a> = (&'a str, bool, &'a dyn Fn());
        let acts: [Act; 9] = [
            ("nothing", false, &|| {}),
            ("a change applied", true, &|| {
                apply_secret(&conn, 1, &[4; 32], NOW).unwrap()
            }),
            ("a phrase left", true, &|| {
                forget_secrets(&conn).unwrap();
            }),
            ("no such name", false, &|| {
                assert!(!drop_name(&conn, "x").unwrap())
            }),
            ("a name let go", true, &|| {
                assert!(drop_name(&conn, "lab").unwrap())
            }),
            ("past a bound", false, &|| {
                set_state(&conn, id, State::NotInForce, NOW).unwrap()
            }),
            ("held again", false, &|| {
                set_state(&conn, id, State::Held, NOW).unwrap()
            }),
            ("moved from", true, &|| {
                set_state(&conn, id, State::Moved, NOW).unwrap()
            }),
            ("dropped", true, &|| {
                set_state(&conn, id, State::Dropped, NOW).unwrap()
            }),
        ];
        for (what, goes, act) in acts {
            let other = planted(&db);
            act();
            assert_eq!(names(dir.path()).is_empty(), goes, "{what}");
            let zeros = std::fs::read(&other).unwrap().iter().all(|byte| *byte == 0);
            assert_eq!(zeros, goes, "{what}");
        }
        // A database in memory has none, and is no path to look beside.
        taken_away(&crate::db::open_in_memory().unwrap());
    }
}
