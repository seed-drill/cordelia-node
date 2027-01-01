//! What the leak check keeps on disk (decision 2026-12-22 (secrets), rule
//! 7): schema step 42's tables.
//!
//! **No value is here, and no row of one under `SECRET_ROW_DISK_MIN_BYTES`.**
//! Such a row could be guessed from. **And nothing of a value that Cordelia
//! keeps itself** (decision 2026-12-22 (native lock), rule 5): with its row,
//! whoever has a copy of the disk could try guesses at it without the chip.
//! [`on_disk`] says what may be written of a value, and each function here that
//! writes asks it. The table itself refuses a row that is too short.

use std::fmt;
use std::path::{Path, PathBuf};

use rusqlite::{Connection, params};

use cordelia_core::CordeliaError;
use cordelia_core::protocol::SECRET_ROW_DISK_MIN_BYTES;
use cordelia_core::secrets::{SecretName, VaultName};
use cordelia_crypto::leak::Row;

fn storage(e: rusqlite::Error) -> CordeliaError {
    CordeliaError::Storage(e.to_string())
}

/// Whose value a row is.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Whose {
    Secret(SecretName),
    /// The login to a vault.
    Login(VaultName),
}

/// What a login's name begins with where it is kept. No secret's name has
/// this mark in it.
const LOGIN: &str = "login/";

impl Whose {
    /// How it is kept, and how the local API says it.
    pub fn kept(&self) -> String {
        match self {
            Self::Secret(name) => name.to_string(),
            Self::Login(vault) => format!("{LOGIN}{vault}"),
        }
    }

    pub fn read(kept: &str) -> Option<Self> {
        match kept.strip_prefix(LOGIN) {
            Some(vault) => VaultName::of(vault).ok().map(Self::Login),
            None => SecretName::of(kept).ok().map(Self::Secret),
        }
    }
}

/// What a person reads.
impl fmt::Display for Whose {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Secret(name) => write!(f, "the secret {name}"),
            Self::Login(vault) => write!(f, "the login to the vault {vault}"),
        }
    }
}

/// One value that ran here, by its row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Known {
    pub whose: Whose,
    pub row: Row,
    /// When it last ran here, in seconds.
    pub ran_at: i64,
    /// Whether the node knows it in memory alone: Cordelia keeps a value of that
    /// name itself.
    pub in_memory_alone: bool,
}

/// Whether the row of `known`, or its hash, may be written to the disk: of no
/// value that is known in memory alone, and of none that is so short that
/// whoever gets the disk could guess it.
pub fn on_disk(known: &Known) -> bool {
    !known.in_memory_alone && known.row.length as usize >= SECRET_ROW_DISK_MIN_BYTES
}

/// Every row that is kept. One that cannot be read is passed over.
pub fn rows(conn: &Connection) -> Result<Vec<Known>, CordeliaError> {
    conn.prepare(
        "SELECT whose, hash, value_bytes, last_bits, ran_at FROM secret_rows
         ORDER BY whose, ran_at, hash",
    )
    .and_then(|mut all| {
        all.query_map([], |row| {
            let whose: String = row.get(0)?;
            let (hash, length, last) = (row.get(1)?, row.get(2)?, row.get(3)?);
            let row_of = Row { length, last, hash };
            let ran_at = row.get(4)?;
            Ok(Whose::read(&whose).map(|whose| Known {
                whose,
                row: row_of,
                ran_at,
                in_memory_alone: false,
            }))
        })?
        .filter_map(Result::transpose)
        .collect()
    })
    .map_err(storage)
}

/// Keep the row of a value that runs here, or note that it ran again. A row
/// that is not [`on_disk`] is not written.
pub fn keep(conn: &Connection, known: &Known) -> Result<(), CordeliaError> {
    if !on_disk(known) {
        return Ok(());
    }
    conn.execute(
        "INSERT INTO secret_rows (whose, hash, value_bytes, last_bits, ran_at)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT (whose, hash) DO UPDATE SET ran_at = excluded.ran_at",
        params![
            known.whose.kept(),
            known.row.hash,
            known.row.length,
            known.row.last,
            known.ran_at
        ],
    )
    .map(|_| ())
    .map_err(storage)
}

/// Whether any row is kept.
pub fn any(conn: &Connection) -> Result<bool, CordeliaError> {
    conn.query_row("SELECT EXISTS (SELECT 1 FROM secret_rows)", [], |row| {
        row.get(0)
    })
    .map_err(storage)
}

/// Forget each row that is `gone`, and its hash with it: a file that it stops
/// stays stopped, for the value of that secret, and what a person let go of it
/// is forgotten.
pub fn forget(conn: &Connection, gone: impl Fn(&Known) -> bool) -> Result<(), CordeliaError> {
    for one in rows(conn)?.iter().filter(|one| gone(one)) {
        conn.execute(
            "DELETE FROM secret_rows WHERE whose = ?1 AND hash = ?2",
            params![one.whose.kept(), one.row.hash],
        )
        .map_err(storage)?;
    }
    conn.execute_batch(
        "UPDATE secret_refused SET hash = NULL WHERE hash NOT IN (SELECT hash FROM secret_rows);
         DELETE FROM secret_cleared WHERE hash NOT IN (SELECT hash FROM secret_rows);",
    )
    .map_err(storage)
}

/// A memory file, by its folder and its name there.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct File {
    pub folder: String,
    pub name: String,
}

impl File {
    pub fn of(folder: &str, name: &str) -> Self {
        Self {
            folder: folder.into(),
            name: name.into(),
        }
    }

    pub fn path(&self) -> PathBuf {
        Path::new(&self.folder).join(&self.name)
    }
}

/// Why the check stops a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// It holds the value.
    Holds,
    /// The check of it took too long, and that value the most of it.
    TookTooLong,
}

/// A memory file that is not synced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    pub whose: Whose,
    /// The hash of the value's row. `None` where the row is forgotten: then
    /// nobody can see that the value is out of the file, and it waits for a
    /// person (`cordelia secret clear`).
    pub hash: Option<[u8; 32]>,
    pub why: Why,
}

/// Every file that the check stops.
pub fn refused(conn: &Connection) -> Result<Vec<(File, Refused)>, CordeliaError> {
    conn.prepare("SELECT folder, file, whose, hash, why FROM secret_refused")
        .and_then(|mut all| {
            all.query_map([], |row| {
                let file = File {
                    folder: row.get(0)?,
                    name: row.get(1)?,
                };
                let whose: String = row.get(2)?;
                let hash = row.get(3)?;
                let why = match row.get(4)? {
                    0 => Why::Holds,
                    _ => Why::TookTooLong,
                };
                let refused = |whose| (file, Refused { whose, hash, why });
                Ok(Whose::read(&whose).map(refused))
            })?
            .filter_map(Result::transpose)
            .collect()
        })
        .map_err(storage)
}

/// Note that the check stops `file`, for the value `known`. The hash of one
/// that is not [`on_disk`] is not written.
pub fn refuse(
    conn: &Connection,
    file: &File,
    known: &Known,
    why: Why,
) -> Result<(), CordeliaError> {
    conn.execute(
        "INSERT OR REPLACE INTO secret_refused (folder, file, whose, hash, why)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            file.folder,
            file.name,
            known.whose.kept(),
            on_disk(known).then_some(known.row.hash),
            why as i64
        ],
    )
    .map(|_| ())
    .map_err(storage)
}

/// The node writes the text of `file` beside it as `copy`: what stops the one
/// stops the other too.
pub fn refuse_copy(conn: &Connection, file: &File, copy: &str) -> Result<(), CordeliaError> {
    conn.execute(
        "INSERT OR REPLACE INTO secret_refused (folder, file, whose, hash, why)
         SELECT folder, ?3, whose, hash, why FROM secret_refused WHERE folder = ?1 AND file = ?2",
        params![file.folder, file.name, copy],
    )
    .map(|_| ())
    .map_err(storage)
}

/// The check stops `file` no more.
pub fn let_go(conn: &Connection, file: &File) -> Result<(), CordeliaError> {
    conn.execute(
        "DELETE FROM secret_refused WHERE folder = ?1 AND file = ?2",
        params![file.folder, file.name],
    )
    .map(|_| ())
    .map_err(storage)
}

/// Every file with the hash of a row that a person let go in it.
pub fn cleared(conn: &Connection) -> Result<Vec<(File, [u8; 32])>, CordeliaError> {
    conn.prepare("SELECT folder, file, hash FROM secret_cleared")
        .and_then(|mut all| {
            all.query_map([], |row| {
                let file = File {
                    folder: row.get(0)?,
                    name: row.get(1)?,
                };
                Ok((file, row.get(2)?))
            })?
            .collect()
        })
        .map_err(storage)
}

/// Note that a person let the value `known` go in `file`. One that is not
/// [`on_disk`] is not written.
pub fn clear(conn: &Connection, file: &File, known: &Known) -> Result<(), CordeliaError> {
    if !on_disk(known) {
        return Ok(());
    }
    conn.execute(
        "INSERT OR REPLACE INTO secret_cleared (folder, file, hash) VALUES (?1, ?2, ?3)",
        params![file.folder, file.name, known.row.hash],
    )
    .map(|_| ())
    .map_err(storage)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        crate::schema::init_db(&conn).unwrap();
        conn
    }

    fn row(length: u32, hash: u8) -> Row {
        Row {
            length,
            last: 65_535,
            hash: [hash; 32],
        }
    }

    fn known(whose: &str, row: Row, ran_at: i64) -> Known {
        Known {
            whose: Whose::read(whose).unwrap(),
            row,
            ran_at,
            in_memory_alone: false,
        }
    }

    fn file(name: &str) -> File {
        File {
            folder: "/home/person/memory".into(),
            name: name.into(),
        }
    }

    fn count(conn: &Connection, table: &str) -> i64 {
        let asked = format!("SELECT COUNT(*) FROM {table}");
        conn.query_row(&asked, [], |row| row.get(0)).unwrap()
    }

    /// A secret and a vault of one name are two, and what is neither is read
    /// as none.
    #[test]
    fn whose_a_value_is_reads_back() {
        for kept in ["work", "login/work", "github.token-2"] {
            assert_eq!(Whose::read(kept).unwrap().kept(), kept);
        }
        assert_ne!(Whose::read("work"), Whose::read("login/work"));
        for none in ["", "login/", "Work", "other/work", "login/a/b", "login/a.b"] {
            assert_eq!(Whose::read(none), None, "{none}");
        }
        assert_eq!(Whose::read("work").unwrap().to_string(), "the secret work");
        let login = Whose::read("login/work").unwrap();
        assert_eq!(login.to_string(), "the login to the vault work");
    }

    /// Rows are kept, noted when they run again, and forgotten one by one.
    #[test]
    fn rows_are_kept_and_forgotten() {
        let conn = db();
        let (one, two) = (
            known("one", row(24, 1), 10),
            known("login/work", row(90, 2), 11),
        );
        for each in [&one, &two] {
            keep(&conn, each).unwrap();
        }
        assert_eq!(rows(&conn).unwrap(), [two.clone(), one.clone()]);
        let again = known("one", row(24, 1), 12);
        keep(&conn, &again).unwrap();
        assert_eq!(rows(&conn).unwrap(), [two.clone(), again]);
        assert!(any(&conn).unwrap());
        forget(&conn, |known| known.whose == one.whose).unwrap();
        assert_eq!(rows(&conn).unwrap(), [two]);
        forget(&conn, |_| true).unwrap();
        assert_eq!(rows(&conn).unwrap(), []);
        assert!(!any(&conn).unwrap());
    }

    /// **No row of a value under 24 bytes reaches the disk,** by any function
    /// here: not as a row, not in what stops a file, and not in what a person
    /// let go. And the table itself refuses one.
    #[test]
    fn no_row_of_a_short_value_reaches_the_disk() {
        let conn = db();
        let short = known("pin", row(23, 0xab), 10);
        keep(&conn, &short).unwrap();
        clear(&conn, &file("a.md"), &short).unwrap();
        assert_eq!(count(&conn, "secret_rows"), 0);
        assert_eq!(count(&conn, "secret_cleared"), 0);
        refuse(&conn, &file("a.md"), &short, Why::Holds).unwrap();
        let stops = Refused {
            whose: short.whose.clone(),
            hash: None,
            why: Why::Holds,
        };
        assert_eq!(refused(&conn).unwrap(), [(file("a.md"), stops)]);

        let by_hand = |length: i64| {
            conn.execute(
                "INSERT INTO secret_rows (whose, hash, value_bytes, last_bits, ran_at)
                 VALUES ('pin', ?1, ?2, 0, 0)",
                params![[1u8; 32], length],
            )
        };
        let least = SECRET_ROW_DISK_MIN_BYTES as i64;
        assert!(by_hand(least - 1).is_err());
        assert!(by_hand(least).is_ok());
    }

    /// **Nothing of a value that is known in memory alone reaches the disk,**
    /// however long it is, by any of the three functions that write: not its
    /// row, not its hash where it stops a file or the copy of one, and not its
    /// hash where a person let it go.
    #[test]
    fn nothing_of_a_value_that_is_known_in_memory_alone_reaches_the_disk() {
        let conn = db();
        let kept = Known {
            in_memory_alone: true,
            ..known("token", row(90, 0xab), 10)
        };
        keep(&conn, &kept).unwrap();
        clear(&conn, &file("a.md"), &kept).unwrap();
        for table in ["secret_rows", "secret_cleared"] {
            assert_eq!(count(&conn, table), 0, "{table}");
        }
        refuse(&conn, &file("a.md"), &kept, Why::Holds).unwrap();
        refuse_copy(&conn, &file("a.md"), "b.md").unwrap();
        let stops = Refused {
            whose: kept.whose,
            hash: None,
            why: Why::Holds,
        };
        let both = ["a.md", "b.md"].map(|name| (file(name), stops.clone()));
        assert_eq!(refused(&conn).unwrap(), both);
    }

    /// What stops a file is one thing at a time, and goes with the file. What
    /// a person let go goes with its row.
    #[test]
    fn what_stops_a_file_and_what_was_let_go() {
        let conn = db();
        let (one, two) = (known("one", row(24, 1), 10), known("two", row(30, 2), 11));
        keep(&conn, &one).unwrap();
        for (of, why) in [(&one, Why::Holds), (&two, Why::TookTooLong)] {
            refuse(&conn, &file("a.md"), of, why).unwrap();
            let stops = Refused {
                whose: of.whose.clone(),
                hash: Some(of.row.hash),
                why,
            };
            assert_eq!(refused(&conn).unwrap(), [(file("a.md"), stops)]);
        }
        refuse_copy(&conn, &file("a.md"), "copy.md").unwrap();
        refuse_copy(&conn, &file("ordinary.md"), "b.md").unwrap();
        let both = refused(&conn).unwrap();
        assert_eq!(both.len(), 2);
        assert_eq!((&both[1].0, &both[0].1), (&file("copy.md"), &both[1].1));
        let_go(&conn, &file("copy.md")).unwrap();
        let_go(&conn, &file("b.md")).unwrap();
        assert_eq!(count(&conn, "secret_refused"), 1);
        let_go(&conn, &file("a.md")).unwrap();
        assert_eq!(count(&conn, "secret_refused"), 0);

        keep(&conn, &two).unwrap();
        clear(&conn, &file("a.md"), &one).unwrap();
        clear(&conn, &file("a.md"), &two).unwrap();
        for of in [&one, &two] {
            refuse(&conn, &file(&of.whose.kept()), of, Why::Holds).unwrap();
        }
        // Of a row that is forgotten, no table has the hash.
        forget(&conn, |known| known.whose == two.whose).unwrap();
        assert_eq!(cleared(&conn).unwrap(), [(file("a.md"), one.row.hash)]);
        let hashes: Vec<_> = refused(&conn)
            .unwrap()
            .into_iter()
            .map(|(_, r)| r.hash)
            .collect();
        assert_eq!(hashes, [Some(one.row.hash), None]);
    }
}
