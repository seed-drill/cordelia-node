//! What a device keeps of its person's secrets beside the channel that holds
//! their names (decision 2026-12-22 (secrets), rules 1, 6 and 8).
//!
//! - **A name that is in no channel** (`secrets`, [`apart`]): on a device that
//!   follows no phrase, and until one that does has read the channel.
//! - **What this device alone knows of a name** (`secrets_here`, [`here`]):
//!   what it stood for when it last ran or was last added here, when it ran,
//!   and what it stands for since, where that is another thing.
//!
//! **No value is ever here.** One thing about a value is: whether it was too
//! short to be looked for in a program's output, when it was last read.

use std::collections::BTreeMap;

use rusqlite::{Connection, OptionalExtension, params};

use cordelia_core::CordeliaError;
use cordelia_core::secrets::SecretName;

/// What a name stands for here whose value Cordelia keeps itself, as a person set it or said yes
/// to it on this device (decision 2026-12-22 (native lock), rule 4). It is this table's alone: no
/// entry of a channel that this version writes begins so, and none that does is ever run.
pub const KEPT_ITSELF: &[u8] = &[0];

fn storage(e: rusqlite::Error) -> CordeliaError {
    CordeliaError::Storage(e.to_string())
}

/// A name that is in no channel, with the bytes of its entry: a form byte,
/// and a reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Apart {
    pub name: SecretName,
    pub entry: Vec<u8>,
    /// When it was last added here, in seconds.
    pub set_at: i64,
}

/// Every name that is in no channel, in order of name. A row that is no
/// secret's name is passed over.
pub fn apart(conn: &Connection) -> Result<Vec<Apart>, CordeliaError> {
    let mut rows = conn
        .prepare("SELECT name, entry, set_at FROM secrets ORDER BY name")
        .map_err(storage)?;
    let rows = rows
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .map_err(storage)?;
    let mut all = Vec::new();
    for row in rows {
        let (name, entry, set_at): (String, _, _) = row.map_err(storage)?;
        if let Ok(name) = SecretName::of(&name) {
            all.push(Apart {
                name,
                entry,
                set_at,
            });
        }
    }
    Ok(all)
}

/// Keep `name` apart, in the place of what was kept under it.
pub fn keep_apart(
    conn: &Connection,
    name: &SecretName,
    entry: &[u8],
    set_at: i64,
) -> Result<(), CordeliaError> {
    conn.execute(
        "INSERT INTO secrets (name, entry, set_at) VALUES (?1, ?2, ?3)
         ON CONFLICT (name) DO UPDATE SET entry = excluded.entry, set_at = excluded.set_at",
        params![name.as_str(), entry, set_at],
    )
    .map(|_| ())
    .map_err(storage)
}

/// Keep `name` apart no longer. Returns whether it was.
pub fn drop_apart(conn: &Connection, name: &SecretName) -> Result<bool, CordeliaError> {
    conn.execute("DELETE FROM secrets WHERE name = ?1", [name.as_str()])
        .map(|rows| rows > 0)
        .map_err(storage)
}

/// What this device alone knows of a name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Here {
    /// What the name stood for when it last ran or was last added here.
    pub entry: Vec<u8>,
    /// When it last ran here, in seconds.
    pub ran_at: Option<i64>,
    /// Whether its value was too short to be looked for when it was last read
    /// (rule 5).
    pub short: bool,
    /// The last other thing that it stood for since.
    pub new: Option<New>,
}

/// What a name came to stand for since it last ran or was added here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct New {
    pub entry: Vec<u8>,
    /// The key that this device first saw it under. A carry signs every name
    /// again, so who signed it last says nothing.
    pub by: [u8; 32],
    /// Whether that key brought it along from another entry, and did not set it.
    pub brought: bool,
    /// When, in seconds.
    pub at: i64,
}

const COLUMNS: &str = "name, entry, ran_at, short, new_entry, new_by, new_brought, new_at";

fn here_of(row: &rusqlite::Row<'_>) -> rusqlite::Result<(String, Here)> {
    let new = match (row.get(4)?, row.get(5)?, row.get(6)?, row.get(7)?) {
        (Some(entry), Some(by), Some(brought), Some(at)) => Some(New {
            entry,
            by,
            brought,
            at,
        }),
        _ => None,
    };
    let here = Here {
        entry: row.get(1)?,
        ran_at: row.get(2)?,
        short: row.get(3)?,
        new,
    };
    Ok((row.get(0)?, here))
}

/// What this device knows of `name`: `None` where it never ran here, nor was
/// added here.
pub fn here(conn: &Connection, name: &SecretName) -> Result<Option<Here>, CordeliaError> {
    conn.query_row(
        &format!("SELECT {COLUMNS} FROM secrets_here WHERE name = ?1"),
        [name.as_str()],
        here_of,
    )
    .optional()
    .map(|row| row.map(|(_, here)| here))
    .map_err(storage)
}

/// [`here`], of every name, by the name.
pub fn all_here(conn: &Connection) -> Result<BTreeMap<String, Here>, CordeliaError> {
    let mut rows = conn
        .prepare(&format!("SELECT {COLUMNS} FROM secrets_here"))
        .map_err(storage)?;
    let rows = rows.query_map([], here_of).map_err(storage)?;
    rows.collect::<Result<_, _>>().map_err(storage)
}

/// `name` stands for `entry` here, by a person's act or by a run: what it
/// stood for before is forgotten, and nothing new waits. When it last ran is
/// kept.
pub fn stands_for(
    conn: &Connection,
    name: &SecretName,
    entry: &[u8],
    short: bool,
) -> Result<(), CordeliaError> {
    conn.execute(
        "INSERT INTO secrets_here (name, entry, short) VALUES (?1, ?2, ?3)
         ON CONFLICT (name) DO UPDATE
             SET entry = excluded.entry, short = excluded.short,
                 new_entry = NULL, new_by = NULL, new_brought = NULL, new_at = NULL",
        params![name.as_str(), entry, short],
    )
    .map(|_| ())
    .map_err(storage)
}

/// `name` runs here at `now`, as `entry`, and its value is or is not too short
/// to be looked for: one that has grown since is so no longer.
pub fn ran(
    conn: &Connection,
    name: &SecretName,
    entry: &[u8],
    short: bool,
    now: i64,
) -> Result<(), CordeliaError> {
    stands_for(conn, name, entry, short)?;
    conn.execute(
        "UPDATE secrets_here SET ran_at = ?2 WHERE name = ?1",
        params![name.as_str(), now],
    )
    .map(|_| ())
    .map_err(storage)
}

/// This device sees at `now` that `name`, which it knows, stands for `new`,
/// under the key `by`, which `brought` it along or set it. **The first key is
/// kept:** where it saw the same under another key before, nothing changes.
/// Returns whether it is new.
pub fn saw(
    conn: &Connection,
    name: &SecretName,
    new: &[u8],
    (by, brought): (&[u8; 32], bool),
    now: i64,
) -> Result<bool, CordeliaError> {
    conn.execute(
        "UPDATE secrets_here SET new_entry = ?2, new_by = ?3, new_brought = ?4, new_at = ?5
         WHERE name = ?1 AND entry != ?2 AND new_entry IS NOT ?2",
        params![name.as_str(), new, by.as_slice(), brought, now],
    )
    .map(|rows| rows > 0)
    .map_err(storage)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000;

    fn db() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        crate::schema::init_db(&conn).unwrap();
        conn
    }

    fn name(text: &str) -> SecretName {
        SecretName::of(text).unwrap()
    }

    /// A name is kept apart once, in the place of what was there, until it is
    /// dropped. A row that is no secret's name is passed over.
    #[test]
    fn a_name_is_kept_apart_until_it_is_dropped() {
        let conn = db();
        keep_apart(&conn, &name("b"), b"\x01one", NOW).unwrap();
        keep_apart(&conn, &name("a"), b"\x02two", NOW).unwrap();
        keep_apart(&conn, &name("b"), b"\x01three", NOW + 1).unwrap();
        conn.execute("INSERT INTO secrets VALUES ('Not/one', X'01', 1)", [])
            .unwrap();
        let kept = |text: &str, entry: &[u8], set_at| Apart {
            name: name(text),
            entry: entry.into(),
            set_at,
        };
        let both = [kept("a", b"\x02two", NOW), kept("b", b"\x01three", NOW + 1)];
        assert_eq!(apart(&conn).unwrap(), both);
        assert!(drop_apart(&conn, &name("a")).unwrap());
        assert!(!drop_apart(&conn, &name("a")).unwrap());
        assert_eq!(apart(&conn).unwrap(), both[1..]);
    }

    /// What a name stands for here changes by a person's act or a run alone.
    /// What it comes to stand for elsewhere is kept beside it, under the first
    /// key it was seen under, and goes with the next such act.
    #[test]
    fn what_a_name_stands_for_here_waits_beside_what_is_new() {
        let conn = db();
        let github = name("github");
        let (one, two, three) = (b"\x01one".as_slice(), b"\x01two", b"\x01three");
        // Nothing is kept of a name that this device does not know.
        assert!(!saw(&conn, &github, two, (&[7; 32], false), NOW).unwrap());
        assert_eq!(here(&conn, &github).unwrap(), None);

        stands_for(&conn, &github, one, true).unwrap();
        let mut is = Here {
            entry: one.into(),
            ran_at: None,
            short: true,
            new: None,
        };
        assert_eq!(here(&conn, &github).unwrap().as_ref(), Some(&is));
        // The same is nothing new.
        assert!(!saw(&conn, &github, one, (&[7; 32], false), NOW).unwrap());
        assert!(saw(&conn, &github, two, (&[7; 32], true), NOW + 1).unwrap());
        assert!(!saw(&conn, &github, two, (&[8; 32], false), NOW + 2).unwrap());
        is.new = Some(New {
            entry: two.to_vec(),
            by: [7; 32],
            brought: true,
            at: NOW + 1,
        });
        assert_eq!(here(&conn, &github).unwrap().as_ref(), Some(&is));
        assert!(saw(&conn, &github, three, (&[8; 32], false), NOW + 2).unwrap());
        assert_eq!(
            all_here(&conn).unwrap()["github"].new.as_ref().unwrap().by,
            [8; 32]
        );

        ran(&conn, &github, three, false, NOW + 3).unwrap();
        let is = Here {
            entry: three.to_vec(),
            ran_at: Some(NOW + 3),
            short: false,
            new: None,
        };
        assert_eq!(here(&conn, &github).unwrap(), Some(is));
        // An add keeps when it ran.
        stands_for(&conn, &github, one, false).unwrap();
        assert_eq!(here(&conn, &github).unwrap().unwrap().ran_at, Some(NOW + 3));
    }

    /// The tables take no row that is no secret, whoever writes it.
    #[test]
    fn the_tables_refuse_a_row_that_is_no_secret() {
        let conn = db();
        let insert = |table: &str, values: &str| {
            conn.execute(&format!("INSERT INTO {table} VALUES ({values})"), [])
        };
        let long = "a".repeat(65);
        assert!(insert("secrets", "'a', X'01', 1").is_ok());
        for bad in [
            "'', X'01', 1",
            "X'61', X'01', 1",
            "'b', X'', 1",
            "'b', 'text', 1",
            "'b', X'01', 'then'",
            "'b', X'01', NULL",
            &format!("'{long}', X'01', 1"),
        ] {
            assert!(insert("secrets", bad).is_err(), "{bad}");
        }
        let key = "zeroblob(32)";
        assert!(
            insert(
                "secrets_here",
                "'a', X'01', NULL, 0, NULL, NULL, NULL, NULL"
            )
            .is_ok()
        );
        assert!(
            insert(
                "secrets_here",
                &format!("'c', X'01', 1, 1, X'02', {key}, 1, 1")
            )
            .is_ok()
        );
        for bad in [
            "'b', X'01', NULL, 2, NULL, NULL, NULL, NULL",
            "'b', X'', NULL, 0, NULL, NULL, NULL, NULL",
            "'b', X'01', NULL, 0, X'02', NULL, NULL, NULL",
            "'b', X'01', NULL, 0, X'02', zeroblob(31), 0, 1",
            &format!("'b', X'01', NULL, 0, NULL, {key}, 0, 1"),
            &format!("'b', X'01', NULL, 0, X'02', {key}, 0, NULL"),
            &format!("'b', X'01', NULL, 0, X'02', {key}, NULL, 1"),
            &format!("'b', X'01', NULL, 0, X'02', {key}, 2, 1"),
            &format!("'{long}', X'01', NULL, 0, NULL, NULL, NULL, NULL"),
        ] {
            assert!(insert("secrets_here", bad).is_err(), "{bad}");
        }
    }

    /// Step 43 keeps every name of the versions before, and has each stand
    /// here for what it stood for then, with when it ran and whether its value
    /// is short: so none waits for a yes by the step itself.
    #[test]
    fn step_43_keeps_every_name_and_what_was_known_of_it() {
        let conn = Connection::open_in_memory().unwrap();
        crate::schema::init_db(&conn).unwrap();
        conn.execute_batch(
            "DROP TABLE secrets; DROP TABLE secrets_here; DROP TABLE secret_devices;
             DROP TABLE secret_places; DROP TABLE secret_reminders;
             PRAGMA user_version = 42;",
        )
        .unwrap();
        conn.execute_batch(crate::schema::STEP_41).unwrap();
        conn.execute_batch(
            "INSERT INTO secrets VALUES ('a', X'01AA', 5, 9, 1), ('b', X'02BB', 6, NULL, 0);",
        )
        .unwrap();
        crate::schema::init_db(&conn).unwrap();
        let names: Vec<_> = apart(&conn).unwrap();
        assert_eq!(names.len(), 2);
        assert_eq!(
            (names[0].entry.as_slice(), names[0].set_at),
            (&[1, 0xaa][..], 5)
        );
        let known = all_here(&conn).unwrap();
        let is = |entry: &[u8], ran_at, short| Here {
            entry: entry.into(),
            ran_at,
            short,
            new: None,
        };
        assert_eq!(known["a"], is(&[1, 0xaa], Some(9), true));
        assert_eq!(known["b"], is(&[2, 0xbb], None, false));
    }
}
