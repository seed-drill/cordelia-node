//! The names of this device's secrets (decision 2026-12-22 (secrets), rules
//! 1 and 6): schema step 41's table `secrets`.
//!
//! Each row is a name and the bytes of its entry, a form byte and a
//! reference. **No value is ever here.** One thing about a value is: whether
//! it was too short to be looked for in a program's output, when it was last
//! read.

use rusqlite::{Connection, OptionalExtension, params};

use cordelia_core::CordeliaError;
use cordelia_core::protocol::SECRETS_MAX;
use cordelia_core::secrets::{Kept, NotOfItsSet, Reference, SecretName};

fn storage(e: rusqlite::Error) -> CordeliaError {
    CordeliaError::Storage(e.to_string())
}

/// One secret, as this device keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Secret {
    pub name: SecretName,
    /// What its entry holds, or that the entry could not be read.
    pub kept: Result<Kept, NotOfItsSet>,
    /// When it was last added here, in seconds.
    pub set_at: i64,
    /// When it last ran here, in seconds.
    pub ran_at: Option<i64>,
    /// Whether its value was too short to be looked for when it was last
    /// read (rule 5).
    pub short: bool,
}

/// The secrets that a reader takes, and how many it passed over (rule 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    pub secrets: Vec<Secret>,
    pub passed_over: usize,
}

const COLUMNS: &str = "name, entry, set_at, ran_at, short";

fn secret_of(row: &rusqlite::Row<'_>) -> rusqlite::Result<Option<Secret>> {
    let (name, entry): (String, Vec<u8>) = (row.get(0)?, row.get(1)?);
    let Ok(name) = SecretName::of(&name) else {
        return Ok(None);
    };
    Ok(Some(Secret {
        name,
        kept: Kept::read(&entry),
        set_at: row.get(2)?,
        ran_at: row.get(3)?,
        short: row.get(4)?,
    }))
}

/// The secrets of this device, at most `SECRETS_MAX`: first those that ran
/// here, the latest first, and then the rest, the newest first (rules 1 and
/// 6).
pub fn list(conn: &Connection) -> Result<Listed, CordeliaError> {
    let mut statement = conn
        .prepare(&format!(
            "SELECT {COLUMNS} FROM secrets
             ORDER BY ran_at IS NULL, ran_at DESC, set_at DESC, name"
        ))
        .map_err(storage)?;
    let mut listed = Listed {
        secrets: Vec::new(),
        passed_over: 0,
    };
    for secret in statement.query_map([], secret_of).map_err(storage)? {
        match secret.map_err(storage)? {
            Some(secret) if listed.secrets.len() < SECRETS_MAX => listed.secrets.push(secret),
            _ => listed.passed_over += 1,
        }
    }
    Ok(listed)
}

/// The secret of that name, where there is one.
pub fn of(conn: &Connection, name: &SecretName) -> Result<Option<Secret>, CordeliaError> {
    conn.query_row(
        &format!("SELECT {COLUMNS} FROM secrets WHERE name = ?1"),
        [name.as_str()],
        secret_of,
    )
    .optional()
    .map(Option::flatten)
    .map_err(storage)
}

/// What became of an `add` or a `remove`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Done {
    Yes,
    /// The device has `SECRETS_MAX` secrets, and the name is no one of them.
    NoRoom,
    /// What is kept under the name is not what the person was shown.
    NotAsShown,
    /// The name is of a form that this version does not know, and is not
    /// written over.
    Newer,
    NoSuchSecret,
}

/// Set `name` to `reference` at `now`, in the place of `over`: what the
/// person was shown, and said yes to writing over, or nothing where the name
/// was a new one. Another command that set it meanwhile is not written over.
pub fn add(
    conn: &Connection,
    name: &SecretName,
    reference: &Reference,
    over: Option<&Reference>,
    short: bool,
    now: i64,
) -> Result<Done, CordeliaError> {
    match of(conn, name)?.map(|secret| secret.kept) {
        Some(Ok(Kept::Newer(_))) => return Ok(Done::Newer),
        Some(Ok(Kept::Vault(kept))) if Some(&kept) != over => return Ok(Done::NotAsShown),
        None if over.is_some() => return Ok(Done::NotAsShown),
        None => {
            let held: usize = conn
                .query_row("SELECT COUNT(*) FROM secrets", [], |row| row.get(0))
                .map_err(storage)?;
            if held >= SECRETS_MAX {
                return Ok(Done::NoRoom);
            }
        }
        // As it was shown; or damaged, which nothing could show.
        Some(_) => {}
    }
    conn.execute(
        "INSERT INTO secrets (name, entry, set_at, short) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT (name) DO UPDATE
             SET entry = excluded.entry, set_at = excluded.set_at, short = excluded.short",
        params![name.as_str(), reference.to_entry(), now, short],
    )
    .map_err(storage)?;
    Ok(Done::Yes)
}

/// Delete `name` (rule 1): not one of a form that this version does not
/// know.
pub fn remove(conn: &Connection, name: &SecretName) -> Result<Done, CordeliaError> {
    match of(conn, name)?.map(|secret| secret.kept) {
        None => Ok(Done::NoSuchSecret),
        Some(Ok(Kept::Newer(_))) => Ok(Done::Newer),
        Some(_) => conn
            .execute("DELETE FROM secrets WHERE name = ?1", [name.as_str()])
            .map(|_| Done::Yes)
            .map_err(storage),
    }
}

/// Say that `name` runs here at `now`, and whether its value is too short to
/// be looked for: a value that has grown since is so no longer. `false`
/// where there is no such secret.
pub fn ran(
    conn: &Connection,
    name: &SecretName,
    short: bool,
    now: i64,
) -> Result<bool, CordeliaError> {
    conn.execute(
        "UPDATE secrets SET ran_at = ?2, short = ?3 WHERE name = ?1",
        params![name.as_str(), now, short],
    )
    .map(|changed| changed == 1)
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

    fn at(path: &str) -> Reference {
        Reference::of("work", "secret", path, "token").unwrap()
    }

    fn adds(conn: &Connection, text: &str, now: i64) {
        let done = add(conn, &name(text), &at(text), None, false, now).unwrap();
        assert_eq!(done, Done::Yes, "{text}");
    }

    /// An entry that another version wrote.
    fn write(conn: &Connection, text: &str, entry: &[u8]) {
        conn.execute(
            "INSERT OR REPLACE INTO secrets (name, entry, set_at) VALUES (?1, ?2, ?3)",
            params![text, entry, NOW],
        )
        .unwrap();
    }

    fn names(conn: &Connection) -> Vec<String> {
        let listed = list(conn).unwrap();
        assert_eq!(listed.passed_over, 0);
        listed.secrets.iter().map(|s| s.name.to_string()).collect()
    }

    /// A name is set, set again in the place of what the person was shown,
    /// and deleted. One that changed meanwhile is not written over.
    #[test]
    fn a_name_is_set_over_what_was_shown_and_nothing_else() {
        let conn = db();
        let github = name("github-token");
        assert_eq!(of(&conn, &github).unwrap(), None);
        let (one, two, three) = (at("one"), at("two"), at("three"));
        let add = |to: &Reference, over: Option<&Reference>, short, now| {
            add(&conn, &github, to, over, short, now).unwrap()
        };
        assert_eq!(add(&one, Some(&two), false, NOW), Done::NotAsShown);
        assert_eq!(of(&conn, &github).unwrap(), None);
        assert_eq!(add(&one, None, true, NOW), Done::Yes);
        let kept = |reference: &Reference, set_at, ran_at, short| Secret {
            name: github.clone(),
            kept: Ok(Kept::Vault(reference.clone())),
            set_at,
            ran_at,
            short,
        };
        assert_eq!(
            of(&conn, &github).unwrap(),
            Some(kept(&one, NOW, None, true))
        );
        assert!(ran(&conn, &github, true, NOW + 1).unwrap());
        assert_eq!(add(&two, None, false, NOW + 2), Done::NotAsShown);
        assert_eq!(add(&two, Some(&three), false, NOW + 2), Done::NotAsShown);
        let was = kept(&one, NOW, Some(NOW + 1), true);
        assert_eq!(of(&conn, &github).unwrap(), Some(was));
        assert_eq!(add(&two, Some(&one), false, NOW + 2), Done::Yes);
        let is = kept(&two, NOW + 2, Some(NOW + 1), false);
        assert_eq!(of(&conn, &github).unwrap(), Some(is));

        assert_eq!(remove(&conn, &github).unwrap(), Done::Yes);
        assert_eq!(remove(&conn, &github).unwrap(), Done::NoSuchSecret);
        assert!(!ran(&conn, &github, false, NOW).unwrap());
        assert_eq!(names(&conn), [""; 0]);
    }

    /// A value that has grown past the shortest that is looked for is no
    /// longer marked, once it has run; and one that shrank is (rule 5).
    #[test]
    fn a_run_says_again_whether_the_value_is_short() {
        let conn = db();
        adds(&conn, "pin", NOW);
        let short = || of(&conn, &name("pin")).unwrap().unwrap().short;
        assert!(!short());
        assert!(ran(&conn, &name("pin"), true, NOW).unwrap());
        assert!(short());
        assert!(ran(&conn, &name("pin"), false, NOW).unwrap());
        assert!(!short());
    }

    /// 128 names are kept, and no more; one that was deleted does not
    /// count, and one that is there can be set again (rule 1).
    #[test]
    fn a_device_keeps_128_names() {
        let conn = db();
        for n in 0..SECRETS_MAX {
            adds(&conn, &format!("n{n}"), NOW);
        }
        let (more, n5) = (name("one-more"), at("n5"));
        let add = |name: &SecretName, over| add(&conn, name, &at("x"), over, false, NOW).unwrap();
        assert_eq!(add(&more, None), Done::NoRoom);
        assert_eq!(add(&name("n5"), Some(&n5)), Done::Yes);
        assert_eq!(remove(&conn, &name("n7")).unwrap(), Done::Yes);
        assert_eq!(add(&more, None), Done::Yes);
        assert_eq!(names(&conn).len(), SECRETS_MAX);
    }

    /// Those that ran here come first, the latest first, then the newest;
    /// and past 128 a reader says how many it passed over (rules 1 and 6).
    #[test]
    fn those_that_ran_come_first_and_then_the_newest() {
        let conn = db();
        for (text, set) in [("a", 1), ("b", 3), ("c", 2), ("d", 3), ("e", 0)] {
            adds(&conn, text, NOW + set);
        }
        assert_eq!(names(&conn), ["b", "d", "c", "a", "e"]);
        ran(&conn, &name("e"), false, NOW + 10).unwrap();
        ran(&conn, &name("c"), false, NOW + 11).unwrap();
        assert_eq!(names(&conn), ["c", "e", "b", "d", "a"]);
        for n in 0..130 {
            write(&conn, &format!("n{n}"), &at("x").to_entry());
        }
        let listed = list(&conn).unwrap();
        assert_eq!((listed.secrets.len(), listed.passed_over), (SECRETS_MAX, 7));
        assert_eq!(listed.secrets[0].name, name("c"));
        assert_eq!(listed.secrets[1].name, name("e"));
    }

    /// A name of a form that this version does not know is listed as one,
    /// and is neither written over nor deleted. One whose entry is damaged
    /// is listed too, and may be both (rule 1).
    #[test]
    fn a_name_of_a_newer_form_is_not_written_over() {
        let conn = db();
        write(&conn, "newer", &[2, 0xff, 0]);
        let newer = name("newer");
        let kept = || of(&conn, &newer).unwrap().unwrap().kept;
        assert_eq!(kept(), Ok(Kept::Newer(2)));
        let to = at("x");
        assert_eq!(
            add(&conn, &newer, &to, None, false, NOW).unwrap(),
            Done::Newer
        );
        assert_eq!(
            add(&conn, &newer, &to, Some(&to), false, NOW).unwrap(),
            Done::Newer
        );
        assert_eq!(remove(&conn, &newer).unwrap(), Done::Newer);
        assert_eq!(kept(), Ok(Kept::Newer(2)));

        write(&conn, "damaged", b"\x01work\nsecret\n../x\ntoken\n");
        let damaged = name("damaged");
        let kept = of(&conn, &damaged).unwrap().unwrap().kept;
        assert_eq!(kept, Err(NotOfItsSet::Path));
        assert_eq!(names(&conn), ["damaged", "newer"]);
        assert_eq!(
            add(&conn, &damaged, &to, None, false, NOW).unwrap(),
            Done::Yes
        );
        write(&conn, "damaged", b"\x01");
        assert_eq!(remove(&conn, &damaged).unwrap(), Done::Yes);
    }

    /// The table takes no row that is no secret, whoever writes it.
    #[test]
    fn the_table_refuses_a_row_that_is_no_secret() {
        let conn = db();
        let insert = |values: &str| {
            let columns = "name, entry, set_at, short";
            conn.execute(
                &format!("INSERT INTO secrets ({columns}) VALUES ({values})"),
                [],
            )
        };
        assert!(insert("'a', X'01', 1, 0").is_ok());
        for bad in [
            "'', X'01', 1, 0",
            "X'61', X'01', 1, 0",
            "'b', X'', 1, 0",
            "'b', 'text', 1, 0",
            "'b', X'01', 'then', 0",
            "'b', X'01', 1, 2",
            "'b', X'01', NULL, 0",
        ] {
            assert!(insert(bad).is_err(), "{bad}");
        }
        assert!(insert(&format!("'{}', X'01', 1, 0", "a".repeat(65))).is_err());
        assert!(insert(&format!("'{}', X'01', 1, 0", "a".repeat(64))).is_ok());
    }
}
