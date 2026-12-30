//! What a device keeps of what each of its person's devices used at a vault,
//! for when that one is removed (decision 2026-12-22 (secrets), rule 9): its
//! logins, the names that ran on it, and the names that it set last.
//!
//! What another device says of itself is kept **as it was first seen, until
//! what its removal asks is done.** So a thief who writes its word again before
//! the removal hides nothing that this device saw.
//!
//! Every part is of its set where it comes in, by its type, and where it is
//! read here: it goes into a list that a person acts on.

use rusqlite::{Connection, Row, params};

use cordelia_core::CordeliaError;
use cordelia_core::protocol::{SECRET_DEVICE_ACCESSORS_MAX, SECRET_DEVICE_VAULTS_MAX, SECRETS_MAX};
use cordelia_core::secrets::{SecretName, VaultName, is_an_accessor};

fn storage(e: rusqlite::Error) -> CordeliaError {
    CordeliaError::Storage(e.to_string())
}

/// One thing that a device used at a vault.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Used {
    /// A login, by its accessor, and when it ends, in seconds.
    Login { accessor: String, ends: i64 },
    /// A name that ran on it, with a value from there.
    Ran(SecretName),
    /// A name that it was the last to set, before it was removed, and the bytes
    /// of the entry that it set.
    Set { name: SecretName, entry: Vec<u8> },
    /// The same, which a recovery did not copy in.
    NotCopied { name: SecretName, entry: Vec<u8> },
    /// A login that nothing is known of: its own word was there, and said
    /// nothing any more.
    MayHaveLogin,
}

/// The kinds of [`Used`], as the table has them.
const LOGIN: &str = "login";
const RAN: &str = "ran";
const SET: &str = "set";
const NOT_COPIED: &str = "not_copied";
const MAY_HAVE_LOGIN: &str = "may_have_login";

impl Used {
    /// Its kind, the part that names it, and the two that only some have.
    fn columns(&self) -> (&'static str, &str, Option<i64>, Option<&[u8]>) {
        match self {
            Self::Login { accessor, ends } => (LOGIN, accessor, Some(*ends), None),
            Self::Ran(name) => (RAN, name.as_str(), None, None),
            Self::Set { name, entry } => (SET, name.as_str(), None, Some(entry)),
            Self::NotCopied { name, entry } => (NOT_COPIED, name.as_str(), None, Some(entry)),
            Self::MayHaveLogin => (MAY_HAVE_LOGIN, "", None, None),
        }
    }

    fn read(kind: &str, part: String, ends: Option<i64>, entry: Option<Vec<u8>>) -> Option<Self> {
        let name = || SecretName::of(&part).ok();
        Some(match kind {
            LOGIN if is_an_accessor(&part) => Self::Login {
                ends: ends?,
                accessor: part,
            },
            RAN => Self::Ran(name()?),
            SET => Self::Set {
                name: name()?,
                entry: entry?,
            },
            NOT_COPIED => Self::NotCopied {
                name: name()?,
                entry: entry?,
            },
            MAY_HAVE_LOGIN => Self::MayHaveLogin,
            _ => return None,
        })
    }
}

/// What a device used at one vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kept {
    /// The device's key: `None` for this device.
    pub device: Option<[u8; 32]>,
    pub vault: VaultName,
    pub used: Used,
    /// When this device first saw it, in seconds.
    pub at: i64,
}

/// A device as the table has it: no bytes for this one.
fn bytes_of(device: Option<&[u8; 32]>) -> &[u8] {
    device.map_or(&[], |key| key.as_slice())
}

/// Keep that `device` used `used` at `vault`, seen at `now`. **What was seen
/// first stays:** where it is kept already nothing changes, and past a bound it
/// is not kept. Returns whether it is new.
///
/// Of one device: at most SECRET_DEVICE_VAULTS_MAX vaults, at each at most
/// SECRET_DEVICE_ACCESSORS_MAX logins, and at most SECRETS_MAX names of each
/// kind.
pub fn keep(
    conn: &Connection,
    device: Option<&[u8; 32]>,
    vault: &VaultName,
    used: &Used,
    now: i64,
) -> Result<bool, CordeliaError> {
    let (kind, part, ends, entry) = used.columns();
    let count = |sql: &str, params: &[&dyn rusqlite::ToSql]| {
        let count = conn.query_row(sql, params, |row| row.get::<_, usize>(0));
        count.map_err(storage)
    };
    let (key, at) = (bytes_of(device), vault.as_str());
    let other_vaults = count(
        "SELECT COUNT(DISTINCT vault) FROM secret_devices WHERE device = ?1 AND vault != ?2",
        &[&key, &at],
    )?;
    let of_its_kind = count(
        "SELECT COUNT(*) FROM secret_devices
         WHERE device = ?1 AND kind = ?3 AND (?3 != 'login' OR vault = ?2)",
        &[&key, &at, &kind],
    )?;
    let most = match used {
        Used::Login { .. } => SECRET_DEVICE_ACCESSORS_MAX,
        _ => SECRETS_MAX,
    };
    if other_vaults >= SECRET_DEVICE_VAULTS_MAX || of_its_kind >= most {
        return Ok(false);
    }
    conn.execute(
        "INSERT OR IGNORE INTO secret_devices (device, vault, kind, part, ends, entry, seen_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![key, at, kind, part, ends, entry, now],
    )
    .map(|rows| rows > 0)
    .map_err(storage)
}

fn kept_of(row: &Row<'_>) -> rusqlite::Result<Option<Kept>> {
    let device: Vec<u8> = row.get(0)?;
    let (vault, kind): (String, String) = (row.get(1)?, row.get(2)?);
    let used = Used::read(&kind, row.get(3)?, row.get(4)?, row.get(5)?);
    let device = match device.is_empty() {
        true => None,
        false => match device.try_into() {
            Ok(key) => Some(key),
            Err(_) => return Ok(None),
        },
    };
    let (Ok(vault), Some(used)) = (VaultName::of(&vault), used) else {
        return Ok(None);
    };
    Ok(Some(Kept {
        device,
        vault,
        used,
        at: row.get(6)?,
    }))
}

/// Everything that is kept, of every device, in order of device, vault and
/// part. A row with a part outside its set is passed over.
pub fn all(conn: &Connection) -> Result<Vec<Kept>, CordeliaError> {
    let mut rows = conn
        .prepare(
            "SELECT device, vault, kind, part, ends, entry, seen_at FROM secret_devices
             ORDER BY device, vault, kind, part",
        )
        .map_err(storage)?;
    let rows = rows.query_map([], kept_of).map_err(storage)?;
    let mut all = Vec::new();
    for row in rows {
        all.extend(row.map_err(storage)?);
    }
    Ok(all)
}

/// Each other device that something is kept of, with each vault that it is of.
pub fn others(conn: &Connection) -> Result<Vec<([u8; 32], VaultName)>, CordeliaError> {
    let mut rows = conn
        .prepare("SELECT DISTINCT device, vault FROM secret_devices WHERE length(device) = 32")
        .map_err(storage)?;
    let rows = rows
        .query_map([], |row| {
            Ok((row.get::<_, [u8; 32]>(0)?, row.get::<_, String>(1)?))
        })
        .map_err(storage)?;
    let mut others = Vec::new();
    for row in rows {
        let (device, vault) = row.map_err(storage)?;
        others.extend(VaultName::of(&vault).ok().map(|vault| (device, vault)));
    }
    Ok(others)
}

/// Drop each login of `device` that has ended by `now`, by the end that was
/// first seen with it.
pub fn drop_ended(
    conn: &Connection,
    device: Option<&[u8; 32]>,
    now: i64,
) -> Result<(), CordeliaError> {
    conn.execute(
        "DELETE FROM secret_devices WHERE device = ?1 AND kind = 'login' AND ends <= ?2",
        params![bytes_of(device), now],
    )
    .map(|_| ())
    .map_err(storage)
}

/// This device has a login to `vault`: keep it, with the end that was first
/// seen. Its ended logins go, and of the rest its latest stay, as many as its
/// word has.
pub fn keep_own_login(
    conn: &Connection,
    vault: &VaultName,
    accessor: &str,
    ends: i64,
    now: i64,
) -> Result<(), CordeliaError> {
    drop_ended(conn, None, now)?;
    conn.execute(
        "INSERT OR IGNORE INTO secret_devices (device, vault, kind, part, ends, seen_at)
         VALUES (X'', ?1, 'login', ?2, ?3, ?4)",
        params![vault.as_str(), accessor, ends, now],
    )
    .map_err(storage)?;
    conn.execute(
        "DELETE FROM secret_devices WHERE device = X'' AND vault = ?1 AND kind = 'login'
             AND part NOT IN (
                 SELECT part FROM secret_devices
                 WHERE device = X'' AND vault = ?1 AND kind = 'login'
                 ORDER BY seen_at DESC, part LIMIT ?2)",
        params![vault.as_str(), SECRET_DEVICE_ACCESSORS_MAX],
    )
    .map(|_| ())
    .map_err(storage)
}

/// Keep nothing more of what `device` used at `vault`.
pub fn forget(
    conn: &Connection,
    device: &[u8; 32],
    vault: &VaultName,
) -> Result<(), CordeliaError> {
    conn.execute(
        "DELETE FROM secret_devices WHERE device = ?1 AND vault = ?2",
        params![device.as_slice(), vault.as_str()],
    )
    .map(|_| ())
    .map_err(storage)
}

/// Keep nothing of any other device: this one leaves its phrase, and they are
/// another person's. Its own logins it keeps.
pub fn forget_others(conn: &Connection) -> Result<(), CordeliaError> {
    conn.execute("DELETE FROM secret_devices WHERE device != X''", [])
        .map(|_| ())
        .map_err(storage)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000;
    const PHONE: [u8; 32] = [7; 32];

    fn db() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        crate::schema::init_db(&conn).unwrap();
        conn
    }

    fn vault(text: &str) -> VaultName {
        VaultName::of(text).unwrap()
    }

    fn name(text: &str) -> SecretName {
        SecretName::of(text).unwrap()
    }

    fn login(accessor: &str, ends: i64) -> Used {
        Used::Login {
            accessor: accessor.into(),
            ends,
        }
    }

    fn accessors(conn: &Connection) -> Vec<(String, i64)> {
        let all = all(conn).unwrap().into_iter();
        all.filter_map(|kept| match kept.used {
            Used::Login { accessor, ends } => Some((accessor, ends)),
            _ => None,
        })
        .collect()
    }

    /// What is seen first stays, each part with what was first seen beside it,
    /// and each kind reads back as it was kept.
    #[test]
    fn what_was_seen_first_stays() {
        let conn = db();
        let work = vault("work");
        let each = [
            login("Abc.1-2", NOW + 9),
            Used::MayHaveLogin,
            Used::NotCopied {
                name: name("c"),
                entry: vec![1, 2],
            },
            Used::Ran(name("a")),
            Used::Set {
                name: name("b"),
                entry: vec![3],
            },
        ];
        for used in &each {
            assert!(keep(&conn, Some(&PHONE), &work, used, NOW).unwrap());
            assert!(!keep(&conn, Some(&PHONE), &work, used, NOW + 1).unwrap());
        }
        let again = login("Abc.1-2", 5);
        assert!(!keep(&conn, Some(&PHONE), &work, &again, NOW + 1).unwrap());
        assert!(keep(&conn, None, &work, &again, NOW + 1).unwrap());
        let kept = |device, used: &Used, at| Kept {
            device,
            vault: work.clone(),
            used: used.clone(),
            at,
        };
        let mut is = vec![kept(None, &again, NOW + 1)];
        is.extend(each.iter().map(|used| kept(Some(PHONE), used, NOW)));
        assert_eq!(all(&conn).unwrap(), is);
        assert_eq!(others(&conn).unwrap(), [(PHONE, work.clone())]);

        // Its logins go once they ended, and it goes vault by vault.
        drop_ended(&conn, Some(&PHONE), NOW + 8).unwrap();
        assert_eq!(accessors(&conn).len(), 2);
        drop_ended(&conn, Some(&PHONE), NOW + 9).unwrap();
        assert_eq!(accessors(&conn), [("Abc.1-2".into(), 5)]);
        let home = vault("home");
        keep(&conn, Some(&PHONE), &home, &each[3], NOW).unwrap();
        forget(&conn, &PHONE, &work).unwrap();
        assert_eq!(others(&conn).unwrap(), [(PHONE, home)]);
        forget_others(&conn).unwrap();
        assert_eq!(all(&conn).unwrap(), is[..1]);
    }

    /// Past a bound nothing more is kept of a device, and nothing goes: one that
    /// writes more names, logins or vaults pushes out nothing that was seen. The
    /// bounds are each device's own.
    #[test]
    fn a_device_that_writes_more_pushes_out_nothing() {
        let conn = db();
        let work = vault("work");
        let keeps = |device: &[u8; 32], at: &VaultName, used: Used| {
            keep(&conn, Some(device), at, &used, NOW).unwrap()
        };
        for n in 0..SECRET_DEVICE_ACCESSORS_MAX + 3 {
            let new = keeps(&PHONE, &work, login(&format!("a{n}"), NOW));
            assert_eq!(new, n < SECRET_DEVICE_ACCESSORS_MAX, "{n}");
        }
        for n in 0..SECRETS_MAX + 3 {
            // Over every vault together.
            let at = if n % 2 == 0 { &work } else { &vault("v1") };
            let new = keeps(&PHONE, at, Used::Ran(name(&format!("n{n}"))));
            assert_eq!(new, n < SECRETS_MAX, "{n}");
        }
        for n in 2..SECRET_DEVICE_VAULTS_MAX + 3 {
            let new = keeps(&PHONE, &vault(&format!("v{n}")), login("b", NOW));
            assert_eq!(new, n < SECRET_DEVICE_VAULTS_MAX, "{n}");
        }
        assert!(keeps(&PHONE, &vault("v2"), login("c", NOW)));
        assert!(keeps(&[8; 32], &work, login("a", NOW)));
        assert!(keeps(&[8; 32], &work, Used::Ran(name("a"))));
    }

    /// This device's latest logins stay, each once and with its first end, and
    /// one that has ended goes.
    #[test]
    fn this_devices_latest_logins_stay() {
        let conn = db();
        let work = vault("work");
        for n in 0..40 {
            let (one, ends) = (format!("a{n:02}"), NOW + 100 + n);
            for ends in [ends, ends + 5] {
                keep_own_login(&conn, &work, &one, ends, NOW + n).unwrap();
            }
        }
        let last = |from: i64| -> Vec<(String, i64)> {
            (from..40)
                .map(|n| (format!("a{n:02}"), NOW + 100 + n))
                .collect()
        };
        assert_eq!(accessors(&conn), last(24));
        keep_own_login(&conn, &work, "a39", 0, NOW + 130).unwrap();
        assert_eq!(accessors(&conn), last(31));
    }

    /// The table takes no row of another form, and one with a part outside its
    /// set is passed over, whoever wrote it.
    #[test]
    fn a_part_outside_its_set_is_never_read() {
        let conn = db();
        let insert = |values: &str| {
            conn.execute(&format!("INSERT INTO secret_devices VALUES ({values})"), [])
        };
        for bad in [
            "zeroblob(31), 'v', 'ran', 'a', NULL, NULL, 1",
            "zeroblob(32), 'v', 'else', 'a', NULL, NULL, 1",
            "zeroblob(32), 'v', 'login', 'a', NULL, NULL, 1",
            "zeroblob(32), 'v', 'ran', 'a', 5, NULL, 1",
            "zeroblob(32), 'v', 'set', 'a', NULL, NULL, 1",
            "zeroblob(32), 'v', 'ran', 'a', NULL, X'01', 1",
            "zeroblob(32), 'v', 'ran', 'a', NULL, NULL, 'then'",
        ] {
            assert!(insert(bad).is_err(), "{bad}");
        }
        for odd in [
            "zeroblob(32), 'V/1', 'ran', 'a', NULL, NULL, 1",
            "zeroblob(32), 'v', 'ran', 'A name', NULL, NULL, 1",
            "zeroblob(32), 'v', 'login', '-x; rm', 5, NULL, 1",
        ] {
            insert(odd).unwrap();
        }
        assert!(all(&conn).unwrap().is_empty());
    }
}
