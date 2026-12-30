//! What a device keeps for when another one of its person's is removed
//! (decision 2026-12-22 (secrets), rule 9).
//!
//! - **That a device had a word** (`secret_words`): so it used secrets, whatever
//!   it said.
//! - **What it used at a vault** (`secret_devices`): its logins and the names that
//!   ran on it.
//! - **Each place that a name was seen to stand for** (`secret_places`), with who
//!   signed that. So a name that a thief deletes, or points elsewhere, is still
//!   known by where its value is.
//! - **Of whom this device reminds the person** (`secret_reminders`): each device
//!   that they removed here, until they say that all is done.
//!
//! **What was seen first stays.** A thief comes after the person, so where a bound
//! is met the later one is not noted, and [`is_full`] says so. Nothing of it is sent
//! to anyone.
//!
//! Every part is of its set where it comes in, by its type, and where it is
//! read here: it goes into a list that a person acts on.

use rusqlite::{Connection, Row, params};

use cordelia_core::CordeliaError;
use cordelia_core::protocol::{
    SECRET_DEVICE_ACCESSORS_MAX, SECRET_DEVICE_VAULTS_MAX, SECRET_LOGINS_SEEN_MAX,
    SECRET_PLACES_SEEN_MAX, SECRETS_MAX,
};
use cordelia_core::secrets::{Kept as Points, Reference, SecretName, VaultName, is_an_accessor};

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
    /// A name that it alone had, and that a recovery did not copy in, with the
    /// bytes of its entry.
    NotCopied { name: SecretName, entry: Vec<u8> },
}

/// The kinds of [`Used`], as the table has them.
const LOGIN: &str = "login";
const RAN: &str = "ran";
const NOT_COPIED: &str = "not_copied";

impl Used {
    /// Its kind, the part that names it, and the two that only some have.
    fn columns(&self) -> (&'static str, &str, Option<i64>, Option<&[u8]>) {
        match self {
            Self::Login { accessor, ends } => (LOGIN, accessor, Some(*ends), None),
            Self::Ran(name) => (RAN, name.as_str(), None, None),
            Self::NotCopied { name, entry } => (NOT_COPIED, name.as_str(), None, Some(entry)),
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
            NOT_COPIED => Self::NotCopied {
                name: name()?,
                entry: entry?,
            },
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

/// Keep that `device` used `used` at `vault`, seen at `now`. What is kept already
/// stays as it was first seen, and past a bound nothing more is kept.
///
/// Of one device: SECRET_DEVICE_VAULTS_MAX vaults, SECRET_LOGINS_SEEN_MAX logins at
/// each, and SECRETS_MAX names of each kind.
pub fn keep(
    conn: &Connection,
    device: &[u8; 32],
    vault: &VaultName,
    used: &Used,
    now: i64,
) -> Result<(), CordeliaError> {
    let (kind, part, ends, entry) = used.columns();
    let most = match used {
        Used::Login { .. } => SECRET_LOGINS_SEEN_MAX,
        _ => SECRETS_MAX,
    };
    conn.execute(
        "INSERT OR IGNORE INTO secret_devices (device, vault, kind, part, ends, entry, seen_at)
         SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7
         WHERE ?8 > (SELECT COUNT(*) FROM secret_devices
                     WHERE device = ?1 AND kind = ?3 AND (?3 != 'login' OR vault = ?2))
           AND (?3 = 'not_copied' OR ?9 > (SELECT COUNT(DISTINCT vault) FROM secret_devices
                     WHERE device = ?1 AND vault != ?2 AND kind != 'not_copied'))",
        params![
            device.as_slice(),
            vault.as_str(),
            kind,
            part,
            ends,
            entry,
            now,
            most,
            SECRET_DEVICE_VAULTS_MAX
        ],
    )
    .map(|_| ())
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

/// Everything that is kept, of every device, what was seen first first. A row with a
/// part outside its set is passed over.
pub fn all(conn: &Connection) -> Result<Vec<Kept>, CordeliaError> {
    let mut rows = conn
        .prepare(
            "SELECT device, vault, kind, part, ends, entry, seen_at FROM secret_devices
             ORDER BY rowid",
        )
        .map_err(storage)?;
    let rows = rows.query_map([], kept_of).map_err(storage)?;
    let mut all = Vec::new();
    for row in rows {
        all.extend(row.map_err(storage)?);
    }
    Ok(all)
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

/// `device` had a word: what it says is kept apart.
pub fn had_a_word(conn: &Connection, device: &[u8; 32]) -> Result<(), CordeliaError> {
    conn.execute(
        "INSERT OR IGNORE INTO secret_words (device) VALUES (?1)",
        [device.as_slice()],
    )
    .map(|_| ())
    .map_err(storage)
}

fn devices(conn: &Connection, sql: &str) -> Result<Vec<[u8; 32]>, CordeliaError> {
    let mut rows = conn.prepare(sql).map_err(storage)?;
    let rows = rows.query_map([], |row| row.get(0)).map_err(storage)?;
    rows.collect::<Result<_, _>>().map_err(storage)
}

/// Each other device that ever had a word.
pub fn with_a_word(conn: &Connection) -> Result<Vec<[u8; 32]>, CordeliaError> {
    devices(conn, "SELECT device FROM secret_words ORDER BY device")
}

/// A device that the person removed on this one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reminder {
    pub device: [u8; 32],
    /// Whether a recovery took its word, as of one that is lost.
    pub taken: bool,
    /// Whether the person said that all is done, or there was nothing to do.
    pub done: bool,
}

/// The person removed a device on this one.
pub fn remind(conn: &Connection, of: &Reminder, now: i64) -> Result<(), CordeliaError> {
    conn.execute(
        "INSERT OR IGNORE INTO secret_reminders (device, taken, done_at) VALUES (?1, ?2, ?3)",
        params![of.device.as_slice(), of.taken, of.done.then_some(now)],
    )
    .map(|_| ())
    .map_err(storage)
}

/// Each device that the person removed on this one.
pub fn reminders(conn: &Connection) -> Result<Vec<Reminder>, CordeliaError> {
    let sql = "SELECT device, taken, done_at IS NOT NULL FROM secret_reminders ORDER BY device";
    let mut rows = conn.prepare(sql).map_err(storage)?;
    let rows = rows.query_map([], |row| {
        Ok(Reminder {
            device: row.get(0)?,
            taken: row.get(1)?,
            done: row.get(2)?,
        })
    });
    let rows = rows.map_err(storage)?;
    rows.collect::<Result<_, _>>().map_err(storage)
}

/// Those of whom the person is reminded: every status asks it, and nearly always
/// there is no row.
pub fn waits(conn: &Connection) -> Result<Vec<[u8; 32]>, CordeliaError> {
    let sql = "SELECT device FROM secret_reminders WHERE done_at IS NULL ORDER BY device";
    devices(conn, sql)
}

/// The person says that all is done for `device`.
pub fn done(conn: &Connection, device: &[u8; 32], now: i64) -> Result<(), CordeliaError> {
    conn.execute(
        "UPDATE secret_reminders SET done_at = ?2 WHERE device = ?1 AND done_at IS NULL",
        params![device.as_slice(), now],
    )
    .map(|_| ())
    .map_err(storage)
}

/// A place that a name was seen to stand for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    pub name: SecretName,
    pub to: Reference,
    /// The key that signed the entry.
    pub by: [u8; 32],
    /// Whom it came through, each by the first 16 bytes of its key: the signer,
    /// and then whoever it brought the same along from, back to the one that set
    /// it. What stands after a key is that key's word.
    pub through: Vec<[u8; 16]>,
}

/// This device saw that `by` signed `name` as `entry`, the bytes of a reference,
/// which it has `through` those keys. What is kept already stays as it was, and of
/// each key at most SECRET_PLACES_SEEN_MAX are kept.
pub fn saw_place(
    conn: &Connection,
    name: &SecretName,
    entry: &[u8],
    by: &[u8; 32],
    through: &[[u8; 16]],
) -> Result<(), CordeliaError> {
    conn.execute(
        "INSERT OR IGNORE INTO secret_places (name, signer, entry, through)
         SELECT ?1, ?2, ?3, ?4
         WHERE ?5 > (SELECT COUNT(*) FROM secret_places WHERE signer = ?2)",
        params![
            name.as_str(),
            by.as_slice(),
            entry,
            through.concat(),
            SECRET_PLACES_SEEN_MAX
        ],
    )
    .map(|_| ())
    .map_err(storage)
}

/// Every place that is kept, those seen first first. A row with a part outside its
/// set is passed over.
pub fn places(conn: &Connection) -> Result<Vec<Place>, CordeliaError> {
    let mut rows = conn
        .prepare("SELECT name, entry, signer, through FROM secret_places ORDER BY id")
        .map_err(storage)?;
    let rows = rows.query_map([], |row| {
        let (name, entry): (String, Vec<u8>) = (row.get(0)?, row.get(1)?);
        let through: Vec<u8> = row.get(3)?;
        let (Ok(name), Ok(Points::Vault(to))) = (SecretName::of(&name), Points::read(&entry))
        else {
            return Ok(None);
        };
        Ok(Some(Place {
            name,
            to,
            by: row.get(2)?,
            through: through.as_chunks::<16>().0.to_vec(),
        }))
    });
    let mut places = Vec::new();
    for row in rows.map_err(storage)? {
        places.extend(row.map_err(storage)?);
    }
    Ok(places)
}

/// Whether some device wrote as much as is kept of one: what came after that is not
/// noted, so a list can lack a vault, a login or a name.
pub fn is_full(conn: &Connection) -> Result<bool, CordeliaError> {
    conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM secret_places GROUP BY signer HAVING COUNT(*) >= ?1)
             OR EXISTS (SELECT 1 FROM secret_devices WHERE kind = 'login'
                        GROUP BY device, vault HAVING COUNT(*) >= ?2)
             OR EXISTS (SELECT 1 FROM secret_devices WHERE kind = 'ran'
                        GROUP BY device HAVING COUNT(*) >= ?3)
             OR EXISTS (SELECT 1 FROM secret_devices WHERE kind != 'not_copied' AND device != X''
                        GROUP BY device HAVING COUNT(DISTINCT vault) >= ?4)",
        params![
            SECRET_PLACES_SEEN_MAX,
            SECRET_LOGINS_SEEN_MAX,
            SECRETS_MAX,
            SECRET_DEVICE_VAULTS_MAX
        ],
        |row| row.get(0),
    )
    .map_err(storage)
}

/// Keep nothing of any other device, no place and no reminder: this one leaves its
/// phrase, and they are another person's. Its own logins it keeps.
pub fn forget_others(conn: &Connection) -> Result<(), CordeliaError> {
    conn.execute_batch(
        "DELETE FROM secret_devices WHERE device != X'';
         DELETE FROM secret_words;
         DELETE FROM secret_places;
         DELETE FROM secret_reminders;",
    )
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
    /// and each kind reads back as it was kept. A device that leaves its phrase
    /// keeps its own logins alone.
    #[test]
    fn what_was_seen_first_stays() {
        let conn = db();
        let work = vault("work");
        let each = [
            login("Abc.1-2", NOW + 9),
            Used::NotCopied {
                name: name("c"),
                entry: vec![1, 2],
            },
            Used::Ran(name("a")),
        ];
        for used in &each {
            keep(&conn, &PHONE, &work, used, NOW).unwrap();
            keep(&conn, &PHONE, &work, used, NOW + 1).unwrap();
        }
        keep(&conn, &PHONE, &work, &login("Abc.1-2", 5), NOW + 1).unwrap();
        keep_own_login(&conn, &work, "Abc.1-2", NOW + 5, NOW + 1).unwrap();
        let kept = |device, used: &Used, at| Kept {
            device,
            vault: work.clone(),
            used: used.clone(),
            at,
        };
        let its = each.iter().map(|used| kept(Some(PHONE), used, NOW));
        let mut is: Vec<Kept> = its.collect();
        is.push(kept(None, &login("Abc.1-2", NOW + 5), NOW + 1));
        assert_eq!(all(&conn).unwrap(), is);

        // Its logins go once they ended.
        drop_ended(&conn, Some(&PHONE), NOW + 8).unwrap();
        assert_eq!(accessors(&conn).len(), 2);
        drop_ended(&conn, Some(&PHONE), NOW + 9).unwrap();
        assert_eq!(accessors(&conn), [("Abc.1-2".into(), NOW + 5)]);
        had_a_word(&conn, &PHONE).unwrap();
        had_a_word(&conn, &PHONE).unwrap();
        assert_eq!(with_a_word(&conn).unwrap(), [PHONE]);
        saw_place(&conn, &name("a"), &to("a"), &PHONE, &[[7; 16]]).unwrap();
        remind(&conn, &reminder(false), NOW).unwrap();
        forget_others(&conn).unwrap();
        assert_eq!(all(&conn).unwrap(), is[3..]);
        assert!(with_a_word(&conn).unwrap().is_empty() && places(&conn).unwrap().is_empty());
        assert!(reminders(&conn).unwrap().is_empty());
    }

    /// The bytes of a reference to `path` in the vault `work`.
    fn to(path: &str) -> Vec<u8> {
        let to = Reference::of("work", "secret", path, "token").unwrap();
        to.to_entry()
    }

    fn reminder(done: bool) -> Reminder {
        Reminder {
            device: PHONE,
            taken: true,
            done,
        }
    }

    /// A reminder waits until the person says that all is done, and is done for good:
    /// the same device is not asked about again.
    #[test]
    fn a_reminder_ends_with_a_yes() {
        let conn = db();
        assert!(waits(&conn).unwrap().is_empty());
        remind(&conn, &reminder(false), NOW).unwrap();
        assert_eq!(waits(&conn).unwrap(), [PHONE]);
        done(&conn, &[8; 32], NOW).unwrap();
        assert_eq!(waits(&conn).unwrap(), [PHONE]);
        done(&conn, &PHONE, NOW).unwrap();
        remind(&conn, &reminder(false), NOW + 1).unwrap();
        assert!(waits(&conn).unwrap().is_empty());
        assert_eq!(reminders(&conn).unwrap(), [reminder(true)]);
    }

    /// **Nothing that comes later pushes out what was seen before,** whoever wrote
    /// it: past a bound the later one is not noted, and the list says that it can
    /// lack something. The bounds are each device's own.
    #[test]
    fn what_comes_later_pushes_out_nothing() {
        let (work, thief) = (vault("work"), [8; 32]);
        let conn = db();
        let seen = |n: usize| {
            let entry = to(&format!("p{n}"));
            saw_place(&conn, &name("github"), &entry, &PHONE, &[[7; 16], [9; 16]]).unwrap();
        };
        (0..SECRET_PLACES_SEEN_MAX - 1).for_each(seen);
        assert!(!is_full(&conn).unwrap());
        (0..SECRET_PLACES_SEEN_MAX + 5).for_each(seen);
        assert!(is_full(&conn).unwrap());
        saw_place(&conn, &name("a"), &to("a"), &thief, &[[8; 16]]).unwrap();
        // Set again by the same key, it stays as it was first seen.
        saw_place(&conn, &name("github"), &to("p0"), &PHONE, &[[7; 16]]).unwrap();
        let kept = places(&conn).unwrap();
        assert_eq!(kept.len(), SECRET_PLACES_SEEN_MAX + 1);
        assert_eq!(kept[0].to.path(), "p0");
        assert_eq!(
            (kept[0].by, &kept[0].through[..]),
            (PHONE, &[[7; 16], [9; 16]][..])
        );
        assert_eq!(kept[SECRET_PLACES_SEEN_MAX].by, thief);

        // Each other bound, alone.
        let keeps = |conn: &Connection, device: &[u8; 32], at: &VaultName, used: Used| {
            keep(conn, device, at, &used, NOW).unwrap();
        };
        let count = |conn: &Connection| all(conn).unwrap().len();
        let conn = db();
        for n in 0..SECRET_LOGINS_SEEN_MAX + 3 {
            assert_eq!(is_full(&conn).unwrap(), n >= SECRET_LOGINS_SEEN_MAX, "{n}");
            keeps(&conn, &PHONE, &work, login(&format!("a{n}"), NOW));
        }
        assert_eq!(count(&conn), SECRET_LOGINS_SEEN_MAX);
        keeps(&conn, &PHONE, &vault("home"), login("a", NOW));
        keeps(&conn, &thief, &work, login("a", NOW));
        assert_eq!(count(&conn), SECRET_LOGINS_SEEN_MAX + 2);

        let conn = db();
        for n in 0..SECRETS_MAX + 3 {
            assert_eq!(is_full(&conn).unwrap(), n >= SECRETS_MAX, "{n}");
            // Over every vault together.
            let at = if n % 2 == 0 { &work } else { &vault("v1") };
            keeps(&conn, &PHONE, at, Used::Ran(name(&format!("n{n}"))));
        }
        assert_eq!(count(&conn), SECRETS_MAX);

        let conn = db();
        for n in 0..SECRET_DEVICE_VAULTS_MAX + 3 {
            assert_eq!(
                is_full(&conn).unwrap(),
                n >= SECRET_DEVICE_VAULTS_MAX,
                "{n}"
            );
            keeps(&conn, &PHONE, &vault(&format!("v{n}")), login("b", NOW));
        }
        assert_eq!(count(&conn), SECRET_DEVICE_VAULTS_MAX);
        keeps(&conn, &PHONE, &vault("v2"), login("c", NOW));
        assert_eq!(count(&conn), SECRET_DEVICE_VAULTS_MAX + 1);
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
            "zeroblob(32), 'v', 'not_copied', 'a', NULL, NULL, 1",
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
        for (n, (called, entry)) in [("A name", "X'01'"), ("a", "X'02'"), ("a", "X'01'")]
            .into_iter()
            .enumerate()
        {
            let row = format!("{n}, '{called}', zeroblob(32), {entry}, zeroblob(16)");
            let row = format!("INSERT INTO secret_places VALUES ({row})");
            conn.execute(&row, []).unwrap();
        }
        assert!(places(&conn).unwrap().is_empty());
    }
}
