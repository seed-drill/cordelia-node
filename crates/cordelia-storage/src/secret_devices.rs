//! What a device keeps for when another one of its person's is removed
//! (decision 2026-12-22 (secrets), rule 9).
//!
//! - **What each device used at a vault** (`secret_devices`, [`all`]): its logins
//!   and the names that ran on it, as they were first seen. So a thief who writes
//!   its word again before the removal hides nothing that this device saw.
//! - **The latest word of each other device** (`secret_words`, [`words`]), as it
//!   is: that there is one says that the device used secrets, whatever it says.
//! - **Each place that a name was seen to stand for** (`secret_places`,
//!   [`places`]), with who signed that. So a name that a thief deletes, or points
//!   elsewhere, is still known by where its value is.
//!
//! **A key pushes out only what it wrote itself**, in each of the three.
//! Nothing of it is sent to anyone.
//!
//! Every part is of its set where it comes in, by its type, and where it is
//! read here: it goes into a list that a person acts on.

use rusqlite::{Connection, Row, params};

use cordelia_core::CordeliaError;
use cordelia_core::protocol::{
    SECRET_DEVICE_ACCESSORS_MAX, SECRET_DEVICE_VAULTS_MAX, SECRET_PLACES_PER_KEY, SECRETS_HELD_MAX,
    SECRETS_MAX,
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

/// Keep that `device` used `used` at `vault`, seen at `now`. **What was seen
/// first stays:** where it is kept already nothing changes, and past a bound it
/// is not kept. Returns whether it is new.
///
/// Of one device: of its word at most SECRET_DEVICE_VAULTS_MAX vaults, and at
/// most SECRETS_MAX names of each kind. At each vault its first
/// SECRET_DEVICE_ACCESSORS_MAX logins, and as many of the last: the first since no
/// later one pushes them out, and the last since one of those works.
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
        "SELECT COUNT(DISTINCT vault) FROM secret_devices
         WHERE device = ?1 AND vault != ?2 AND kind != 'not_copied'",
        &[&key, &at],
    )?;
    let of_its_kind = count(
        "SELECT COUNT(*) FROM secret_devices
         WHERE device = ?1 AND kind = ?3 AND (?3 != 'login' OR vault = ?2)",
        &[&key, &at, &kind],
    )?;
    let is_a_login = matches!(used, Used::Login { .. });
    let of_its_word = !matches!(used, Used::NotCopied { .. });
    if of_its_word && other_vaults >= SECRET_DEVICE_VAULTS_MAX
        || !is_a_login && of_its_kind >= SECRETS_MAX
    {
        return Ok(false);
    }
    let new = conn.execute(
        "INSERT OR IGNORE INTO secret_devices (device, vault, kind, part, ends, entry, seen_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![key, at, kind, part, ends, entry, now],
    );
    let new = new.map_err(storage)? > 0;
    if new && is_a_login {
        conn.execute(
            "DELETE FROM secret_devices WHERE device = ?1 AND vault = ?2 AND kind = 'login'
                 AND part NOT IN (
                     SELECT part FROM secret_devices
                     WHERE device = ?1 AND vault = ?2 AND kind = 'login'
                     ORDER BY seen_at, part LIMIT ?3)
                 AND part NOT IN (
                     SELECT part FROM secret_devices
                     WHERE device = ?1 AND vault = ?2 AND kind = 'login'
                     ORDER BY seen_at DESC, part DESC LIMIT ?3)",
            params![key, at, SECRET_DEVICE_ACCESSORS_MAX],
        )
        .map_err(storage)?;
    }
    Ok(new)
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

/// The latest word of another device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Word {
    pub device: [u8; 32],
    /// Its bytes: none for one that was deleted.
    pub word: Vec<u8>,
    /// When this device took it, in seconds.
    pub at: i64,
    /// When this device applied the removal of that one, in seconds.
    pub removed: Option<i64>,
}

/// `word` is the latest word of `device`, taken at `now`.
pub fn keep_word(
    conn: &Connection,
    device: &[u8; 32],
    word: &[u8],
    now: i64,
) -> Result<(), CordeliaError> {
    conn.execute(
        "INSERT INTO secret_words (device, word, seen_at) VALUES (?1, ?2, ?3)
         ON CONFLICT (device) DO UPDATE SET word = excluded.word, seen_at = excluded.seen_at",
        params![device.as_slice(), word, now],
    )
    .map(|_| ())
    .map_err(storage)
}

/// This device applied at `now` that `devices` are removed: noted with the word of
/// each that has one.
pub fn removed(conn: &Connection, devices: &[[u8; 32]], now: i64) -> Result<(), CordeliaError> {
    for device in devices {
        conn.execute(
            "UPDATE secret_words SET removed_at = ?2 WHERE device = ?1",
            params![device.as_slice(), now],
        )
        .map_err(storage)?;
    }
    Ok(())
}

/// The latest word of each other device that ever had one.
pub fn words(conn: &Connection) -> Result<Vec<Word>, CordeliaError> {
    let mut rows = conn
        .prepare("SELECT device, word, seen_at, removed_at FROM secret_words ORDER BY device")
        .map_err(storage)?;
    let rows = rows.query_map([], |row| {
        Ok(Word {
            device: row.get(0)?,
            word: row.get(1)?,
            at: row.get(2)?,
            removed: row.get(3)?,
        })
    });
    let rows = rows.map_err(storage)?;
    rows.collect::<Result<_, _>>().map_err(storage)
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
    /// When this device first saw it so, in seconds.
    pub at: i64,
}

/// This device saw at `now` that `by` signed `name` as `entry`, the bytes of a
/// reference, which it has `through` those keys. One that `by` set itself is the
/// last of its places, also where it had the name stand there before.
///
/// **Of each name the first place of each key is kept, and the last
/// SECRET_PLACES_PER_KEY, and of each key at most SECRETS_HELD_MAX:** whoever
/// writes more pushes out what it wrote itself, and nothing of another's.
pub fn saw_place(
    conn: &Connection,
    name: &SecretName,
    entry: &[u8],
    by: &[u8; 32],
    through: &[[u8; 16]],
    now: i64,
) -> Result<(), CordeliaError> {
    let (name, by) = (name.as_str(), by.as_slice());
    let again = match through.len() {
        1 => {
            "DO UPDATE SET through = excluded.through,
                 id = (SELECT MAX(id) + 1 FROM secret_places)"
        }
        _ => "DO NOTHING",
    };
    conn.execute(
        &format!(
            "INSERT INTO secret_places (name, signer, entry, through, seen_at)
             VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT (name, signer, entry) {again}"
        ),
        params![name, by, entry, through.concat(), now],
    )
    .map_err(storage)?;
    conn.execute(
        "DELETE FROM secret_places WHERE name = ?1 AND signer = ?2
             AND id NOT IN (
                 SELECT id FROM secret_places WHERE name = ?1 AND signer = ?2
                 ORDER BY id DESC LIMIT ?3)
             AND id != (
                 SELECT id FROM secret_places WHERE name = ?1 AND signer = ?2
                 ORDER BY seen_at, id LIMIT 1)",
        params![name, by, SECRET_PLACES_PER_KEY],
    )
    .map_err(storage)?;
    conn.execute(
        "DELETE FROM secret_places WHERE signer = ?1 AND id NOT IN (
             SELECT id FROM secret_places WHERE signer = ?1 ORDER BY id DESC LIMIT ?2)",
        params![by, SECRETS_HELD_MAX],
    )
    .map(|_| ())
    .map_err(storage)
}

/// Every place that is kept, those seen first first, but for one that its key set
/// again since. A row with a part outside its set is passed over.
pub fn places(conn: &Connection) -> Result<Vec<Place>, CordeliaError> {
    let mut rows = conn
        .prepare("SELECT name, entry, signer, through, seen_at FROM secret_places ORDER BY id")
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
            at: row.get(4)?,
        }))
    });
    let mut places = Vec::new();
    for row in rows.map_err(storage)? {
        places.extend(row.map_err(storage)?);
    }
    Ok(places)
}

/// Keep nothing of any other device, and no place: this one leaves its phrase,
/// and they are another person's. Its own logins it keeps.
pub fn forget_others(conn: &Connection) -> Result<(), CordeliaError> {
    conn.execute_batch(
        "DELETE FROM secret_devices WHERE device != X'';
         DELETE FROM secret_words;
         DELETE FROM secret_places;",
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

        // Its logins go once they ended.
        drop_ended(&conn, Some(&PHONE), NOW + 8).unwrap();
        assert_eq!(accessors(&conn).len(), 2);
        drop_ended(&conn, Some(&PHONE), NOW + 9).unwrap();
        assert_eq!(accessors(&conn), [("Abc.1-2".into(), 5)]);
        keep_word(&conn, &PHONE, b"\x01one", NOW).unwrap();
        saw_place(&conn, &name("a"), &to("a"), &PHONE, &[[7; 16]], NOW).unwrap();
        forget_others(&conn).unwrap();
        assert_eq!(all(&conn).unwrap(), is[..1]);
        assert!(words(&conn).unwrap().is_empty() && places(&conn).unwrap().is_empty());
    }

    /// The bytes of a reference to `path` in the vault `work`.
    fn to(path: &str) -> Vec<u8> {
        let to = Reference::of("work", "secret", path, "token").unwrap();
        to.to_entry()
    }

    /// The latest word of a device stands in the place of the one before, an
    /// empty one too: that there is one is what counts.
    #[test]
    fn the_latest_word_of_a_device_is_kept_as_it_is() {
        let conn = db();
        keep_word(&conn, &PHONE, b"\x01vault work\n", NOW).unwrap();
        keep_word(&conn, &PHONE, b"", NOW + 1).unwrap();
        let mut is = Word {
            device: PHONE,
            word: Vec::new(),
            at: NOW + 1,
            removed: None,
        };
        assert_eq!(words(&conn).unwrap(), std::slice::from_ref(&is));
        // The time of its removal stands beside it, and of one with no word none.
        removed(&conn, &[PHONE, [8; 32]], NOW + 2).unwrap();
        is.removed = Some(NOW + 2);
        assert_eq!(words(&conn).unwrap(), [is]);
    }

    /// **A key pushes out only its own places.** Of each name the first and the
    /// last few of each key stay, and a flood of names by one key pushes out what it
    /// wrote itself. A place that a key brings along again is as it was, and one that
    /// it sets again is its last.
    #[test]
    fn a_key_pushes_out_only_the_places_that_it_wrote() {
        let conn = db();
        let thief = [8; 32];
        let github = name("github");
        let through = [[7; 16], [9; 16]];
        saw_place(&conn, &github, &to("a"), &PHONE, &through, NOW).unwrap();
        saw_place(&conn, &github, &to("a"), &PHONE, &through[..1], NOW + 1).unwrap();
        saw_place(&conn, &github, &to("b"), &PHONE, &through[..1], NOW + 2).unwrap();
        saw_place(&conn, &github, &to("a"), &PHONE, &through, NOW + 3).unwrap();
        let paths = || -> Vec<String> {
            let kept = places(&conn).unwrap().into_iter();
            kept.map(|place| place.to.path().to_string()).collect()
        };
        assert_eq!(paths(), ["a", "b"], "it only brought it along");
        saw_place(&conn, &github, &to("a"), &PHONE, &through[..1], NOW + 4).unwrap();
        assert_eq!(paths(), ["b", "a"]);
        conn.execute("DELETE FROM secret_places WHERE entry = ?1", [to("b")])
            .unwrap();
        let first = Place {
            name: github.clone(),
            to: Reference::of("work", "secret", "a", "token").unwrap(),
            by: PHONE,
            through: through[..1].to_vec(),
            at: NOW,
        };
        assert_eq!(places(&conn).unwrap(), std::slice::from_ref(&first));
        for n in 0..SECRET_PLACES_PER_KEY + 3 {
            let to = to(&format!("p{n}"));
            saw_place(&conn, &github, &to, &thief, &[[8; 16]], NOW).unwrap();
        }
        let kept = places(&conn).unwrap();
        assert_eq!(kept.len(), 1 + 1 + SECRET_PLACES_PER_KEY);
        assert_eq!(kept[0], first);
        assert_eq!(paths(), ["a", "p0", "p3", "p4", "p5", "p6"]);
        for n in 0..SECRETS_HELD_MAX + 10 {
            let planted = name(&format!("n{n}"));
            saw_place(&conn, &planted, &to("x"), &thief, &[[8; 16]], NOW).unwrap();
        }
        let kept = places(&conn).unwrap();
        assert_eq!(kept.len(), 1 + SECRETS_HELD_MAX);
        assert_eq!(kept[0], first);
        assert_eq!(kept[1].name, name("n10"));
    }

    /// Past a bound nothing more is kept of a device, and nothing goes: one that
    /// writes more names or vaults pushes out nothing that was seen. Of its logins
    /// the first stay, and the last. The bounds are each device's own.
    #[test]
    fn a_device_that_writes_more_pushes_out_nothing() {
        let conn = db();
        let work = vault("work");
        let keeps = |device: &[u8; 32], at: &VaultName, used: Used| {
            keep(&conn, Some(device), at, &used, NOW).unwrap()
        };
        let most = SECRET_DEVICE_ACCESSORS_MAX;
        for n in 0..5 * most {
            let one = login(&format!("a{n:02}"), NOW);
            assert!(keep(&conn, Some(&PHONE), &work, &one, NOW + n as i64).unwrap());
        }
        let first_and_last = (0..most).chain(4 * most..5 * most);
        let first_and_last: Vec<_> = first_and_last.map(|n| (format!("a{n:02}"), NOW)).collect();
        assert_eq!(accessors(&conn), first_and_last);
        for n in 0..SECRETS_MAX + 3 {
            // The names are counted over every vault together.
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
            let row = format!("{n}, '{called}', zeroblob(32), {entry}, zeroblob(16), 1");
            let row = format!("INSERT INTO secret_places VALUES ({row})");
            conn.execute(&row, []).unwrap();
        }
        assert!(places(&conn).unwrap().is_empty());
    }
}
