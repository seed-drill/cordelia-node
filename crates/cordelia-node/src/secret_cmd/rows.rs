//! What a command gives the node of a value that it read: the row that the
//! leak check knows the value by (decision 2026-12-22 (secrets), rule 7), and
//! never the value.
//!
//! The check's key is `check.key` in the folder of the logins, 32 random bytes
//! that the node makes as it starts. Nobody else makes one: a run whose key is
//! not the node's would give rows that find nothing, so the node says no to it.

use std::path::Path;

use cordelia_api::secrets::{RowOf, Rows};
use cordelia_crypto::leak::{CheckKey, Row};
use cordelia_storage::leaks::Whose;

use super::places::{NotRead, Places, read};
use super::refusal::Refusal;

/// The key, or that there is none: not yet, or one of another length.
fn key(places: &Places) -> Result<Option<CheckKey>, Refusal> {
    places.checked()?;
    let path = places.check_key();
    match read(&path) {
        Ok(bytes) => Ok(<[u8; 32]>::try_from(bytes.as_slice())
            .ok()
            .map(CheckKey::of)),
        Err(NotRead::NotThere) => Ok(None),
        Err(_) => Err(Refusal::NoFolder(path)),
    }
}

/// The key as the node has it from its start: made where there is none and
/// secrets are on. With them off, the check goes on by the key and the rows
/// that are there (rule 10).
pub fn key_at_start(data_dir: &Path, on: bool) -> anyhow::Result<Option<CheckKey>> {
    let places = Places::of(data_dir)?;
    match key(&places)? {
        None if on => {
            let made = cordelia_crypto::generate_psk()?;
            places.made()?;
            places.puts(&places.check_key(), &made)?;
            Ok(Some(CheckKey::of(made)))
        }
        kept => Ok(kept),
    }
}

/// The rows that a command gives.
pub struct Given {
    key: CheckKey,
    rows: Vec<RowOf>,
}

impl Given {
    /// None yet, to be made with this device's key. A device that has none is
    /// refused: the node could look for nothing.
    pub fn none(places: &Places) -> Result<Self, Refusal> {
        Ok(Self {
            key: key(places)?.ok_or(Refusal::NoCheckKey)?,
            rows: Vec::new(),
        })
    }

    /// Give the row of `value`. Whether it has one: a value of fewer than 8
    /// bytes is not looked for.
    pub fn has(&mut self, whose: &Whose, value: &[u8]) -> bool {
        let row = Row::of(&self.key, value);
        self.rows
            .extend(row.as_ref().map(|row| RowOf::of(whose, row)));
        row.is_some()
    }

    pub fn all(self) -> Rows {
        Rows {
            key: hex::encode(self.key.id()),
            rows: self.rows,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// The key is made once, by a node that starts with secrets on, and is
    /// this user's alone. A command makes none.
    #[test]
    fn the_key_is_made_once_by_a_node_with_secrets_on() {
        let dir = tempfile::tempdir().unwrap();
        let places = Places::of(dir.path()).unwrap();
        assert!(key_at_start(dir.path(), false).unwrap().is_none());
        assert!(matches!(Given::none(&places), Err(Refusal::NoCheckKey)));
        assert!(!places.folder().exists());

        let made = key_at_start(dir.path(), true).unwrap().unwrap().id();
        let mode = std::fs::metadata(places.check_key()).unwrap().permissions();
        assert_eq!(mode.mode() & 0o777, 0o600);
        for on in [true, false] {
            let again = key_at_start(dir.path(), on).unwrap().unwrap();
            assert_eq!(again.id(), made);
        }
        assert_eq!(Given::none(&places).unwrap().all().key, hex::encode(made));

        // One that was cut short is no key, and another is made in its place.
        std::fs::write(places.check_key(), [7; 31]).unwrap();
        assert!(matches!(Given::none(&places), Err(Refusal::NoCheckKey)));
        let another = key_at_start(dir.path(), true).unwrap().unwrap();
        assert_ne!(another.id(), made);
    }

    /// A key is not read out of a folder that is open to others, or through a
    /// link.
    #[test]
    fn a_key_that_others_could_have_put_there_is_not_used() {
        let dir = tempfile::tempdir().unwrap();
        let places = Places::of(dir.path()).unwrap();
        key_at_start(dir.path(), true).unwrap();
        let open = std::fs::Permissions::from_mode(0o755);
        std::fs::set_permissions(places.folder(), open).unwrap();
        assert!(key_at_start(dir.path(), true).is_err());
        assert!(Given::none(&places).is_err());
        let closed = std::fs::Permissions::from_mode(0o700);
        std::fs::set_permissions(places.folder(), closed).unwrap();
        let elsewhere = dir.path().join("elsewhere");
        std::fs::rename(places.check_key(), &elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, places.check_key()).unwrap();
        assert!(key_at_start(dir.path(), true).is_err());
        assert!(Given::none(&places).is_err());
    }

    /// What a command gives of a value has the value in no form, and says
    /// whether the value is looked for.
    #[test]
    fn what_is_given_is_not_the_value() {
        let dir = tempfile::tempdir().unwrap();
        key_at_start(dir.path(), true).unwrap();
        let places = Places::of(dir.path()).unwrap();
        let mut given = Given::none(&places).unwrap();
        let secret = Whose::read("github").unwrap();
        assert!(given.has(&secret, b"an-invented-value-to-look-for\n"));
        assert!(!given.has(&Whose::read("short").unwrap(), b" 7 bytes\n"));
        let all = serde_json::to_string(&given.all()).unwrap();
        assert!(
            all.contains("\"github\"") && !all.contains("short"),
            "{all}"
        );
        assert!(!all.contains("invented"), "{all}");
    }
}
