//! A secret's name, and the reference that it stands for (decision
//! 2026-12-22 (secrets), rule 1).
//!
//! **Nothing here holds a value.** A secret is a name, and a reference to a
//! value that lives in a vault: the vault's name, the mount, the path and
//! the field. A reference holds no address, no scheme, no token and no
//! command, so whoever writes one cannot choose a server.
//!
//! Each part is made only from the bytes of its set. So no part is read as
//! an option (none starts with `-`), as a second path (no `..`, no `//`, no
//! `%2e`), or as a shell word, and none holds a control byte. The parts are
//! checked where they are typed ([`Reference::of`]) and again wherever an
//! entry is read ([`Kept::read`]).
//!
//! And the word that a device writes of itself, for when it is removed (rule
//! 9): each login that it has, and each name that ran on it ([`DeviceWord`]).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::protocol::{
    SECRET_ACCESSOR_MAX_BYTES, SECRET_DEVICE_ACCESSORS_MAX, SECRET_DEVICE_VAULTS_MAX,
    SECRET_DONE_LOGINS_MAX, SECRET_FORM_DEVICE, SECRET_FORM_VAULT, SECRET_NAME_MAX_BYTES,
    SECRET_REFERENCE_MAX_BYTES, SECRET_SEGMENT_MAX_BYTES, SECRET_VAULT_NAME_MAX_BYTES, SECRETS_MAX,
};

/// The part of a secret that was not made of its set, or was too long.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotOfItsSet {
    /// A secret's name.
    Name,
    /// A vault's name.
    Vault,
    /// The mount.
    Mount,
    /// The path.
    Path,
    /// The field.
    Field,
    /// The parts together: over [`SECRET_REFERENCE_MAX_BYTES`].
    TooLong,
    /// An entry that is not one form byte and four parts.
    Entry,
}

impl fmt::Display for NotOfItsSet {
    /// What a person reads. It never says back what was typed: a value that
    /// is pasted in the place of a name is not printed.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Name => write!(
                f,
                "That is not a secret's name. A name has 1 to {SECRET_NAME_MAX_BYTES} characters \
                 and starts with a small letter. It can have small letters, digits, `-`, `_` and \
                 `.`."
            ),
            Self::Vault => write!(
                f,
                "That is not a vault's name. A vault's name has 1 to \
                 {SECRET_VAULT_NAME_MAX_BYTES} characters and starts with a small letter. It can \
                 have small letters, digits and `-`."
            ),
            Self::Mount => write!(f, "Cordelia cannot use that mount. {}", Segments("A mount")),
            Self::Path => write!(f, "Cordelia cannot use that path. {}", Segments("A path")),
            Self::Field => write!(
                f,
                "Cordelia cannot use that field. A field has 1 to {SECRET_SEGMENT_MAX_BYTES} \
                 characters and starts with a letter or a digit. It can have letters, digits, \
                 `_`, `.` and `-`."
            ),
            Self::TooLong => write!(
                f,
                "The vault, mount, path and field are too long together. They can have \
                 {SECRET_REFERENCE_MAX_BYTES} characters at most."
            ),
            Self::Entry => write!(f, "What this device keeps under that name is damaged."),
        }
    }
}

impl std::error::Error for NotOfItsSet {}

/// What a mount and a path are made of, in words.
struct Segments(&'static str);

impl fmt::Display for Segments {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} is made of parts with `/` between them. Each part has 1 to \
             {SECRET_SEGMENT_MAX_BYTES} characters and starts with a letter or a digit. It can \
             have letters, digits, `_`, `.` and `-`.",
            self.0
        )
    }
}

/// Whether `text` is 1 to `most` bytes, the first of which `first` takes
/// and the rest of which `rest` takes.
fn is_of(text: &str, most: usize, first: fn(u8) -> bool, rest: fn(u8) -> bool) -> bool {
    match text.as_bytes() {
        [start, more @ ..] => {
            more.len() < most && first(*start) && more.iter().all(|byte| rest(*byte))
        }
        [] => false,
    }
}

/// Whether `text` is a segment of a mount or a path, or a field: 1 to 64
/// bytes of `A-Z`, `a-z`, `0-9`, `_`, `.` and `-`, with a letter or digit
/// first.
fn is_a_segment(text: &str) -> bool {
    is_of(
        text,
        SECRET_SEGMENT_MAX_BYTES,
        |b| b.is_ascii_alphanumeric(),
        |b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'),
    )
}

/// Whether `text` is segments with one `/` between each: no empty one, so
/// none at either end.
pub fn are_segments(text: &str) -> bool {
    text.split('/').all(is_a_segment)
}

/// A secret's name: 1 to 64 bytes of `a-z`, `0-9`, `-`, `_` and `.`, with a
/// letter first.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SecretName(String);

impl SecretName {
    pub fn of(typed: &str) -> Result<Self, NotOfItsSet> {
        is_of(
            typed,
            SECRET_NAME_MAX_BYTES,
            |b| b.is_ascii_lowercase(),
            |b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.'),
        )
        .then(|| Self(typed.into()))
        .ok_or(NotOfItsSet::Name)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SecretName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A vault's name, as this device's configuration names it: 1 to 32 bytes
/// of `a-z`, `0-9` and `-`, with a letter first. It names two files of the
/// data directory, so it is never a path.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VaultName(String);

impl VaultName {
    pub fn of(typed: &str) -> Result<Self, NotOfItsSet> {
        is_of(
            typed,
            SECRET_VAULT_NAME_MAX_BYTES,
            |b| b.is_ascii_lowercase(),
            |b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-',
        )
        .then(|| Self(typed.into()))
        .ok_or(NotOfItsSet::Vault)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for VaultName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Whether `text` can be the accessor of a login: 1 to 64 bytes of letters,
/// digits, `.` and `-`, with a letter or digit first (rule 9). It goes on a
/// command line that a person copies.
pub fn is_an_accessor(text: &str) -> bool {
    is_of(
        text,
        SECRET_ACCESSOR_MAX_BYTES,
        |b| b.is_ascii_alphanumeric(),
        |b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'),
    )
}

/// Where a value lives: a vault, a mount, a path and a field, each made of
/// its set, and at most 512 bytes together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reference {
    vault: VaultName,
    mount: String,
    path: String,
    field: String,
}

impl Reference {
    /// The reference of these four parts, or the first that is not of its
    /// set.
    pub fn of(vault: &str, mount: &str, path: &str, field: &str) -> Result<Self, NotOfItsSet> {
        let vault = VaultName::of(vault)?;
        if !are_segments(mount) {
            return Err(NotOfItsSet::Mount);
        }
        if !are_segments(path) {
            return Err(NotOfItsSet::Path);
        }
        if !is_a_segment(field) {
            return Err(NotOfItsSet::Field);
        }
        let reference = Self {
            vault,
            mount: mount.into(),
            path: path.into(),
            field: field.into(),
        };
        match reference.as_text().len() <= SECRET_REFERENCE_MAX_BYTES {
            true => Ok(reference),
            false => Err(NotOfItsSet::TooLong),
        }
    }

    pub fn vault(&self) -> &VaultName {
        &self.vault
    }

    pub fn mount(&self) -> &str {
        &self.mount
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn field(&self) -> &str {
        &self.field
    }

    /// The four parts as an entry holds them: each ends in a newline, which
    /// is in none of their sets.
    fn as_text(&self) -> String {
        let Self {
            vault,
            mount,
            path,
            field,
        } = self;
        format!("{vault}\n{mount}\n{path}\n{field}\n")
    }

    /// The bytes of the secret's entry: form 1, and the reference.
    pub fn to_entry(&self) -> Vec<u8> {
        let mut entry = vec![SECRET_FORM_VAULT];
        entry.extend_from_slice(self.as_text().as_bytes());
        entry
    }
}

/// What a secret's entry holds, as this version reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kept {
    /// A reference that this version runs.
    Vault(Reference),
    /// A form that this version does not know. The name is listed as one
    /// that needs a newer version. It is not run, and neither `add` nor
    /// `rm` writes over it.
    Newer(u8),
}

impl Kept {
    /// Read the bytes of a secret's entry. A part outside its set is
    /// refused, whoever wrote it.
    pub fn read(entry: &[u8]) -> Result<Self, NotOfItsSet> {
        let Some((form, rest)) = entry.split_first() else {
            return Err(NotOfItsSet::Entry);
        };
        if *form != SECRET_FORM_VAULT {
            return Ok(Self::Newer(*form));
        }
        if rest.len() > SECRET_REFERENCE_MAX_BYTES {
            return Err(NotOfItsSet::TooLong);
        }
        let text = std::str::from_utf8(rest).map_err(|_| NotOfItsSet::Entry)?;
        let parts = text.strip_suffix('\n').ok_or(NotOfItsSet::Entry)?;
        let mut parts = parts.split('\n');
        let mut next = || parts.next().ok_or(NotOfItsSet::Entry);
        let (vault, mount, path, field) = (next()?, next()?, next()?, next()?);
        if parts.next().is_some() {
            return Err(NotOfItsSet::Entry);
        }
        Reference::of(vault, mount, path, field).map(Self::Vault)
    }
}

/// What a device says of itself, for when it is removed (decision 2026-12-22
/// (secrets), rule 9): for each vault, each login that it has there, and each
/// name that ran on it with a value from there.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceWord {
    pub vaults: BTreeMap<VaultName, AtVault>,
}

/// What a device used at one vault.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AtVault {
    /// Each login's accessor, with when it ends, in seconds.
    pub logins: BTreeMap<String, i64>,
    /// Each name that ran.
    pub ran: BTreeSet<SecretName>,
}

impl DeviceWord {
    /// The bytes of the word's entry: its form, and a line for each part.
    pub fn to_entry(&self) -> Vec<u8> {
        let mut lines = String::new();
        for (vault, at) in &self.vaults {
            lines.push_str(&format!("vault {vault}\n"));
            for (accessor, ends) in &at.logins {
                lines.push_str(&format!("login {accessor} {ends}\n"));
            }
            for name in &at.ran {
                lines.push_str(&format!("ran {name}\n"));
            }
        }
        let mut entry = vec![SECRET_FORM_DEVICE];
        entry.extend_from_slice(lines.as_bytes());
        entry
    }

    /// Read a word. **One with any part outside its set is refused whole**,
    /// and so is one over a bound, of another form, or not as
    /// [`Self::to_entry`] writes it: what it says goes into a list that a
    /// person acts on.
    pub fn read(entry: &[u8]) -> Option<Self> {
        let (form, lines) = entry.split_first()?;
        if *form != SECRET_FORM_DEVICE {
            return None;
        }
        let mut word = Self::default();
        let mut at: Option<&mut AtVault> = None;
        for line in std::str::from_utf8(lines).ok()?.lines() {
            let (what, part) = line.split_once(' ')?;
            match what {
                "vault" => at = Some(word.vaults.entry(VaultName::of(part).ok()?).or_default()),
                "login" => {
                    let (accessor, ends) = part.split_once(' ')?;
                    let ends = ends.parse().ok().filter(|ends| *ends >= 0)?;
                    is_an_accessor(accessor).then_some(())?;
                    at.as_mut()?.logins.insert(accessor.into(), ends);
                }
                "ran" => {
                    at.as_mut()?.ran.insert(SecretName::of(part).ok()?);
                }
                _ => return None,
            }
        }
        let is_within = word.vaults.len() <= SECRET_DEVICE_VAULTS_MAX
            && word.vaults.values().map(|at| at.ran.len()).sum::<usize>() <= SECRETS_MAX
            && word
                .vaults
                .values()
                .all(|at| at.logins.len() <= SECRET_DEVICE_ACCESSORS_MAX);
        (is_within && word.to_entry() == entry).then_some(word)
    }
}

/// The bytes of a mark that what a removal asks at a vault is done: its form, and
/// a line for each login that the person was shown (rule 9).
pub fn mark_to_entry(logins: &BTreeSet<String>) -> Vec<u8> {
    let lines: String = logins.iter().map(|one| format!("login {one}\n")).collect();
    let mut entry = vec![SECRET_FORM_DEVICE];
    entry.extend_from_slice(lines.as_bytes());
    entry
}

/// The logins that a mark lists, by their accessors. `None` for what is no mark:
/// one with a part outside its set, or spelled in another way.
pub fn read_mark(entry: &[u8]) -> Option<BTreeSet<String>> {
    let lines = entry.strip_prefix(&[SECRET_FORM_DEVICE])?;
    let logins: BTreeSet<String> = std::str::from_utf8(lines)
        .ok()?
        .lines()
        .map(|line| Some(line.strip_prefix("login ")?.to_string()).filter(|a| is_an_accessor(a)))
        .collect::<Option<_>>()?;
    let is_one = logins.len() <= SECRET_DONE_LOGINS_MAX && mark_to_entry(&logins) == entry;
    is_one.then_some(logins)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
    const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const DIGITS: &str = "0123456789";

    /// Every byte that a text can hold by itself, at the start, in the
    /// middle and at the end of a part: `takes` says yes to those of its
    /// set, as the record spells them, and to no other.
    fn takes_only(takes: impl Fn(&str) -> bool, first: &str, rest: &str) {
        for byte in 0u8..=0x7f {
            let c = char::from(byte);
            assert_eq!(takes(&c.to_string()), first.contains(c), "{c:?} alone");
            assert_eq!(takes(&format!("{c}b")), first.contains(c), "{c:?} first");
            assert_eq!(takes(&format!("a{c}b")), rest.contains(c), "{c:?} within");
            assert_eq!(takes(&format!("a{c}")), rest.contains(c), "{c:?} last");
        }
        // Nothing past ASCII, a letter that looks like one among them.
        for c in [
            '\u{e9}', '\u{430}', '\u{2024}', '\u{ff0f}', '\u{200b}', '\u{85}',
        ] {
            assert!(!takes(&format!("a{c}b")), "{c:?}");
            assert!(!takes(&c.to_string()), "{c:?}");
        }
        assert!(!takes(""));
    }

    /// Each part takes the bytes that rule 1 names, wherever they stand,
    /// and no other; and as many as it says.
    #[test]
    fn a_part_takes_the_bytes_of_its_set_and_no_other() {
        let of = |sets: &[&str]| sets.concat();
        takes_only(
            |t| SecretName::of(t).is_ok(),
            LOWER,
            &of(&[LOWER, DIGITS, "-_."]),
        );
        takes_only(
            |t| VaultName::of(t).is_ok(),
            LOWER,
            &of(&[LOWER, DIGITS, "-"]),
        );
        let first = of(&[UPPER, LOWER, DIGITS]);
        let segment = of(&[UPPER, LOWER, DIGITS, "_.-"]);
        takes_only(
            |t| Reference::of("v", "m", "p", t).is_ok(),
            &first,
            &segment,
        );
        // A `/` within a mount or a path parts two segments.
        let parted = of(&[&segment, "/"]);
        for takes in [
            (|t: &str| Reference::of("v", t, "p", "f").is_ok()) as fn(&str) -> bool,
            |t| Reference::of("v", "m", t, "f").is_ok(),
        ] {
            for byte in 0u8..=0x7f {
                let c = char::from(byte);
                assert_eq!(takes(&format!("{c}b")), first.contains(c), "{c:?} first");
                assert_eq!(takes(&format!("a{c}b")), parted.contains(c), "{c:?} within");
                assert_eq!(takes(&format!("a{c}")), segment.contains(c), "{c:?} last");
                // And the same in each segment after the first.
                assert_eq!(takes(&format!("x/{c}b")), first.contains(c), "{c:?}");
                assert_eq!(takes(&format!("x/a{c}/y")), segment.contains(c), "{c:?}");
            }
        }

        let long = |n: usize| "a".repeat(n);
        for (n, taken) in [(1, true), (64, true), (65, false), (4096, false)] {
            assert_eq!(SecretName::of(&long(n)).is_ok(), taken, "name {n}");
            assert_eq!(
                Reference::of("v", "m", "p", &long(n)).is_ok(),
                taken,
                "field {n}"
            );
            assert_eq!(are_segments(&format!("x/{}", long(n))), taken, "path {n}");
        }
        assert!(VaultName::of(&long(32)).is_ok());
        assert!(VaultName::of(&long(33)).is_err());
    }

    /// The parts that would reach another path, another server or another
    /// option are refused, each as the part it is (S1).
    #[test]
    fn a_reference_with_a_part_outside_its_set_is_refused() {
        let bad = [
            "..",
            ".",
            "a/..",
            "../a",
            "a/../b",
            "%2e%2e",
            "a/%2e%2e/b",
            "a//b",
            "/a",
            "a/",
            "/",
            "-address=http://192.0.2.1",
            "a/-b",
            "--",
            "a\nb",
            "a\n",
            "a\0b",
            "a\x1b[2Jb",
            "a b",
            "a?b",
            "a#b",
            "https://example.org/a",
            "a:b",
            "$(id)",
            "`id`",
            "a'b",
            "a\\b",
            "",
        ];
        for part in bad {
            assert_eq!(
                Reference::of("work", part, "p", "f"),
                Err(NotOfItsSet::Mount),
                "{part:?}"
            );
            assert_eq!(
                Reference::of("work", "m", part, "f"),
                Err(NotOfItsSet::Path),
                "{part:?}"
            );
            assert_eq!(
                Reference::of("work", "m", "p", part),
                Err(NotOfItsSet::Field),
                "{part:?}"
            );
            assert_eq!(
                Reference::of(part, "m", "p", "f"),
                Err(NotOfItsSet::Vault),
                "{part:?}"
            );
            assert_eq!(SecretName::of(part), Err(NotOfItsSet::Name), "{part:?}");
            // And an entry that another wrote with it.
            let entry = format!("\u{1}work\nm\n{part}\nf\n");
            assert!(Kept::read(entry.as_bytes()).is_err(), "{part:?}");
        }
        assert_eq!(
            Reference::of("work", "m", "p", "a/b"),
            Err(NotOfItsSet::Field)
        );
    }

    /// An entry is one form byte, and four parts that each end in a
    /// newline. It is read as it was written, up to 512 bytes; one of
    /// another form is one that needs a newer version, whatever it holds.
    #[test]
    fn an_entry_is_read_as_it_was_written() {
        let reference = Reference::of("work", "secret", "team/github", "token").unwrap();
        let entry = reference.to_entry();
        assert_eq!(entry, b"\x01work\nsecret\nteam/github\ntoken\n");
        assert_eq!(Kept::read(&entry), Ok(Kept::Vault(reference.clone())));
        assert_eq!(
            (
                reference.vault().as_str(),
                reference.mount(),
                reference.path(),
                reference.field()
            ),
            ("work", "secret", "team/github", "token")
        );

        // 512 bytes of reference are taken, and 513 are not.
        let path = |n: usize| {
            let mut path = vec!["a".repeat(64); 6].join("/");
            path.push('/');
            path.push_str(&"b".repeat(n));
            path
        };
        let whole = |n: usize| Reference::of("v", "m", &path(n), &"f".repeat(64));
        let room = SECRET_REFERENCE_MAX_BYTES - ("v\nm\n\n\n".len() + 6 * 65 + 64);
        let longest = whole(room).unwrap();
        assert_eq!(longest.to_entry().len(), 1 + SECRET_REFERENCE_MAX_BYTES);
        assert_eq!(Kept::read(&longest.to_entry()), Ok(Kept::Vault(longest)));
        assert_eq!(whole(room + 1), Err(NotOfItsSet::TooLong));

        for form in (0u8..=255).filter(|form| *form != SECRET_FORM_VAULT) {
            assert_eq!(Kept::read(&[form]), Ok(Kept::Newer(form)));
            assert_eq!(
                Kept::read(&[form, 0xff, 0, b'\n']),
                Ok(Kept::Newer(form)),
                "{form}"
            );
        }
        for damaged in [
            &b""[..],
            b"\x01",
            b"\x01\n",
            b"\x01work\nsecret\ngithub\ntoken",
            b"\x01work\nsecret\ngithub\n",
            b"\x01work\nsecret\ngithub\ntoken\n\n",
            b"\x01work\nsecret\ngithub\ntoken\nmore\n",
            b"\x01work\n\ngithub\ntoken\n",
            b"\x01work\nsecret\ngit\xffhub\ntoken\n",
            b"\x01work\r\nsecret\r\ngithub\r\ntoken\r\n",
        ] {
            assert!(Kept::read(damaged).is_err(), "{damaged:?}");
        }
    }

    /// Bytes at random, and entries with bytes of them changed, taken out
    /// or put in: whatever a reader takes, it takes as this version would
    /// have written it, and each part is of its set.
    #[test]
    fn whatever_a_reader_takes_is_what_this_version_writes() {
        let mut state = 0x2026_1222_u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let good = Reference::of("work", "secret", "team/github", "token")
            .unwrap()
            .to_entry();
        let (mut taken, mut refused) = (0, 0);
        for round in 0..200_000 {
            let mut entry = good.clone();
            for _ in 0..=next() % 3 {
                let at = (next() as usize) % entry.len();
                let byte = match next() % 3 {
                    0 => next() as u8,
                    1 => b"/\n.-%\0 a9_:"[(next() as usize) % 11],
                    _ => good[(next() as usize) % good.len()],
                };
                match next() % 3 {
                    0 => entry[at] = byte,
                    1 => entry.insert(at, byte),
                    _ if entry.len() > 1 => drop(entry.remove(at)),
                    _ => {}
                }
            }
            match Kept::read(&entry) {
                Ok(Kept::Vault(read)) => {
                    taken += 1;
                    assert_eq!(read.to_entry(), entry, "{round}");
                    let text = String::from_utf8(entry).unwrap();
                    let parts = text[1..].strip_suffix('\n').unwrap();
                    for segment in parts.split(['\n', '/']) {
                        let first = segment.bytes().next().expect("no empty segment");
                        assert!(first.is_ascii_alphanumeric(), "{text:?}");
                        assert!(!segment.contains(['%', ':', ' ', '\0']), "{text:?}");
                    }
                }
                Ok(Kept::Newer(form)) => assert_ne!(form, SECRET_FORM_VAULT),
                Err(_) => refused += 1,
            }
        }
        // Both ways were gone, many times each.
        assert!(taken > 10_000 && refused > 10_000, "{taken} {refused}");
    }

    /// What is said of a part that was refused does not say it back.
    #[test]
    fn what_is_refused_is_not_said_back() {
        let pasted = "ghp_InventedValueThatWasPasted0001";
        for refused in [
            SecretName::of(pasted).unwrap_err(),
            Reference::of(pasted, "m", "p", "f").unwrap_err(),
            Reference::of("v", &format!("{pasted}="), "p", "f").unwrap_err(),
        ] {
            let said = refused.to_string();
            assert!(!said.contains("Invented"), "{said}");
            assert!(said.contains("characters"), "{said}");
        }
    }

    /// A device's word reads back as it was written, empty and at every bound.
    /// One with a part outside its set, over a bound, of another form or spelled
    /// in another way is refused whole, whoever wrote it (rule 9).
    #[test]
    fn a_devices_word_reads_back_and_no_other_does() {
        let of = |vaults: usize, logins: usize, names: usize| {
            let mut word = DeviceWord::default();
            for v in 0..vaults {
                let vault = VaultName::of(&format!("{}{v:02}", "v".repeat(30))).unwrap();
                let at = word.vaults.entry(vault).or_default();
                for n in 0..logins {
                    at.logins
                        .insert(format!("{}{n:02}", "A".repeat(62)), i64::MAX);
                }
                for n in 0..names / vaults {
                    let name = format!("{}{n:03}", "n".repeat(61));
                    at.ran.insert(SecretName::of(&name).unwrap());
                }
            }
            word
        };
        let full = of(8, 16, 128);
        assert_eq!(full.to_entry().len(), 20_793, "as the constants say");
        for word in [DeviceWord::default(), of(1, 0, 0), full] {
            assert_eq!(DeviceWord::read(&word.to_entry()), Some(word));
        }
        for past in [of(9, 1, 0), of(1, 17, 0), of(1, 0, 129), of(8, 0, 136)] {
            assert_eq!(DeviceWord::read(&past.to_entry()), None);
        }

        let taken = |lines: &str| DeviceWord::read(&[b"\x01", lines.as_bytes()].concat()).is_some();
        assert!(taken("vault work\nlogin Ab.1-2 5\nran github\n"));
        for bad in [
            "vault Work\n",
            "vault work",
            "vault work\n\n",
            "vault work\r\n",
            "login a 5\n",
            "ran github\n",
            "vault work\nlogin a\n",
            "vault work\nlogin a -5\n",
            "vault work\nlogin a +5\n",
            "vault work\nlogin a 05\n",
            "vault work\nlogin a 5 6\n",
            "vault work\nlogin a 9999999999999999999999\n",
            "vault work\nlogin -a 5\n",
            "vault work\nlogin a;id 5\n",
            "vault work\nlogin $(id) 5\n",
            "vault work\nran Github\n",
            "vault work\nran a b\n",
            "vault work\nran b\nran a\n",
            "vault work\nran a\nran a\n",
            "vault work\nran a\nlogin a 5\n",
            "vault work\nvault home\n",
            "vault work\nvault work\n",
            "vault work\nsay Call 0900 1234\n",
        ] {
            assert!(!taken(bad), "{bad:?}");
        }
        assert_eq!(DeviceWord::read(b""), None);
        assert_eq!(DeviceWord::read(b"\x02vault work\n"), None);
        assert_eq!(DeviceWord::read(b"\x01vault w\xffrk\n"), None);
    }

    /// A mark lists the logins that were shown, or none. Anything else is no mark.
    #[test]
    fn a_mark_lists_the_logins_that_were_shown() {
        let of = |logins: usize| (0..logins).map(|n| format!("A{n:03}")).collect();
        for logins in [0, 1, SECRET_DONE_LOGINS_MAX] {
            let logins: BTreeSet<String> = of(logins);
            assert_eq!(read_mark(&mark_to_entry(&logins)), Some(logins));
        }
        assert_eq!(
            read_mark(&mark_to_entry(&of(SECRET_DONE_LOGINS_MAX + 1))),
            None
        );
        for bad in [
            &b""[..],
            b"\x02",
            b"\x01\n",
            b"\x01login A",
            b"\x01login B\nlogin A\n",
            b"\x01login a;id\n",
            b"\x01vault work\n",
        ] {
            assert_eq!(read_mark(bad), None, "{bad:?}");
        }
    }

    /// An accessor is of the bytes that a person can copy into a command, with a
    /// letter or a digit first.
    #[test]
    fn an_accessor_takes_the_bytes_of_its_set_and_no_other() {
        let first = [UPPER, LOWER, DIGITS].concat();
        takes_only(is_an_accessor, &first, &[&first, ".-"].concat());
        assert!(is_an_accessor(&"a".repeat(64)));
        assert!(!is_an_accessor(&"a".repeat(65)));
    }
}
