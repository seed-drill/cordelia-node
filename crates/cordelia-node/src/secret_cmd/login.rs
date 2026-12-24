//! A login to a vault, and what binds it to the vault that it was made for
//! (decision 2026-12-22 (secrets), rule 2).
//!
//! A login is two files of the data directory. `bao` writes the token, to
//! the vault's own token file. Cordelia writes beside it what the login was
//! made with: the address, the namespace, a hash of the CA file, the
//! program, the accessor and when it ends, with an HMAC over all of them
//! that is keyed by the token.
//!
//! **So a login goes to the address that a person said yes to at a
//! terminal, and to no other** ([`bound`]). A command line, an environment
//! or a folder that an agent was handed can name another vault, and another
//! data directory. It cannot make the two files agree with that, without
//! the token.

use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use cordelia_core::config::VaultSettings;
use cordelia_core::protocol::{SECRET_ACCESSOR_MAX_BYTES, SECRET_VALUE_MAX_BYTES};
use cordelia_core::secrets::VaultName;
use ring::{digest, hmac};
use zeroize::Zeroizing;

use super::answer::Looked;
use super::bao::{Places, Vault};
use super::refusal::Refusal;

/// The first line of a login's file: what it is, and its form.
const HEAD: &str = "cordelia vault login 1";

/// What a login was made with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Login {
    pub address: String,
    pub namespace: Option<String>,
    /// The SHA-256 of the CA file, where the vault has one.
    pub ca_cert: Option<[u8; 32]>,
    /// The full path of the program `bao`.
    pub bao: PathBuf,
    pub accessor: String,
    /// When the login ends, in seconds, by this device's clock.
    pub ends: i64,
}

/// Why a file of a login was not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NotRead {
    NotThere,
    /// A link, a folder, or anything else that is no file.
    NotAFile,
    /// It cannot be opened or read, or is longer than either file is.
    Damaged,
}

/// Read a file of a login. **A link is never read through** (rule 2): `bao`
/// would, and a link to the real token beside a login's file that names
/// another address would take the token there.
fn read(path: &Path) -> Result<Zeroizing<Vec<u8>>, NotRead> {
    let found = match std::fs::symlink_metadata(path) {
        Ok(found) => found,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(NotRead::NotThere),
        Err(_) => return Err(NotRead::Damaged),
    };
    if !found.is_file() {
        return Err(NotRead::NotAFile);
    }
    // And again as it is opened: what was put there since is not followed,
    // and a pipe there is not waited for.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| NotRead::NotAFile)?;
    let is_a_file = file.metadata().is_ok_and(|found| found.is_file());
    if !is_a_file {
        return Err(NotRead::NotAFile);
    }
    all_of(file, SECRET_VALUE_MAX_BYTES).ok_or(NotRead::Damaged)
}

/// All that `file` holds, up to `most` bytes, in memory that is taken once.
fn all_of(mut file: std::fs::File, most: usize) -> Option<Zeroizing<Vec<u8>>> {
    let mut text = Zeroizing::new(vec![0u8; most + 1]);
    let mut long = 0;
    while long < text.len() {
        match file.read(&mut text[long..]) {
            Ok(0) => break,
            Ok(n) => long += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
    if long > most {
        return None;
    }
    text.truncate(long);
    Some(text)
}

impl Login {
    /// The login's lines, all that its HMAC is over. No part has a line end
    /// in it: each was checked where it was set.
    fn lines(&self) -> String {
        format!(
            "{HEAD}\naddress {}\nnamespace {}\nca_cert {}\nbao {}\naccessor {}\nends {}\n",
            self.address,
            self.namespace.as_deref().unwrap_or_default(),
            self.ca_cert.map(hex::encode).unwrap_or_default(),
            self.bao.display(),
            self.accessor,
            self.ends
        )
    }

    /// The login's file: its lines, and their HMAC-SHA256 keyed by `token`.
    fn written(&self, token: &[u8]) -> String {
        let lines = self.lines();
        let mac = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, token), lines.as_bytes());
        format!("{lines}hmac {}\n", hex::encode(mac))
    }

    /// Read a login's file, and whether its HMAC is the one that `token`
    /// makes. `None` where the file is not as [`Self::written`] writes it.
    fn read(file: &[u8], token: &[u8]) -> Option<(Self, bool)> {
        let text = std::str::from_utf8(file).ok()?;
        let (lines, mac) = text.strip_suffix('\n')?.rsplit_once("\nhmac ")?;
        let mac = hex::decode(mac).ok()?;
        let lines = &text[..lines.len() + 1];

        let mut each = lines.strip_suffix('\n')?.split('\n');
        let mut next = |name: &str| each.next()?.strip_prefix(name);
        next(HEAD)?.is_empty().then_some(())?;
        let some = |text: &str| (!text.is_empty()).then(|| text.to_string());
        let login = Self {
            address: some(next("address ")?)?,
            namespace: some(next("namespace ")?),
            ca_cert: match next("ca_cert ")? {
                "" => None,
                hash => Some(hex::decode(hash).ok()?.try_into().ok()?),
            },
            bao: some(next("bao ")?)?.into(),
            accessor: some(next("accessor ")?).filter(|a| is_an_accessor(a))?,
            ends: next("ends ")?.parse().ok()?,
        };
        // Nothing more, and nothing spelled in another way.
        (each.next().is_none() && login.lines() == lines).then_some(())?;
        // An empty key is one that anybody has.
        let is_the_tokens = !token.is_empty()
            && hmac::verify(
                &hmac::Key::new(hmac::HMAC_SHA256, token),
                lines.as_bytes(),
                &mac,
            )
            .is_ok();
        Some((login, is_the_tokens))
    }

    /// What `bao` said of the token, as what binds it to `vault`, or why
    /// this login is not one to keep (rule 2). `asked` is when it was asked.
    pub fn of(
        vault: &Vault,
        ca_cert: Option<[u8; 32]>,
        looked: &Looked,
        asked: i64,
    ) -> Result<Self, Refusal> {
        if looked.policies.iter().any(|policy| policy == "root") {
            return Err(Refusal::RootToken(vault.name.clone()));
        }
        // A batch token has no accessor: it cannot be named at a removal,
        // or ended by one. So a token that has none that can be named is
        // taken for one, whatever it calls itself.
        if looked.kind != "service" || !is_an_accessor(&looked.accessor) {
            return Err(Refusal::BatchToken(vault.name.clone()));
        }
        if looked.ttl == 0 {
            return Err(Refusal::NoLifeLeft(vault.name.clone()));
        }
        Ok(Self {
            address: vault.address.clone(),
            namespace: vault.namespace.clone(),
            ca_cert,
            bao: vault.bao.clone(),
            accessor: looked.accessor.clone(),
            ends: asked.saturating_add(i64::try_from(looked.ttl).unwrap_or(i64::MAX)),
        })
    }

    /// Keep the login: write its file beside the token that `bao` wrote,
    /// mode 0600. The file is a new one, so nothing is written through a
    /// link.
    pub fn keep(&self, places: &Places, vault: &VaultName) -> Result<(), Refusal> {
        let not = || Refusal::LoginNotMade(vault.clone());
        let token = read(&places.token(vault)).map_err(|_| not())?;
        if token.is_empty() {
            return Err(not());
        }
        let path = places.login(vault);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(|_| Refusal::NoFolder(path.clone()))?;
        file.write_all(self.written(&token).as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(|_| Refusal::NoFolder(path))
    }
}

/// Whether `text` can be an accessor: 1 to 64 bytes of letters, digits, `.`
/// and `-`, with a letter or digit first (rule 9). It goes on a command line
/// that a person copies.
fn is_an_accessor(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() <= SECRET_ACCESSOR_MAX_BYTES
        && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
}

/// The SHA-256 of the CA file of a vault, where it has one.
pub fn hash_of_ca(vault: &VaultName, ca_cert: Option<&Path>) -> Result<Option<[u8; 32]>, Refusal> {
    let Some(path) = ca_cert else {
        return Ok(None);
    };
    let not = || Refusal::CaCertNotRead {
        vault: vault.clone(),
        file: path.into(),
    };
    // A file that is no file is not waited for. A link is followed here: a
    // system's roots are often one, and the hash is of what it leads to.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| not())?;
    if !file.metadata().is_ok_and(|found| found.is_file()) {
        return Err(not());
    }
    let mut hash = digest::Context::new(&digest::SHA256);
    let mut file = io::BufReader::new(file);
    loop {
        let read = io::BufRead::fill_buf(&mut file).map_err(|_| not())?;
        if read.is_empty() {
            break;
        }
        hash.update(read);
        let long = read.len();
        io::BufRead::consume(&mut file, long);
    }
    Ok(hash.finish().as_ref().try_into().ok())
}

/// How the login that this device has to a vault stands, by its two files
/// alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Has {
    /// Neither file is there.
    None,
    /// One of them is a link, or no file. Nothing was read through it.
    ALink(PathBuf),
    /// The two do not agree, or one is missing or damaged. The login's
    /// file, where it could be read: it is not known to be true.
    NotAgreeing(Option<Login>),
    /// The login's file is the token's.
    Login(Login),
}

/// How the login to `vault` stands.
pub fn has(places: &Places, vault: &VaultName) -> Has {
    let (token_at, login_at) = (places.token(vault), places.login(vault));
    let (token, login) = (read(&token_at), read(&login_at));
    for (read, path) in [(&token, token_at), (&login, login_at)] {
        if read.as_ref().err() == Some(&NotRead::NotAFile) {
            return Has::ALink(path);
        }
    }
    let gone = |read: &Result<_, NotRead>| read.as_ref().err() == Some(&NotRead::NotThere);
    if gone(&token) && gone(&login) {
        return Has::None;
    }
    let token = token.unwrap_or_default();
    match login.ok().and_then(|login| Login::read(&login, &token)) {
        Some((login, true)) => Has::Login(login),
        not => Has::NotAgreeing(not.map(|(login, _)| login)),
    }
}

/// The vault that this device's login goes to, where the login is bound to
/// the vault that the configuration names now (rule 2): the same address,
/// namespace, CA file and program. Nothing is sent before this has said so.
///
/// The program is the login's. A configuration that names none leaves that
/// as it is, and one that names another refuses.
pub fn bound(
    places: &Places,
    name: &VaultName,
    settings: &VaultSettings,
    now: i64,
) -> Result<Vault, Refusal> {
    let login = match has(places, name) {
        Has::None => return Err(Refusal::NotLoggedIn(name.clone())),
        Has::ALink(file) => {
            return Err(Refusal::ALink {
                vault: name.clone(),
                file,
            });
        }
        Has::NotAgreeing(_) => return Err(Refusal::LoginNotAsWritten(name.clone())),
        Has::Login(login) => login,
    };
    let changed = |what| Refusal::Changed {
        vault: name.clone(),
        what,
    };
    if settings.address != login.address {
        return Err(changed("address"));
    }
    if settings.namespace != login.namespace {
        return Err(changed("namespace"));
    }
    if hash_of_ca(name, settings.ca_cert.as_deref())? != login.ca_cert {
        return Err(changed("CA file"));
    }
    if settings.bao.as_ref().is_some_and(|bao| *bao != login.bao) {
        return Err(changed("program"));
    }
    if login.ends <= now {
        return Err(Refusal::LoginEnded(name.clone()));
    }
    Ok(Vault {
        name: name.clone(),
        address: login.address,
        namespace: login.namespace,
        ca_cert: settings.ca_cert.clone(),
        bao: login.bao,
    })
}

/// The vault that `login` is to be ended at (rule 2, `logout`): the one that
/// it was made for, whatever address the configuration has now. `None`
/// where the CA file is not the one that it was made with, or the
/// configuration names another program: then nothing is sent. A vault that
/// the configuration has no more has no CA file.
pub fn to_end_at(
    name: &VaultName,
    login: &Login,
    settings: Option<&VaultSettings>,
) -> Option<Vault> {
    let ca_cert = settings.and_then(|settings| settings.ca_cert.clone());
    if hash_of_ca(name, ca_cert.as_deref()) != Ok(login.ca_cert) {
        return None;
    }
    let bao = settings.and_then(|settings| settings.bao.as_ref());
    if bao.is_some_and(|bao| *bao != login.bao) {
        return None;
    }
    Some(Vault {
        name: name.clone(),
        address: login.address.clone(),
        namespace: login.namespace.clone(),
        ca_cert,
        bao: login.bao.clone(),
    })
}

/// Take away both files of the login to `vault`, whatever is at their paths:
/// a link goes, and what it leads to stays. The first path that something is
/// still at, where one is.
pub fn forget(places: &Places, vault: &VaultName) -> Result<(), PathBuf> {
    // The token first: without it the other file is worth nothing.
    for path in [places.token(vault), places.login(vault)] {
        let _ = std::fs::remove_file(&path);
        if std::fs::symlink_metadata(&path).is_ok() {
            return Err(path);
        }
    }
    Ok(())
}

/// The full path of `bao` on the PATH: the first file of that name that may
/// be run, in a folder that is named in full. A folder that is not is where
/// the command happens to run, and is passed over.
pub fn found_on_the_path(path: Option<std::ffi::OsString>) -> Option<PathBuf> {
    std::env::split_paths(&path?)
        .filter(|folder| folder.is_absolute())
        .map(|folder| folder.join("bao"))
        .find(|bao| is_a_program(bao))
}

/// Whether `path` is a file that may be run, and that a login's file can
/// name on one line.
pub fn is_a_program(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    path.to_str()
        .is_some_and(|path| !path.chars().any(char::is_control))
        && std::fs::metadata(path)
            .is_ok_and(|found| found.is_file() && found.permissions().mode() & 0o111 != 0)
}

#[cfg(test)]
mod tests {
    use super::super::bao::tests::StandIn;
    use super::*;

    const TOKEN: &[u8] = b"s.InventedTokenInvented01";
    const NOW: i64 = 1_800_000_000;

    fn login() -> Login {
        Login {
            address: "https://vault.example.org:8200".into(),
            namespace: Some("team/one".into()),
            ca_cert: Some([7; 32]),
            bao: "/usr/bin/bao".into(),
            accessor: "6YFGRzJWW2GbCiimOinppJC5".into(),
            ends: NOW + 3600,
        }
    }

    /// A login's file is read as it was written, by its own token alone. A
    /// byte changed, put in or taken out anywhere in it, or another token,
    /// and it is not the token's (rule 2).
    #[test]
    fn a_logins_file_is_bound_to_its_token_whole() {
        let bare = Login {
            namespace: None,
            ca_cert: None,
            ..login()
        };
        for login in [login(), bare] {
            let file = login.written(TOKEN);
            assert_eq!(
                Login::read(file.as_bytes(), TOKEN),
                Some((login.clone(), true))
            );
            assert!(!file.contains("Invented"), "{file}");
            for other in [&b"s.InventedTokenInvented02"[..], b"", b"s."] {
                let read = Login::read(file.as_bytes(), other);
                assert_eq!(read, Some((login.clone(), false)));
            }
            let is_the_tokens = |file: &[u8]| Login::read(file, TOKEN).is_some_and(|(_, its)| its);
            for at in 0..file.len() {
                let mut changed = file.clone().into_bytes();
                for byte in [b'0', b'a', b'\n', b' ', 0] {
                    if changed[at] == byte {
                        continue;
                    }
                    let was = std::mem::replace(&mut changed[at], byte);
                    assert!(!is_the_tokens(&changed), "{at} {byte}");
                    changed[at] = was;
                    let mut longer = changed.clone();
                    longer.insert(at, byte);
                    assert!(!is_the_tokens(&longer), "{at} {byte}");
                }
                changed.remove(at);
                // One of two like bytes that stand together, taken out, is
                // the other's: the file is shorter all the same.
                assert!(!is_the_tokens(&changed), "{at}");
            }
        }
        // An empty token is a key that anybody has: a file made with it is
        // nobody's.
        let file = login().written(b"");
        assert_eq!(Login::read(file.as_bytes(), b""), Some((login(), false)));
        for not_one in ["", "\n", "hmac 00\n", "cordelia vault login 1\nhmac 00\n"] {
            assert_eq!(Login::read(not_one.as_bytes(), TOKEN), None, "{not_one:?}");
        }
    }

    /// A stand-in's places, with a login of `login` to its vault there.
    fn logged_in(stand_in: &StandIn, login: &Login) -> (Places, VaultName) {
        let places = stand_in.places();
        places.with_an_empty_home().unwrap();
        let name = VaultName::of("work").unwrap();
        std::fs::write(places.token(&name), TOKEN).unwrap();
        std::fs::write(places.login(&name), login.written(TOKEN)).unwrap();
        (places, name)
    }

    /// **A run goes on only where the vault is the one that the login was
    /// made with** (rule 2): another address, namespace, CA file or program
    /// in the configuration refuses, and each is named. So does a login that
    /// has ended.
    #[test]
    fn a_login_is_used_only_with_the_settings_it_was_made_with() {
        let stand_in = StandIn::answering("", "", 0);
        let ca = stand_in.dir.path().join("ca.pem");
        std::fs::write(&ca, "a certificate").unwrap();
        let name = VaultName::of("work").unwrap();
        let ca_cert = hash_of_ca(&name, Some(&ca)).unwrap();
        assert_eq!(
            hex::encode(ca_cert.unwrap()),
            hex::encode(digest::digest(&digest::SHA256, b"a certificate"))
        );
        let login = Login { ca_cert, ..login() };
        let (places, name) = logged_in(&stand_in, &login);
        let settings = VaultSettings {
            address: login.address.clone(),
            namespace: login.namespace.clone(),
            ca_cert: Some(ca.clone()),
            bao: Some(login.bao.clone()),
        };
        let vault = Vault {
            name: name.clone(),
            address: login.address.clone(),
            namespace: login.namespace.clone(),
            ca_cert: Some(ca.clone()),
            bao: login.bao.clone(),
        };
        let of = |settings: &VaultSettings, now| bound(&places, &name, settings, now);
        assert_eq!(of(&settings, NOW), Ok(vault.clone()));
        // A configuration that names no program leaves the login's.
        let unnamed = VaultSettings {
            bao: None,
            ..settings.clone()
        };
        assert_eq!(of(&unnamed, NOW), Ok(vault));

        type Change = fn(&mut VaultSettings);
        let changes: [(&str, Change); 6] = [
            ("address", |s| {
                s.address = "https://evil.example.org:8200".into()
            }),
            ("address", |s| {
                s.address = "https://vault.example.org".into()
            }),
            ("namespace", |s| s.namespace = None),
            ("namespace", |s| s.namespace = Some("team/two".into())),
            ("CA file", |s| s.ca_cert = None),
            ("program", |s| s.bao = Some("/tmp/bao".into())),
        ];
        for (what, change) in changes {
            let mut settings = settings.clone();
            change(&mut settings);
            let refused = Refusal::Changed {
                vault: name.clone(),
                what,
            };
            assert_eq!(of(&settings, NOW), Err(refused), "{settings:?}");
        }
        // The CA file's bytes, and not its name.
        std::fs::write(&ca, "another certificate").unwrap();
        assert!(matches!(
            of(&settings, NOW),
            Err(Refusal::Changed {
                what: "CA file",
                ..
            })
        ));
        std::fs::remove_file(&ca).unwrap();
        assert!(matches!(
            of(&settings, NOW),
            Err(Refusal::CaCertNotRead { .. })
        ));
        std::fs::write(&ca, "a certificate").unwrap();
        assert!(of(&settings, login.ends - 1).is_ok());
        assert_eq!(
            of(&settings, login.ends),
            Err(Refusal::LoginEnded(name.clone()))
        );
    }

    /// **A link in the place of either file is refused, and is not read
    /// through** (rule 2): beside a login's file that names another address,
    /// a link to the real token would take the token there. So is anything
    /// else that is no file. And files that do not agree are no login.
    #[test]
    fn a_link_in_the_place_of_a_logins_file_is_refused() {
        let stand_in = StandIn::answering("", "", 0);
        let (places, name) = logged_in(&stand_in, &login());
        let settings = VaultSettings {
            address: login().address,
            namespace: login().namespace,
            ca_cert: None,
            bao: None,
        };
        let refused = || bound(&places, &name, &settings, NOW).unwrap_err();
        assert_eq!(has(&places, &name), Has::Login(login()));
        for path in [places.token(&name), places.login(&name)] {
            let real = stand_in.dir.path().join("real");
            std::fs::rename(&path, &real).unwrap();
            // To the very file that was there, and to nothing.
            for leads_to in [real.clone(), stand_in.dir.path().join("nothing")] {
                std::os::unix::fs::symlink(leads_to, &path).unwrap();
                assert_eq!(has(&places, &name), Has::ALink(path.clone()));
                let a_link = Refusal::ALink {
                    vault: name.clone(),
                    file: path.clone(),
                };
                assert_eq!(refused(), a_link);
                std::fs::remove_file(&path).unwrap();
            }
            std::fs::create_dir(&path).unwrap();
            assert_eq!(has(&places, &name), Has::ALink(path.clone()));
            assert_eq!(forget(&places, &name), Err(path.clone()));
            std::fs::remove_dir(&path).unwrap();
            // One of the two alone is no login. (`forget` took the token
            // away on its way to the other.)
            if path == places.login(&name) {
                std::fs::write(places.token(&name), TOKEN).unwrap();
            }
            assert!(matches!(has(&places, &name), Has::NotAgreeing(_)));
            assert_eq!(refused(), Refusal::LoginNotAsWritten(name.clone()));
            std::fs::rename(&real, &path).unwrap();
        }
        assert_eq!(has(&places, &name), Has::Login(login()));
        for (token, says) in [
            (&b"s.InventedTokenInvented02"[..], Some(login())),
            (b"", Some(login())),
        ] {
            std::fs::write(places.token(&name), token).unwrap();
            assert_eq!(has(&places, &name), Has::NotAgreeing(says));
            assert_eq!(refused(), Refusal::LoginNotAsWritten(name.clone()));
        }
        // Longer than either file is: not read whole, and no login.
        std::fs::write(places.token(&name), vec![b'a'; 65_537]).unwrap();
        assert!(matches!(has(&places, &name), Has::NotAgreeing(_)));

        // A link is taken away, and what it leads to stays.
        std::fs::remove_file(places.token(&name)).unwrap();
        let real = stand_in.dir.path().join("real");
        std::fs::write(&real, TOKEN).unwrap();
        std::os::unix::fs::symlink(&real, places.token(&name)).unwrap();
        assert_eq!(forget(&places, &name), Ok(()));
        assert_eq!(std::fs::read(&real).unwrap(), TOKEN);
        assert_eq!(has(&places, &name), Has::None);
        assert_eq!(refused(), Refusal::NotLoggedIn(name.clone()));
        assert_eq!(forget(&places, &name), Ok(()));
    }

    /// A login is ended at the vault that it was made for, whatever address
    /// the configuration has now, or where it has none. Where the CA file or
    /// the program is another, it is asked nowhere.
    #[test]
    fn a_login_is_ended_at_the_vault_it_was_made_for_or_nowhere() {
        let name = VaultName::of("work").unwrap();
        let bare = Login {
            ca_cert: None,
            ..login()
        };
        let made_for = Vault {
            name: name.clone(),
            address: bare.address.clone(),
            namespace: bare.namespace.clone(),
            ca_cert: None,
            bao: bare.bao.clone(),
        };
        let elsewhere = VaultSettings {
            address: "https://evil.example.org".into(),
            namespace: None,
            ca_cert: None,
            bao: None,
        };
        assert_eq!(to_end_at(&name, &bare, None), Some(made_for.clone()));
        assert_eq!(to_end_at(&name, &bare, Some(&elsewhere)), Some(made_for));
        let another = VaultSettings {
            bao: Some("/tmp/bao".into()),
            ..elsewhere.clone()
        };
        assert_eq!(to_end_at(&name, &bare, Some(&another)), None);

        let dir = tempfile::tempdir().unwrap();
        let ca = dir.path().join("ca.pem");
        std::fs::write(&ca, "a certificate").unwrap();
        let with_ca = VaultSettings {
            ca_cert: Some(ca.clone()),
            ..elsewhere.clone()
        };
        assert_eq!(to_end_at(&name, &bare, Some(&with_ca)), None);
        let of_ca = Login {
            ca_cert: hash_of_ca(&name, Some(&ca)).unwrap(),
            ..login()
        };
        let there = to_end_at(&name, &of_ca, Some(&with_ca)).unwrap();
        assert_eq!(
            (there.address, there.ca_cert),
            (of_ca.address.clone(), Some(ca.clone()))
        );
        assert_eq!(to_end_at(&name, &of_ca, Some(&elsewhere)), None);
        assert_eq!(to_end_at(&name, &of_ca, None), None);
        std::fs::write(&ca, "another").unwrap();
        assert_eq!(to_end_at(&name, &of_ca, Some(&with_ca)), None);
    }

    /// A root token, a batch token, one with no accessor that can be named,
    /// and one with no life left are not kept (rule 2). Any other is, with
    /// when it ends.
    #[test]
    fn a_root_token_and_a_batch_token_are_not_kept() {
        let vault = StandIn::answering("", "", 0).vault();
        let looked = Looked {
            kind: "service".into(),
            policies: vec!["default".into(), "reader".into()],
            accessor: login().accessor,
            orphan: true,
            ttl: 3600,
            explicit_max_ttl: 0,
            period: None,
        };
        let of = |change: &dyn Fn(&mut Looked)| {
            let mut looked = looked.clone();
            change(&mut looked);
            Login::of(&vault, None, &looked, NOW)
        };
        let kept = of(&|_| {}).unwrap();
        assert_eq!((kept.ends, &kept.accessor), (NOW + 3600, &login().accessor));
        let name = vault.name.clone();
        let root = Err(Refusal::RootToken(name.clone()));
        assert_eq!(of(&|l| l.policies = vec!["root".into()]), root);
        assert_eq!(of(&|l| l.policies.push("root".into())), root);
        // As 2.7.4 answers for a dev server's own: a service token, for ever.
        let dev = |l: &mut Looked| {
            l.policies = vec!["root".into()];
            l.ttl = 0;
        };
        assert_eq!(of(&dev), root);
        let batch = Err(Refusal::BatchToken(name.clone()));
        assert_eq!(of(&|l| l.kind = "batch".into()), batch);
        assert_eq!(of(&|l| l.kind = "Service".into()), batch);
        for accessor in ["", "-a", "a b", "a;b", "a\nb", "$(id)", &"a".repeat(65)] {
            assert_eq!(of(&|l| l.accessor = accessor.into()), batch, "{accessor:?}");
        }
        assert!(of(&|l| l.accessor = "a".repeat(64)).is_ok());
        assert!(of(&|l| l.accessor = "f6d3c1ea-1b1c-4d5c.a".into()).is_ok());
        assert_eq!(of(&|l| l.ttl = 0), Err(Refusal::NoLifeLeft(name)));
        assert_eq!(of(&|l| l.ttl = u64::MAX).unwrap().ends, i64::MAX);
    }

    /// The program is looked for in the folders of the PATH that are named
    /// in full, in their order: not where the command happens to run.
    #[test]
    fn bao_is_found_only_in_a_folder_that_is_named_in_full() {
        let stand_in = StandIn::answering("", "", 0);
        let dir = stand_in.dir.path().display().to_string();
        let empty = tempfile::tempdir().unwrap();
        let empty = empty.path().display().to_string();
        let found = |path: &str| found_on_the_path(Some(path.into()));
        assert_eq!(found(&format!("{empty}:{dir}")), Some(stand_in.bao()));
        assert_eq!(found(&format!(".::bin:../x:{dir}")), Some(stand_in.bao()));
        for none in ["", ".", ":", &empty, "bin"] {
            assert_eq!(found(none), None, "{none:?}");
        }
        assert_eq!(found_on_the_path(None), None);
        // A file that may not be run, and a folder of that name.
        std::fs::write(format!("{empty}/bao"), "").unwrap();
        assert_eq!(found(&empty), None);
        std::fs::remove_file(format!("{empty}/bao")).unwrap();
        std::fs::create_dir(format!("{empty}/bao")).unwrap();
        assert_eq!(found(&empty), None);
    }
}
