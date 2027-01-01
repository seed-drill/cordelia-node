//! A login to a vault, and what binds it to the vault that it was made for
//! (decision 2026-12-22 (secrets), rule 2).
//!
//! A login is two files of the data directory, which Cordelia writes: the
//! token, and beside it what the login was made with: the address, the
//! namespace, a hash of the CA file, the program, the accessor and when it
//! ends, with an HMAC over all of them that is keyed by the token.
//!
//! **So the login that is in this user's data directory goes to the address
//! that a person said yes to at a terminal, and to no other** ([`bound`]). A
//! command line, an environment or a folder that an agent was handed can name
//! another vault, and another data directory. It cannot make the two files
//! agree with that, without the token.
//!
//! What it can do is name a data directory with a login of its own, whose
//! program then runs as this user, or gives a run a false value (T31). What
//! stands against that is the check of the folder ([`Places::checked`]), which
//! one that keeps its modes passes, as one out of an archive can.
//!
//! **What was checked is what is used:** the token file is read once, and the
//! bytes that the HMAC was checked by are the ones that `bao` is given.

use std::path::{Path, PathBuf};

use cordelia_api::secrets::LoginTo;
use cordelia_core::config::VaultSettings;
use cordelia_core::secrets::{VaultName, is_an_accessor};
use ring::hmac;

use super::answer::Looked;
use super::bao::{Ca, LoggedIn, Token, Vault};
use super::places::{NotRead, Places, read};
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
    /// When it can last end: whoever renews its token gets no further than
    /// `explicit_max_ttl`. Of a token that has none it is its own end, though it
    /// can be renewed past that: `login` warns of it. The person's other devices
    /// name the login until then (rule 9).
    pub lasts: i64,
}

impl Login {
    /// The login's lines, all that its HMAC is over. No part has a line end
    /// in it: each was checked where it was set.
    fn lines(&self) -> String {
        format!(
            "{HEAD}\naddress {}\nnamespace {}\nca_cert {}\nbao {}\naccessor {}\nends {}\nlasts {}\n",
            self.address,
            self.namespace.as_deref().unwrap_or_default(),
            self.ca_cert.map(hex::encode).unwrap_or_default(),
            self.bao.display(),
            self.accessor,
            self.ends,
            self.lasts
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
            lasts: next("lasts ")?.parse().ok()?,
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
    pub fn of(vault: &Vault, looked: &Looked, asked: i64) -> Result<Self, Refusal> {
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
        let after = |secs: u64| asked.saturating_add(i64::try_from(secs).unwrap_or(i64::MAX));
        let ends = after(looked.ttl);
        Ok(Self {
            address: vault.address.clone(),
            namespace: vault.namespace.clone(),
            ca_cert: vault.ca_cert.as_ref().map(Ca::hash),
            bao: vault.bao.clone(),
            accessor: looked.accessor.clone(),
            ends,
            lasts: ends.max(after(looked.explicit_max_ttl)),
        })
    }

    /// The login as this device's own word names it, for when the device is
    /// removed (rule 9).
    pub fn named(&self, vault: &VaultName) -> LoginTo {
        LoginTo {
            vault: vault.to_string(),
            accessor: self.accessor.clone(),
            ends: self.lasts,
        }
    }

    /// Keep the login: write the file that names it, and then the token. Where
    /// this ends between the two, they do not agree, and are no login: but the
    /// file has the accessor, which a `logout` or the next login then names.
    /// Where either cannot be written, neither is left.
    pub fn keep(&self, places: &Places, vault: &VaultName, token: &Token) -> Result<(), Refusal> {
        let file = self.written(token.bytes());
        places
            .puts(&places.login(vault), file.as_bytes())
            .and_then(|()| places.puts(&places.token(vault), token.bytes()))
            .inspect_err(|_| {
                let _ = places.forgets(vault);
            })
    }
}

/// How the login that this device has to a vault stands, by its two files
/// alone.
#[derive(Debug)]
pub enum Has {
    /// Neither file is there.
    None,
    /// One of them is a link, a folder, or one that this user may not read.
    /// Nothing was read of it.
    Odd(Refusal),
    /// The two do not agree, or one is missing or damaged. The login's
    /// file, where it could be read: it is not known to be true.
    NotAgreeing(Option<Login>),
    /// The login's file is the token's.
    Login(Login, Token),
}

/// How the login to `vault` stands. The folder is checked before anything in
/// it is read.
pub fn has(places: &Places, vault: &VaultName) -> Result<Has, Refusal> {
    places.checked()?;
    let (token_at, login_at) = (places.token(vault), places.login(vault));
    let (token, login) = (read(&token_at), read(&login_at));
    // What is odd about one of the two files, if anything is.
    let odd = |read: &Result<_, NotRead>, file| {
        let vault = vault.clone();
        match read.as_ref().err()? {
            NotRead::ALink => Some(Refusal::ALink { vault, file }),
            NotRead::NotAFile => Some(Refusal::NotAFile { vault, file }),
            NotRead::NotAllowed | NotRead::Failed => Some(Refusal::NotReadable { vault, file }),
            NotRead::NotThere | NotRead::TooLong => None,
        }
    };
    if let Some(why) = odd(&token, token_at).or_else(|| odd(&login, login_at)) {
        return Ok(Has::Odd(why));
    }
    let gone = |read: &Result<_, NotRead>| read.as_ref().err() == Some(&NotRead::NotThere);
    if gone(&token) && gone(&login) {
        return Ok(Has::None);
    }
    let token = token.ok().and_then(Token::of);
    let bytes = token.as_ref().map(Token::bytes).unwrap_or_default();
    let login = login.ok().and_then(|login| Login::read(&login, bytes));
    Ok(match (login, token) {
        (Some((login, true)), Some(token)) => Has::Login(login, token),
        (login, _) => Has::NotAgreeing(login.map(|(login, _)| login)),
    })
}

/// The vault that this device's login goes to, with its token, where the
/// login is bound to the vault that the configuration names now (rule 2): the
/// same address, namespace, CA file and program. Nothing is sent before this
/// has said so. With it, what names the login at a removal (rule 9).
///
/// The program is the login's. A configuration that names none leaves that
/// as it is, and one that names another refuses.
pub fn bound(
    places: &Places,
    name: &VaultName,
    settings: &VaultSettings,
    now: i64,
) -> Result<(LoggedIn, LoginTo), Refusal> {
    let (login, token) = match has(places, name)? {
        Has::None => return Err(Refusal::NotLoggedIn(name.clone())),
        Has::Odd(why) => return Err(why),
        Has::NotAgreeing(_) => return Err(Refusal::LoginNotAsWritten(name.clone())),
        Has::Login(login, token) => (login, token),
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
    let ca_cert = ca_of(name, settings.ca_cert.as_deref())?;
    if ca_cert.as_ref().map(Ca::hash) != login.ca_cert {
        return Err(changed("CA file"));
    }
    if settings.bao.as_ref().is_some_and(|bao| *bao != login.bao) {
        return Err(changed("program"));
    }
    if login.ends <= now {
        return Err(Refusal::LoginEnded(name.clone()));
    }
    let is = login.named(name);
    let vault = Vault {
        name: name.clone(),
        address: login.address,
        namespace: login.namespace,
        ca_cert,
        bao: login.bao,
    };
    Ok((LoggedIn { vault, token }, is))
}

/// The CA of a vault's own, where it has one.
pub fn ca_of(vault: &VaultName, ca_cert: Option<&Path>) -> Result<Option<Ca>, Refusal> {
    ca_cert.map(|file| Ca::read(vault, file)).transpose()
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
    let ca_cert = settings.and_then(|settings| settings.ca_cert.as_deref());
    let ca_cert = ca_of(name, ca_cert).ok()?;
    if ca_cert.as_ref().map(Ca::hash) != login.ca_cert {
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
    path.to_str()
        .is_some_and(|path| !path.chars().any(char::is_control))
        && can_be_run(path)
}

/// Whether there is a file at `path` that may be run.
pub fn can_be_run(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .is_ok_and(|found| found.is_file() && found.permissions().mode() & 0o111 != 0)
}

#[cfg(test)]
mod tests {
    use super::super::bao::tests::{StandIn, token};
    use super::super::refusal::NotOurs;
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
            lasts: NOW + 7200,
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
            let read = Login::read(file.as_bytes(), TOKEN);
            assert_eq!(read, Some((login.clone(), true)));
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

    /// A stand-in's places, with `login` kept there as a login is.
    fn logged_in(stand_in: &StandIn, login: &Login) -> (Places, VaultName) {
        let (places, name) = (stand_in.places(), VaultName::of("work").unwrap());
        drop(places.locked(&name).unwrap());
        login.keep(&places, &name, &token(TOKEN)).unwrap();
        (places, name)
    }

    /// The login that is there, where there is one that agrees.
    fn there(places: &Places, name: &VaultName) -> Option<Login> {
        match has(places, name) {
            Ok(Has::Login(login, token)) => {
                assert_eq!(token.bytes(), TOKEN);
                Some(login)
            }
            _ => None,
        }
    }

    /// **A run goes on only where the vault is the one that the login was
    /// made with** (rule 2): another address, namespace, CA file or program
    /// in the configuration refuses, and each is named. So does a login that
    /// has ended. Where it goes on, `bao` gets the token and the CA that were
    /// checked, and not what their files have by then.
    #[test]
    fn a_login_is_used_only_with_the_settings_it_was_made_with() {
        let stand_in = StandIn::answering("", "", 0);
        let ca = stand_in.dir.path().join("ca.pem");
        std::fs::write(&ca, "a certificate").unwrap();
        let name = VaultName::of("work").unwrap();
        let its_ca = Ca::read(&name, &ca).unwrap();
        let hash = its_ca.hash();
        let theirs = ring::digest::digest(&ring::digest::SHA256, b"a certificate");
        assert_eq!(hash.as_slice(), theirs.as_ref());
        let login = Login {
            ca_cert: Some(hash),
            ..login()
        };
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
            ca_cert: Some(its_ca.clone()),
            bao: login.bao.clone(),
        };
        let of = |settings: &VaultSettings, now| {
            bound(&places, &name, settings, now).map(|(logged_in, _)| {
                assert_eq!(logged_in.token.bytes(), TOKEN);
                logged_in.vault
            })
        };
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
        // What was read before is not another by that.
        assert_eq!(its_ca.hash(), hash);
        std::fs::write(&ca, "a certificate").unwrap();
        assert!(of(&settings, login.ends - 1).is_ok());
        let ended = Err(Refusal::LoginEnded(name.clone()));
        assert_eq!(of(&settings, login.ends), ended);
    }

    /// A CA file is a file, of 64 KiB at most: a folder, a pipe that would be
    /// waited for, and what is not there are refused, and so is a longer one,
    /// which has words of its own.
    #[test]
    fn a_ca_file_is_a_file_of_64_kib_at_most() {
        let dir = tempfile::tempdir().unwrap();
        let name = VaultName::of("work").unwrap();
        let at = |file: &str| dir.path().join(file);
        let of = |file: &str| Ca::read(&name, &at(file)).map(|ca| ca.file);
        let not_read = |file: &str| {
            Err(Refusal::CaCertNotRead {
                vault: name.clone(),
                file: at(file),
            })
        };
        std::fs::write(at("ca.pem"), vec![b'a'; 65_536]).unwrap();
        assert_eq!(of("ca.pem"), Ok(at("ca.pem")));
        std::os::unix::fs::symlink(at("ca.pem"), at("link")).unwrap();
        assert_eq!(of("link"), Ok(at("link")), "a system's own is often a link");
        let pipe = std::process::Command::new("mkfifo")
            .arg(at("pipe"))
            .status();
        assert!(pipe.unwrap().success());
        std::fs::create_dir(at("folder")).unwrap();
        std::fs::write(at("zero"), b"a\0b").unwrap();
        for none in ["pipe", "folder", "none", "zero"] {
            assert_eq!(of(none), not_read(none), "{none}");
        }
        std::fs::write(at("ca.pem"), vec![b'a'; 65_537]).unwrap();
        let too_long = Refusal::CaCertTooLong {
            vault: name.clone(),
            file: at("ca.pem"),
        };
        assert_eq!(of("ca.pem"), Err(too_long));
    }

    /// **A link in the place of either file is refused, and is not read
    /// through** (rule 2): beside a login's file that names another address,
    /// a link to the real token would take the token there. A folder there,
    /// and a file that this user may not read, are each said for what they
    /// are. And files that do not agree are no login.
    #[test]
    fn a_link_in_the_place_of_a_logins_file_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let stand_in = StandIn::answering("", "", 0);
        let (places, name) = logged_in(&stand_in, &login());
        let settings = VaultSettings {
            address: login().address,
            namespace: login().namespace,
            ca_cert: None,
            bao: None,
        };
        let refused = || bound(&places, &name, &settings, NOW).unwrap_err();
        assert_eq!(there(&places, &name), Some(login()));
        let not_agreeing = || matches!(has(&places, &name), Ok(Has::NotAgreeing(_)));
        for path in [places.token(&name), places.login(&name)] {
            let odd = |why: Refusal| {
                assert!(matches!(has(&places, &name), Ok(Has::Odd(odd)) if odd == why));
                assert_eq!(refused(), why);
            };
            let (vault, file) = (name.clone(), path.clone());
            let real = stand_in.dir.path().join("real");
            std::fs::rename(&path, &real).unwrap();
            // To the very file that was there, and to nothing.
            for leads_to in [real.clone(), stand_in.dir.path().join("nothing")] {
                std::os::unix::fs::symlink(leads_to, &path).unwrap();
                odd(Refusal::ALink {
                    vault: vault.clone(),
                    file: file.clone(),
                });
                std::fs::remove_file(&path).unwrap();
            }
            std::fs::create_dir(&path).unwrap();
            odd(Refusal::NotAFile {
                vault: vault.clone(),
                file: file.clone(),
            });
            std::fs::remove_dir(&path).unwrap();
            // One of the two alone is no login.
            assert!(not_agreeing());
            assert_eq!(refused(), Refusal::LoginNotAsWritten(name.clone()));
            std::fs::rename(&real, &path).unwrap();
            if !rustix::process::geteuid().is_root() {
                let mode = |mode| std::fs::Permissions::from_mode(mode);
                std::fs::set_permissions(&path, mode(0o000)).unwrap();
                odd(Refusal::NotReadable { vault, file });
                std::fs::set_permissions(&path, mode(0o600)).unwrap();
            }
        }
        assert_eq!(there(&places, &name), Some(login()));
        // Another token, none, one that no vault makes, and one that is
        // longer than any.
        for other in [
            &b"s.InventedTokenInvented02"[..],
            b"",
            b"s.Invented Token",
            b"s.InventedTokenInvented01\n",
            &[b'a'; 65_537],
        ] {
            std::fs::write(places.token(&name), other).unwrap();
            let kept = has(&places, &name);
            assert!(matches!(kept, Ok(Has::NotAgreeing(Some(kept))) if kept == login()));
            assert_eq!(refused(), Refusal::LoginNotAsWritten(name.clone()));
        }

        // A link is taken away, and what it leads to stays.
        std::fs::remove_file(places.token(&name)).unwrap();
        let real = stand_in.dir.path().join("real");
        std::fs::write(&real, TOKEN).unwrap();
        std::os::unix::fs::symlink(&real, places.token(&name)).unwrap();
        assert_eq!(places.forgets(&name), Ok(()));
        assert_eq!(std::fs::read(&real).unwrap(), TOKEN);
        assert!(matches!(has(&places, &name), Ok(Has::None)));
        assert_eq!(refused(), Refusal::NotLoggedIn(name.clone()));
        assert_eq!(places.forgets(&name), Ok(()));

        // **Where one of the two cannot be written, neither is left,** nor a
        // half of either: here the token's place is a folder with a file in it.
        let in_the_way = places.token(&name);
        std::fs::create_dir(&in_the_way).unwrap();
        std::fs::write(in_the_way.join("a file"), "").unwrap();
        let kept = login().keep(&places, &name, &token(TOKEN));
        assert_eq!(kept, Err(Refusal::NoFolder(in_the_way.clone())));
        let left = std::fs::read_dir(places.folder()).unwrap();
        let mut left: Vec<_> = left.map(|entry| entry.unwrap().file_name()).collect();
        left.sort();
        assert_eq!(left, ["work.lock", "work.token"]);
        std::fs::remove_dir_all(&in_the_way).unwrap();

        // Nothing in a folder that others can open is read.
        login().keep(&places, &name, &token(TOKEN)).unwrap();
        let open = std::fs::Permissions::from_mode(0o755);
        std::fs::set_permissions(places.folder(), open).unwrap();
        let not_ours = Refusal::FolderNotOurs {
            folder: places.folder().into(),
            why: NotOurs::OpenToOthers,
        };
        assert_eq!(refused(), not_ours);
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
        let its_ca = Ca::read(&name, &ca).unwrap();
        let of_ca = Login {
            ca_cert: Some(its_ca.hash()),
            ..login()
        };
        let there = to_end_at(&name, &of_ca, Some(&with_ca)).unwrap();
        assert_eq!(there.address, of_ca.address);
        assert_eq!(there.ca_cert, Some(its_ca));
        assert_eq!(to_end_at(&name, &of_ca, Some(&elsewhere)), None);
        assert_eq!(to_end_at(&name, &of_ca, None), None);
        std::fs::write(&ca, "another").unwrap();
        assert_eq!(to_end_at(&name, &of_ca, Some(&with_ca)), None);
    }

    /// A root token, a batch token, one with no accessor that can be named,
    /// and one with no life left are not kept (rule 2). Any other is, with
    /// when it ends, and when it can last end: the file has that too, so a login
    /// that no node knew of is named with it later (rule 9).
    #[test]
    fn a_root_token_and_a_batch_token_are_not_kept() {
        let vault = StandIn::answering("", "", 0).logged_in().vault;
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
            Login::of(&vault, &looked, NOW)
        };
        let kept = of(&|_| {}).unwrap();
        assert_eq!((kept.ends, &kept.accessor), (NOW + 3600, &login().accessor));
        assert_eq!(kept.ca_cert, vault.ca_cert.as_ref().map(Ca::hash));
        let name = vault.name.clone();
        for (most, lasts) in [(0, 3600), (60, 3600), (86_400, 86_400)] {
            let kept = of(&|l| l.explicit_max_ttl = most).unwrap();
            let (from_its_file, _) = Login::read(kept.written(TOKEN).as_bytes(), TOKEN).unwrap();
            assert_eq!(from_its_file.ends, NOW + 3600);
            assert_eq!(from_its_file.named(&name).ends, NOW + lasts, "{most}");
        }
        assert_eq!(
            of(&|l| l.explicit_max_ttl = u64::MAX).unwrap().lasts,
            i64::MAX
        );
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
            let is_batch = of(&|l| l.accessor = accessor.into());
            assert_eq!(is_batch, batch, "{accessor:?}");
        }
        assert!(of(&|l| l.accessor = "a".repeat(64)).is_ok());
        assert!(of(&|l| l.accessor = "f6d3c1ea-1b1c-4d5c.a".into()).is_ok());
        assert_eq!(of(&|l| l.ttl = 0), Err(Refusal::NoLifeLeft(name)));
        assert_eq!(of(&|l| l.ttl = u64::MAX).unwrap().ends, i64::MAX);
    }

    /// The program is looked for in the folders of the PATH that are named
    /// in full, in their order: **not in one that is named from where the
    /// command happens to run,** though the program is there.
    #[test]
    fn bao_is_found_only_in_a_folder_that_is_named_in_full() {
        let stand_in = StandIn::answering("", "", 0);
        let dir = stand_in.dir.path().display().to_string();
        let empty = tempfile::tempdir().unwrap();
        let empty = empty.path().display().to_string();
        let found = |path: &str| found_on_the_path(Some(path.into()));
        assert_eq!(found(&format!("{empty}:{dir}")), Some(stand_in.bao()));
        // The same folder, by a way that begins where this test runs.
        let here = std::env::current_dir().unwrap();
        let up = "../".repeat(here.components().count() - 1);
        let from_here = format!("{up}{}", dir.trim_start_matches('/'));
        assert!(Path::new(&from_here).join("bao").exists(), "{from_here}");
        assert_eq!(found(&from_here), None);
        assert_eq!(found(&format!("{from_here}:{dir}")), Some(stand_in.bao()));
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
