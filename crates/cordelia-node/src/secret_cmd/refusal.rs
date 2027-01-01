//! Why a `cordelia secret` command does not go on (decision 2026-12-22
//! (secrets), rule 6): each reason with its own words, and with the next
//! command or the next step.
//!
//! **No variant holds a value, a token, or a text of the program `bao`.**
//! What `bao` says is matched by a few known words, and is never passed on:
//! so nothing that a vault answers is printed. A new variant keeps to that.

use std::fmt;
use std::path::PathBuf;

use cordelia_core::config::NotASetting;
use cordelia_core::protocol::{SECRET_BAO_TIMEOUT_SECS, SECRET_VALUE_MAX_BYTES, SECRETS_MAX};
use cordelia_core::secrets::{Reference, SecretName, VaultName};

/// How the login that a vault's token should be is made (rule 2): a token
/// for this device alone, an orphan, with a life, a cap and a policy.
pub const HOW_A_LOGIN_IS_MADE: &str = "bao write auth/token/create-orphan policies=<policy> \
                                       ttl=<life> explicit_max_ttl=<most>";

/// Why a command of secrets stops. Nothing here is a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// Secrets are off in the configuration at this path (rule 10).
    Off(PathBuf),
    /// No secret has that name.
    NoSuchSecret(SecretName),
    /// What is kept under the name is of a form that this version does not
    /// know.
    NeedsANewerVersion(SecretName),
    /// What is kept under the name cannot be read.
    Damaged(SecretName),
    /// The name stands for another place than when it last ran or was added
    /// here, and no person has said yes to that (rule 8).
    PointsElsewhere(SecretName),
    /// Cordelia keeps the value of the name itself now. It was a vault's when it last ran
    /// or was added here, and no person has said yes to that (rule 8).
    IsKeptNow(SecretName),
    /// A `--env` is not a variable, `=` and a secret's name.
    NotAPair,
    /// Two `--env` name this variable.
    Twice(String),
    /// More `--env` than a device has secrets.
    TooManyNames,
    /// The program could not be started: how the system says it.
    ProgramNotStarted {
        program: String,
        why: std::io::ErrorKind,
    },
    /// The configuration at this path names no such vault.
    NoSuchVault { vault: VaultName, config: PathBuf },
    /// The configuration's settings of the vault cannot be used.
    BadSettings { vault: VaultName, why: NotASetting },
    /// The file of `ca_cert` is longer than `bao` can be given.
    CaCertTooLong { vault: VaultName, file: PathBuf },
    /// The file of `ca_cert` could not be read.
    CaCertNotRead { vault: VaultName, file: PathBuf },
    /// `bao` is not on the PATH, and the configuration does not name it.
    BaoNotFound(VaultName),
    /// There is no program at the path of `bao`, or it could not be run.
    BaoNotRun { vault: VaultName, bao: PathBuf },
    /// This device has no login to the vault.
    NotLoggedIn(VaultName),
    /// The login has ended, by the time that it was given.
    LoginEnded(VaultName),
    /// This setting of the vault is not the one that the login was made
    /// with (rule 2).
    Changed {
        vault: VaultName,
        what: &'static str,
    },
    /// The login's two files are not as `secret login` wrote them (rule 2).
    LoginNotAsWritten(VaultName),
    /// One of the login's two files is a link (rule 2).
    ALink { vault: VaultName, file: PathBuf },
    /// One of them is a folder, or something else that is no file.
    NotAFile { vault: VaultName, file: PathBuf },
    /// One of them cannot be read by this user.
    NotReadable { vault: VaultName, file: PathBuf },
    /// The folder of the logins is not this user's alone (rule 2).
    FolderNotOurs { folder: PathBuf, why: NotOurs },
    /// Another command logs in to the vault, or out of it, now.
    Busy(VaultName),
    /// This device has a login to the vault that has not ended: `secret
    /// login` makes no other beside it.
    LoggedInAlready(VaultName),
    /// The token is a root token.
    RootToken(VaultName),
    /// The token is a batch token, or has no accessor.
    BatchToken(VaultName),
    /// The token has no life left, or none that the vault says.
    NoLifeLeft(VaultName),
    /// `bao login` made no login.
    LoginNotMade { vault: VaultName, address: String },
    /// The vault did not answer.
    OutOfReach { vault: VaultName, address: String },
    /// The vault's certificate is of a CA that this device does not trust.
    Certificate(VaultName),
    /// The vault's certificate has ended, or has not begun.
    CertificateEnded(VaultName),
    /// The vault's certificate is for another name than its address.
    CertificateOfAnother { vault: VaultName, address: String },
    /// The vault has no such namespace, or has it no more.
    NoSuchNamespace {
        vault: VaultName,
        namespace: Option<String>,
    },
    /// What answers at the address has none of a vault's routes.
    NotAVault { vault: VaultName, address: String },
    /// The vault answered with another address to go to.
    SentElsewhere { vault: VaultName, address: String },
    /// The vault is sealed.
    Sealed(VaultName),
    /// The mount is not KV version 2: what it is, where the vault said, and
    /// where that is a kind that is known here.
    NotKvVersion2 {
        at: Reference,
        kind: Option<&'static str>,
    },
    /// The vault no longer takes the login.
    EndedAtTheVault(VaultName),
    /// The vault refused the path, or has no such mount.
    PathRefused(Reference),
    /// The vault refused before it came to the path, and did not say which
    /// of two reasons it had: the login has ended, or it reaches no such
    /// mount.
    LoginOrMountRefused(Reference),
    /// There is nothing at the path.
    NothingThere(Reference),
    /// The value at the path has no such field.
    NoSuchField(Reference),
    /// The value at the path was deleted at the vault.
    Deleted(Reference),
    /// The value at the path was destroyed at the vault, for good.
    Destroyed(Reference),
    /// The field is no text.
    NotText(Reference),
    /// The value has a zero byte.
    ZeroByte(Reference),
    /// The value, or the answer that it is in, is too long.
    TooLong(Reference),
    /// The folder of the logins could not be made or read.
    NoFolder(PathBuf),
    /// A file of a login could not be taken away.
    NotTakenAway(PathBuf),
    /// This device has no key for the leak check (rule 7), so the node could
    /// look for no value.
    NoCheckKey,
    /// What `bao` answered is not what it answers.
    NotUnderstood { vault: VaultName, bao: PathBuf },
    /// `bao` failed in a way that has no words here.
    Failed {
        vault: VaultName,
        /// The command that asks the vault how it is.
        status: String,
        code: Option<i32>,
    },
}

/// Why the folder of the logins is not this user's alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotOurs {
    ALink,
    NotAFolder,
    AnotherUsers,
    /// Its mode lets others in.
    OpenToOthers,
}

impl std::error::Error for Refusal {}

impl Refusal {
    /// The words for a device that has no login yet: they do not say to log
    /// out of one first.
    pub fn with_no_login(self) -> anyhow::Error {
        anyhow::anyhow!("{self:#}")
    }
}

/// In the alternate form, for a device that has no login
/// ([`Refusal::with_no_login`]).
impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let has_a_login = !f.alternate();
        let again = |vault| Again { vault, has_a_login };
        match self {
            Self::Off(config) => write!(
                f,
                "Secrets are off on this device. They are a trial. To turn them on, put enabled \
                 = true under [secrets] in {}. Then restart the node:\n{}",
                config.display(),
                cordelia_api::commands::restart_says(std::env::consts::OS)
            ),
            Self::NoSuchSecret(name) => write!(
                f,
                "No secret has the name {name}. A person can set it at a terminal:\n  cordelia \
                 secret set {name}\nIf its value is in a vault:\n  cordelia secret add {name} \
                 --vault <vault> --path <path> --field <field>"
            ),
            Self::NeedsANewerVersion(name) => write!(
                f,
                "The secret {name} needs a newer version of Cordelia. Update Cordelia on this \
                 device. Then run cordelia secret list."
            ),
            Self::Damaged(name) => write!(
                f,
                "What this device keeps under the name {name} is damaged. Add it again with \
                 cordelia secret add. Or remove it with cordelia secret rm {name}."
            ),
            Self::PointsElsewhere(name) => write!(
                f,
                "The secret {name} points to another place than when this device last used it. So \
                 Cordelia started nothing. A person can look at both places at a terminal, and \
                 say yes to the new one:\n  cordelia secret accept {name}"
            ),
            Self::IsKeptNow(name) => write!(
                f,
                "The secret {name} was in a vault when this device last used it. Cordelia keeps a \
                 value under that name itself now, so it started nothing. A person can look at \
                 both at a terminal, and say yes to the new one:\n  cordelia secret accept {name}"
            ),
            Self::NotAPair => write!(
                f,
                "Each --env gives a variable the value of a secret, by its name: --env \
                 TOKEN=github-token. A variable has letters, digits and `_`, with no digit \
                 first. To see the names, run cordelia secret list."
            ),
            Self::Twice(variable) => write!(
                f,
                "The variable {variable} is there twice. Give each variable one secret. Then run \
                 the same command again."
            ),
            Self::TooManyNames => write!(
                f,
                "A program can get {SECRETS_MAX} secrets at most. Give it fewer. Then run the \
                 same command again."
            ),
            Self::ProgramNotStarted { program, why } => {
                match why {
                    std::io::ErrorKind::NotFound => {
                        write!(f, "There is no program {program} here. ")?
                    }
                    std::io::ErrorKind::PermissionDenied => {
                        write!(f, "You may not run the program {program}. ")?
                    }
                    std::io::ErrorKind::ArgumentListTooLong => write!(
                        f,
                        "The variables and arguments of {program} are too long together. "
                    )?,
                    why => write!(f, "The program {program} did not start ({why}). ")?,
                }
                write!(
                    f,
                    "Nothing got a secret. Check what stands after --. Then run the same command \
                     again."
                )
            }
            Self::NoSuchVault { vault, config } => write!(
                f,
                "The configuration of this device has no vault {vault}. Add it to {}, with your \
                 vault's own address:\n  [secrets.vaults.{vault}]\n  address = \
                 \"https://vault.example.org:8200\"\nThen run cordelia secret login {vault}.",
                config.display()
            ),
            Self::BadSettings { vault, why } => write!(
                f,
                "Cordelia cannot use [secrets.vaults.{vault}] in the configuration. {why} Then \
                 run cordelia secret login {vault}."
            ),
            Self::CaCertTooLong { vault, file } => write!(
                f,
                "The file {} is too long to be the certificate of one CA: it has more than \
                 {SECRET_VALUE_MAX_BYTES} bytes. Set ca_cert in [secrets.vaults.{vault}] to a \
                 file with the certificate of the vault's own CA alone. If the file is the \
                 system's list, take ca_cert out, since that list is trusted already. Then run \
                 cordelia secret login {vault}.",
                file.display()
            ),
            Self::CaCertNotRead { vault, file } => write!(
                f,
                "Cordelia could not read the file {}. It is the ca_cert of the vault {vault}. \
                 Put the file there. Then run cordelia secret login {vault}.",
                file.display()
            ),
            Self::BaoNotFound(vault) => write!(
                f,
                "Cordelia did not find the program bao, which reads a vault. Install OpenBao: \
                 https://openbao.org/docs/install\nOr set bao in [secrets.vaults.{vault}] to its \
                 full path. Then run cordelia secret login {vault}."
            ),
            Self::BaoNotRun { vault, bao } => write!(
                f,
                "Cordelia could not run the program {}. It reads the vault {vault}. Install \
                 OpenBao there. Or log in again with the program that you have:\n{}",
                bao.display(),
                again(vault)
            ),
            Self::NotLoggedIn(vault) => write!(
                f,
                "This device is not logged in to the vault {vault}. A person can log in at a \
                 terminal:\n  cordelia secret login {vault}"
            ),
            Self::LoginEnded(vault) => write!(
                f,
                "This device's login to the vault {vault} has ended. A person can log in again \
                 at a terminal:\n  cordelia secret login {vault}"
            ),
            Self::Changed { vault, what } => write!(
                f,
                "The {what} of the vault {vault} changed since you logged in. Cordelia sent \
                 nothing there. If you made this change, log in again:\n{}",
                again(vault)
            ),
            Self::LoginNotAsWritten(vault) => write!(
                f,
                "The login files of the vault {vault} are not as Cordelia wrote them. Cordelia \
                 sent nothing. A person can log in again at a terminal:\n  cordelia secret login \
                 {vault}"
            ),
            Self::ALink { vault, file } => write!(
                f,
                "The path {} is a link. Cordelia did not make it, and sent nothing. A person can \
                 take it away and log in again:\n{}",
                file.display(),
                again(vault)
            ),
            Self::NotAFile { vault, file } => write!(
                f,
                "There is something at {} that is not a file. Cordelia needs that path for the \
                 login to the vault {vault}, and did not make it. Move it away. Then run the \
                 same command again.",
                file.display()
            ),
            Self::NotReadable { vault, file } => write!(
                f,
                "Cordelia may not read the file {}, so it cannot use the login to the vault \
                 {vault}. If the file is yours, run this command, and then the same command \
                 again:\n  chmod 600 '{}'",
                file.display(),
                file.display()
            ),
            Self::FolderNotOurs { folder, why } => {
                let folder = folder.display();
                match why {
                    NotOurs::ALink => write!(f, "The folder {folder} is a link. ")?,
                    NotOurs::NotAFolder => write!(f, "The path {folder} is not a folder. ")?,
                    NotOurs::AnotherUsers => write!(f, "The folder {folder} is another user's. ")?,
                    NotOurs::OpenToOthers => write!(f, "Other users can open {folder}. ")?,
                }
                write!(
                    f,
                    "Cordelia uses a login only from a folder that is yours alone, so it did \
                     nothing. "
                )?;
                match why {
                    // No command that puts it right: an agent runs what it
                    // reads, and the folder can be somebody else's trap.
                    NotOurs::OpenToOthers => write!(
                        f,
                        "A person must look at the folder first, and an agent must not change \
                         it. If it came with a project or from somebody else, do not use it. A \
                         login in it can be theirs. If it is your own, close it to all other \
                         users. Then run the same command again."
                    ),
                    _ => write!(
                        f,
                        "Move it away, or use another data directory. Then run the same command \
                         again."
                    ),
                }
            }
            Self::Busy(vault) => write!(
                f,
                "Another command logs in to the vault {vault}, or out of it. Let that one end \
                 first. Then run the same command again."
            ),
            Self::LoggedInAlready(vault) => write!(
                f,
                "This device is logged in to the vault {vault} already. End that login first, so \
                 that it does not stay at the vault. Then log in again:\n{}",
                again(vault)
            ),
            Self::RootToken(vault) => write!(
                f,
                "That is a root token, and Cordelia did not keep it. A root token can do \
                 anything in the vault. Make one for this device alone:\n  \
                 {HOW_A_LOGIN_IS_MADE}\nThen run cordelia secret login {vault}."
            ),
            Self::BatchToken(vault) => write!(
                f,
                "That is a batch token, and Cordelia did not keep it. If you lose this device, \
                 nobody can end a batch token. Make a service token for this device:\n  \
                 {HOW_A_LOGIN_IS_MADE}\nThen run cordelia secret login {vault}."
            ),
            Self::NoLifeLeft(vault) => write!(
                f,
                "That token has no time left, and Cordelia did not keep it. Make one with a \
                 life:\n  {HOW_A_LOGIN_IS_MADE}\nThen run cordelia secret login {vault}."
            ),
            Self::LoginNotMade { vault, address } => write!(
                f,
                "The program bao did not log in, and says why above. This device is not logged \
                 in to the vault {vault}. If it says 404 or an empty response, {address} is not \
                 the address of the vault's own server. Set that address in \
                 [secrets.vaults.{vault}]. To try again, run cordelia secret login {vault}."
            ),
            Self::OutOfReach { vault, address } => write!(
                f,
                "The vault {vault} did not answer at {address} within {SECRET_BAO_TIMEOUT_SECS} \
                 seconds. Check that it runs, and that this device can reach it. Then run the \
                 same command again."
            ),
            Self::Certificate(vault) => write!(
                f,
                "This device does not trust the certificate of the vault {vault}. If the vault \
                 has its own CA, set ca_cert in [secrets.vaults.{vault}] to the CA's file. Then \
                 log in again:\n{}",
                again(vault)
            ),
            Self::CertificateEnded(vault) => write!(
                f,
                "The certificate of the vault {vault} has ended, or has not begun. Check the \
                 clock of this device. If it is right, whoever runs the vault must renew the \
                 certificate. Then run the same command again."
            ),
            Self::CertificateOfAnother { vault, address } => write!(
                f,
                "The certificate of the vault {vault} is not for {address}. Set the address to a \
                 name that the certificate has. Then log in again:\n{}",
                again(vault)
            ),
            Self::NoSuchNamespace {
                vault,
                namespace: Some(namespace),
            } => write!(
                f,
                "The vault {vault} has no namespace {namespace}, or has it no more. A login in \
                 it is gone with it. Set the namespace to one that is there. Then log in \
                 again:\n{}",
                again(vault)
            ),
            Self::NoSuchNamespace {
                vault,
                namespace: None,
            } => write!(
                f,
                "The vault {vault} says that the namespace of the login is not there. The \
                 configuration names none. If the vault has namespaces, set the right one in \
                 [secrets.vaults.{vault}]. Then log in again:\n{}",
                again(vault)
            ),
            Self::NotAVault { vault, address } => write!(
                f,
                "What answers at {address} is not a vault (404). Set the address of the vault \
                 {vault} in [secrets.vaults.{vault}]. Then log in again:\n{}",
                again(vault)
            ),
            Self::SentElsewhere { vault, address } => write!(
                f,
                "The vault {vault} did not answer at {address} itself. It may have named another \
                 address, and Cordelia does not take a login there. Set the address of the \
                 server that answers. Then log in again:\n{}",
                again(vault)
            ),
            Self::Sealed(vault) => write!(
                f,
                "The vault {vault} is sealed, so nobody can read it. Whoever runs it can open it \
                 with bao operator unseal. Then run the same command again."
            ),
            Self::NotKvVersion2 { at, kind } => {
                let (mount, vault) = (at.mount(), at.vault());
                match *kind {
                    Some("kv") => write!(
                        f,
                        "The mount {mount} of the vault {vault} is KV version 1, and Cordelia \
                         reads only version 2. "
                    )?,
                    Some(kind) => write!(
                        f,
                        "The mount {mount} of the vault {vault} is of the type {kind}, and \
                         Cordelia reads only KV version 2. "
                    )?,
                    None => write!(
                        f,
                        "The mount {mount} of the vault {vault} is not KV version 2, and \
                         Cordelia reads only that. "
                    )?,
                }
                write!(
                    f,
                    "Put the value in a mount of that version. Then give the secret its mount \
                     with cordelia secret add and --mount."
                )
            }
            Self::EndedAtTheVault(vault) => write!(
                f,
                "The vault {vault} no longer takes this device's login. It ended, or somebody \
                 ended it there. A person can log in again at a terminal:\n{}",
                again(vault)
            ),
            Self::LoginOrMountRefused(at) => write!(
                f,
                "The vault {} refused (403), and did not say which of two reasons it has. The \
                 login may have ended there. Then a person can log in again at a terminal:\n{}\n\
                 Or the login's policy does not reach the mount {}. It must allow the path, with \
                 data/ in it:\n{}",
                at.vault(),
                again(at.vault()),
                at.mount(),
                Policy(at)
            ),
            Self::PathRefused(at) => write!(
                f,
                "The vault {} refused {}/{}, or has no mount {}. The policy of this device's \
                 login must allow the path, with data/ in it:\n{}\nThen run the same command \
                 again.",
                at.vault(),
                at.mount(),
                at.path(),
                at.mount(),
                Policy(at)
            ),
            Self::NothingThere(at) => write!(
                f,
                "The vault {} has nothing at {}/{}. Put the value there, or give the secret its \
                 right path with cordelia secret add. {}",
                at.vault(),
                at.mount(),
                at.path(),
                Puts("put", at)
            ),
            Self::NoSuchField(at) => write!(
                f,
                "What the vault {} has at {}/{} has no field {}. Give the secret its right field \
                 with cordelia secret add. Or add the field. {}",
                at.vault(),
                at.mount(),
                at.path(),
                at.field(),
                Puts("patch", at)
            ),
            Self::Deleted(at) => write!(
                f,
                "Somebody deleted the value at {}/{} in the vault {}. Someone with the right to \
                 do so can bring it back:\n  bao kv undelete -mount={} -versions=<version> {}\nThen run the same \
                 command again.",
                at.mount(),
                at.path(),
                at.vault(),
                at.mount(),
                at.path()
            ),
            Self::Destroyed(at) => write!(
                f,
                "Somebody destroyed the value at {}/{} in the vault {}. It cannot be brought \
                 back. Put a new one there. {}",
                at.mount(),
                at.path(),
                at.vault(),
                Puts("put", at)
            ),
            Self::NotText(at) => write!(
                f,
                "The field {} at {}/{} is not text, and Cordelia takes only text. Write it again \
                 as text. {}",
                at.field(),
                at.mount(),
                at.path(),
                Puts("patch", at)
            ),
            Self::ZeroByte(at) => write!(
                f,
                "The value at {}/{} has a zero byte in it. No program can take that in a \
                 variable. Write it in another form, such as base64. Then run the same command \
                 again.",
                at.mount(),
                at.path()
            ),
            Self::TooLong(at) => write!(
                f,
                "What the vault {} has at {}/{} is too long. A value can have \
                 {SECRET_VALUE_MAX_BYTES} bytes at most. Put it at a path of its own, or make it \
                 shorter. Then run the same command again.",
                at.vault(),
                at.mount(),
                at.path()
            ),
            Self::NoFolder(folder) => write!(
                f,
                "Cordelia could not make or read {}. It must be yours, on a disk that has room \
                 and that you can write to. Then run the same command again.",
                folder.display()
            ),
            Self::NoCheckKey => write!(
                f,
                "This device cannot check your memory files for secrets yet, so nothing was done. \
                 The node makes what the check needs when it starts with secrets on. Restart the \
                 node:\n{}\nThen run the same command again.",
                cordelia_api::commands::restart_says(std::env::consts::OS)
            ),
            Self::NotTakenAway(file) => write!(
                f,
                "Cordelia could not remove {}. It can be a login to a vault. Remove it yourself. \
                 Then run the same command again.",
                file.display()
            ),
            Self::NotUnderstood { vault, bao } => write!(
                f,
                "Cordelia did not understand what {} answered for the vault {vault}. Check that \
                 it is the program of OpenBao:\n  {} version",
                bao.display(),
                bao.display()
            ),
            Self::Failed {
                vault,
                status,
                code,
            } => {
                match code {
                    Some(code) => write!(f, "The program bao failed with exit code {code}. ")?,
                    None => write!(f, "The program bao was stopped. ")?,
                }
                write!(
                    f,
                    "It was asked for the vault {vault}, and Cordelia does not know why it \
                     failed. Check that it answers:\n  {status}"
                )
            }
        }
    }
}

/// The two commands that end a login that is there and make another: `secret
/// login` makes none beside one that has not ended.
/// Where the device has no login yet, only the second.
struct Again<'a> {
    vault: &'a VaultName,
    has_a_login: bool,
}

impl fmt::Display for Again<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let vault = self.vault;
        if self.has_a_login {
            writeln!(f, "  cordelia secret logout {vault}")?;
        }
        write!(f, "  cordelia secret login {vault}")
    }
}

/// How a person puts a value at a reference's place, with `put` or `patch`: so
/// that it is not shown as it is typed, is in no argument and in no history,
/// and has no line end after it. `field=-` alone would take the line end of
/// what is typed for a part of the value. It works in bash and in zsh.
pub struct Puts<'a>(pub &'static str, pub &'a Reference);

impl fmt::Display for Puts<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self(how, at) = self;
        write!(
            f,
            "Run this command, type the value and press Enter. Nothing that you type is \
             shown:\n  (IFS= read -rs v; printf %s \"$v\" | bao kv {how} -mount={} {} {}=-)",
            at.mount(),
            at.path(),
            at.field()
        )
    }
}

/// The line of a policy that lets a login read the path of a reference. A
/// KV version 2 mount has its values under `data/` (rule 6).
struct Policy<'a>(&'a Reference);

impl fmt::Display for Policy<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "  path \"{}/data/{}\" {{ capabilities = [\"read\"] }}",
            self.0.mount(),
            self.0.path()
        )
    }
}
