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
    /// No secret of this device has that name.
    NoSuchSecret(SecretName),
    /// What is kept under the name is of a form that this version does not
    /// know.
    NeedsANewerVersion(SecretName),
    /// What is kept under the name cannot be read.
    Damaged(SecretName),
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
    /// One of the login's two files is a link, or no file (rule 2).
    ALink { vault: VaultName, file: PathBuf },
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
    LoginNotMade(VaultName),
    /// The vault did not answer.
    OutOfReach { vault: VaultName, address: String },
    /// The vault's certificate is not one that this device trusts.
    Certificate(VaultName),
    /// The vault answered with another address to go to.
    SentElsewhere { vault: VaultName, address: String },
    /// The vault is sealed.
    Sealed(VaultName),
    /// The mount is KV version 1.
    KvVersion1(Reference),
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
    /// The field is no text.
    NotText(Reference),
    /// The value has a zero byte.
    ZeroByte(Reference),
    /// The value, or the answer that it is in, is too long.
    TooLong(Reference),
    /// The folder that is the program's home has something in it (rule 3).
    HomeNotEmpty(PathBuf),
    /// The folder of the logins could not be made or read.
    NoFolder(PathBuf),
    /// A file of a login could not be taken away.
    NotTakenAway(PathBuf),
    /// What `bao` answered is not what it answers.
    NotUnderstood { vault: VaultName, bao: PathBuf },
    /// `bao` failed in a way that has no words here.
    Failed {
        vault: VaultName,
        address: String,
        bao: PathBuf,
        code: Option<i32>,
    },
}

impl std::error::Error for Refusal {}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Off(config) => write!(
                f,
                "Secrets are off on this device. They are a trial. To turn them on, put these \
                 lines in {}:\n  [secrets]\n  enabled = true\nThen restart the node:\n{}",
                config.display(),
                cordelia_api::commands::restart_says(std::env::consts::OS)
            ),
            Self::NoSuchSecret(name) => write!(
                f,
                "No secret has the name {name}. A person can add it at a terminal, with this \
                 command:\n  cordelia secret add {name} --vault <vault> --path <path> --field \
                 <field>"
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
                Again(vault)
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
                Again(vault)
            ),
            Self::LoginNotAsWritten(vault) => write!(
                f,
                "The login files of the vault {vault} are not as Cordelia wrote them. Cordelia \
                 sent nothing. A person can log in again at a terminal:\n  cordelia secret login \
                 {vault}"
            ),
            Self::ALink { vault, file } => write!(
                f,
                "The path {} is a link, or is not a file. Cordelia did not make it so, and sent \
                 nothing. A person can take it away and log in again:\n{}",
                file.display(),
                Again(vault)
            ),
            Self::LoggedInAlready(vault) => write!(
                f,
                "This device is logged in to the vault {vault} already. End that login first, so \
                 that it does not stay at the vault. Then log in again:\n{}",
                Again(vault)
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
            Self::LoginNotMade(vault) => write!(
                f,
                "The program bao did not log in, and says why above. This device is not logged \
                 in to the vault {vault}. To try again, run cordelia secret login {vault}."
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
                Again(vault)
            ),
            Self::SentElsewhere { vault, address } => write!(
                f,
                "The vault {vault} did not answer at {address} itself. It may have named another \
                 address, and Cordelia does not take a login there. Set the address of the \
                 server that answers. Then log in again:\n{}",
                Again(vault)
            ),
            Self::Sealed(vault) => write!(
                f,
                "The vault {vault} is sealed, so nobody can read it. Whoever runs it can open it \
                 with bao operator unseal. Then run the same command again."
            ),
            Self::KvVersion1(at) => write!(
                f,
                "The mount {} of the vault {} is KV version 1, and Cordelia reads version 2. \
                 Whoever runs the vault can change it:\n  bao kv enable-versioning {}\nThen run \
                 the same command again.",
                at.mount(),
                at.vault(),
                at.mount()
            ),
            Self::EndedAtTheVault(vault) => write!(
                f,
                "The vault {vault} no longer takes this device's login. It ended, or somebody \
                 ended it there. A person can log in again at a terminal:\n{}",
                Again(vault)
            ),
            Self::LoginOrMountRefused(at) => write!(
                f,
                "The vault {} refused (403), and did not say which of two reasons it has. The \
                 login may have ended there. Then a person can log in again at a terminal:\n{}\n\
                 Or the login's policy does not reach the mount {}. It must allow the path, with \
                 data/ in it:\n{}",
                at.vault(),
                Again(at.vault()),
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
                 right path with cordelia secret add. This command reads the value from its \
                 input:\n  bao kv put -mount={} {} {}=-",
                at.vault(),
                at.mount(),
                at.path(),
                at.mount(),
                at.path(),
                at.field()
            ),
            Self::NoSuchField(at) => write!(
                f,
                "What the vault {} has at {}/{} has no field {}. Give the secret its right field \
                 with cordelia secret add. Or add the field, which this command reads from its \
                 input:\n  bao kv patch -mount={} {} {}=-",
                at.vault(),
                at.mount(),
                at.path(),
                at.field(),
                at.mount(),
                at.path(),
                at.field()
            ),
            Self::Deleted(at) => write!(
                f,
                "Somebody deleted the value at {}/{} in the vault {}. Whoever may can bring it \
                 back:\n  bao kv undelete -mount={} -versions=<version> {}\nThen run the same \
                 command again.",
                at.mount(),
                at.path(),
                at.vault(),
                at.mount(),
                at.path()
            ),
            Self::NotText(at) => write!(
                f,
                "The field {} at {}/{} is not text, and Cordelia takes only text. This command \
                 writes it as text, read from its input:\n  bao kv patch -mount={} {} {}=-",
                at.field(),
                at.mount(),
                at.path(),
                at.mount(),
                at.path(),
                at.field()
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
            Self::HomeNotEmpty(home) => write!(
                f,
                "The folder {} must be an empty folder, and it is not. A file there could send \
                 your login to another server. Look at what is there, and remove it. Then run \
                 the same command again.",
                home.display()
            ),
            Self::NoFolder(folder) => write!(
                f,
                "Cordelia could not make or read the folder {}. It must be yours, on a disk that \
                 you can write to. Then run the same command again.",
                folder.display()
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
                address,
                bao,
                code,
            } => {
                match code {
                    Some(code) => write!(f, "The program bao failed with exit code {code}. ")?,
                    None => write!(f, "The program bao was stopped. ")?,
                }
                write!(
                    f,
                    "It was asked for the vault {vault}, and Cordelia does not know why it \
                     failed. Check that it answers:\n  BAO_ADDR={address} {} status",
                    bao.display()
                )
            }
        }
    }
}

/// The two commands that end a login that is there and make another: `secret
/// login` makes none beside one that has not ended.
struct Again<'a>(&'a VaultName);

impl fmt::Display for Again<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let vault = self.0;
        write!(
            f,
            "  cordelia secret logout {vault}\n  cordelia secret login {vault}"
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
