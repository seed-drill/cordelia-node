//! The chip that keeps an opener's seed (decision 2026-12-22 (native lock), rule
//! 2). **This is the one part that knows a chip:** a seed goes in and a block of
//! bytes comes out, and the other way. Beside them stand the byte that names what
//! keeps it, and why it was not kept.
//!
//! On Linux that is systemd's own service, which keeps bytes for a user with the
//! machine's TPM. It is asked over its socket: with no root, no group, no other
//! program and no library. **Where it finds no TPM it uses a key on the disk, and
//! says nothing.** So the kind of key is read from each block that it gives, and
//! every kind but the four that need the chip and are bound to one user is
//! refused.
//!
//! Only the short process that has a seed asks here ([`super::seed`]). It has one
//! alarm for all that it does, so nothing here has a time of its own. And where the
//! service cuts a connection, that process asks again.

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use cordelia_core::protocol::{
    SECRET_CHIP_BLOCK_MAX_BYTES, SECRET_CHIP_KIND_ON_THE_DISK, SECRET_CHIP_KINDS, SECRET_CHIP_NAME,
    SECRET_CHIP_SOCKET, SECRET_KEEPER_TPM,
};
use serde::Deserialize;
use zeroize::Zeroizing;

/// What keeps a seed here, as the phrase's word for an opener says it.
pub const KEEPER: u8 = SECRET_KEEPER_TPM;

/// Why no chip keeps a seed, or gives one back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// This version keeps no seed on this system: on a Mac.
    NotOnThisSystem,
    /// There is no socket of systemd's service: a systemd before version 256, none at all, or
    /// a container that has its own.
    NoService,
    /// The machine has a chip, and systemd used the key on the disk: a library of its is
    /// not installed.
    ChipNotUsed,
    /// systemd used the key on the disk, and the machine has no chip.
    NoChip,
    /// The service took no more connections, or cut this one. And it is what is said where
    /// the alarm came first.
    Busy,
    /// The service gave an error, no answer that can be read, or a kind of key that is not
    /// known here. Or nobody listens at its socket, as where it was stopped. Or the chip did
    /// not give back the seed that it was given.
    Failed,
    /// The chip works, and does not open what this device keeps: it was cleared, or is
    /// another one, or the block was damaged.
    DoesNotOpen,
}

impl Refused {
    /// Each of them, by its place: so the short process says which one it is.
    pub const ALL: [Self; 7] = [
        Self::NotOnThisSystem,
        Self::NoService,
        Self::ChipNotUsed,
        Self::NoChip,
        Self::Busy,
        Self::Failed,
        Self::DoesNotOpen,
    ];
}

/// The chip of this machine, by the service that has it.
pub struct Chip {
    /// The socket of the service.
    service: PathBuf,
    /// What is there where the system knows a chip, whatever the service makes of it.
    device: PathBuf,
}

/// The two parts of an answer that are read. Each is a piece of the answer itself, so no
/// copy of a seed is made.
#[derive(Deserialize)]
struct Answer<'a> {
    error: Option<&'a str>,
    #[serde(borrow)]
    parameters: Option<Given<'a>>,
}

#[derive(Deserialize)]
struct Given<'a> {
    /// What the service keeps the seed in.
    blob: Option<&'a str>,
    /// The seed.
    data: Option<&'a str>,
}

/// The most of an answer that is read: the longest block in base64, and its few words of
/// JSON.
const ANSWER_MAX_BYTES: usize = SECRET_CHIP_BLOCK_MAX_BYTES.div_ceil(3) * 4 + 256;

impl Chip {
    /// **No setting, no variable and no argument names another service,** which keeps this
    /// simple. It is no defence: a program of the person's can put another in the place of
    /// this one, for itself and what it starts (T17).
    pub fn of_this_machine() -> Result<Self, Refused> {
        match cfg!(target_os = "linux") {
            true => Ok(Self {
                service: SECRET_CHIP_SOCKET.into(),
                device: "/dev/tpmrm0".into(),
            }),
            false => Err(Refused::NotOnThisSystem),
        }
    }

    /// A stand-in, for a test.
    #[cfg(test)]
    pub fn stood_in(service: PathBuf, device: PathBuf) -> Self {
        Self { service, device }
    }

    /// Have the chip keep `seed`: the block of bytes that only this chip opens, for this user.
    pub fn keeps(&self, seed: &[u8; 32]) -> Result<Vec<u8>, Refused> {
        let given = Zeroizing::new(BASE64.encode(seed));
        let answer = self.asks("Encrypt", "data", &given)?;
        let block = given_in(&answer, |given| given.blob)?.to_vec();
        if block.len() > SECRET_CHIP_BLOCK_MAX_BYTES {
            return Err(Refused::Failed);
        }
        match kind_of(&block) {
            Some(kind) if SECRET_CHIP_KINDS.contains(kind) => Ok(block),
            // The service does not say why. That the system knows a chip does.
            Some(&SECRET_CHIP_KIND_ON_THE_DISK) if self.device.exists() => {
                Err(Refused::ChipNotUsed)
            }
            Some(&SECRET_CHIP_KIND_ON_THE_DISK) => Err(Refused::NoChip),
            _ => Err(Refused::Failed),
        }
    }

    /// The seed in `block`, which [`Self::keeps`] gave. One that no chip kept is not opened.
    pub fn opens(&self, block: &[u8]) -> Result<Zeroizing<[u8; 32]>, Refused> {
        if !kind_of(block).is_some_and(|kind| SECRET_CHIP_KINDS.contains(kind)) {
            return Err(Refused::Failed);
        }
        let answer = self.asks("Decrypt", "blob", &BASE64.encode(block))?;
        let opened = given_in(&answer, |given| given.data)?;
        let mut seed = Zeroizing::new([0; 32]);
        if opened.len() != seed.len() {
            return Err(Refused::Failed);
        }
        seed.copy_from_slice(&opened);
        Ok(seed)
    }

    /// Ask the service for `method`, with `given` in base64 as `field`: its answer, without
    /// the zero byte that ends it. A connection of its own each time: the service starts a
    /// new process for each, so it remembers nothing of the one before.
    ///
    /// It is not told which key to use. A version that knows no such field refuses the call,
    /// and what it used stands in the block.
    fn asks(&self, method: &str, field: &str, given: &str) -> Result<Zeroizing<Vec<u8>>, Refused> {
        let connected = UnixStream::connect(&self.service);
        let mut service = connected.map_err(|why| match why.kind() {
            io::ErrorKind::NotFound => Refused::NoService,
            _ => Refused::Failed,
        })?;
        // Each part is a word of this file or base64, so nothing in it has to be escaped.
        let around = method.len() + SECRET_CHIP_NAME.len() + field.len() + 128;
        let mut ask = Zeroizing::new(Vec::with_capacity(around + given.len()));
        let written = write!(
            ask,
            r#"{{"method":"io.systemd.Credentials.{method}","parameters":{{"name":"{SECRET_CHIP_NAME}","{field}":"{given}","scope":"user"}}}}"#
        );
        written.map_err(|_| Refused::Failed)?;
        ask.push(0);
        // One that it does not take is closed at once, before or after it was read.
        service.write_all(&ask).map_err(|_| Refused::Busy)?;

        let mut answer = Zeroizing::new(vec![0; ANSWER_MAX_BYTES]);
        let mut long = 0;
        loop {
            let came = match service.read(&mut answer[long..]) {
                Ok(0) if long == answer.len() => return Err(Refused::Failed),
                Ok(0) => return Err(Refused::Busy),
                Ok(came) => came,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return Err(Refused::Busy),
            };
            let end = answer[long..long + came].iter().position(|byte| *byte == 0);
            long += came;
            if let Some(end) = end {
                answer.truncate(long - came + end);
                return Ok(answer);
            }
        }
    }
}

/// The bytes of one part of `answer`, out of base64. What the service says of an error is
/// never passed on.
fn given_in(
    answer: &[u8],
    part: impl for<'a> Fn(&Given<'a>) -> Option<&'a str>,
) -> Result<Zeroizing<Vec<u8>>, Refused> {
    let answer: Answer<'_> = serde_json::from_slice(answer).map_err(|_| Refused::Failed)?;
    let given = answer.parameters.filter(|_| answer.error.is_none());
    let text = given.as_ref().and_then(part).ok_or(Refused::Failed)?;
    let bytes = BASE64.decode(text).map_err(|_| Refused::Failed)?;
    Ok(Zeroizing::new(bytes))
}

/// The kind of key that `block` was made with, which its first 16 bytes name.
fn kind_of(block: &[u8]) -> Option<&[u8; 16]> {
    block.first_chunk()
}

#[cfg(test)]
pub mod tests;
