//! The change entry: how a statement reaches a device (decision 2026-10-04
//! §4.6, §9), and its lineage (decision 2026-10-24 rule 13).
//!
//! Each statement is published as one entry in the phrase's channel. This
//! module makes that entry and opens it. Its content is always 64 KB, and
//! has two sealed parts and a lineage in the clear. Each part is sealed
//! with AES-256-GCM under a key of its own, and bound to the statement's
//! number and the phrase's public key, so that a part is no part of another
//! entry. A change entry of the old layout, 32 KB, whose secrets are sealed
//! with X25519 alone, is still opened, by its layout, and never made
//! (decision 2026-12-16 (post-quantum seals), rules 4 and 14).
//!
//! - **For the devices**, under the statement key, which every device that
//!   follows the phrase holds: the statement, and, for each device it
//!   lists and in that order, the new secret sealed to that device's keys
//!   in a hybrid seal, X25519 and ML-KEM-768 ([`crate::hybrid`]; decision
//!   2026-12-16 (post-quantum seals), rule 1). So every device that
//!   follows the phrase can read
//!   the statement, and only a device it lists can open the secret. Each
//!   is sealed for this purpose and for this statement, under a label of
//!   its own with the statement's number and the phrase's key: what was
//!   sealed to a device for anything else is no secret here.
//! - **For the phrase**, under a key that only the phrase gives: the new
//!   secret, and the secrets of the generations before it, as many as
//!   eight, the newest first, each with its statement's number. Nothing
//!   else.
//! - **The lineage**, in the clear, which a relay reads (decision 2026-10-24
//!   rule 13): when the change was made, by its maker's clock, the hash of
//!   its statement, and the hash of each statement on its chain. The
//!   entry's two signatures cover it, so only the phrase writes one.
//!
//! ## Layout
//!
//! ```text
//! offset     0  the part for the devices  61440 bytes: nonce 12, ciphertext, tag 16
//! offset 61440  the part for the phrase    1024 bytes: nonce 12, ciphertext, tag 16
//! offset 62464  the lineage                3072 bytes, in the clear
//! ```
//!
//! This is the hybrid layout ([`Layout::Hybrid`]), of every change made on
//! this version. A device still opens the two layouts before it, each
//! 32 KB with each device's secret sealed with X25519 alone in 92 bytes
//! (decision 2026-12-16 (post-quantum seals), rule 14), by the entry's
//! size: the part for the devices in the first 28672 bytes, and then the
//! part for the phrase in 1024 bytes and the lineage in 3072
//! ([`Layout::WithLineage`], v0.2.0-alpha.18 to alpha.23), or the part for
//! the phrase in the last 4096 and no lineage ([`Layout::Before`],
//! v0.2.0-alpha.17 and earlier). A secret of 92 bytes is opened only in an
//! entry of an old layout, and one of 1,180 only in the hybrid layout: the
//! layout, which the entry's signatures cover, says which.
//!
//! Each part is one size whatever it says: what it says is filled up with
//! zeros inside the encryption. So a relay holds sealed parts that say
//! nothing, not even how many devices there are. What a part says, with a
//! count or a length as two bytes and a number as eight, the higher byte
//! first:
//!
//! ```text
//! for the devices   the signed statement's length, the signed statement,
//!                   a count, and for each device the sealed secret (1,180;
//!                   92 in an old layout)
//! for the phrase    the secret (32), a count, and for each earlier
//!                   generation its number and its secret (32)
//! the lineage       a mark (8: the first bytes of SHA-256 of the label
//!                   `cordelia v2 lineage`), the time the change was made
//!                   (8, in seconds), the first 8 bytes of the statement's
//!                   hash, a count, and the first 8 bytes of the hash of
//!                   each statement on its chain, in the chain's order;
//!                   then zeros
//! ```
//!
//! An entry whose lineage region does not open with the mark has no
//! lineage: it was made in the layout of the version before. Building
//! refuses what does not fit, and never cuts it, and refuses a statement of
//! more than 32 devices (`MAX_CHANGE_DEVICES`). At every bound together
//! both parts and the lineage fit, which `cordelia_core::protocol` checks
//! when it is compiled.
//!
//! Each secret is sealed for the device's X25519 key and its ML-KEM key,
//! which whoever builds is given for each device (`kem`): where a device's
//! ML-KEM key is not given, nothing is sealed to it, and the entry is not
//! built (decision 2026-12-16 (post-quantum seals), rule 9). Nothing falls
//! back to X25519 alone.
//!
//! ## Opening
//!
//! A change entry is opened from an entry that passed the check, and from
//! nothing else: [`open_statement`], [`open_for_device`] and
//! [`open_for_phrase`] take the entry, the phrase key that the reader
//! follows and the ID of that phrase's channel. They refuse an entry that
//! the phrase's key did not write, one of another channel, one in another
//! slot than the change entry's ([`slot`]), and one that says it is a
//! delete. The statement's number is the entry's revision.
//!
//! The part for the devices is under the statement key, which every device
//! that ever followed the phrase keeps, a removed one among them. Such a
//! device can seal the true statement again with a list of its own making.
//! It cannot sign an entry as the phrase, so what it seals is never
//! opened.
//!
//! What the part for the devices says after its statement is the sealed
//! list and the fill: a count that is the number of the statement's
//! devices, a sealed secret for each, and zeros. Where it is something
//! else, what a reader is told turns on what is there, and on who reads:
//!
//! - **A list that is missing or short** (a count below the number of
//!   devices, that many sealed secrets, and zeros; nothing at all is a
//!   list of none). The entry is the phrase's and its statement is the
//!   phrase's, so the change was made: it was made with a fault. A device
//!   that the statement lists reads the statement, and that its secret
//!   did not open ([`DeviceSecret::DidNotOpen`]), as it does where the
//!   secret in its place opens to nothing: it stops, and says so (decision
//!   2026-10-04 §4.5). No device takes a secret from such a list. A reader
//!   that the statement does not list, and one that reads the statement
//!   alone ([`open_statement`]), is refused.
//! - **Bytes that are no list at all** (a count above the number of
//!   devices, or anything after the sealed secrets but zeros) are refused,
//!   whoever reads.
//!
//! **A lineage that does not match its statement** (another statement's
//! hash, or another chain) is refused, whoever reads: the entry is not well
//! formed ([`ChangeEntryError::LineageNotItsStatement`]). So is a lineage
//! that is not in its form. An entry with no lineage is judged by its
//! statement alone.

use std::fmt;

use cordelia_core::protocol::{
    CHANGE_ENTRY_BYTES, CHANGE_ENTRY_DEVICES_PART_BYTES, CHANGE_ENTRY_LINEAGE_BYTES,
    CHANGE_ENTRY_NAME, CHANGE_ENTRY_PHRASE_PART_BYTES, ITEM_SEAL_OVERHEAD_BYTES,
    LABEL_CHANGE_DEVICES, LABEL_CHANGE_LINEAGE, LABEL_CHANGE_PHRASE, LABEL_CHANGE_SECRET,
    LINEAGE_HASH_BYTES, LINEAGE_MARK_BYTES, MAX_CHANGE_DEVICES, MAX_EARLIER_SECRETS,
    MAX_STATEMENT_CHAIN, OLD_CHANGE_ENTRY_BYTES, OLD_CHANGE_ENTRY_DEVICES_PART_BYTES,
    OLD_SEALED_SECRET_BYTES, SEALED_SECRET_BYTES,
};

use crate::aes_gcm::{item_decrypt, item_encrypt};
use crate::ecies::{EciesEnvelope, ecies_decrypt_for};
use crate::entry::CheckedEntry;
use crate::hybrid::{self, KemKeys, Purpose};
use crate::identity::{NodeIdentity, x25519_pub_from_ed25519_pub};
use crate::slots::slot_id;
use crate::statement::{Reader, SignedStatement, Statement, StatementError, put_count};
use zeroize::{Zeroize, Zeroizing};

/// Why a change entry's content was not made, or not opened.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChangeEntryError {
    #[error("a change entry's content is 65536 bytes, or 32768 in the old layout, and this is {0}")]
    Size(usize),

    #[error("a part of the change entry would say {needed} bytes, and has room for {room}")]
    DoesNotFit { needed: usize, room: usize },

    #[error("the entry is not in the channel of the phrase")]
    AnotherChannel,

    #[error("the entry was not written by the phrase's key")]
    AnotherAuthor,

    #[error("the entry is not in the change entry's slot")]
    AnotherSlot,

    #[error("the entry says it is a delete")]
    Delete,

    #[error("the part did not open: it is not under this key, or not of this entry")]
    DidNotOpen,

    #[error("what the part says is not in its form")]
    Malformed,

    #[error("the entry is for statement {entry}, and the statement in it is number {statement}")]
    Number { entry: u64, statement: u64 },

    #[error("the entry's lineage does not match its statement")]
    LineageNotItsStatement,

    #[error("the statement in the entry is under another phrase")]
    AnotherPhrase,

    #[error("the secret is not the one that the statement commits to")]
    SecretNotCommitted,

    #[error("the part for the phrase holds at most 8 earlier secrets, and this holds {0}")]
    TooManyEarlier(usize),

    #[error(
        "the earlier secrets are the newest first, each of a statement before this one, none twice"
    )]
    EarlierOrder,

    #[error("device {0} of the statement has a key that nothing can be sealed to")]
    DeviceKey(usize),

    #[error("device {0} of the statement has no ML-KEM key, and nothing is sealed to it")]
    NoKemKey(usize),

    #[error("a change lists at most 32 devices, and this lists {0}")]
    TooManyDevices(usize),

    #[error(transparent)]
    Statement(#[from] StatementError),

    #[error("sealing failed: {0}")]
    Crypto(String),
}

/// The secret of a generation before the entry's own, with the number of
/// its statement. Two generations have one number where two changes were
/// made apart. The secret is overwritten when this is dropped.
#[derive(Clone, PartialEq, Eq)]
pub struct Earlier {
    pub number: u64,
    pub secret: [u8; 32],
}

impl Drop for Earlier {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

/// What the part of a change entry for the phrase says (decision
/// 2026-10-04 §4.6, §9).
///
/// It is opened only with the phrase, and **is overwritten when it is
/// dropped** (§16): its secret, and each of the secrets before it.
#[derive(Clone, PartialEq, Eq)]
pub struct ForPhrase {
    /// The statement's secret.
    pub secret: [u8; 32],
    /// The secrets of the generations before it, as many as eight, the
    /// newest first. They are for what the relays hold in a generation
    /// that was left and that nobody carried.
    pub earlier: Vec<Earlier>,
}

impl Drop for ForPhrase {
    fn drop(&mut self) {
        // Each secret before it overwrites itself as the list is dropped.
        self.secret.zeroize();
    }
}

/// What a device reads in a change entry: the statement, which the phrase
/// signed, and what became of the secret sealed to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForDevice {
    pub statement: SignedStatement,
    pub secret: DeviceSecret,
}

/// What became of the secret that a change entry seals to a device.
#[derive(Clone, PartialEq, Eq)]
pub enum DeviceSecret {
    /// The statement lists the device, and the secret sealed to it opened
    /// to the statement's commitment (decision 2026-10-04 §4.2, rule 4).
    Opened([u8; 32]),
    /// The statement lists the device, and the secret that comes with it
    /// does not open, is not the one the statement commits to, or is not
    /// there: the list of sealed secrets is missing or short. That is a
    /// fault in how the change was made (decision 2026-10-04 §4.5).
    DidNotOpen,
    /// The statement does not list the device: nothing is sealed to it.
    NotListed,
}

/// The layout of a change entry's content (decision 2026-10-24 rule 13;
/// decision 2026-12-16 (post-quantum seals), rules 14 and 15).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layout {
    /// The old layout of v0.2.0-alpha.17 and earlier, 32 KB: the part for
    /// the devices, with each secret sealed with X25519 alone, and the
    /// part for the phrase in the last 4096 bytes. No lineage.
    Before,
    /// The old layout of v0.2.0-alpha.18 to alpha.23, 32 KB: the part for
    /// the devices where it was, with each secret sealed with X25519
    /// alone, the part for the phrase in 1024 bytes after it, and the
    /// lineage in the last 3072.
    WithLineage,
    /// The hybrid layout of this version, 64 KB: the part for the devices
    /// in 61440 bytes, with each secret in a hybrid seal, the part for the
    /// phrase in 1024 bytes after it, and the lineage in the last 3072.
    Hybrid,
}

impl Layout {
    /// Whether this is an old layout, in which each secret was sealed with
    /// X25519 alone (rule 14).
    pub fn is_old(self) -> bool {
        self != Self::Hybrid
    }

    /// The size of a secret sealed to one device in this layout.
    fn sealed_bytes(self) -> usize {
        match self {
            Self::Hybrid => SEALED_SECRET_BYTES,
            Self::Before | Self::WithLineage => OLD_SEALED_SECRET_BYTES,
        }
    }

    /// The size of the part for the devices in this layout.
    fn devices_part_bytes(self) -> usize {
        match self {
            Self::Hybrid => CHANGE_ENTRY_DEVICES_PART_BYTES,
            Self::Before | Self::WithLineage => OLD_CHANGE_ENTRY_DEVICES_PART_BYTES,
        }
    }
}

/// What a change entry's lineage says, in the clear (decision 2026-10-24
/// rule 13). A relay reads it to tell which change was made after which.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lineage {
    /// When the change was made, by its maker's clock, in seconds since
    /// the Unix epoch. Nothing checks it against another clock.
    pub made_at: u64,
    /// The first 8 bytes of the statement's hash.
    pub statement: [u8; LINEAGE_HASH_BYTES],
    /// The first 8 bytes of the hash of each statement on its chain, in
    /// the chain's order.
    pub chain: Vec<[u8; LINEAGE_HASH_BYTES]>,
}

impl Lineage {
    /// The lineage of `statement`, made at `made_at`: its hash and its
    /// chain's, each cut to its first 8 bytes.
    pub fn of(statement: &Statement, made_at: u64) -> Result<Self, ChangeEntryError> {
        Ok(Self {
            made_at,
            statement: short(&statement.hash()?),
            chain: statement
                .chain
                .iter()
                .map(|link| short(&link.hash))
                .collect(),
        })
    }

    /// Whether this lineage is `statement`'s: its hash, and its chain's,
    /// in order. The time is the maker's word, and is not asked.
    pub fn is_of(&self, statement: &Statement) -> Result<bool, ChangeEntryError> {
        Ok(*self == Self::of(statement, self.made_at)?)
    }

    /// The lineage as it is in an entry: exactly `CHANGE_ENTRY_LINEAGE_BYTES`,
    /// its mark first and zeros after it. A chain over its bound does not
    /// fit, and is refused.
    pub fn to_bytes(&self) -> Result<Vec<u8>, ChangeEntryError> {
        if self.chain.len() > MAX_STATEMENT_CHAIN {
            return Err(ChangeEntryError::Malformed);
        }
        let mut out = Vec::with_capacity(CHANGE_ENTRY_LINEAGE_BYTES);
        out.extend_from_slice(&lineage_mark());
        out.extend_from_slice(&self.made_at.to_be_bytes());
        out.extend_from_slice(&self.statement);
        put_count(&mut out, self.chain.len());
        for hash in &self.chain {
            out.extend_from_slice(hash);
        }
        if out.len() > CHANGE_ENTRY_LINEAGE_BYTES {
            return Err(ChangeEntryError::DoesNotFit {
                needed: out.len(),
                room: CHANGE_ENTRY_LINEAGE_BYTES,
            });
        }
        out.resize(CHANGE_ENTRY_LINEAGE_BYTES, 0);
        Ok(out)
    }

    /// Read a lineage from the region of an entry that holds it: `None`
    /// where the region does not open with the mark (an entry of the layout
    /// before). A region that opens with it, and is not then a lineage in
    /// its form followed by zeros, is refused.
    fn from_bytes(region: &[u8]) -> Result<Option<Self>, ChangeEntryError> {
        if region.get(..LINEAGE_MARK_BYTES) != Some(&lineage_mark()[..]) {
            return Ok(None);
        }
        let short = || ChangeEntryError::Malformed;
        let mut reader = Reader::new(&region[LINEAGE_MARK_BYTES..]);
        let made_at = reader.u64().ok_or_else(short)?;
        let statement = reader.array().ok_or_else(short)?;
        let count = reader.count().ok_or_else(short)?;
        if count > MAX_STATEMENT_CHAIN {
            return Err(ChangeEntryError::Malformed);
        }
        let mut chain = Vec::with_capacity(count);
        for _ in 0..count {
            chain.push(reader.array().ok_or_else(short)?);
        }
        if !only_zeros(reader.rest()) {
            return Err(ChangeEntryError::Malformed);
        }
        Ok(Some(Self {
            made_at,
            statement,
            chain,
        }))
    }
}

/// The mark that opens a lineage: the first 8 bytes of SHA-256 of
/// `LABEL_CHANGE_LINEAGE`.
pub fn lineage_mark() -> [u8; LINEAGE_MARK_BYTES] {
    let digest = crate::sha256(LABEL_CHANGE_LINEAGE);
    let mut mark = [0u8; LINEAGE_MARK_BYTES];
    mark.copy_from_slice(&digest[..LINEAGE_MARK_BYTES]);
    mark
}

/// The lineage of a change entry's content, read in the clear, as a relay
/// reads it: the last 3072 bytes, in the hybrid layout and in the old
/// layout with a lineage. `None` for an entry of the old layout before,
/// which has none. Refused: content that is not of a change entry's size
/// in either layout, and a lineage that is not in its form. Whether it is
/// its statement's is asked where the statement is opened.
pub fn lineage(content: &[u8]) -> Result<Option<Lineage>, ChangeEntryError> {
    if content.len() != CHANGE_ENTRY_BYTES && content.len() != OLD_CHANGE_ENTRY_BYTES {
        return Err(ChangeEntryError::Size(content.len()));
    }
    Lineage::from_bytes(&content[content.len() - CHANGE_ENTRY_LINEAGE_BYTES..])
}

/// The layout of a change entry's content, by its size and its lineage:
/// 64 KB is the hybrid layout, which always has a lineage; 32 KB is the
/// old layout with a lineage where its lineage region opens with the
/// mark, and the old layout before otherwise (decision 2026-12-16
/// (post-quantum seals), rule 14). A content of 64 KB with no lineage is
/// in no layout, and is refused.
pub fn layout(content: &[u8]) -> Result<Layout, ChangeEntryError> {
    Ok(
        match (content.len() == CHANGE_ENTRY_BYTES, lineage(content)?) {
            (true, Some(_)) => Layout::Hybrid,
            (true, None) => return Err(ChangeEntryError::Malformed),
            (false, Some(_)) => Layout::WithLineage,
            (false, None) => Layout::Before,
        },
    )
}

/// The first 8 bytes of a statement's hash.
fn short(hash: &[u8]) -> [u8; LINEAGE_HASH_BYTES] {
    let mut out = [0u8; LINEAGE_HASH_BYTES];
    out.copy_from_slice(&hash[..LINEAGE_HASH_BYTES]);
    out
}

impl ForPhrase {
    /// What the part says in the entry of a first statement: its secret,
    /// and nothing before it.
    pub fn first(secret: [u8; 32]) -> Self {
        Self {
            secret,
            earlier: Vec::new(),
        }
    }

    /// What the part says in the entry of a statement made after others:
    /// its `secret`, and the secrets copied forward from the entries
    /// `before` it, each given with its statement's number (decision
    /// 2026-10-04 §9).
    ///
    /// One entry before for a statement made after one, and one for each
    /// branch for a settlement, which passes on the secret of every branch
    /// it joins (decision 2026-10-24 (removal), rule 21). They are kept the
    /// newest first, each once, and only as many as eight: **the secret of
    /// each entry `before` comes first,** as many as fit, and then those
    /// each copied forward, so that a long branch does not push out the
    /// secret of a short one. So a maker that never held a generation's
    /// secret passes it on all the same: it is read from the entry, with
    /// the phrase.
    pub fn following(secret: [u8; 32], before: &[(u64, &ForPhrase)]) -> Self {
        // Each list is overwritten whole when it is dropped, what a sort
        // or a move left behind in it too, and never grows.
        type Kept = Zeroizing<Vec<(u64, [u8; 32])>>;
        let list = |room| -> Kept { Zeroizing::new(Vec::with_capacity(room)) };
        let newest_first = |list: &mut Kept| {
            list.sort_unstable_by(|a, b| b.cmp(a));
            list.dedup();
        };
        let mut heads = list(before.len());
        heads.extend(before.iter().map(|(number, entry)| (*number, entry.secret)));
        newest_first(&mut heads);
        heads.truncate(MAX_EARLIER_SECRETS);
        let mut copied = list(before.iter().map(|(_, entry)| entry.earlier.len()).sum());
        for one in before.iter().flat_map(|(_, entry)| &entry.earlier) {
            if !heads.contains(&(one.number, one.secret)) {
                copied.push((one.number, one.secret));
            }
        }
        newest_first(&mut copied);
        copied.truncate(MAX_EARLIER_SECRETS - heads.len());
        let mut all = list(heads.len() + copied.len());
        all.extend(heads.iter().chain(copied.iter()));
        newest_first(&mut all);
        let earlier = all
            .iter()
            .map(|&(number, secret)| Earlier { number, secret })
            .collect();
        Self { secret, earlier }
    }

    /// Whether this is what the part may say in the entry of statement
    /// `number`.
    pub fn validate(&self, number: u64) -> Result<(), ChangeEntryError> {
        if self.earlier.len() > MAX_EARLIER_SECRETS {
            return Err(ChangeEntryError::TooManyEarlier(self.earlier.len()));
        }
        let before_this = self
            .earlier
            .iter()
            .all(|earlier| earlier.number >= 1 && earlier.number < number);
        let in_order = self
            .earlier
            .windows(2)
            .all(|pair| by_age(&pair[0], &pair[1]).is_gt());
        if !before_this || !in_order {
            return Err(ChangeEntryError::EarlierOrder);
        }
        Ok(())
    }

    /// What the part says, as bytes: they hold the secrets, and are
    /// overwritten when they are dropped. They have their whole size from
    /// the start, so that they are never moved as they grow.
    fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(32 + 2 + self.earlier.len() * 40));
        out.extend_from_slice(&self.secret);
        put_count(&mut out, self.earlier.len());
        for earlier in &self.earlier {
            out.extend_from_slice(&earlier.number.to_be_bytes());
            out.extend_from_slice(&earlier.secret);
        }
        out
    }

    /// Read what the part says: its bytes, and then nothing but the zeros
    /// that fill the part.
    fn from_bytes(bytes: &[u8]) -> Result<Self, ChangeEntryError> {
        let short = || ChangeEntryError::Malformed;
        let mut reader = Reader::new(bytes);
        let secret = reader.array().ok_or_else(short)?;

        let count = reader.count().ok_or_else(short)?;
        if count > MAX_EARLIER_SECRETS {
            return Err(ChangeEntryError::TooManyEarlier(count));
        }
        let mut earlier = Vec::with_capacity(count);
        for _ in 0..count {
            earlier.push(Earlier {
                number: reader.u64().ok_or_else(short)?,
                secret: reader.array().ok_or_else(short)?,
            });
        }

        if !only_zeros(reader.rest()) {
            return Err(ChangeEntryError::Malformed);
        }
        Ok(Self { secret, earlier })
    }
}

/// Make the content of the change entry of `statement`: exactly 64 KB, in
/// the hybrid layout (decision 2026-12-16 (post-quantum seals), rules 1,
/// 4 and 15).
///
/// `for_phrase` is what the part for the phrase says, and its secret is
/// the one sealed to each device that the statement lists, in a hybrid
/// seal, for its X25519 key and its ML-KEM key in `kem`. `statement_key`
/// and `seal_key` are the phrase's
/// ([`crate::phrase::Phrase::statement_key`],
/// [`crate::phrase::Phrase::seal_key`]). `made_at` is when the change is
/// made, by the maker's clock, in seconds: the lineage says it, with the
/// statement's hash and its chain's (decision 2026-10-24 rule 13).
///
/// Refused: a statement that its phrase's key did not sign; one of more
/// than 32 devices; a secret that the statement does not commit to; a
/// device key that nothing can be sealed to; a device whose ML-KEM key
/// `kem` does not give (rule 9: nothing falls back to X25519 alone); and
/// anything that would not fit. Nothing is ever left out to make it fit.
pub fn build(
    statement: &SignedStatement,
    for_phrase: &ForPhrase,
    statement_key: &[u8; 32],
    seal_key: &[u8; 32],
    kem: &KemKeys,
    made_at: u64,
) -> Result<Vec<u8>, ChangeEntryError> {
    statement.verify()?;
    let number = statement.statement.number;
    let phrase_key = &statement.statement.phrase_key;
    let devices = &statement.statement.devices;
    if devices.len() > MAX_CHANGE_DEVICES {
        return Err(ChangeEntryError::TooManyDevices(devices.len()));
    }
    if !statement.statement.commits_to(&for_phrase.secret) {
        return Err(ChangeEntryError::SecretNotCommitted);
    }
    for_phrase.validate(number)?;

    let signed = statement.to_bytes()?;
    let mut said = Vec::new();
    put_count(&mut said, signed.len());
    said.extend_from_slice(&signed);
    put_count(&mut said, devices.len());
    let purpose = Purpose::change_secret(number, phrase_key);
    for (place, device) in devices.iter().enumerate() {
        let to =
            x25519_pub_from_ed25519_pub(&device.key).ok_or(ChangeEntryError::DeviceKey(place))?;
        let to_kem = kem
            .get(&device.key)
            .ok_or(ChangeEntryError::NoKemKey(place))?;
        let sealed = hybrid::seal(&to, to_kem, &purpose, &for_phrase.secret).map_err(crypto)?;
        said.extend_from_slice(&sealed);
    }

    let mut content = sealed_part(
        &said,
        CHANGE_ENTRY_DEVICES_PART_BYTES,
        statement_key,
        &bound_to(LABEL_CHANGE_DEVICES, number, phrase_key),
    )?;
    content.extend_from_slice(&sealed_part(
        &for_phrase.to_bytes(),
        CHANGE_ENTRY_PHRASE_PART_BYTES,
        seal_key,
        &bound_to(LABEL_CHANGE_PHRASE, number, phrase_key),
    )?);
    content.extend_from_slice(&Lineage::of(&statement.statement, made_at)?.to_bytes()?);
    Ok(content)
}

/// The change entry of `statement`, as the entry of the phrase's channel
/// that carries it (decision 2026-10-04 §2.2, §4.6): its content is what
/// [`build`] makes, its author is the phrase's key, and its revision is
/// the statement's number. It is signed by the phrase's key and by the
/// key of the phrase's channel, as every entry is by its author and its
/// channel, so only what was given the phrase can make one. `made_at` is
/// what its lineage says of when the change was made, and `kem` gives each
/// device's ML-KEM key ([`build`]).
///
/// The channel holds this one entry, in the change entry's slot
/// ([`slot`]): each statement's entry takes the place of the one before
/// it.
///
/// Refused: a statement under another phrase than `phrase`, and whatever
/// [`build`] refuses.
pub fn entry_of(
    phrase: &crate::phrase::Phrase,
    statement: &SignedStatement,
    for_phrase: &ForPhrase,
    kem: &KemKeys,
    made_at: u64,
) -> Result<crate::entry::Entry, ChangeEntryError> {
    let author = phrase.signing_key().map_err(crypto)?;
    if statement.statement.phrase_key != author.public_key() {
        return Err(ChangeEntryError::AnotherPhrase);
    }
    let content = build(
        statement,
        for_phrase,
        &*phrase.statement_key().map_err(crypto)?,
        &*phrase.seal_key().map_err(crypto)?,
        kem,
        made_at,
    )?;
    let channel = phrase.channel_secret().map_err(crypto)?;
    let channel_key = crate::derive::signing_key(&channel).map_err(crypto)?;
    Ok(crate::entry::signed(
        &channel_key,
        &author,
        slot(&channel_key.public_key()),
        statement.statement.number,
        false,
        content,
    ))
}

/// The change entry's slot, in the phrase's channel whose ID is `channel`:
/// the slot of the change entry's name (`CHANGE_ENTRY_NAME`) under the
/// channel's ID.
///
/// A name's slot in any other channel is under the channel's slot key,
/// which hides the name from a relay. The phrase's channel holds one
/// entry, whose name is no secret, and no device holds a key of that
/// channel. So its slot is under the channel's ID, which every device that
/// follows the phrase keeps: a device can tell the change entry's slot
/// from any other.
pub fn slot(channel: &[u8; 32]) -> [u8; 32] {
    slot_id(channel, CHANGE_ENTRY_NAME)
}

/// Whether `entry` is a change entry of the phrase whose key is `phrase_key`
/// and whose channel's ID is `phrase_channel`, whatever its content says: only
/// who has the phrase writes one (decision 2026-12-24 (no clean break), rule
/// 9). `entry` has passed the check.
pub fn is_the_phrases(
    entry: &CheckedEntry,
    phrase_key: &[u8; 32],
    phrase_channel: &[u8; 32],
) -> bool {
    the_phrases(entry, phrase_key, phrase_channel).is_ok()
}

/// Whether `entry` can be the change entry of the phrase whose key is
/// `phrase_key` and whose channel's ID is `phrase_channel`: it is in that
/// channel, that key wrote it, it is in the change entry's slot, and it is
/// no delete.
fn the_phrases(
    entry: &CheckedEntry,
    phrase_key: &[u8; 32],
    phrase_channel: &[u8; 32],
) -> Result<(), ChangeEntryError> {
    if entry.channel != *phrase_channel {
        return Err(ChangeEntryError::AnotherChannel);
    }
    if entry.author != *phrase_key {
        return Err(ChangeEntryError::AnotherAuthor);
    }
    if entry.slot != slot(phrase_channel) {
        return Err(ChangeEntryError::AnotherSlot);
    }
    if entry.delete {
        return Err(ChangeEntryError::Delete);
    }
    Ok(())
}

/// Open a change entry as far as its statement, which every device that
/// follows the phrase can read, however far behind it is.
///
/// `entry` has passed the check. `phrase_key` is the key the reader
/// follows and `phrase_channel` the ID of that phrase's channel: an entry
/// that is not that phrase's change entry is refused (see the module's
/// documentation). The statement that is returned is under that phrase,
/// has the entry's revision for its number, and was signed by that key.
///
/// Refused too: an entry whose list of sealed secrets is not whole (see
/// the module's documentation). Only a device that the statement lists
/// reads the statement of such an entry ([`open_for_device`]).
pub fn open_statement(
    entry: &CheckedEntry,
    phrase_key: &[u8; 32],
    phrase_channel: &[u8; 32],
    statement_key: &[u8; 32],
) -> Result<SignedStatement, ChangeEntryError> {
    let (statement, sealed) = open_devices_part(entry, phrase_key, phrase_channel, statement_key)?;
    match sealed {
        SealedList::Whole(_) => Ok(statement),
        SealedList::MissingOrShort => Err(ChangeEntryError::Malformed),
    }
}

/// Open a change entry as the device `device`: the statement, and the
/// secret where the statement lists the device and what was sealed to it
/// opens to the statement's commitment.
///
/// `entry`, `phrase_key` and `phrase_channel` are as [`open_statement`]
/// takes them.
///
/// A secret that does not open is no error here: the statement was read,
/// and a device that it lists is told that its secret did not open
/// ([`DeviceSecret::DidNotOpen`]). So is a device that it lists where the
/// list of sealed secrets is missing or short: its secret is not there.
/// What the statement is to the device is [`crate::statement::judge`]'s
/// to say.
///
/// A device that the statement does not list is refused an entry whose
/// list is not whole: nothing in it is for that device, and it is told
/// nothing by an entry that was not made as one is.
///
/// **A secret sealed with X25519 alone, in an entry of an old layout,
/// opens only while the device stands on an old change** (`stands_on`;
/// decision 2026-12-16 (post-quantum seals), rule 14): once it is on a
/// hybrid change it does not open, and the device is told so as of a
/// secret that did not open. The layout is the entry's own, and nothing
/// a maker writes in it, a time among them, changes that.
pub fn open_for_device(
    entry: &CheckedEntry,
    phrase_key: &[u8; 32],
    phrase_channel: &[u8; 32],
    statement_key: &[u8; 32],
    device: &NodeIdentity,
    stands_on: StandsOn,
) -> Result<ForDevice, ChangeEntryError> {
    let layout = layout(&entry.content)?;
    let (statement, sealed) = open_devices_part(entry, phrase_key, phrase_channel, statement_key)?;
    let own = device.public_key();
    let listed = &statement.statement.devices;
    let secret = match (listed.iter().position(|one| one.key == own), sealed) {
        (None, SealedList::Whole(_)) => DeviceSecret::NotListed,
        (None, SealedList::MissingOrShort) => return Err(ChangeEntryError::Malformed),
        (Some(_), SealedList::MissingOrShort) => DeviceSecret::DidNotOpen,
        (Some(_), SealedList::Whole(_)) if layout.is_old() && stands_on == StandsOn::Hybrid => {
            DeviceSecret::DidNotOpen
        }
        (Some(place), SealedList::Whole(sealed)) => {
            match open_sealed(&sealed[place], layout, device, entry.rev, phrase_key) {
                Some(secret) if statement.statement.commits_to(&secret) => {
                    DeviceSecret::Opened(secret)
                }
                _ => DeviceSecret::DidNotOpen,
            }
        }
    };
    Ok(ForDevice { statement, secret })
}

/// The secret that `device`'s key opens at any place in a change entry's
/// list of sealed secrets, whichever device the statement lists there; or
/// `None` where it opens at none.
///
/// [`open_for_device`] tries only the place of a device that the statement
/// lists, as a device that keeps the rules reads. This asks what a key
/// could take from the entry whatever it does: a key that the statement
/// does not list, or removes, takes the secret where it was sealed to it
/// at another device's place (decision 2026-10-24 (removal), T20). The
/// threat model's tests ask it of a removed key.
///
/// `entry`, `phrase_key`, `phrase_channel` and `statement_key` are as
/// [`open_for_device`] takes them, and it refuses what that refuses.
pub fn opens_at_any_place(
    entry: &CheckedEntry,
    phrase_key: &[u8; 32],
    phrase_channel: &[u8; 32],
    statement_key: &[u8; 32],
    device: &NodeIdentity,
) -> Result<Option<[u8; 32]>, ChangeEntryError> {
    let layout = layout(&entry.content)?;
    let (_, sealed) = open_devices_part(entry, phrase_key, phrase_channel, statement_key)?;
    let SealedList::Whole(sealed) = sealed else {
        return Err(ChangeEntryError::Malformed);
    };
    Ok(sealed
        .iter()
        .find_map(|one| open_sealed(one, layout, device, entry.rev, phrase_key)))
}

/// Open the part of a change entry that is for the phrase, with the key
/// that only the phrase gives. `entry`, `phrase_key` and `phrase_channel`
/// are as [`open_statement`] takes them.
///
/// It opens the part in every layout ([`Layout`]): 1024 bytes after the
/// part for the devices in an entry with a lineage, and the last 4096 in
/// one of the old layout before. So a change is made over an entry of any
/// (decision 2026-10-24 rule 13). A lineage that is not in its form is
/// refused.
pub fn open_for_phrase(
    entry: &CheckedEntry,
    phrase_key: &[u8; 32],
    phrase_channel: &[u8; 32],
    seal_key: &[u8; 32],
) -> Result<ForPhrase, ChangeEntryError> {
    the_phrases(entry, phrase_key, phrase_channel)?;
    let part = parts(&entry.content)?.phrase;
    // What the part says holds the secrets: it is overwritten when it
    // has been read.
    let said = open_part(
        part,
        seal_key,
        &bound_to(LABEL_CHANGE_PHRASE, entry.rev, phrase_key),
    )?;
    let for_phrase = ForPhrase::from_bytes(&said)?;
    for_phrase.validate(entry.rev)?;
    Ok(for_phrase)
}

/// The statement of the part for the devices, checked, and the list of
/// secrets sealed to its devices. Bytes after the statement that are no
/// list at all are refused here, for every reader.
fn open_devices_part(
    entry: &CheckedEntry,
    phrase_key: &[u8; 32],
    phrase_channel: &[u8; 32],
    statement_key: &[u8; 32],
) -> Result<(SignedStatement, SealedList), ChangeEntryError> {
    the_phrases(entry, phrase_key, phrase_channel)?;
    let number = entry.rev;
    let parts = parts(&entry.content)?;
    let said = open_part(
        parts.devices,
        statement_key,
        &bound_to(LABEL_CHANGE_DEVICES, number, phrase_key),
    )?;
    let mut reader = Reader::new(&said);
    let length = reader.count().ok_or(ChangeEntryError::Malformed)?;
    let signed = reader.take(length).ok_or(ChangeEntryError::Malformed)?;
    let statement = SignedStatement::from_bytes(signed)?;
    // The part is bound to the entry's number and phrase. So is what it
    // says: the statement of another phrase, or of another number, is not
    // this entry's, whoever sealed it here.
    if statement.statement.phrase_key != *phrase_key {
        return Err(ChangeEntryError::AnotherPhrase);
    }
    statement.verify()?;
    if statement.statement.number != number {
        return Err(ChangeEntryError::Number {
            entry: number,
            statement: statement.statement.number,
        });
    }
    let sealed = sealed_list(
        reader.rest(),
        statement.statement.devices.len(),
        parts.layout.sealed_bytes(),
    )
    .ok_or(ChangeEntryError::Malformed)?;
    // The lineage, where there is one, is this statement's: its hash and
    // its chain's (decision 2026-10-24 rule 13). An entry of the layout
    // before has none, and is judged by its statement alone.
    if let Some(lineage) = &parts.lineage
        && !lineage.is_of(&statement.statement)?
    {
        return Err(ChangeEntryError::LineageNotItsStatement);
    }
    Ok((statement, sealed))
}

/// The list of sealed secrets that follows a statement, as it was found.
enum SealedList {
    /// One sealed secret for each of the statement's devices, in their
    /// order, each of its layout's size.
    Whole(Vec<Vec<u8>>),
    /// Fewer sealed secrets than the statement has devices, or none: the
    /// change was made with a fault.
    MissingOrShort,
}

/// What a part says after its statement, for a statement of `devices`
/// devices: a count, that many sealed secrets of `each` bytes, and the
/// zeros that fill the part. `None` where the bytes are no list at all: a
/// count above the number of devices, or anything after the sealed secrets
/// but zeros.
///
/// Bytes that end before the count, or before the secrets it counts, are
/// no list either. A part has room for both after any statement within
/// its bounds, which `cordelia_core::protocol` checks when it is compiled.
fn sealed_list(said: &[u8], devices: usize, each: usize) -> Option<SealedList> {
    let mut reader = Reader::new(said);
    let count = reader.count()?;
    if count > devices {
        return None;
    }
    let mut sealed = Vec::with_capacity(count);
    for _ in 0..count {
        sealed.push(reader.take(each)?.to_vec());
    }
    if !only_zeros(reader.rest()) {
        return None;
    }
    Some(if count == devices {
        SealedList::Whole(sealed)
    } else {
        SealedList::MissingOrShort
    })
}

/// Open a secret that was sealed to `device`'s keys as the secret of
/// statement `number` of the phrase whose key is `phrase_key`, in an entry
/// of `layout`. What was sealed to them for anything else does not open.
///
/// **The layout says how it was sealed** (decision 2026-12-16
/// (post-quantum seals), rule 14): a hybrid seal in the hybrid layout, and
/// X25519 alone in an old one. A seal of 92 bytes is opened only in an
/// entry of an old layout; the old opener makes nothing.
fn open_sealed(
    sealed: &[u8],
    layout: Layout,
    device: &NodeIdentity,
    number: u64,
    phrase_key: &[u8; 32],
) -> Option<[u8; 32]> {
    let secret = match layout {
        Layout::Hybrid => {
            let kem = device.kem_secret_key().ok()?;
            let purpose = Purpose::change_secret(number, phrase_key);
            hybrid::open(&device.x25519_private_key(), &kem, &purpose, sealed).ok()?
        }
        Layout::Before | Layout::WithLineage => {
            let envelope = EciesEnvelope::from_bytes(sealed, 32).ok()?;
            ecies_decrypt_for(
                &device.x25519_private_key(),
                &envelope,
                &bound_to(LABEL_CHANGE_SECRET, number, phrase_key),
            )
            .ok()?
        }
    };
    secret[..].try_into().ok()
}

/// What the device that opens a change entry stands on: the layout of the
/// change it has applied (decision 2026-12-16 (post-quantum seals), rule
/// 14). A secret sealed with X25519 alone, in an entry of an old layout,
/// opens only on an old one ([`open_for_device`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StandsOn {
    /// A change of an old layout, as a device of the version before left
    /// it, until the person renews (rule 12).
    Old,
    /// A hybrid change, or none: a device of this version that has applied
    /// no change makes and opens hybrid seals alone.
    Hybrid,
}

/// The places of a change entry's content, in the layout it has.
struct Parts<'a> {
    layout: Layout,
    /// The part for the devices: the first 61440 bytes in the hybrid
    /// layout, and the first 28672 in either old one.
    devices: &'a [u8],
    /// The part for the phrase: 1024 bytes after the part for the devices
    /// where there is a lineage, and all that follows it where there is
    /// none (the layout before).
    phrase: &'a [u8],
    /// The lineage, read; `None` in the layout before.
    lineage: Option<Lineage>,
}

/// The places of a change entry's content, which is of its one size.
fn parts(content: &[u8]) -> Result<Parts<'_>, ChangeEntryError> {
    let layout = layout(content)?;
    let lineage = lineage(content)?;
    let (devices, rest) = content.split_at(layout.devices_part_bytes());
    let phrase = match lineage {
        Some(_) => &rest[..CHANGE_ENTRY_PHRASE_PART_BYTES],
        None => rest,
    };
    Ok(Parts {
        layout,
        devices,
        phrase,
        lineage,
    })
}

/// Seal what a part says as a part of `size` bytes: filled up with zeros,
/// under `key`, and bound to `bound_to`. What does not fit is refused, and
/// never cut.
fn sealed_part(
    said: &[u8],
    size: usize,
    key: &[u8; 32],
    bound_to: &[u8],
) -> Result<Vec<u8>, ChangeEntryError> {
    let room = size - ITEM_SEAL_OVERHEAD_BYTES;
    if said.len() > room {
        return Err(ChangeEntryError::DoesNotFit {
            needed: said.len(),
            room,
        });
    }
    // What a part says may hold secrets: the copy that is filled up is
    // overwritten when it has been sealed, and is made at its whole size.
    let mut filled = Zeroizing::new(Vec::with_capacity(room));
    filled.extend_from_slice(said);
    filled.resize(room, 0);
    item_encrypt(key, &filled, bound_to).map_err(crypto)
}

/// Open a part: what it says, with the zeros that fill it. It may hold
/// secrets, and is overwritten when it is dropped.
fn open_part(
    part: &[u8],
    key: &[u8; 32],
    bound_to: &[u8],
) -> Result<Zeroizing<Vec<u8>>, ChangeEntryError> {
    item_decrypt(key, part, bound_to).map_err(|_| ChangeEntryError::DidNotOpen)
}

/// What a part's encryption is bound to, and what a secret sealed to a
/// device is sealed under: a label, the statement's number, and the
/// phrase's public key.
pub(crate) fn bound_to(label: &[u8], number: u64, phrase_key: &[u8; 32]) -> Vec<u8> {
    let mut bound = Vec::with_capacity(label.len() + 8 + 32);
    bound.extend_from_slice(label);
    bound.extend_from_slice(&number.to_be_bytes());
    bound.extend_from_slice(phrase_key);
    bound
}

/// The order of the earlier secrets: by number, and by the secret where
/// two generations have one number. The greater is the newer, and the
/// newer goes first.
fn by_age(a: &Earlier, b: &Earlier) -> std::cmp::Ordering {
    (a.number, &a.secret).cmp(&(b.number, &b.secret))
}

fn only_zeros(bytes: &[u8]) -> bool {
    bytes.iter().all(|byte| *byte == 0)
}

fn crypto(e: crate::CryptoError) -> ChangeEntryError {
    ChangeEntryError::Crypto(e.to_string())
}

// A secret is not printed for debugging: what is shown is that there is
// one, and of which statement.

impl fmt::Debug for Earlier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Earlier({})", self.number)
    }
}

impl fmt::Debug for ForPhrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ForPhrase")
            .field("earlier", &self.earlier)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for DeviceSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Opened(_) => "Opened(..)",
            Self::DidNotOpen => "DidNotOpen",
            Self::NotListed => "NotListed",
        })
    }
}

/// The change entry as v0.2.0-alpha.18 to alpha.23 made it, in the old
/// layout with a lineage, for the tests of the old opener (decision
/// 2026-12-16 (post-quantum seals), rule 14): 32 KB, each device's secret
/// sealed with X25519 alone in 92 bytes. Nothing in the running code makes
/// one: the tests of other crates have it by the feature `testing`.
#[cfg(any(test, feature = "testing"))]
pub mod old {
    use super::*;
    use crate::ecies::ecies_encrypt_for;

    /// That version's `build`, as it was, with its sizes written out.
    pub fn build(
        statement: &SignedStatement,
        for_phrase: &ForPhrase,
        statement_key: &[u8; 32],
        seal_key: &[u8; 32],
        made_at: u64,
    ) -> Result<Vec<u8>, ChangeEntryError> {
        statement.verify()?;
        let number = statement.statement.number;
        let phrase_key = &statement.statement.phrase_key;
        if !statement.statement.commits_to(&for_phrase.secret) {
            return Err(ChangeEntryError::SecretNotCommitted);
        }
        for_phrase.validate(number)?;
        let signed = statement.to_bytes()?;
        let mut said = Vec::new();
        put_count(&mut said, signed.len());
        said.extend_from_slice(&signed);
        put_count(&mut said, statement.statement.devices.len());
        for (place, device) in statement.statement.devices.iter().enumerate() {
            let to = x25519_pub_from_ed25519_pub(&device.key)
                .ok_or(ChangeEntryError::DeviceKey(place))?;
            let sealed = ecies_encrypt_for(
                &to,
                &for_phrase.secret,
                &bound_to(LABEL_CHANGE_SECRET, number, phrase_key),
            )
            .map_err(crypto)?;
            said.extend_from_slice(&sealed.to_bytes());
        }
        let mut content = sealed_part(
            &said,
            OLD_CHANGE_ENTRY_DEVICES_PART_BYTES,
            statement_key,
            &bound_to(LABEL_CHANGE_DEVICES, number, phrase_key),
        )?;
        content.extend_from_slice(&sealed_part(
            &for_phrase.to_bytes(),
            CHANGE_ENTRY_PHRASE_PART_BYTES,
            seal_key,
            &bound_to(LABEL_CHANGE_PHRASE, number, phrase_key),
        )?);
        content.extend_from_slice(&Lineage::of(&statement.statement, made_at)?.to_bytes()?);
        debug_assert_eq!(content.len(), OLD_CHANGE_ENTRY_BYTES);
        Ok(content)
    }

    /// The change entry as v0.2.0-alpha.17 and earlier made it: the part
    /// for the devices of [`build`], and the part for the phrase sealed in
    /// the last 4096 bytes, with no lineage.
    pub fn before(
        statement: &SignedStatement,
        for_phrase: &ForPhrase,
        statement_key: &[u8; 32],
        seal_key: &[u8; 32],
    ) -> Result<Vec<u8>, ChangeEntryError> {
        let made = build(statement, for_phrase, statement_key, seal_key, 0)?;
        let mut content = made[..OLD_CHANGE_ENTRY_DEVICES_PART_BYTES].to_vec();
        content.extend_from_slice(&sealed_part(
            &for_phrase.to_bytes(),
            OLD_CHANGE_ENTRY_BYTES - OLD_CHANGE_ENTRY_DEVICES_PART_BYTES,
            seal_key,
            &bound_to(
                LABEL_CHANGE_PHRASE,
                statement.statement.number,
                &statement.statement.phrase_key,
            ),
        )?);
        Ok(content)
    }
}

/// The change entry as the version before (v0.2.0-alpha.17 and earlier)
/// makes and opens it, for the tests of the two layouts (decision 2026-10-24 rule 13, §6).
///
/// Its rules are those of that version's `change_entry.rs`, with its sizes
/// written out as it derived them: the content is 32768 bytes, the part for
/// the phrase the last 4096, and the part for the devices what that leaves.
/// It knows of no lineage. The helpers it calls (`the_phrases`, `open_part`,
/// `bound_to`, `sealed_list`, `open_sealed`, `sealed_part`) are unchanged
/// since that version.
#[cfg(test)]
pub(crate) mod before {
    use super::*;

    /// The content of a change entry, in that version.
    const CONTENT_BYTES: usize = 32_768;
    /// Its part for the phrase: the last 4 KB.
    const PHRASE_PART_BYTES: usize = 4096;
    /// Its part for the devices, derived there as what the part for the
    /// phrase leaves.
    const DEVICES_PART_BYTES: usize = CONTENT_BYTES - PHRASE_PART_BYTES;

    /// That version's `parts`: the content is of its one size, and is cut
    /// where the part for the phrase begins.
    fn parts(content: &[u8]) -> Result<(&[u8], &[u8]), ChangeEntryError> {
        if content.len() != CONTENT_BYTES {
            return Err(ChangeEntryError::Size(content.len()));
        }
        Ok(content.split_at(DEVICES_PART_BYTES))
    }

    /// That version's `open_devices_part`.
    fn open_devices_part(
        entry: &CheckedEntry,
        phrase_key: &[u8; 32],
        phrase_channel: &[u8; 32],
        statement_key: &[u8; 32],
    ) -> Result<(SignedStatement, SealedList), ChangeEntryError> {
        the_phrases(entry, phrase_key, phrase_channel)?;
        let number = entry.rev;
        let (part, _) = parts(&entry.content)?;
        let said = open_part(
            part,
            statement_key,
            &bound_to(LABEL_CHANGE_DEVICES, number, phrase_key),
        )?;
        let mut reader = Reader::new(&said);
        let length = reader.count().ok_or(ChangeEntryError::Malformed)?;
        let signed = reader.take(length).ok_or(ChangeEntryError::Malformed)?;
        let statement = SignedStatement::from_bytes(signed)?;
        if statement.statement.phrase_key != *phrase_key {
            return Err(ChangeEntryError::AnotherPhrase);
        }
        statement.verify()?;
        if statement.statement.number != number {
            return Err(ChangeEntryError::Number {
                entry: number,
                statement: statement.statement.number,
            });
        }
        let sealed = sealed_list(
            reader.rest(),
            statement.statement.devices.len(),
            OLD_SEALED_SECRET_BYTES,
        )
        .ok_or(ChangeEntryError::Malformed)?;
        Ok((statement, sealed))
    }

    /// That version's `open_statement`.
    pub(crate) fn open_statement(
        entry: &CheckedEntry,
        phrase_key: &[u8; 32],
        phrase_channel: &[u8; 32],
        statement_key: &[u8; 32],
    ) -> Result<SignedStatement, ChangeEntryError> {
        let (statement, sealed) =
            open_devices_part(entry, phrase_key, phrase_channel, statement_key)?;
        match sealed {
            SealedList::Whole(_) => Ok(statement),
            SealedList::MissingOrShort => Err(ChangeEntryError::Malformed),
        }
    }

    /// That version's `open_for_device`.
    pub(crate) fn open_for_device(
        entry: &CheckedEntry,
        phrase_key: &[u8; 32],
        phrase_channel: &[u8; 32],
        statement_key: &[u8; 32],
        device: &NodeIdentity,
    ) -> Result<ForDevice, ChangeEntryError> {
        let (statement, sealed) =
            open_devices_part(entry, phrase_key, phrase_channel, statement_key)?;
        let own = device.public_key();
        let listed = &statement.statement.devices;
        let secret = match (listed.iter().position(|one| one.key == own), sealed) {
            (None, SealedList::Whole(_)) => DeviceSecret::NotListed,
            (None, SealedList::MissingOrShort) => return Err(ChangeEntryError::Malformed),
            (Some(_), SealedList::MissingOrShort) => DeviceSecret::DidNotOpen,
            (Some(place), SealedList::Whole(sealed)) => {
                match open_sealed(
                    &sealed[place],
                    Layout::Before,
                    device,
                    entry.rev,
                    phrase_key,
                ) {
                    Some(secret) if statement.statement.commits_to(&secret) => {
                        DeviceSecret::Opened(secret)
                    }
                    _ => DeviceSecret::DidNotOpen,
                }
            }
        };
        Ok(ForDevice { statement, secret })
    }

    /// That version's `open_for_phrase`: the part for the phrase is the
    /// last 4096 bytes.
    pub(crate) fn open_for_phrase(
        entry: &CheckedEntry,
        phrase_key: &[u8; 32],
        phrase_channel: &[u8; 32],
        seal_key: &[u8; 32],
    ) -> Result<ForPhrase, ChangeEntryError> {
        the_phrases(entry, phrase_key, phrase_channel)?;
        let (_, part) = parts(&entry.content)?;
        let said = open_part(
            part,
            seal_key,
            &bound_to(LABEL_CHANGE_PHRASE, entry.rev, phrase_key),
        )?;
        let for_phrase = ForPhrase::from_bytes(&said)?;
        for_phrase.validate(entry.rev)?;
        Ok(for_phrase)
    }

    /// That version's `build`: the part for the devices, sealed as the
    /// old layout seals it ([`super::old::build`]), and the part for the
    /// phrase sealed in the last 4096 bytes. No lineage.
    pub(crate) fn build(
        statement: &SignedStatement,
        for_phrase: &ForPhrase,
        statement_key: &[u8; 32],
        seal_key: &[u8; 32],
    ) -> Result<Vec<u8>, ChangeEntryError> {
        let made = super::old::build(statement, for_phrase, statement_key, seal_key, 0)?;
        let mut content = made[..DEVICES_PART_BYTES].to_vec();
        content.extend_from_slice(&sealed_part(
            &for_phrase.to_bytes(),
            PHRASE_PART_BYTES,
            seal_key,
            &bound_to(
                LABEL_CHANGE_PHRASE,
                statement.statement.number,
                &statement.statement.phrase_key,
            ),
        )?);
        Ok(content)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::derive;
    use crate::phrase::Phrase;
    use crate::statement::testing::*;
    use crate::statement::{Device, Judgement, Statement, judge};

    /// When the changes of these tests were made, by their maker's clock.
    const MADE_AT: u64 = 1_790_000_000;

    /// What an entry of one phrase is made and opened with.
    #[derive(Clone, Copy)]
    struct Keys {
        phrase_key: [u8; 32],
        /// The ID of the phrase's channel.
        channel: [u8; 32],
        statement_key: [u8; 32],
        seal_key: [u8; 32],
    }

    fn keys(phrase: &Phrase) -> Keys {
        Keys {
            phrase_key: phrase.public_key().unwrap(),
            channel: derive::channel_id(&phrase.channel_secret().unwrap()).unwrap(),
            statement_key: *phrase.statement_key().unwrap(),
            seal_key: *phrase.seal_key().unwrap(),
        }
    }

    /// An entry of the channel whose secret is `channel`, in that channel's
    /// change slot, that `author` wrote at `number` with `content`,
    /// whatever the content says. It passes the check, which reads no
    /// content.
    fn written_by(
        author: &NodeIdentity,
        channel: &[u8; 32],
        number: u64,
        content: &[u8],
    ) -> CheckedEntry {
        let channel_key = derive::signing_key(channel).unwrap();
        let slot = slot(&channel_key.public_key());
        crate::entry::signed(&channel_key, author, slot, number, false, content.to_vec())
            .check()
            .unwrap()
    }

    /// The entry of the phrase's channel that the phrase's key wrote at
    /// `number` with `content`: the phrase of these tests.
    fn carrying(content: &[u8], number: u64) -> CheckedEntry {
        let phrase = phrase();
        written_by(
            &phrase.signing_key().unwrap(),
            &phrase.channel_secret().unwrap(),
            number,
            content,
        )
    }

    /// The statement of the entry that carries `content` at `number`, as a
    /// device reads it with what `keys` gives.
    fn read_statement(
        content: &[u8],
        number: u64,
        keys: &Keys,
    ) -> Result<SignedStatement, ChangeEntryError> {
        open_statement(
            &carrying(content, number),
            &keys.phrase_key,
            &keys.channel,
            &keys.statement_key,
        )
    }

    /// The entry that carries `content` at `number`, as device `n` reads
    /// it with what `keys` gives.
    fn read_as(
        content: &[u8],
        number: u64,
        keys: &Keys,
        n: u16,
    ) -> Result<ForDevice, ChangeEntryError> {
        open_for_device(
            &carrying(content, number),
            &keys.phrase_key,
            &keys.channel,
            &keys.statement_key,
            &identity(n),
            StandsOn::Old,
        )
    }

    /// The part for the phrase of the entry that carries `content` at
    /// `number`, as the phrase reads it with what `keys` gives.
    fn read_for_phrase(
        content: &[u8],
        number: u64,
        keys: &Keys,
    ) -> Result<ForPhrase, ChangeEntryError> {
        open_for_phrase(
            &carrying(content, number),
            &keys.phrase_key,
            &keys.channel,
            &keys.seal_key,
        )
    }

    /// The content of the entry of `statement`, as the phrase makes it.
    fn entry(phrase: &Phrase, statement: &Statement, for_phrase: &ForPhrase) -> Vec<u8> {
        let keys = keys(phrase);
        build(
            &signed(statement, phrase),
            for_phrase,
            &keys.statement_key,
            &keys.seal_key,
            kem_keys(),
            MADE_AT,
        )
        .unwrap()
    }

    /// Statements 1 to 5 of one phrase. Statement n commits to secret n.
    ///
    /// 2 lists devices 0, 1 and 2. 3 removes device 2. 4 is made on device
    /// 1 and adds device 3. 5 renews.
    fn statements(phrase: &Phrase) -> [Statement; 5] {
        let one = first(phrase);
        let two = one
            .next(key(0), &secret(2), devices(&[0, 1, 2]), &[])
            .unwrap();
        let three = two
            .next(key(0), &secret(3), devices(&[0, 1]), &[key(2)])
            .unwrap();
        let four = three
            .next(key(1), &secret(4), devices(&[1, 0, 3]), &[])
            .unwrap();
        let five = four
            .next(key(1), &secret(5), devices(&[1, 0, 3]), &[])
            .unwrap();
        [one, two, three, four, five]
    }

    /// What the part for the phrase says in the entry of statement
    /// `number` of [`statements`]: each entry made from the one before.
    fn for_phrase_of(number: u8) -> ForPhrase {
        let mut said = ForPhrase::first(secret(1));
        for n in 2..=number {
            said = ForPhrase::following(secret(n), &[(u64::from(n) - 1, &said)]);
        }
        said
    }

    /// The content of an entry whose part for the devices says `said`: made
    /// as an entry of statement `number` is made, in the hybrid layout, but
    /// saying anything. Its lineage is that of the statement that `said`
    /// begins with, where it begins with one, and some lineage otherwise:
    /// the lineage is asked of it in the tests of the lineage.
    fn content_saying(said: &[u8], number: u64, keys: &Keys) -> Vec<u8> {
        let mut content = sealed_part(
            said,
            CHANGE_ENTRY_DEVICES_PART_BYTES,
            &keys.statement_key,
            &bound_to(LABEL_CHANGE_DEVICES, number, &keys.phrase_key),
        )
        .unwrap();
        content.extend_from_slice(&phrase_part_saying(
            &ForPhrase::first(secret(0)).to_bytes(),
            number,
            keys,
        ));
        let mut reader = Reader::new(said);
        let lineage = reader
            .count()
            .and_then(|length| reader.take(length))
            .and_then(|signed| SignedStatement::from_bytes(signed).ok())
            .map(|signed| {
                Lineage::of(&signed.statement, MADE_AT)
                    .unwrap()
                    .to_bytes()
                    .unwrap()
            })
            .unwrap_or_else(some_lineage);
        content.extend_from_slice(&lineage);
        assert_eq!(content.len(), CHANGE_ENTRY_BYTES);
        content
    }

    /// A lineage in its form, of no statement: what the part for the
    /// phrase is opened beside, which does not ask whose it is.
    fn some_lineage() -> Vec<u8> {
        Lineage {
            made_at: MADE_AT,
            statement: [0x11; 8],
            chain: vec![[0x22; 8]],
        }
        .to_bytes()
        .unwrap()
    }

    /// A part for the phrase that says `said`, for statement `number`.
    fn phrase_part_saying(said: &[u8], number: u64, keys: &Keys) -> Vec<u8> {
        sealed_part(
            said,
            CHANGE_ENTRY_PHRASE_PART_BYTES,
            &keys.seal_key,
            &bound_to(LABEL_CHANGE_PHRASE, number, &keys.phrase_key),
        )
        .unwrap()
    }

    /// What the part for the devices says: the statement behind its
    /// length, and then `after` it.
    fn statement_and(statement: &SignedStatement, after: &[u8]) -> Vec<u8> {
        let signed = statement.to_bytes().unwrap();
        let mut said = Vec::new();
        put_count(&mut said, signed.len());
        said.extend_from_slice(&signed);
        said.extend_from_slice(after);
        said
    }

    /// `secret` sealed to device `n` as the secret of statement `number`
    /// of the phrase of these tests: as `build` seals it.
    fn sealed_for(number: u64, n: u16, secret: &[u8; 32]) -> Vec<u8> {
        let phrase_key = phrase().public_key().unwrap();
        sealed_under(
            &bound_to(LABEL_CHANGE_SECRET, number, &phrase_key),
            n,
            secret,
        )
    }

    /// `secret` sealed to device `n`, in a hybrid seal, for the purpose
    /// that `info` says.
    fn sealed_under(info: &[u8], n: u16, secret: &[u8; 32]) -> Vec<u8> {
        let to = x25519_pub_from_ed25519_pub(&key(n)).unwrap();
        hybrid::seal(&to, &kem_keys()[&key(n)], &Purpose::of_bytes(info), secret).unwrap()
    }

    /// `secret` sealed to device `n` as the node seals to a key for another
    /// use: a hand-over from device 0.
    fn sealed_to(n: u16, secret: &[u8; 32]) -> Vec<u8> {
        let to = x25519_pub_from_ed25519_pub(&key(n)).unwrap();
        let purpose = Purpose::hand_over(&key(0), &key(n));
        hybrid::seal(&to, &kem_keys()[&key(n)], &purpose, secret).unwrap()
    }

    /// A count, and the sealed secrets after it.
    fn counted(count: usize, sealed: &[Vec<u8>]) -> Vec<u8> {
        let mut said = Vec::new();
        put_count(&mut said, count);
        for one in sealed {
            said.extend_from_slice(one);
        }
        said
    }

    fn opened_by(content: &[u8], number: u64, keys: &Keys, n: u16) -> ForDevice {
        read_as(content, number, keys, n).unwrap()
    }

    /// The sealed secrets of the entry that carries `content` at `number`,
    /// whose list is whole.
    fn sealed_in(content: &[u8], number: u64, keys: &Keys) -> Vec<Vec<u8>> {
        let (_, list) = open_devices_part(
            &carrying(content, number),
            &keys.phrase_key,
            &keys.channel,
            &keys.statement_key,
        )
        .unwrap();
        match list {
            SealedList::Whole(sealed) => sealed,
            SealedList::MissingOrShort => panic!("the list is missing or short"),
        }
    }

    // ── What an entry is ─────────────────────────────────────────────

    /// Decision 2026-12-16 (post-quantum seals), rule 15: every change entry
    /// made on this version is 64 KB, in the hybrid layout.
    #[test]
    fn a_change_entry_is_always_64_kb() {
        let phrase = phrase();
        let [one, two, ..] = statements(&phrase);
        let first_entry = entry(&phrase, &one, &for_phrase_of(1));
        let second_entry = entry(&phrase, &two, &for_phrase_of(2));
        assert_eq!(first_entry.len(), 64 * 1024);
        assert_eq!(layout(&first_entry), Ok(Layout::Hybrid));
        assert_eq!(second_entry.len(), first_entry.len());
        assert_eq!(
            CHANGE_ENTRY_DEVICES_PART_BYTES
                + CHANGE_ENTRY_PHRASE_PART_BYTES
                + CHANGE_ENTRY_LINEAGE_BYTES,
            first_entry.len()
        );

        // Made again, it is sealed afresh: the same size, and nothing of
        // one sealed part is in the other. The lineage, in the clear, is
        // the same where the time is.
        let again = entry(&phrase, &one, &for_phrase_of(1));
        assert_eq!(again.len(), first_entry.len());
        let sealed = CHANGE_ENTRY_BYTES - CHANGE_ENTRY_LINEAGE_BYTES;
        let same = first_entry[..sealed]
            .iter()
            .zip(&again[..sealed])
            .filter(|(a, b)| a == b)
            .count();
        assert!(same < 400, "{same} sealed bytes of {sealed} are the same");
        assert_eq!(first_entry[sealed..], again[sealed..]);

        // Content of any other size that an entry may have is no change
        // entry. Cut to 32 KB, it is read as an old layout, which it is
        // not: its part for the devices does not open.
        let keys = keys(&phrase);
        let mut cut = first_entry.clone();
        cut.truncate(32_768);
        assert_eq!(
            read_statement(&cut, 1, &keys),
            Err(ChangeEntryError::DidNotOpen)
        );
        for length in [256, 4096, 16_384] {
            let mut other = first_entry.clone();
            other.resize(length, 0);
            assert_eq!(
                read_statement(&other, 1, &keys),
                Err(ChangeEntryError::Size(length))
            );
            assert_eq!(
                read_as(&other, 1, &keys, 0),
                Err(ChangeEntryError::Size(length))
            );
            assert_eq!(
                read_for_phrase(&other, 1, &keys),
                Err(ChangeEntryError::Size(length))
            );
        }
    }

    /// What each part says, byte by byte, before it is filled and sealed.
    #[test]
    fn each_part_says_what_its_layout_says() {
        let phrase = phrase();
        let keys = keys(&phrase);
        let [_, two, ..] = statements(&phrase);
        let content = entry(&phrase, &two, &for_phrase_of(2));
        let places = parts(&content).unwrap();
        let (devices_part, phrase_part) = (places.devices, places.phrase);
        assert_eq!(places.layout, Layout::Hybrid);
        assert_eq!(devices_part.len(), 61_440);
        assert_eq!(phrase_part.len(), 1024);
        assert_eq!(content[..61_440], *devices_part);
        assert_eq!(content[61_440..62_464], *phrase_part);

        // For the devices: the statement's length, the statement with its
        // signature, a count, a sealed secret of 1,180 bytes for each
        // device (decision 2026-12-16 (post-quantum seals), rule 1), and
        // zeros to the end.
        let said = open_part(
            devices_part,
            &keys.statement_key,
            &bound_to(b"cordelia v2 change devices", 2, &keys.phrase_key),
        )
        .unwrap();
        assert_eq!(said.len(), 61_440 - 12 - 16);
        let signed = signed(&two, &phrase).to_bytes().unwrap();
        let length = (signed.len() as u16).to_be_bytes();
        assert_eq!(said[..2], length);
        assert_eq!(said[2..2 + signed.len()], signed);
        let after = 2 + signed.len();
        assert_eq!(said[after..after + 2], [0, 3]);
        let end = after + 2 + 3 * 1180;
        assert!(only_zeros(&said[end..]));
        assert!(!only_zeros(&said[end - 1180..end]));

        // For the phrase: the secret, and a count and each earlier secret
        // behind its statement's number. Nothing else: zeros to the end.
        let said = open_part(
            phrase_part,
            &keys.seal_key,
            &bound_to(b"cordelia v2 change phrase", 2, &keys.phrase_key),
        )
        .unwrap();
        assert_eq!(said.len(), 1024 - 12 - 16);
        let mut expected = secret(2).to_vec();
        expected.extend_from_slice(&[0, 1]);
        expected.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1]);
        expected.extend_from_slice(&secret(1));
        assert_eq!(said[..expected.len()], expected);
        assert!(only_zeros(&said[expected.len()..]));
        assert_eq!(*for_phrase_of(2).to_bytes(), expected);

        // The lineage, in the clear in the last 3072 bytes: the mark, the
        // time, the first 8 bytes of the statement's hash, a count, and the
        // first 8 of the hash of each statement on its chain. Then zeros.
        let lineage = &content[62_464..];
        assert_eq!(lineage.len(), 3072);
        let mark = &crate::sha256(b"cordelia v2 lineage")[..8];
        assert_eq!(lineage[..8], *mark);
        assert_eq!(lineage[8..16], MADE_AT.to_be_bytes());
        assert_eq!(lineage[16..24], two.hash().unwrap()[..8]);
        assert_eq!(lineage[24..26], [0, 1]);
        assert_eq!(lineage[26..34], two.chain[0].hash[..8]);
        assert!(only_zeros(&lineage[34..]));
        assert_eq!(places.lineage, Some(Lineage::of(&two, MADE_AT).unwrap()));
    }

    // ── Opening for a device ─────────────────────────────────────────

    /// A secret sealed to a key that the statement does not list, at
    /// another device's place: the device reading as the rules say is told
    /// it is not listed, and the key opens it all the same, which
    /// `opens_at_any_place` says. A key sealed to nowhere opens nothing.
    #[test]
    fn a_key_opens_what_is_sealed_to_it_at_another_devices_place() {
        let phrase = phrase();
        let keys = keys(&phrase);
        let [_, two, ..] = statements(&phrase);
        let sealed = [
            sealed_for(2, 0, &secret(2)),
            sealed_for(2, 1, &secret(2)),
            sealed_for(2, 9, &secret(2)),
        ];
        let said = statement_and(&signed(&two, &phrase), &counted(3, &sealed));
        let content = content_saying(&said, 2, &keys);
        let at_any = |n: u16| {
            opens_at_any_place(
                &carrying(&content, 2),
                &keys.phrase_key,
                &keys.channel,
                &keys.statement_key,
                &identity(n),
            )
            .unwrap()
        };
        assert_eq!(
            opened_by(&content, 2, &keys, 9).secret,
            DeviceSecret::NotListed
        );
        assert_eq!(at_any(9), Some(secret(2)));
        assert_eq!(at_any(0), Some(secret(2)));
        assert_eq!(at_any(8), None);

        // In an entry made as `build` makes it, a key not listed opens
        // nothing.
        let content = entry(&phrase, &two, &for_phrase_of(2));
        assert_eq!(
            opens_at_any_place(
                &carrying(&content, 2),
                &keys.phrase_key,
                &keys.channel,
                &keys.statement_key,
                &identity(9),
            )
            .unwrap(),
            None
        );
    }

    #[test]
    fn a_listed_device_reads_the_statement_and_opens_the_secret() {
        let phrase = phrase();
        let keys = keys(&phrase);
        let [_, two, _, four, _] = statements(&phrase);
        let content = entry(&phrase, &two, &for_phrase_of(2));
        for n in [0, 1, 2] {
            let opened = opened_by(&content, 2, &keys, n);
            assert_eq!(opened.statement, signed(&two, &phrase));
            assert_eq!(opened.statement.verify(), Ok(()));
            assert_eq!(opened.secret, DeviceSecret::Opened(secret(2)));
        }
        assert_eq!(
            read_statement(&content, 2, &keys).unwrap(),
            signed(&two, &phrase)
        );

        // The sealed secrets follow the order of the statement's devices,
        // which is their maker's: 1, 0, 3.
        let content = entry(&phrase, &four, &for_phrase_of(4));
        for n in [1, 0, 3] {
            assert_eq!(
                opened_by(&content, 4, &keys, n).secret,
                DeviceSecret::Opened(secret(4)),
                "{n}"
            );
        }
    }

    /// A device that is answered with a later entry has all it needs: the
    /// statement applies and the secret is with it, whether the device was
    /// one change behind, or two, or three.
    #[test]
    fn a_device_applies_a_later_entry_in_one_step_however_far_behind() {
        let phrase = phrase();
        let keys = keys(&phrase);
        let all = statements(&phrase);
        let applied = &all[1];
        for (shown, number) in [(&all[2], 3u8), (&all[3], 4), (&all[4], 5)] {
            let content = entry(&phrase, shown, &for_phrase_of(number));
            for n in [0, 1] {
                let opened = opened_by(&content, u64::from(number), &keys, n);
                assert_eq!(
                    judge(&opened.statement, applied, &key(n), &keys.phrase_key),
                    Ok(Judgement::Applies),
                    "{number} on device {n}"
                );
                assert_eq!(opened.secret, DeviceSecret::Opened(secret(number)));
                assert!(opened.statement.statement.commits_to(&secret(number)));
            }
        }
        // An earlier entry shown to a device: it is read, and nothing is
        // done with it. And the entry it has applied, likewise.
        for (shown, number) in [(&all[0], 1u8), (&all[1], 2), (&all[2], 3)] {
            let content = entry(&phrase, shown, &for_phrase_of(number));
            let opened = opened_by(&content, u64::from(number), &keys, 0);
            assert_eq!(
                judge(&opened.statement, &all[2], &key(0), &keys.phrase_key),
                Ok(Judgement::Behind)
            );
        }
    }

    /// Two entries at one number: a device that has applied one and is
    /// shown the other reads both lists, and is in a fork.
    #[test]
    fn two_entries_at_one_number_are_a_fork() {
        let phrase = phrase();
        let keys = keys(&phrase);
        let [_, two, three, ..] = statements(&phrase);
        let apart = two
            .next(key(1), &secret(0xb3), devices(&[1, 2]), &[key(0)])
            .unwrap();
        let content = entry(
            &phrase,
            &apart,
            &ForPhrase::following(secret(0xb3), &[(2, &for_phrase_of(2))]),
        );
        for n in [0, 1] {
            let opened = opened_by(&content, 3, &keys, n);
            assert_eq!(
                judge(&opened.statement, &three, &key(n), &keys.phrase_key),
                Ok(Judgement::Fork)
            );
            // Both lists can be read: the one it applied, and this one.
            assert_eq!(opened.statement.statement.devices, devices(&[1, 2]));
            assert_eq!(opened.statement.statement.removed, vec![key(0)]);
        }
    }

    /// A device that the statement does not list reads that it was
    /// removed, or is in no list, and opens no secret: none is sealed to
    /// it.
    #[test]
    fn a_device_that_is_not_listed_reads_the_statement_and_no_secret() {
        let phrase = phrase();
        let keys = keys(&phrase);
        let [_, two, three, ..] = statements(&phrase);
        let content = entry(&phrase, &three, &for_phrase_of(3));

        let removed = opened_by(&content, 3, &keys, 2);
        assert_eq!(removed.secret, DeviceSecret::NotListed);
        assert_eq!(removed.statement, signed(&three, &phrase));
        assert_eq!(
            judge(&removed.statement, &two, &key(2), &keys.phrase_key),
            Ok(Judgement::Removed)
        );
        let unknown = opened_by(&content, 3, &keys, 7);
        assert_eq!(unknown.secret, DeviceSecret::NotListed);
        assert_eq!(
            judge(&unknown.statement, &two, &key(7), &keys.phrase_key),
            Ok(Judgement::NotListed)
        );

        // It holds the statement key, and still opens nothing that is
        // sealed in the entry: not with its own key, in any place.
        let sealed = sealed_in(&content, 3, &keys);
        assert_eq!(sealed.len(), three.devices.len());
        assert_eq!(sealed.len(), 2);
        for one in &sealed {
            assert_eq!(
                open_sealed(one, Layout::Hybrid, &identity(2), 3, &keys.phrase_key),
                None
            );
            assert_eq!(
                open_sealed(one, Layout::Hybrid, &identity(7), 3, &keys.phrase_key),
                None
            );
        }
        // The control: each opens for the device in its place.
        let open = |place: usize, n: u16| {
            open_sealed(
                &sealed[place],
                Layout::Hybrid,
                &identity(n),
                3,
                &keys.phrase_key,
            )
        };
        assert_eq!(open(0, 0), Some(secret(3)));
        assert_eq!(open(1, 1), Some(secret(3)));
        assert_eq!(open(0, 1), None);
    }

    /// The secret sealed to a device in a change entry is sealed for that
    /// purpose and for that statement: under a label of its own, with the
    /// statement's number and the phrase's key. What was sealed to the
    /// device's key for another purpose, or for another statement, does
    /// not open, though it is the right secret under the right key.
    #[test]
    fn a_secret_sealed_for_another_purpose_or_statement_does_not_open() {
        let phrase = phrase();
        let keys = keys(&phrase);
        let other = Phrase::parse(OTHER_WORDS).unwrap();
        let [_, two, ..] = statements(&phrase);
        let signed_two = signed(&two, &phrase);
        let right = |n: u16| sealed_for(2, n, &secret(2));
        // What device 1 reads where this is sealed in its place.
        let read_at_1 = |sealed_1: Vec<u8>| {
            let after = counted(3, &[right(0), sealed_1, right(2)]);
            let content = content_saying(&statement_and(&signed_two, &after), 2, &keys);
            opened_by(&content, 2, &keys, 1).secret
        };
        let opened = DeviceSecret::Opened(secret(2));
        let not = DeviceSecret::DidNotOpen;

        // The control: sealed for statement 2 of this phrase.
        assert_eq!(read_at_1(right(1)), opened);
        let info = [
            &b"cordelia v2 change secret"[..],
            &[0, 0, 0, 0, 0, 0, 0, 2],
            &keys.phrase_key,
        ]
        .concat();
        assert_eq!(read_at_1(sealed_under(&info, 1, &secret(2))), opened);

        // As the node seals to a key for any other use.
        assert_eq!(read_at_1(sealed_to(1, &secret(2))), not);
        // For another statement of this phrase.
        for number in [1, 3, 258] {
            assert_eq!(
                read_at_1(sealed_for(number, 1, &secret(2))),
                not,
                "{number}"
            );
        }
        // For statement 2 of another phrase.
        let theirs = bound_to(LABEL_CHANGE_SECRET, 2, &other.public_key().unwrap());
        assert_eq!(read_at_1(sealed_under(&theirs, 1, &secret(2))), not);
        // Under another label of the change entry, and under the label
        // alone.
        let as_a_part = bound_to(LABEL_CHANGE_DEVICES, 2, &keys.phrase_key);
        assert_eq!(read_at_1(sealed_under(&as_a_part, 1, &secret(2))), not);
        assert_eq!(
            read_at_1(sealed_under(LABEL_CHANGE_SECRET, 1, &secret(2))),
            not
        );

        // And the other way round: what an entry seals to a device opens
        // for no other use of that device's key.
        let content = entry(&phrase, &two, &for_phrase_of(2));
        let sealed = sealed_in(&content, 2, &keys);
        let device = identity(1);
        let (x25519, kem) = (
            device.x25519_private_key(),
            device.kem_secret_key().unwrap(),
        );
        let open = |info: &[u8]| hybrid::open(&x25519, &kem, &Purpose::of_bytes(info), &sealed[1]);
        assert!(open(crate::ecies::HKDF_INFO_FOR_TESTS).is_err());
        assert_eq!(open(&info).unwrap()[..], secret(2));
        let for_3 = bound_to(LABEL_CHANGE_SECRET, 3, &keys.phrase_key);
        assert!(open(&for_3).is_err());
    }

    /// A statement that lists this device, with a secret that does not
    /// open, is not the committed one, or is not there. The statement is
    /// read all the same, and the device is told that its secret did not
    /// open: a fault in how the change was made.
    #[test]
    fn a_listed_device_whose_secret_does_not_open_is_told_so() {
        let phrase = phrase();
        let keys = keys(&phrase);
        let [_, two, ..] = statements(&phrase);
        let signed_two = signed(&two, &phrase);
        let right = |n: u16| sealed_for(2, n, &secret(2));
        let secrets_of = |after: &[u8]| -> Vec<DeviceSecret> {
            let content = content_saying(&statement_and(&signed_two, after), 2, &keys);
            [0, 1, 2, 7]
                .iter()
                .map(|n| {
                    let opened = opened_by(&content, 2, &keys, *n);
                    assert_eq!(opened.statement, signed_two);
                    opened.secret
                })
                .collect()
        };
        let opened = DeviceSecret::Opened(secret(2));
        let not = DeviceSecret::DidNotOpen;
        let stranger = DeviceSecret::NotListed;

        // The control: made by hand as `build` makes it.
        assert_eq!(
            secrets_of(&counted(3, &[right(0), right(1), right(2)])),
            [
                opened.clone(),
                opened.clone(),
                opened.clone(),
                stranger.clone()
            ]
        );
        // In device 1's place, the secret sealed to another device.
        assert_eq!(
            secrets_of(&counted(3, &[right(0), right(2), right(2)])),
            [
                opened.clone(),
                not.clone(),
                opened.clone(),
                stranger.clone()
            ]
        );
        // In device 1's place, another secret than the statement commits
        // to: it opens, and it is not the secret.
        assert_eq!(
            secrets_of(&counted(
                3,
                &[right(0), sealed_for(2, 1, &secret(7)), right(2)]
            )),
            [
                opened.clone(),
                not.clone(),
                opened.clone(),
                stranger.clone()
            ]
        );
        // In device 1's place, bytes that are no sealed secret.
        assert_eq!(
            secrets_of(&counted(3, &[right(0), vec![0x55; 1180], right(2)])),
            [
                opened.clone(),
                not.clone(),
                opened.clone(),
                stranger.clone()
            ]
        );
        // The secrets in another order than the devices.
        assert_eq!(
            secrets_of(&counted(3, &[right(1), right(0), right(2)])),
            [not.clone(), not.clone(), opened.clone(), stranger.clone()]
        );

        // A secret for each device but the last: where the last should
        // be, there are the zeros that fill the part.
        assert_eq!(
            secrets_of(&counted(3, &[right(0), right(1)])),
            [
                opened.clone(),
                opened.clone(),
                not.clone(),
                stranger.clone()
            ]
        );
    }

    /// What follows the statement is the sealed list and the fill: a count
    /// that is the number of the statement's devices, a sealed secret for
    /// each, and zeros. Bytes that are no list at all are refused, whoever
    /// reads: a count above the number of devices, and anything after the
    /// sealed secrets but zeros.
    #[test]
    fn what_follows_the_statement_is_the_sealed_list_and_the_fill() {
        let phrase = phrase();
        let keys = keys(&phrase);
        let [_, two, ..] = statements(&phrase);
        let signed_two = signed(&two, &phrase);
        let right = |n: u16| sealed_for(2, n, &secret(2));
        let refused = |after: &[u8], what: &str| {
            let content = content_saying(&statement_and(&signed_two, after), 2, &keys);
            assert_eq!(
                read_statement(&content, 2, &keys),
                Err(ChangeEntryError::Malformed),
                "{what}"
            );
            // A device it lists, and a stranger.
            for n in [0, 1, 2, 7] {
                assert_eq!(
                    read_as(&content, 2, &keys, n),
                    Err(ChangeEntryError::Malformed),
                    "{what}, to device {n}"
                );
            }
        };

        // The control: the list as `build` makes it is read by each.
        let good = counted(3, &[right(0), right(1), right(2)]);
        let content = content_saying(&statement_and(&signed_two, &good), 2, &keys);
        assert_eq!(read_statement(&content, 2, &keys), Ok(signed_two.clone()));
        assert_eq!(
            opened_by(&content, 2, &keys, 7).secret,
            DeviceSecret::NotListed
        );

        // A list for more devices than the statement has.
        refused(
            &counted(4, &[right(0), right(1), right(2), right(2)]),
            "four of three",
        );
        // A count above the number of devices, with a secret for each
        // device after it, and a count of 65,535.
        refused(&counted(4, &[right(0), right(1), right(2)]), "a count of 4");
        let mut of_many = good.clone();
        of_many[..2].copy_from_slice(&[0xff, 0xff]);
        refused(&of_many, "a count of 65,535");
        // A count below it, with a secret for each device after it: what
        // follows the counted secrets is not zeros.
        refused(&counted(2, &[right(0), right(1), right(2)]), "a count of 2");
        refused(&counted(0, &[right(0), right(1), right(2)]), "a count of 0");
        // More than the list after it: a fourth secret, and one byte.
        refused(
            &counted(3, &[right(0), right(1), right(2), right(2)]),
            "a fourth secret",
        );
        let mut and_a_byte = good.clone();
        and_a_byte.extend_from_slice(&[0, 0, 0, 1]);
        refused(&and_a_byte, "a byte after the list");
        let room = CHANGE_ENTRY_DEVICES_PART_BYTES - ITEM_SEAL_OVERHEAD_BYTES;
        let after_the_statement = room - 2 - signed_two.to_bytes().unwrap().len();
        let mut and_the_last_byte = good;
        and_the_last_byte.resize(after_the_statement, 0);
        *and_the_last_byte.last_mut().unwrap() = 1;
        refused(&and_the_last_byte, "the part's last byte");
        // A short list, and a byte after it.
        let mut short_and_a_byte = counted(2, &[right(0), right(1)]);
        short_and_a_byte.resize(after_the_statement, 0);
        *short_and_a_byte.last_mut().unwrap() = 1;
        refused(&short_and_a_byte, "a byte after a short list");
    }

    /// A list that is missing or short, in the phrase's own entry: the
    /// change was made, with a fault. A device that the statement lists
    /// reads the statement, and that its secret did not open. No device
    /// takes a secret from such a list, though one sealed to it is there.
    /// A reader that the statement does not list is refused, and so is one
    /// that reads the statement alone.
    #[test]
    fn a_list_that_is_missing_or_short_tells_a_listed_device_that_its_secret_did_not_open() {
        let phrase = phrase();
        let keys = keys(&phrase);
        let [_, _, three, ..] = statements(&phrase);
        let signed_three = signed(&three, &phrase);
        // Statement 3 lists devices 0 and 1, and removes device 2.
        let right = |n: u16| sealed_for(3, n, &secret(3));
        let whole = counted(2, &[right(0), right(1)]);

        let ways: [(&str, Vec<u8>); 4] = [
            ("nothing after the statement", Vec::new()),
            ("a list of none", counted(0, &[])),
            ("the first of two", counted(1, &[right(0)])),
            ("the second of two", counted(1, &[right(1)])),
        ];
        for (what, after) in ways {
            let content = content_saying(&statement_and(&signed_three, &after), 3, &keys);
            for n in [0, 1] {
                assert_eq!(
                    read_as(&content, 3, &keys, n),
                    Ok(ForDevice {
                        statement: signed_three.clone(),
                        secret: DeviceSecret::DidNotOpen,
                    }),
                    "{what}, to device {n}"
                );
            }
            // The device it removes, and a stranger.
            for n in [2, 7] {
                assert_eq!(
                    read_as(&content, 3, &keys, n),
                    Err(ChangeEntryError::Malformed),
                    "{what}, to device {n}"
                );
            }
            assert_eq!(
                read_statement(&content, 3, &keys),
                Err(ChangeEntryError::Malformed),
                "{what}"
            );
        }

        // The control: the whole list.
        let content = content_saying(&statement_and(&signed_three, &whole), 3, &keys);
        for n in [0, 1] {
            assert_eq!(
                opened_by(&content, 3, &keys, n).secret,
                DeviceSecret::Opened(secret(3))
            );
        }
        for n in [2, 7] {
            assert_eq!(
                opened_by(&content, 3, &keys, n).secret,
                DeviceSecret::NotListed
            );
        }
        assert_eq!(read_statement(&content, 3, &keys), Ok(signed_three.clone()));

        // A list that is short is told from one that is whole by its
        // count alone: with the count of the devices, and zeros where the
        // last secret should be, each device reads its own place.
        let content = content_saying(
            &statement_and(&signed_three, &counted(2, &[right(0)])),
            3,
            &keys,
        );
        assert_eq!(
            opened_by(&content, 3, &keys, 0).secret,
            DeviceSecret::Opened(secret(3))
        );
        assert_eq!(
            opened_by(&content, 3, &keys, 1).secret,
            DeviceSecret::DidNotOpen
        );
        assert_eq!(
            opened_by(&content, 3, &keys, 2).secret,
            DeviceSecret::NotListed
        );

        // An entry that another key wrote says nothing to a listed device,
        // whatever its list: it is not opened at all.
        let by_another = written_by(
            &identity(2),
            &phrase.channel_secret().unwrap(),
            3,
            &content_saying(&statement_and(&signed_three, &[]), 3, &keys),
        );
        assert_eq!(
            open_for_device(
                &by_another,
                &keys.phrase_key,
                &keys.channel,
                &keys.statement_key,
                &identity(0),
                StandsOn::Old,
            ),
            Err(ChangeEntryError::AnotherAuthor)
        );
    }

    /// A change entry is opened from the phrase's own entry, and from no
    /// other: one in the phrase's channel, that the phrase's key wrote, in
    /// the change entry's slot, that is no delete. The statement's number
    /// is the entry's revision.
    #[test]
    fn a_change_entry_is_opened_only_from_the_phrases_own_entry() {
        let phrase = phrase();
        let keys = keys(&phrase);
        let [_, two, ..] = statements(&phrase);
        let content = entry(&phrase, &two, &for_phrase_of(2));
        let channel = phrase.channel_secret().unwrap();
        let channel_key = derive::signing_key(&channel).unwrap();
        let author = phrase.signing_key().unwrap();
        // Each of the three readers refuses an entry alike.
        let refused = |entry: &CheckedEntry, keys: &Keys, why: ChangeEntryError| {
            let (key, id) = (&keys.phrase_key, &keys.channel);
            assert_eq!(
                open_statement(entry, key, id, &keys.statement_key),
                Err(why.clone())
            );
            assert_eq!(
                open_for_device(
                    entry,
                    key,
                    id,
                    &keys.statement_key,
                    &identity(0),
                    StandsOn::Old
                ),
                Err(why.clone())
            );
            assert_eq!(open_for_phrase(entry, key, id, &keys.seal_key), Err(why));
        };

        // The control: the phrase's own entry, read by each.
        let own = carrying(&content, 2);
        assert_eq!(own.slot, slot(&keys.channel));
        assert_eq!(
            open_statement(&own, &keys.phrase_key, &keys.channel, &keys.statement_key),
            Ok(signed(&two, &phrase))
        );
        assert!(open_for_phrase(&own, &keys.phrase_key, &keys.channel, &keys.seal_key).is_ok());

        // The same content, in the phrase's channel and in the change
        // entry's slot, written by another key: a device of the person's.
        let by_a_device = written_by(&identity(2), &channel, 2, &content);
        assert_eq!(by_a_device.channel, keys.channel);
        refused(&by_a_device, &keys, ChangeEntryError::AnotherAuthor);
        // Read as that key's own, it is still nothing: its parts are bound
        // to the phrase's key.
        let as_its_own = Keys {
            phrase_key: key(2),
            ..keys
        };
        refused(&by_a_device, &as_its_own, ChangeEntryError::DidNotOpen);

        // In another channel, whose key the writer holds: by the phrase's
        // key, and by another.
        let elsewhere = [0x44; 32];
        refused(
            &written_by(&author, &elsewhere, 2, &content),
            &keys,
            ChangeEntryError::AnotherChannel,
        );
        refused(
            &written_by(&identity(2), &elsewhere, 2, &content),
            &keys,
            ChangeEntryError::AnotherChannel,
        );

        // In the phrase's channel, by the phrase's key, in another slot:
        // the slot of the name under the channel's slot key, as a name's
        // slot is in any other channel, and the slot of another name.
        for slot in [
            slot_id(&derive::slot_key(&channel).unwrap(), "change"),
            slot_id(&keys.channel, "another name"),
            [0u8; 32],
        ] {
            let moved =
                crate::entry::signed(&channel_key, &author, slot, 2, false, content.clone())
                    .check()
                    .unwrap();
            refused(&moved, &keys, ChangeEntryError::AnotherSlot);
        }

        // One that says it is a delete.
        let a_delete = crate::entry::signed(
            &channel_key,
            &author,
            slot(&keys.channel),
            2,
            true,
            content.clone(),
        )
        .check()
        .unwrap();
        refused(&a_delete, &keys, ChangeEntryError::Delete);

        // The number is the entry's revision: at another, no part opens.
        refused(&carrying(&content, 3), &keys, ChangeEntryError::DidNotOpen);
    }

    /// A device that was removed still holds the statement key. It seals
    /// the true statement again, with a list that opens for nobody, in an
    /// entry that it signs: it cannot sign one as the phrase. No device
    /// reads that the secret did not open: the entry is refused.
    #[test]
    fn the_true_statement_sealed_again_by_another_key_is_refused() {
        let phrase = phrase();
        let keys = keys(&phrase);
        let [_, _, three, ..] = statements(&phrase);
        let removed = identity(2);
        // Statement 3, which lists devices 0 and 1, with a secret of the
        // removed device's own sealed to each.
        let broken = counted(
            2,
            &[sealed_for(3, 0, &secret(9)), sealed_for(3, 1, &secret(9))],
        );
        let content = content_saying(&statement_and(&signed(&three, &phrase), &broken), 3, &keys);

        // In a channel of its own, and in the phrase's channel were it to
        // hold that channel's key.
        let its_own = [0x44; 32];
        let own_id = derive::channel_id(&its_own).unwrap();
        let in_its_own = written_by(&removed, &its_own, 3, &content);
        let in_the_phrases = written_by(&removed, &phrase.channel_secret().unwrap(), 3, &content);
        for n in [0, 1] {
            let read = |entry: &CheckedEntry, channel: &[u8; 32]| {
                open_for_device(
                    entry,
                    &keys.phrase_key,
                    channel,
                    &keys.statement_key,
                    &identity(n),
                    StandsOn::Old,
                )
            };
            assert_eq!(
                read(&in_its_own, &keys.channel),
                Err(ChangeEntryError::AnotherChannel)
            );
            // Were a device to take the entry's own channel for the
            // phrase's, the entry is still not the phrase's.
            assert_eq!(
                read(&in_its_own, &own_id),
                Err(ChangeEntryError::AnotherAuthor)
            );
            assert_eq!(
                read(&in_the_phrases, &keys.channel),
                Err(ChangeEntryError::AnotherAuthor)
            );
        }

        // The control: what the removed device sealed is read where the
        // phrase's key wrote the entry, and there the secret does not open.
        for n in [0, 1] {
            let opened = opened_by(&content, 3, &keys, n);
            assert_eq!(opened.statement, signed(&three, &phrase));
            assert_eq!(opened.secret, DeviceSecret::DidNotOpen);
        }
    }

    // ── What an entry is bound to, and who can open it ───────────────

    /// The part for the devices opens under the statement key and no
    /// other, and the part for the phrase under the key that only the
    /// phrase gives. A relay has neither, and a device has only the first.
    #[test]
    fn each_part_opens_under_its_own_key_and_no_other() {
        let phrase = phrase();
        let keys = keys(&phrase);
        let other = Phrase::parse(OTHER_WORDS).unwrap();
        let [_, two, ..] = statements(&phrase);
        let said = for_phrase_of(2);
        let content = entry(&phrase, &two, &said);

        assert!(read_statement(&content, 2, &keys).is_ok());
        assert_eq!(read_for_phrase(&content, 2, &keys).unwrap(), said);

        // What a relay holds of the phrase's channel, what a device holds,
        // and what another phrase gives.
        let channel = *phrase.channel_secret().unwrap();
        let not_the_statement_key = [
            keys.seal_key,
            keys.phrase_key,
            channel,
            derive::entry_key(&channel).unwrap(),
            derive::slot_key(&channel).unwrap(),
            derive::channel_id(&channel).unwrap(),
            *other.statement_key().unwrap(),
            secret(2),
            [0u8; 32],
        ];
        for wrong in not_the_statement_key {
            let with = Keys {
                statement_key: wrong,
                ..keys
            };
            assert_eq!(
                read_statement(&content, 2, &with),
                Err(ChangeEntryError::DidNotOpen)
            );
            assert_eq!(
                read_as(&content, 2, &with, 0),
                Err(ChangeEntryError::DidNotOpen)
            );
        }
        let not_the_seal_key = [
            keys.statement_key,
            keys.phrase_key,
            channel,
            derive::entry_key(&channel).unwrap(),
            *other.seal_key().unwrap(),
            secret(2),
            identity(0).x25519_private_key(),
            [0u8; 32],
        ];
        for wrong in not_the_seal_key {
            let with = Keys {
                seal_key: wrong,
                ..keys
            };
            assert_eq!(
                read_for_phrase(&content, 2, &with),
                Err(ChangeEntryError::DidNotOpen)
            );
        }

        // And nothing of what it says is in the content as it travels: no
        // device's key, no label, and not the phrase's key.
        let found = |needle: &[u8]| content.windows(needle.len()).any(|window| window == needle);
        for n in [0, 1, 2] {
            assert!(!found(&key(n)));
        }
        assert!(!found(b"device 0"));
        assert!(!found(&keys.phrase_key));
        assert!(!found(&two.commitment));
        assert!(!found(&secret(2)));
    }

    /// Each part's encryption is bound to the statement's number and the
    /// phrase's public key: a part is no part of an entry at another
    /// number, or of another phrase's.
    #[test]
    fn each_part_is_bound_to_the_number_and_the_phrases_key() {
        let phrase = phrase();
        let keys = keys(&phrase);
        let other = Phrase::parse(OTHER_WORDS).unwrap();
        let [_, two, three, ..] = statements(&phrase);
        let content = entry(&phrase, &two, &for_phrase_of(2));

        // An entry at another revision than the content was sealed for.
        for number in [1, 3, 258, cordelia_core::protocol::MAX_REV] {
            assert_eq!(
                read_statement(&content, number, &keys),
                Err(ChangeEntryError::DidNotOpen),
                "{number}"
            );
            assert_eq!(
                read_for_phrase(&content, number, &keys),
                Err(ChangeEntryError::DidNotOpen),
                "{number}"
            );
        }
        // An entry that another key wrote, in a channel of its own, and
        // that is read as that key's: the parts name the phrase's key.
        for author in [other.signing_key().unwrap(), identity(0)] {
            let moved = written_by(&author, &other.channel_secret().unwrap(), 2, &content);
            let not_the_phrase = author.public_key();
            assert_eq!(
                open_statement(&moved, &not_the_phrase, &moved.channel, &keys.statement_key),
                Err(ChangeEntryError::DidNotOpen)
            );
            assert_eq!(
                open_for_phrase(&moved, &not_the_phrase, &moved.channel, &keys.seal_key),
                Err(ChangeEntryError::DidNotOpen)
            );
        }

        // The parts of two entries do not make a third: each opens only at
        // its own number.
        let next = entry(&phrase, &three, &for_phrase_of(3));
        let mut mixed = parts(&content).unwrap().devices.to_vec();
        mixed.extend_from_slice(parts(&next).unwrap().phrase);
        mixed.extend_from_slice(&content[CHANGE_ENTRY_BYTES - CHANGE_ENTRY_LINEAGE_BYTES..]);
        assert!(read_statement(&mixed, 2, &keys).is_ok());
        assert_eq!(
            read_for_phrase(&mixed, 2, &keys),
            Err(ChangeEntryError::DidNotOpen)
        );
        assert_eq!(
            read_statement(&mixed, 3, &keys),
            Err(ChangeEntryError::DidNotOpen)
        );
        // Nor does a part open as the other part.
        let mut swapped = vec![0u8; CHANGE_ENTRY_BYTES];
        swapped[..1024].copy_from_slice(parts(&content).unwrap().phrase);
        let lineage_at = CHANGE_ENTRY_BYTES - CHANGE_ENTRY_LINEAGE_BYTES;
        swapped[lineage_at..].copy_from_slice(&content[lineage_at..]);
        assert_eq!(
            read_statement(&swapped, 2, &keys),
            Err(ChangeEntryError::DidNotOpen)
        );
    }

    /// What the part says is held to the same binding as its encryption. A
    /// statement of another number, or under another phrase, is not this
    /// entry's, though it was sealed under this entry's key and number.
    #[test]
    fn the_statement_in_an_entry_is_the_entrys_own() {
        let phrase = phrase();
        let keys = keys(&phrase);
        let other = Phrase::parse(OTHER_WORDS).unwrap();
        let [_, _, three, ..] = statements(&phrase);
        let after = counted(
            2,
            &[sealed_for(3, 0, &secret(3)), sealed_for(3, 1, &secret(3))],
        );

        // Statement 3, in an entry that is sealed as statement 2's.
        let content = content_saying(&statement_and(&signed(&three, &phrase), &after), 2, &keys);
        let number = ChangeEntryError::Number {
            entry: 2,
            statement: 3,
        };
        assert_eq!(read_statement(&content, 2, &keys), Err(number.clone()));
        assert_eq!(read_as(&content, 2, &keys, 0), Err(number));
        // The control: sealed as its own, it opens.
        let content = content_saying(&statement_and(&signed(&three, &phrase), &after), 3, &keys);
        assert_eq!(
            opened_by(&content, 3, &keys, 0).secret,
            DeviceSecret::Opened(secret(3))
        );

        // Another phrase's statement, well signed by that phrase.
        let theirs = signed(&first(&other), &other);
        assert_eq!(theirs.verify(), Ok(()));
        let content = content_saying(&statement_and(&theirs, &[]), 1, &keys);
        assert_eq!(
            read_statement(&content, 1, &keys),
            Err(ChangeEntryError::AnotherPhrase)
        );
    }

    /// An entry whose statement another key than the phrase's signed, or
    /// whose statement is none, is refused: by a device, and where it is
    /// made.
    #[test]
    fn an_entry_whose_statement_the_phrase_did_not_sign_is_refused() {
        let phrase = phrase();
        let keys = keys(&phrase);
        let other = Phrase::parse(OTHER_WORDS).unwrap();
        let [_, two, ..] = statements(&phrase);

        // It names this phrase, and the other phrase's key signed it.
        let mut forged = signed(&two, &phrase);
        let mut theirs = two.clone();
        theirs.phrase_key = other.public_key().unwrap();
        forged.signature = signed(&theirs, &other).signature;
        let unsigned = ChangeEntryError::Statement(StatementError::Signature);
        let content = content_saying(&statement_and(&forged, &[]), 2, &keys);
        assert_eq!(read_statement(&content, 2, &keys), Err(unsigned.clone()));
        assert_eq!(read_as(&content, 2, &keys, 0), Err(unsigned.clone()));
        // And no entry is made around it.
        assert_eq!(
            build(
                &forged,
                &for_phrase_of(2),
                &keys.statement_key,
                &keys.seal_key,
                kem_keys(),
                MADE_AT
            ),
            Err(unsigned)
        );

        // Bytes that are no statement, where the statement should be.
        let open = |said: &[u8]| read_statement(&content_saying(said, 2, &keys), 2, &keys);
        let truncated = ChangeEntryError::Statement(StatementError::Truncated);
        assert_eq!(open(&[]), Err(truncated.clone()));
        assert_eq!(open(&counted(10, &[vec![0xab; 10]])), Err(truncated));
        let mut cut = statement_and(&signed(&two, &phrase), &[]);
        cut.truncate(cut.len() - 1);
        cut[..2].copy_from_slice(&[0xff, 0xff]);
        assert_eq!(open(&cut), Err(ChangeEntryError::Malformed));
        // A length past all that the part holds.
        assert_eq!(open(&[0xf0]), Err(ChangeEntryError::Malformed));
        let mut longer = signed(&two, &phrase).to_bytes().unwrap();
        longer.push(0);
        assert_eq!(
            open(&counted(longer.len(), &[longer])),
            Err(ChangeEntryError::Statement(StatementError::TrailingBytes))
        );
    }

    /// One changed bit anywhere in a part, and the part does not open. The
    /// other part is not touched by it.
    #[test]
    fn a_damaged_part_does_not_open() {
        let phrase = phrase();
        let keys = keys(&phrase);
        let [_, two, ..] = statements(&phrase);
        let said = for_phrase_of(2);
        let content = entry(&phrase, &two, &said);
        let devices_end = CHANGE_ENTRY_DEVICES_PART_BYTES;

        for at in [0, 11, 12, 1000, 20_000, devices_end - 17, devices_end - 1] {
            let mut damaged = content.clone();
            damaged[at] ^= 0x04;
            assert_eq!(
                read_statement(&damaged, 2, &keys),
                Err(ChangeEntryError::DidNotOpen),
                "{at}"
            );
            assert_eq!(read_for_phrase(&damaged, 2, &keys).unwrap(), said);
        }
        let phrase_end = devices_end + CHANGE_ENTRY_PHRASE_PART_BYTES;
        for at in [
            devices_end,
            devices_end + 12,
            devices_end + 500,
            phrase_end - 17,
            phrase_end - 1,
        ] {
            let mut damaged = content.clone();
            damaged[at] ^= 0x04;
            assert_eq!(
                read_for_phrase(&damaged, 2, &keys),
                Err(ChangeEntryError::DidNotOpen),
                "{at}"
            );
            assert_eq!(
                opened_by(&damaged, 2, &keys, 1).secret,
                DeviceSecret::Opened(secret(2))
            );
        }
    }

    // ── Making an entry ──────────────────────────────────────────────

    /// The secret in an entry is the one its statement commits to, and it
    /// is sealed to keys that can be sealed to. Anything else is a change
    /// that no device could open, and is not made.
    #[test]
    fn an_entry_is_not_made_that_no_device_could_open() {
        let phrase = phrase();
        let keys = keys(&phrase);
        let [_, two, ..] = statements(&phrase);
        let make = |statement: &Statement, said: &ForPhrase| {
            build(
                &signed(statement, &phrase),
                said,
                &keys.statement_key,
                &keys.seal_key,
                kem_keys(),
                MADE_AT,
            )
        };
        assert!(make(&two, &for_phrase_of(2)).is_ok());

        // Another secret than the statement commits to.
        let mut other_secret = for_phrase_of(2);
        other_secret.secret = secret(7);
        assert_eq!(
            make(&two, &other_secret),
            Err(ChangeEntryError::SecretNotCommitted)
        );
        assert_eq!(
            make(&two, &for_phrase_of(1)),
            Err(ChangeEntryError::SecretNotCommitted)
        );

        // A device whose key is a point of small order: what is sealed to
        // it, anyone could open.
        let mut small = [0u8; 32];
        small[0] = 1;
        let mut listing = two.clone();
        listing.devices[1] = Device::new(small, "nobody").unwrap();
        // It is no statement, so the phrase signs none, and no entry is
        // made of one that is handed over as signed.
        assert_eq!(listing.validate(), Err(StatementError::DeviceKeyNotUsable));
        let as_if_signed = SignedStatement {
            statement: listing,
            signature: [0u8; 64],
        };
        assert_eq!(
            build(
                &as_if_signed,
                &for_phrase_of(2),
                &keys.statement_key,
                &keys.seal_key,
                kem_keys(),
                MADE_AT
            ),
            Err(ChangeEntryError::Statement(
                StatementError::DeviceKeyNotUsable
            ))
        );
        // A statement that is none.
        let mut not_one = signed(&two, &phrase);
        not_one.statement.removed.push(key(1));
        assert_eq!(
            build(
                &not_one,
                &for_phrase_of(2),
                &keys.statement_key,
                &keys.seal_key,
                kem_keys(),
                MADE_AT
            ),
            Err(ChangeEntryError::Statement(StatementError::InBothLists))
        );
    }

    /// A part that would say more than it has room for is refused, and
    /// never cut to fit.
    #[test]
    fn a_part_that_would_not_fit_is_refused_and_never_cut() {
        let key = [7u8; 32];
        for size in [
            CHANGE_ENTRY_DEVICES_PART_BYTES,
            CHANGE_ENTRY_PHRASE_PART_BYTES,
        ] {
            let room = size - 12 - 16;
            // What fills the part exactly comes back whole.
            let said: Vec<u8> = (0..room).map(|i| (i % 251) as u8 + 1).collect();
            let part = sealed_part(&said, size, &key, b"bound").unwrap();
            assert_eq!(part.len(), size);
            assert_eq!(open_part(&part, &key, b"bound").unwrap()[..], said[..]);
            // And less is filled up with zeros, to the same size.
            let part = sealed_part(&said[..100], size, &key, b"bound").unwrap();
            assert_eq!(part.len(), size);
            let opened = open_part(&part, &key, b"bound").unwrap();
            assert_eq!(opened[..100], said[..100]);
            assert!(only_zeros(&opened[100..]) && opened.len() == room);

            // One byte more, and more than that.
            for over in [1, 2, 4096] {
                let mut more = said.clone();
                more.resize(room + over, 9);
                assert_eq!(
                    sealed_part(&more, size, &key, b"bound"),
                    Err(ChangeEntryError::DoesNotFit {
                        needed: room + over,
                        room
                    })
                );
            }
        }
    }

    /// At every bound together, the entry fits its 64 KB: 32 devices with
    /// labels of 64 bytes (decision 2026-12-16 (post-quantum seals), rule
    /// 15), 256 removed keys, a chain of 256, and nine secrets. Every
    /// device opens its secret, and the phrase reads its part whole. A
    /// statement of 33 devices, as an old change may list, is not built
    /// into one, nor one of 64.
    #[test]
    fn at_every_bound_together_the_entry_fits_its_64_kb() {
        let phrase = phrase();
        let keys = keys(&phrase);
        let full = at_every_change_bound(&phrase);
        let signed_full = signed(&full, &phrase);
        let said = ForPhrase {
            secret: secret(9),
            earlier: (0..8u8)
                .map(|n| Earlier {
                    number: 255 - u64::from(n),
                    secret: secret(100 + n),
                })
                .collect(),
        };
        assert_eq!(said.earlier.len(), MAX_EARLIER_SECRETS);
        assert_eq!(said.validate(256), Ok(()));

        let content = build(
            &signed_full,
            &said,
            &keys.statement_key,
            &keys.seal_key,
            kem_keys(),
            MADE_AT,
        )
        .unwrap();
        assert_eq!(content.len(), 65_536);

        // What each part says, of the room it has.
        let statement_bytes = signed_full.to_bytes().unwrap().len();
        assert_eq!(statement_bytes, 17_648);
        let devices_say = 2 + statement_bytes + 2 + 32 * 1180;
        assert_eq!(devices_say, 55_412);
        assert_eq!(CHANGE_ENTRY_DEVICES_PART_BYTES - 12 - 16, 61_412);
        let phrase_says = said.to_bytes().len();
        assert_eq!(phrase_says, 32 + 2 + 8 * 40);
        assert_eq!(phrase_says, 354);
        assert_eq!(CHANGE_ENTRY_PHRASE_PART_BYTES - 12 - 16, 996);
        // The lineage of a chain of 256: 2,074 of its 3,072 bytes.
        let lineage = Lineage::of(&full, MADE_AT).unwrap();
        assert_eq!(lineage.chain.len(), 256);
        let lineage_says = 8 + 8 + 8 + 2 + 256 * 8;
        assert_eq!(lineage_says, 2074);
        let region = &content[CHANGE_ENTRY_BYTES - CHANGE_ENTRY_LINEAGE_BYTES..];
        assert!(!only_zeros(&region[lineage_says - 8..lineage_says]));
        assert!(only_zeros(&region[lineage_says..]));
        assert_eq!(super::lineage(&content), Ok(Some(lineage)));

        let devices_part = parts(&content).unwrap().devices;
        let opened = open_part(
            devices_part,
            &keys.statement_key,
            &bound_to(LABEL_CHANGE_DEVICES, 256, &keys.phrase_key),
        )
        .unwrap();
        assert!(only_zeros(&opened[devices_say..]));
        assert!(!only_zeros(&opened[devices_say - 1180..devices_say]));

        for n in 0..32 {
            let opened = opened_by(&content, 256, &keys, n);
            assert_eq!(opened.secret, DeviceSecret::Opened(secret(9)), "{n}");
            assert_eq!(opened.statement, signed_full);
        }
        assert_eq!(
            opened_by(&content, 256, &keys, 32).secret,
            DeviceSecret::NotListed
        );
        assert_eq!(read_for_phrase(&content, 256, &keys).unwrap(), said);

        // 33 devices, and 64: no entry is made.
        for devices in [33, 64] {
            let mut more = at_every_bound(&phrase);
            more.devices.truncate(devices);
            assert_eq!(
                build(
                    &signed(&more, &phrase),
                    &said,
                    &keys.statement_key,
                    &keys.seal_key,
                    kem_keys(),
                    MADE_AT,
                ),
                Err(ChangeEntryError::TooManyDevices(devices))
            );
        }
    }

    /// A statement of 64 devices, as a change entry of the old layout may
    /// list, at every bound together, is still read from one, and each
    /// device opens its secret there by the old opener (decision
    /// 2026-12-16 (post-quantum seals), rule 14).
    #[test]
    fn at_every_bound_together_an_old_entry_still_opens() {
        let phrase = phrase();
        let keys = keys(&phrase);
        let full = at_every_bound(&phrase);
        let content = old::build(
            &signed(&full, &phrase),
            &ForPhrase::first(secret(9)),
            &keys.statement_key,
            &keys.seal_key,
            MADE_AT,
        )
        .unwrap();
        assert_eq!(content.len(), 32_768);
        assert_eq!(layout(&content), Ok(Layout::WithLineage));
        for n in 0..64 {
            let opened = opened_by(&content, 256, &keys, n);
            assert_eq!(opened.secret, DeviceSecret::Opened(secret(9)), "{n}");
        }
    }

    // ── The part for the phrase ──────────────────────────────────────

    /// The part for the phrase holds the statement's secret, and the
    /// secrets of the generations before it, the newest first, each with
    /// its statement's number. Nothing else.
    #[test]
    fn the_part_for_the_phrase_holds_the_secrets_and_nothing_else() {
        let phrase = phrase();
        let keys = keys(&phrase);
        let [.., five] = statements(&phrase);
        let said = for_phrase_of(5);
        let content = entry(&phrase, &five, &said);
        let read = read_for_phrase(&content, 5, &keys).unwrap();
        assert_eq!(read, said);
        assert_eq!(read.secret, secret(5));
        assert!(five.commits_to(&read.secret));
        let numbers: Vec<u64> = read.earlier.iter().map(|earlier| earlier.number).collect();
        assert_eq!(numbers, [4, 3, 2, 1]);
        for earlier in &read.earlier {
            assert_eq!(earlier.secret, secret(earlier.number as u8));
        }
        // That is all of it: the secret, a count, four numbered secrets.
        assert_eq!(said.to_bytes().len(), 32 + 2 + 4 * (8 + 32));

        // The first statement's entry holds its secret alone.
        let [one, ..] = statements(&phrase);
        let alone = entry(&phrase, &one, &ForPhrase::first(secret(1)));
        let read = read_for_phrase(&alone, 1, &keys).unwrap();
        assert_eq!(read, ForPhrase::first(secret(1)));
        assert!(read.earlier.is_empty());
    }

    /// The command that has the phrase opens the part of the entry before,
    /// and copies its secrets forward: the newest first, and as many as
    /// eight. A maker that never held a generation's secret passes it on.
    /// What the part for the phrase says is overwritten when it is
    /// dropped (decision 2026-10-04 §16): its secret, and each secret of
    /// a generation before.
    #[test]
    fn the_part_for_the_phrase_is_overwritten_when_it_is_dropped() {
        /// What is left where a value was, once it has been dropped.
        fn left_by<T>(value: T) -> Vec<u8> {
            let mut place = std::mem::MaybeUninit::new(value);
            let at = place.as_mut_ptr();
            // SAFETY: `place` holds a value, which is dropped here once
            // and never used again. `place` is as large as the value and
            // outlives the read, and it is read as bytes: the fields of
            // the types this is called with fill them, with no padding.
            unsafe {
                std::ptr::drop_in_place(at);
                std::slice::from_raw_parts(at.cast::<u8>(), size_of::<T>()).to_vec()
            }
        }
        let has = |bytes: &[u8], what: &[u8; 32]| bytes.windows(32).any(|at| at == what);

        let earlier = Earlier {
            number: 3,
            secret: secret(3),
        };
        let left = left_by(earlier);
        assert_eq!(left.len(), 40);
        assert!(!has(&left, &secret(3)));
        assert_eq!(left.iter().filter(|byte| **byte != 0).count(), 1);

        // The part itself: its own secret, where it lay. (The secrets
        // before it are in a list, each of which overwrites itself as
        // the list is dropped.)
        let left = left_by(for_phrase_of(2));
        assert!(!has(&left, &secret(2)));
        // The control: the same bytes with nothing to overwrite them are
        // still there after a drop.
        assert!(has(&left_by(secret(2)), &secret(2)));
    }

    #[test]
    fn the_earlier_secrets_are_copied_forward_from_the_entry_before() {
        assert!(ForPhrase::first(secret(1)).earlier.is_empty());

        let mut said = ForPhrase::first(secret(1));
        for n in 2..=12u8 {
            // Only the entry before is read: no secret but the new one is
            // given.
            said = ForPhrase::following(secret(n), &[(u64::from(n) - 1, &said)]);
            assert_eq!(said.secret, secret(n));
            assert_eq!(said.earlier.len(), usize::from(n - 1).min(8));
            for (place, earlier) in said.earlier.iter().enumerate() {
                let number = n - 1 - place as u8;
                assert_eq!(earlier.number, u64::from(number));
                assert_eq!(earlier.secret, secret(number));
            }
            assert_eq!(said.validate(u64::from(n)), Ok(()));
        }
        // After eight, the oldest is let go: the entry of statement 12
        // holds the secrets of 11 down to 4.
        assert_eq!(said.earlier.first().unwrap().number, 11);
        assert_eq!(said.earlier.last().unwrap().number, 4);
    }

    /// A settlement passes on the secrets of both branches: each once, the
    /// newest first, and as many as eight.
    #[test]
    fn a_settlement_passes_on_the_secrets_of_both_branches() {
        // Two branches from statement 2: one statement on one side, and
        // two on the other.
        let two = for_phrase_of(2);
        let a3 = ForPhrase::following(secret(0xa3), &[(2, &two)]);
        let b3 = ForPhrase::following(secret(0xb3), &[(2, &two)]);
        let b4 = ForPhrase::following(secret(0xb4), &[(3, &b3)]);

        let settled = ForPhrase::following(secret(5), &[(3, &a3), (4, &b4)]);
        assert_eq!(settled.secret, secret(5));
        let held: Vec<(u64, [u8; 32])> = settled
            .earlier
            .iter()
            .map(|earlier| (earlier.number, earlier.secret))
            .collect();
        assert_eq!(
            held,
            [
                (4, secret(0xb4)),
                (3, secret(0xb3)),
                (3, secret(0xa3)),
                (2, secret(2)),
                (1, secret(1)),
            ]
        );
        assert_eq!(settled.validate(5), Ok(()));
        // Either way round it is the same.
        assert_eq!(
            ForPhrase::following(secret(5), &[(4, &b4), (3, &a3)]),
            settled
        );

        // Two long branches: the eight newest of both.
        let branch = |salt: u8| {
            let mut said = two.clone();
            for n in 3..=9u8 {
                said = ForPhrase::following(secret(salt + n), &[(u64::from(n) - 1, &said)]);
            }
            said
        };
        let settled = ForPhrase::following(secret(10), &[(9, &branch(0x40)), (9, &branch(0x80))]);
        let held: Vec<(u64, [u8; 32])> = settled
            .earlier
            .iter()
            .map(|earlier| (earlier.number, earlier.secret))
            .collect();
        assert_eq!(
            held,
            [
                (9, secret(0x89)),
                (9, secret(0x49)),
                (8, secret(0x88)),
                (8, secret(0x48)),
                (7, secret(0x87)),
                (7, secret(0x47)),
                (6, secret(0x86)),
                (6, secret(0x46)),
            ]
        );
        assert_eq!(settled.validate(10), Ok(()));
    }

    /// A settlement holds the secret of each branch it joins before any
    /// secret copied forward (decision 2026-10-24 (removal), rule 21): a
    /// long branch does not push out the secret of a short one, and three
    /// heads are each held.
    #[test]
    fn a_settlement_holds_the_secret_of_each_branch_before_those_copied_forward() {
        let two = for_phrase_of(2);
        let a3 = ForPhrase::following(secret(0xa3), &[(2, &two)]);
        let c3 = ForPhrase::following(secret(0xc3), &[(2, &two)]);
        let mut b = ForPhrase::following(secret(0x43), &[(2, &two)]);
        for n in 4..=11u8 {
            b = ForPhrase::following(secret(0x40 + n), &[(u64::from(n) - 1, &b)]);
        }
        let numbers = |said: &ForPhrase| -> Vec<(u64, [u8; 32])> {
            said.earlier
                .iter()
                .map(|earlier| (earlier.number, earlier.secret))
                .collect()
        };
        // The long branch's eight newest would be 10 down to 3: change 3
        // of the short branch is held all the same, and the oldest copied
        // forward makes room for it.
        let settled = ForPhrase::following(secret(12), &[(3, &a3), (11, &b)]);
        assert_eq!(
            numbers(&settled),
            [
                (11, secret(0x4b)),
                (10, secret(0x4a)),
                (9, secret(0x49)),
                (8, secret(0x48)),
                (7, secret(0x47)),
                (6, secret(0x46)),
                (5, secret(0x45)),
                (3, secret(0xa3)),
            ]
        );
        assert_eq!(settled.validate(12), Ok(()));

        // Three heads: each is held, the newest first.
        let settled = ForPhrase::following(secret(12), &[(3, &a3), (11, &b), (3, &c3)]);
        let held = numbers(&settled);
        assert_eq!(held.len(), MAX_EARLIER_SECRETS);
        for head in [(11, secret(0x4b)), (3, secret(0xa3)), (3, secret(0xc3))] {
            assert!(held.contains(&head), "{}", head.0);
        }
        assert_eq!(settled.validate(12), Ok(()));
    }

    /// What the part for the phrase may say: at most eight earlier
    /// secrets, the newest first, each of a statement before this one and
    /// none twice. Anything else is refused where an entry is made and
    /// where one is opened.
    #[test]
    fn the_part_for_the_phrase_is_held_to_its_bounds_and_its_order() {
        let phrase = phrase();
        let keys = keys(&phrase);
        let [.., five] = statements(&phrase);
        let good = for_phrase_of(5);
        let earlier = |numbers: &[u64]| -> Vec<Earlier> {
            numbers
                .iter()
                .map(|number| Earlier {
                    number: *number,
                    secret: secret(*number as u8),
                })
                .collect()
        };
        // Each is refused as it is, where an entry is made around it, and
        // where a part that says it is opened.
        let refused = |said: ForPhrase, number: u64, why: ChangeEntryError| {
            assert_eq!(said.validate(number), Err(why.clone()));
            if number == 5 {
                let made = build(
                    &signed(&five, &phrase),
                    &said,
                    &keys.statement_key,
                    &keys.seal_key,
                    kem_keys(),
                    MADE_AT,
                );
                assert_eq!(made, Err(why.clone()));
            }
            let mut content = vec![0u8; CHANGE_ENTRY_DEVICES_PART_BYTES];
            content.extend_from_slice(&phrase_part_saying(&said.to_bytes(), number, &keys));
            content.extend_from_slice(&some_lineage());
            assert_eq!(read_for_phrase(&content, number, &keys), Err(why));
        };

        assert_eq!(good.validate(5), Ok(()));
        // A ninth earlier secret.
        let nine = ForPhrase {
            secret: secret(11),
            earlier: earlier(&[10, 9, 8, 7, 6, 5, 4, 3, 2]),
        };
        refused(nine, 11, ChangeEntryError::TooManyEarlier(9));

        for numbers in [
            // Not the newest first.
            &[1, 2, 3, 4][..],
            &[4, 3, 1, 2],
            // One twice.
            &[4, 3, 3, 2],
            // Of this statement, or of one after it: not before it.
            &[5, 4, 3],
            &[6, 4],
            // Number 0 is no statement's.
            &[2, 1, 0],
        ] {
            let said = ForPhrase {
                earlier: earlier(numbers),
                ..good.clone()
            };
            refused(said, 5, ChangeEntryError::EarlierOrder);
        }
        // Two branches at one number are both kept, in the order of their
        // secrets, and not in the other order.
        let mut branches = earlier(&[4, 3, 3]);
        branches[1].secret = secret(0xb3);
        branches[2].secret = secret(0xa3);
        let said = ForPhrase {
            earlier: branches.clone(),
            ..good.clone()
        };
        assert_eq!(said.validate(5), Ok(()));
        branches.swap(1, 2);
        let said = ForPhrase {
            earlier: branches,
            ..good.clone()
        };
        refused(said, 5, ChangeEntryError::EarlierOrder);
    }

    /// A part for the phrase that says more than its form, or less, is not
    /// read.
    #[test]
    fn a_part_for_the_phrase_that_is_not_in_its_form_is_refused() {
        let phrase = phrase();
        let keys = keys(&phrase);
        let open = |said: &[u8]| {
            let mut content = vec![0u8; CHANGE_ENTRY_DEVICES_PART_BYTES];
            content.extend_from_slice(&phrase_part_saying(said, 5, &keys));
            content.extend_from_slice(&some_lineage());
            read_for_phrase(&content, 5, &keys)
        };
        let good = for_phrase_of(5);
        let said = good.to_bytes();
        assert_eq!(open(&said), Ok(good));

        // Anything after it but zeros.
        let mut more = said.clone();
        more.push(1);
        assert_eq!(open(&more), Err(ChangeEntryError::Malformed));
        let mut more = said.clone();
        more.extend_from_slice(&[0, 0, 0, 7]);
        assert_eq!(open(&more), Err(ChangeEntryError::Malformed));
        // A list of keys after the secrets is such a thing: the part holds
        // the secrets, and nothing else.
        let mut more = said.clone();
        more.extend_from_slice(&[0, 1]);
        more.extend_from_slice(&key(0));
        assert_eq!(open(&more), Err(ChangeEntryError::Malformed));

        // A count over its bound is refused where it is read, before
        // anything is read for what it counts: 9 earlier secrets, with
        // nothing after the count.
        let mut nine = secret(5).to_vec();
        nine.extend_from_slice(&[0, 9]);
        assert_eq!(open(&nine), Err(ChangeEntryError::TooManyEarlier(9)));
        assert_eq!(
            ForPhrase::from_bytes(&nine),
            Err(ChangeEntryError::TooManyEarlier(9))
        );
        // At the bound, the count is read on, and the part ends early.
        nine[33] = 8;
        assert_eq!(
            ForPhrase::from_bytes(&nine),
            Err(ChangeEntryError::Malformed)
        );

        // A part that ends before what it counts: read alone, with no
        // zeros after it to stand for what is missing.
        let short = ChangeEntryError::Malformed;
        assert_eq!(said.len(), 32 + 2 + 4 * 40);
        for length in [0, 31, 33, 35, 74, said.len() - 1] {
            assert_eq!(
                ForPhrase::from_bytes(&said[..length]),
                Err(short.clone()),
                "{length}"
            );
        }
    }

    /// A secret is not printed for debugging.
    #[test]
    fn what_an_entry_holds_prints_no_secret() {
        let said = ForPhrase {
            secret: [0x9c; 32],
            earlier: vec![Earlier {
                number: 3,
                secret: [0x9d; 32],
            }],
        };
        assert_eq!(
            format!("{said:?}"),
            "ForPhrase { earlier: [Earlier(3)], .. }"
        );
        assert_eq!(
            format!(
                "{:?} {:?} {:?}",
                DeviceSecret::Opened([0x9c; 32]),
                DeviceSecret::DidNotOpen,
                DeviceSecret::NotListed
            ),
            "Opened(..) DidNotOpen NotListed"
        );
        // What a device read is printed with its statement, which is no
        // secret, and without the secret.
        let phrase = phrase();
        let read = ForDevice {
            statement: signed(&first(&phrase), &phrase),
            secret: DeviceSecret::Opened([0x9c; 32]),
        };
        let printed = format!("{read:?}");
        assert!(printed.contains("secret: Opened(..)"), "{printed}");
        assert!(!printed.contains("156, 156, 156"), "{printed}");
    }

    // ── The entry that carries it ────────────────────────────────────

    /// The change entry is an entry of the phrase's channel: its author is
    /// the phrase's key, its revision the statement's number, and both of
    /// its signatures hold, so that a relay stores it with no key.
    #[test]
    fn the_change_entry_is_an_entry_of_the_phrases_channel() {
        let phrase = phrase();
        let keys = keys(&phrase);
        let [one, two, ..] = statements(&phrase);
        let channel = phrase.channel_secret().unwrap();

        let made = entry_of(
            &phrase,
            &signed(&two, &phrase),
            &for_phrase_of(2),
            kem_keys(),
            MADE_AT,
        )
        .unwrap();
        assert_eq!(made.channel, derive::channel_id(&channel).unwrap());
        assert_eq!(made.author, keys.phrase_key);
        assert_eq!(made.rev, 2);
        assert!(!made.delete);
        assert_eq!(made.content.len(), CHANGE_ENTRY_BYTES);
        // Its slot is the slot of its one name under the channel's ID,
        // which a device that follows the phrase can work out.
        assert_eq!(made.slot, slot_id(&made.channel, "change"));
        assert_eq!(made.slot, slot(&keys.channel));
        assert_ne!(
            made.slot,
            slot_id(&derive::slot_key(&channel).unwrap(), "change")
        );

        // It passes the check that needs no key, and a device that the
        // statement lists opens it.
        let checked = made.clone().check().unwrap();
        let opened = open_for_device(
            &checked,
            &keys.phrase_key,
            &keys.channel,
            &keys.statement_key,
            &identity(1),
            StandsOn::Old,
        )
        .unwrap();
        assert_eq!(opened.statement, signed(&two, &phrase));
        assert_eq!(opened.secret, DeviceSecret::Opened(secret(2)));
        // The phrase opens its part.
        let said =
            open_for_phrase(&checked, &keys.phrase_key, &keys.channel, &keys.seal_key).unwrap();
        assert_eq!(said, for_phrase_of(2));

        // Each statement's entry is in the one slot of the one channel, at
        // its statement's number: it takes the place of the one before.
        let before = entry_of(
            &phrase,
            &signed(&one, &phrase),
            &for_phrase_of(1),
            kem_keys(),
            MADE_AT,
        )
        .unwrap();
        assert_eq!((before.channel, before.slot), (made.channel, made.slot));
        assert_eq!((before.author, before.rev), (made.author, 1));
        assert!(before.check().is_ok());

        // Another phrase's entry is in another channel, by another author.
        let other = Phrase::parse(OTHER_WORDS).unwrap();
        let theirs = entry_of(
            &other,
            &signed(&first(&other), &other),
            &for_phrase_of(1),
            kem_keys(),
            MADE_AT,
        )
        .unwrap();
        assert_ne!(theirs.channel, made.channel);
        assert_ne!(theirs.author, made.author);
        assert_ne!(theirs.slot, made.slot);
    }

    /// Only the phrase that signed a statement makes its entry: a
    /// statement under another phrase is refused, and so is whatever no
    /// content is made from.
    #[test]
    fn a_change_entry_is_not_made_for_another_phrases_statement() {
        let phrase = phrase();
        let other = Phrase::parse(OTHER_WORDS).unwrap();
        let theirs = signed(&first(&other), &other);
        assert_eq!(
            entry_of(&phrase, &theirs, &for_phrase_of(1), kem_keys(), MADE_AT),
            Err(ChangeEntryError::AnotherPhrase)
        );
        // A secret that the statement does not commit to.
        let ours = signed(&first(&phrase), &phrase);
        assert_eq!(
            entry_of(
                &phrase,
                &ours,
                &ForPhrase::first(secret(2)),
                kem_keys(),
                MADE_AT
            ),
            Err(ChangeEntryError::SecretNotCommitted)
        );
        // A statement that its phrase's key did not sign.
        let mut forged = ours.clone();
        forged.signature[0] ^= 1;
        assert_eq!(
            entry_of(&phrase, &forged, &for_phrase_of(1), kem_keys(), MADE_AT),
            Err(ChangeEntryError::Statement(StatementError::Signature))
        );
        assert!(entry_of(&phrase, &ours, &for_phrase_of(1), kem_keys(), MADE_AT).is_ok());
    }

    // ── The lineage, and the layout before (decision 2026-10-24 rule 13) ─

    /// Where an entry's lineage is in its content.
    const LINEAGE_AT: usize = CHANGE_ENTRY_BYTES - CHANGE_ENTRY_LINEAGE_BYTES;

    /// The content of the entry of `statement` as the version before makes
    /// it: no lineage, and the part for the phrase in the last 4096 bytes.
    fn entry_before(phrase: &Phrase, statement: &Statement, for_phrase: &ForPhrase) -> Vec<u8> {
        let keys = keys(phrase);
        before::build(
            &signed(statement, phrase),
            for_phrase,
            &keys.statement_key,
            &keys.seal_key,
        )
        .unwrap()
    }

    /// The content of the entry of `statement` as v0.2.0-alpha.18 to
    /// alpha.23 made it: the old layout with a lineage, each secret sealed
    /// with X25519 alone (decision 2026-12-16 (post-quantum seals), rule
    /// 14).
    fn old_entry(phrase: &Phrase, statement: &Statement, for_phrase: &ForPhrase) -> Vec<u8> {
        let keys = keys(phrase);
        old::build(
            &signed(statement, phrase),
            for_phrase,
            &keys.statement_key,
            &keys.seal_key,
            MADE_AT,
        )
        .unwrap()
    }

    /// Rule 14 (decision 2026-12-16 (post-quantum seals)): a secret sealed
    /// with X25519 alone opens only in an entry of an old layout, and only
    /// while the device stands on an old change. Once it is on a hybrid
    /// change it opens no such seal, of either old layout, whatever the
    /// entry's time says; a hybrid entry opens on either. The statement
    /// is read all the same.
    #[test]
    fn the_old_seal_opens_only_on_the_old_layout() {
        let phrase = phrase();
        let keys = keys(&phrase);
        let all = statements(&phrase);
        let [_, two, ..] = &all;
        let open = |content: &[u8], stands_on: StandsOn| {
            open_for_device(
                &carrying(content, 2),
                &keys.phrase_key,
                &keys.channel,
                &keys.statement_key,
                &identity(1),
                stands_on,
            )
            .unwrap()
        };
        let old = old_entry(&phrase, two, &for_phrase_of(2));
        let before = entry_before(&phrase, two, &for_phrase_of(2));
        let hybrid = entry(&phrase, two, &for_phrase_of(2));
        assert_eq!(layout(&old), Ok(Layout::WithLineage));
        assert_eq!(layout(&before), Ok(Layout::Before));
        assert_eq!(layout(&hybrid), Ok(Layout::Hybrid));
        for content in [&old, &before] {
            assert_eq!(
                open(content, StandsOn::Old).secret,
                DeviceSecret::Opened(secret(2))
            );
            let on_hybrid = open(content, StandsOn::Hybrid);
            assert_eq!(on_hybrid.secret, DeviceSecret::DidNotOpen);
            assert_eq!(on_hybrid.statement, signed(two, &phrase));
        }
        // An old entry made at any time, the latest a maker can write, is
        // the same.
        let late = old::build(
            &signed(two, &phrase),
            &for_phrase_of(2),
            &keys.statement_key,
            &keys.seal_key,
            u64::MAX,
        )
        .unwrap();
        assert_eq!(
            open(&late, StandsOn::Hybrid).secret,
            DeviceSecret::DidNotOpen
        );
        for stands_on in [StandsOn::Old, StandsOn::Hybrid] {
            assert_eq!(
                open(&hybrid, stands_on).secret,
                DeviceSecret::Opened(secret(2))
            );
        }
    }

    /// Where the lineage of an entry of the old layout is in its content.
    const OLD_LINEAGE_AT: usize = OLD_CHANGE_ENTRY_BYTES - CHANGE_ENTRY_LINEAGE_BYTES;

    /// `content` with its lineage region holding `lineage`'s bytes.
    fn with_lineage(content: &[u8], lineage: &Lineage) -> Vec<u8> {
        let mut changed = content.to_vec();
        changed[LINEAGE_AT..].copy_from_slice(&lineage.to_bytes().unwrap());
        changed
    }

    /// Unit test 14: the lineage and its time are built from the statement
    /// and the clock, and read back, for a first statement, statements made
    /// after others, a settlement and a chain at its bound.
    #[test]
    fn the_lineage_and_its_time_are_built_from_the_statement_and_read_back() {
        let phrase = phrase();
        let keys = keys(&phrase);
        let all = statements(&phrase);
        for (i, statement) in all.iter().enumerate() {
            let number = i as u64 + 1;
            for made_at in [0, 1, MADE_AT, u64::MAX] {
                let content = build(
                    &signed(statement, &phrase),
                    &for_phrase_of(number as u8),
                    &keys.statement_key,
                    &keys.seal_key,
                    kem_keys(),
                    made_at,
                )
                .unwrap();
                let read = lineage(&content).unwrap().unwrap();
                assert_eq!(read.made_at, made_at);
                assert_eq!(read.statement, statement.hash().unwrap()[..8]);
                let chain: Vec<[u8; 8]> = statement
                    .chain
                    .iter()
                    .map(|link| link.hash[..8].try_into().unwrap())
                    .collect();
                assert_eq!(read.chain, chain);
                assert_eq!(read.chain.len(), i, "statement {number}");
                assert!(read.is_of(statement).unwrap());
                assert_eq!(layout(&content), Ok(Layout::Hybrid));
                // And the entry opens, with its lineage checked.
                assert_eq!(
                    read_statement(&content, number, &keys).unwrap(),
                    signed(statement, &phrase)
                );
            }
        }

        // A settlement: two statements at one number on its chain, both
        // named, in the chain's order.
        let [_, two, ..] = &all;
        let apart = two
            .next(key(1), &secret(0x33), devices(&[1, 0]), &[])
            .unwrap();
        let ours = two.next(key(0), &secret(3), devices(&[0, 1]), &[]).unwrap();
        let settled =
            Statement::settle(&[&ours, &apart], key(0), &secret(4), devices(&[0, 1]), &[]).unwrap();
        let read = Lineage::of(&settled, MADE_AT).unwrap();
        assert_eq!(read.chain.len(), settled.chain.len());
        assert_eq!(read.chain.len(), 4);
        for (hash, link) in read.chain.iter().zip(&settled.chain) {
            assert_eq!(hash[..], link.hash[..8]);
        }

        // A chain at its bound: 256 hashes, read back whole.
        let full = at_every_bound(&phrase);
        let read = Lineage::of(&full, MADE_AT).unwrap();
        let bytes = read.to_bytes().unwrap();
        assert_eq!(bytes.len(), 3072);
        assert_eq!(Lineage::from_bytes(&bytes), Ok(Some(read)));
    }

    /// Unit test 14: an entry whose lineage does not match its statement is
    /// refused, whoever reads it: another statement's hash, a chain with a
    /// hash changed, one missing, one more, or out of its order. Its time
    /// is the maker's word, and a lineage at another time is its own.
    #[test]
    fn an_entry_whose_lineage_does_not_match_its_statement_is_refused() {
        let phrase = phrase();
        let keys = keys(&phrase);
        let all = statements(&phrase);
        let five = &all[4];
        let content = entry(&phrase, five, &for_phrase_of(5));
        let good = Lineage::of(five, MADE_AT).unwrap();
        assert_eq!(good.chain.len(), 4);

        let mut not_its_own = Vec::new();
        // Another statement's.
        not_its_own.push(Lineage::of(&all[3], MADE_AT).unwrap());
        let mut other = good.clone();
        other.statement[7] ^= 1;
        not_its_own.push(other);
        // A hash on its chain changed.
        for at in 0..4 {
            let mut other = good.clone();
            other.chain[at][0] ^= 0x80;
            not_its_own.push(other);
        }
        // One missing, one more, none, and two in each other's place.
        let mut other = good.clone();
        other.chain.pop();
        not_its_own.push(other);
        let mut other = good.clone();
        other.chain.push([0x5a; 8]);
        not_its_own.push(other);
        let mut other = good.clone();
        other.chain.clear();
        not_its_own.push(other);
        let mut other = good.clone();
        other.chain.swap(1, 2);
        not_its_own.push(other);

        let refused = ChangeEntryError::LineageNotItsStatement;
        for (i, lineage) in not_its_own.iter().enumerate() {
            let changed = with_lineage(&content, lineage);
            assert_eq!(
                read_statement(&changed, 5, &keys),
                Err(refused.clone()),
                "{i}"
            );
            // A device it lists, and one it does not.
            for n in [0, 1, 3, 9] {
                assert_eq!(
                    read_as(&changed, 5, &keys, n),
                    Err(refused.clone()),
                    "{i} {n}"
                );
            }
        }

        // The time is not asked.
        for made_at in [0, MADE_AT + 1, u64::MAX] {
            let at_another_time = Lineage {
                made_at,
                ..good.clone()
            };
            let changed = with_lineage(&content, &at_another_time);
            assert_eq!(
                read_statement(&changed, 5, &keys).unwrap(),
                signed(five, &phrase)
            );
            assert_eq!(
                opened_by(&changed, 5, &keys, 1).secret,
                DeviceSecret::Opened(secret(5))
            );
        }
        // The control: the entry as it was made.
        assert_eq!(
            opened_by(&content, 5, &keys, 1).secret,
            DeviceSecret::Opened(secret(5))
        );
    }

    /// A lineage that opens with the mark and is not then in its form is
    /// refused, by every opener and by the read a relay makes: a count over
    /// its bound, and anything but zeros after it.
    #[test]
    fn a_lineage_that_is_not_in_its_form_is_refused() {
        let phrase = phrase();
        let keys = keys(&phrase);
        let [_, two, ..] = statements(&phrase);
        let content = entry(&phrase, &two, &for_phrase_of(2));
        let malformed = ChangeEntryError::Malformed;

        let mut broken = Vec::new();
        // A count of 257, and of 65535.
        for count in [257u16, u16::MAX] {
            let mut changed = content.clone();
            changed[LINEAGE_AT + 24..LINEAGE_AT + 26].copy_from_slice(&count.to_be_bytes());
            broken.push(changed);
        }
        // A byte after the lineage that is not zero, at its first place
        // and at the last.
        for at in [LINEAGE_AT + 34, CHANGE_ENTRY_BYTES - 1] {
            let mut changed = content.clone();
            changed[at] = 1;
            broken.push(changed);
        }
        for (i, changed) in broken.iter().enumerate() {
            assert_eq!(lineage(changed), Err(malformed.clone()), "{i}");
            assert_eq!(layout(changed), Err(malformed.clone()), "{i}");
            assert_eq!(
                read_statement(changed, 2, &keys),
                Err(malformed.clone()),
                "{i}"
            );
            assert_eq!(read_as(changed, 2, &keys, 0), Err(malformed.clone()), "{i}");
            assert_eq!(
                read_for_phrase(changed, 2, &keys),
                Err(malformed.clone()),
                "{i}"
            );
        }

        // A lineage of more than 256 is never made.
        let too_long = Lineage {
            made_at: 0,
            statement: [0; 8],
            chain: vec![[1; 8]; 257],
        };
        assert_eq!(too_long.to_bytes(), Err(malformed.clone()));

        // A region with a mark that is one bit off is no lineage: an entry
        // of 64 KB with none is in no layout (decision 2026-12-16
        // (post-quantum seals), rule 14), and is refused.
        let mut off = content.clone();
        off[LINEAGE_AT] ^= 1;
        assert_eq!(lineage(&off), Ok(None));
        assert_eq!(layout(&off), Err(malformed.clone()));
        assert_eq!(read_for_phrase(&off, 2, &keys), Err(malformed.clone()));
        assert_eq!(read_statement(&off, 2, &keys), Err(malformed.clone()));
        // An entry of the old layout with its mark one bit off is read as
        // one of the layout before, whose part for the phrase is then not
        // there.
        let mut off = old_entry(&phrase, &two, &for_phrase_of(2));
        off[OLD_LINEAGE_AT] ^= 1;
        assert_eq!(lineage(&off), Ok(None));
        assert_eq!(layout(&off), Ok(Layout::Before));
        assert_eq!(
            read_for_phrase(&off, 2, &keys),
            Err(ChangeEntryError::DidNotOpen)
        );
        assert!(read_statement(&off, 2, &keys).is_ok());
    }

    /// Unit test 14, and decision 2026-12-16 (post-quantum seals), rule
    /// 15: the three sizes of each layout, and where each place is. In the
    /// old layouts the part for the devices is where v0.2.0-alpha.17 has
    /// it, and as large; in the hybrid layout it is 60 KB.
    #[test]
    fn the_parts_of_each_layout_are_where_they_were() {
        assert_eq!(CHANGE_ENTRY_DEVICES_PART_BYTES, 61_440);
        assert_eq!(OLD_CHANGE_ENTRY_DEVICES_PART_BYTES, 28_672);
        assert_eq!(CHANGE_ENTRY_PHRASE_PART_BYTES, 1024);
        assert_eq!(CHANGE_ENTRY_LINEAGE_BYTES, 3072);
        assert_eq!(LINEAGE_AT, 62_464);
        assert_eq!(OLD_LINEAGE_AT, 29_696);
        let phrase = phrase();
        let [_, two, ..] = statements(&phrase);
        let content = entry(&phrase, &two, &for_phrase_of(2));
        let places = parts(&content).unwrap();
        assert_eq!(places.layout, Layout::Hybrid);
        assert_eq!(places.devices.len(), 61_440);
        assert_eq!(places.phrase.len(), 1024);
        let old = old_entry(&phrase, &two, &for_phrase_of(2));
        let places = parts(&old).unwrap();
        assert_eq!(places.layout, Layout::WithLineage);
        assert_eq!(places.devices.len(), 28_672);
        assert_eq!(places.phrase.len(), 1024);
        // Of the version before: the same part for the devices, and 4096
        // for the phrase.
        let made_before = entry_before(&phrase, &two, &for_phrase_of(2));
        let places = parts(&made_before).unwrap();
        assert_eq!(places.devices.len(), 28_672);
        assert_eq!(places.phrase.len(), 4096);
        assert_eq!(places.lineage, None);
    }

    /// Unit test 14 and section 6: a device of v0.2.0-alpha.17 opens the
    /// part for the devices of an entry of the old layout with a lineage as
    /// it opens its own, by that version's rules: it reads the statement,
    /// and each device the statement lists opens its secret, as this
    /// version opens it there (decision 2026-12-16 (post-quantum seals),
    /// rule 14). Its commands open the part for the phrase at 4096 bytes,
    /// find that it does not open, and refuse. An entry of the hybrid
    /// layout is of no size it reads.
    #[test]
    fn a_device_of_the_version_before_reads_an_entry_of_the_old_layout() {
        let phrase = phrase();
        let keys = keys(&phrase);
        let all = statements(&phrase);
        let made = |content: &[u8], number: u64| carrying(content, number);
        for (i, statement) in all.iter().enumerate() {
            let number = i as u64 + 1;
            let hybrid = entry(&phrase, statement, &for_phrase_of(number as u8));
            assert_eq!(
                before::open_statement(
                    &made(&hybrid, number),
                    &keys.phrase_key,
                    &keys.channel,
                    &keys.statement_key
                ),
                Err(ChangeEntryError::Size(CHANGE_ENTRY_BYTES))
            );
            let content = old_entry(&phrase, statement, &for_phrase_of(number as u8));
            assert_eq!(layout(&content), Ok(Layout::WithLineage));
            let entry = made(&content, number);
            assert_eq!(
                before::open_statement(
                    &entry,
                    &keys.phrase_key,
                    &keys.channel,
                    &keys.statement_key
                )
                .unwrap(),
                signed(statement, &phrase)
            );
            for n in 0..4u16 {
                let opened = before::open_for_device(
                    &entry,
                    &keys.phrase_key,
                    &keys.channel,
                    &keys.statement_key,
                    &identity(n),
                )
                .unwrap();
                let expected = if statement.lists(&key(n)) {
                    DeviceSecret::Opened(secret(number as u8))
                } else {
                    DeviceSecret::NotListed
                };
                assert_eq!(opened.secret, expected, "statement {number}, device {n}");
                // It judges what it read as this version reads it.
                assert_eq!(
                    opened,
                    open_for_device(
                        &entry,
                        &keys.phrase_key,
                        &keys.channel,
                        &keys.statement_key,
                        &identity(n),
                        StandsOn::Old,
                    )
                    .unwrap()
                );
            }
            assert_eq!(
                before::open_for_phrase(&entry, &keys.phrase_key, &keys.channel, &keys.seal_key),
                Err(ChangeEntryError::DidNotOpen)
            );
        }

        // At every bound together, too.
        let full = at_every_bound(&phrase);
        let said = ForPhrase::first(secret(9));
        // The statement at its bound commits to secret 9 only where it was
        // made so: `at_every_bound` does.
        let content = old_entry(&phrase, &full, &said);
        let entry = made(&content, 256);
        for n in [0, 63] {
            assert_eq!(
                before::open_for_device(
                    &entry,
                    &keys.phrase_key,
                    &keys.channel,
                    &keys.statement_key,
                    &identity(n),
                )
                .unwrap()
                .secret,
                DeviceSecret::Opened(secret(9))
            );
        }

        // The control: that version's rules open its own entries whole.
        let [_, two, ..] = &all;
        let made_before = entry_before(&phrase, two, &for_phrase_of(2));
        let entry = made(&made_before, 2);
        assert_eq!(
            before::open_for_phrase(&entry, &keys.phrase_key, &keys.channel, &keys.seal_key),
            Ok(for_phrase_of(2))
        );
        assert_eq!(
            before::open_for_device(
                &entry,
                &keys.phrase_key,
                &keys.channel,
                &keys.statement_key,
                &identity(1),
            )
            .unwrap()
            .secret,
            DeviceSecret::Opened(secret(2))
        );
    }

    /// Unit test 14: the part for the phrase opens in every layout, to what
    /// it says, and an entry of the layout before is judged by its
    /// statement alone. Each is read in its own place: a bit changed past
    /// the first 1024 bytes of the part for the phrase of an entry of the
    /// layout before does not let it open.
    #[test]
    fn the_part_for_the_phrase_opens_in_every_layout() {
        let phrase = phrase();
        let keys = keys(&phrase);
        let all = statements(&phrase);
        for (i, statement) in all.iter().enumerate() {
            let number = i as u64 + 1;
            let said = for_phrase_of(number as u8);
            let with = entry(&phrase, statement, &said);
            let old = old_entry(&phrase, statement, &said);
            let made_before = entry_before(&phrase, statement, &said);
            assert_eq!(layout(&made_before), Ok(Layout::Before));
            assert_eq!(lineage(&made_before), Ok(None));
            for content in [&with, &old, &made_before] {
                assert_eq!(read_for_phrase(content, number, &keys).unwrap(), said);
                assert_eq!(
                    read_statement(content, number, &keys).unwrap(),
                    signed(statement, &phrase)
                );
                assert_eq!(
                    opened_by(content, number, &keys, 0).secret,
                    DeviceSecret::Opened(secret(number as u8))
                );
            }
        }

        let [_, two, ..] = &all;
        let made_before = entry_before(&phrase, two, &for_phrase_of(2));
        for at in [28_672 + 1024, 28_672 + 2000, OLD_CHANGE_ENTRY_BYTES - 1] {
            let mut damaged = made_before.clone();
            damaged[at] ^= 0x04;
            // Still no lineage: the mark is not made by one bit.
            assert_eq!(layout(&damaged), Ok(Layout::Before), "{at}");
            assert_eq!(
                read_for_phrase(&damaged, 2, &keys),
                Err(ChangeEntryError::DidNotOpen),
                "{at}"
            );
        }
        // And in the layout with a lineage the part ends at 1024: a bit
        // changed after it is in the lineage, not in the part.
        let with = entry(&phrase, two, &for_phrase_of(2));
        let mut changed = with.clone();
        changed[LINEAGE_AT + 8] ^= 0x04;
        assert_eq!(read_for_phrase(&changed, 2, &keys), Ok(for_phrase_of(2)));
    }

    /// The mark is the first 8 bytes of SHA-256 of its label, and the
    /// label is no other label's beginning, nor another its.
    #[test]
    fn the_mark_is_of_its_own_label() {
        assert_eq!(
            lineage_mark()[..],
            crate::sha256(b"cordelia v2 lineage")[..8]
        );
        for other in cordelia_core::protocol::LABELS {
            if other != LABEL_CHANGE_LINEAGE {
                assert!(!other.starts_with(LABEL_CHANGE_LINEAGE));
                assert!(!LABEL_CHANGE_LINEAGE.starts_with(other));
            }
        }
        // Content of no change entry's size has no lineage to read.
        assert_eq!(lineage(&[0u8; 16_384]), Err(ChangeEntryError::Size(16_384)));
    }
}
