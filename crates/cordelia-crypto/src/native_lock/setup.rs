//! What `cordelia secret setup` makes with the recovery phrase (decision
//! 2026-12-22 (native lock), rule 3): a device becomes an opener, and each value
//! gets a copy for it.
//!
//! **One plain function, with no node, no chip and no terminal** ([`set_up`]):
//! records, the phrase, the public keys of the new opener and a date go in, and
//! records come out. The seed of the new opener is in none of it.

use cordelia_core::protocol::{SECRET_ASKS_NOTHING, SECRETS_MAX};

use super::{Native, NotOpened, Opener, Whose, Word, refused};
use crate::CryptoError;
use crate::identity::SignedKemKey;
use crate::phrase::Phrase;

/// A record, and the whole name of the entry that it stands under.
pub type Named = (String, Vec<u8>);

/// What is public of an opener whose seed a chip has just kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewOpener {
    /// The key of the device whose chip that is.
    pub device: [u8; 32],
    /// What kind of chip it is (`SECRET_KEEPER_TPM` or `SECRET_KEEPER_ENCLAVE`).
    pub keeper: u8,
    /// The opener's key.
    pub key: [u8; 32],
    /// Its ML-KEM key, which it signed.
    pub kem: SignedKemKey,
}

/// What [`set_up`] makes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetUp {
    /// The records to keep, in this order: the phrase's as an opener, the new opener's,
    /// and the values, as they were held. Each needs those before it.
    pub records: Vec<Named>,
    /// The values that stay as they are, by the names of their entries, and why.
    pub left: Vec<(String, Left)>,
}

/// Why a value has no copy for the new opener.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Left {
    /// The phrase could not open it.
    NotOpened(NotOpened),
    /// It stands behind the first `SECRETS_MAX` that are held.
    PastTheMost,
}

/// What stands under `value/`, as a `setup` takes it: the records of the values that are
/// sealed again, and of the others the names alone. **The node makes it of what it holds, and
/// [`set_up`] of what the node gives, by one function** ([`Values::of`]). So the two never
/// count in two ways, and what the node gives has a bound, however many names a thief planted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Values {
    /// The first `SECRETS_MAX` values, in the order that the node gives: what its device set
    /// itself, and then what it has held longest.
    pub first: Vec<Named>,
    /// The names of the entries of all others, in the same order.
    pub others: Vec<String>,
}

impl Values {
    /// Of `held`, in the order that the node gives, for the phrase whose public key is
    /// `follows`. A removed name is passed over, and counts for nothing. Refused where a
    /// record does not stand under this phrase.
    pub fn of(
        follows: &[u8; 32],
        held: impl IntoIterator<Item = Named>,
    ) -> Result<Self, CryptoError> {
        let mut values = Self::default();
        for (name, record) in held {
            let value = Native::read(follows, &name, &record).ok_or_else(does_not_stand)?;
            if value.is_removed() {
                continue;
            }
            match values.first.len() < SECRETS_MAX {
                true => values.first.push((name, record)),
                false => values.others.push(name),
            }
        }
        Ok(values)
    }
}

/// Why [`set_up`] makes nothing.
#[derive(Debug, thiserror::Error)]
pub enum NotSetUp {
    /// As many other openers open unasked as there can be, or one of them has a later word.
    #[error("there is no place for one more opener")]
    NoPlace,
    /// What it was given is none of this phrase's, or is damaged.
    #[error(transparent)]
    NotUnderstood(#[from] CryptoError),
}

fn does_not_stand() -> CryptoError {
    refused("a record that does not stand under this phrase")
}

/// Make `new` an opener by `phrase`, and seal each of `values` again to every opener,
/// with the new one in the place of the one that its device had.
///
/// - `date` is that of the phrase's two words, for the new opener and a new one for itself.
///   It is later than each word in `openers` and `values`, or what is made here would not
///   count over them.
/// - `openers` are the records of those that count now, whatever they ask: the phrase's,
///   where there is one, and those of the devices that count.
/// - `values` are sealed again, but for those that the phrase cannot open, and for the others
///   of which there is only the name. So names that a thief planted after the person's own push
///   out none of them.
///
/// Refused as a whole: a record that does not stand under this phrase, and a new opener that
/// has no place, since as many others open unasked as there can be.
pub fn set_up(
    phrase: &Phrase,
    new: &NewOpener,
    date: u64,
    openers: &[Named],
    values: Values,
) -> Result<SetUp, NotSetUp> {
    let (signing, opener) = (phrase.signing_key()?, phrase.opener()?);
    let follows = signing.public_key();
    let its_own = Word::by(&signing, date, Whose::ThePhrase, &opener.public_key());
    let whose = Whose::Device {
        key: new.device,
        keeper: new.keeper,
        asks: SECRET_ASKS_NOTHING,
    };
    let of_new = Word::by(&signing, date, whose, &new.key);
    let mut records: Vec<Named> = vec![
        (
            its_own.entry_name(&follows)?,
            Opener::record(&its_own, &opener.signed_kem_key()?)?,
        ),
        (
            of_new.entry_name(&follows)?,
            Opener::record(&of_new, &new.kem)?,
        ),
    ];
    let stays = |(name, _): &&Named| !records.iter().any(|(made, _)| made == name);
    let all = openers.iter().filter(stays).chain(&records);
    let read = |(name, record): &Named| Opener::read(&follows, name, record);
    let all: Option<Vec<Opener>> = all.map(read).collect();
    let to = Opener::for_what_asks(SECRET_ASKS_NOTHING, all.ok_or_else(does_not_stand)?);
    // Its word is the latest, so it is the last of them, or it has no place.
    let last = to.last().map(|one| one.word().opener());
    if last != Some(&new.key) {
        return Err(NotSetUp::NoPlace);
    }

    let Values { first, others } = Values::of(&follows, values.first)?;
    let mut left = Vec::new();
    for (name, record) in first {
        let value = Native::read(&follows, &name, &record).ok_or_else(does_not_stand)?;
        match value.opens(&opener) {
            Ok(opened) => {
                let again = value.seals_again(&opened, (&opener, &its_own), &name, &to)?;
                records.push((name, again));
            }
            Err(why) => left.push((name, Left::NotOpened(why))),
        }
    }
    let others = others.into_iter().chain(values.others);
    left.extend(others.map(|name| (name, Left::PastTheMost)));
    Ok(SetUp { records, left })
}
