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

/// Make `new` an opener by `phrase`, and seal each of `values` again to every opener,
/// with the new one in the place of the one that its device had.
///
/// - `date` is that of the phrase's two words, for the new opener and a new one for itself.
///   It is later than each word in `openers` and `values`, or what is made here would not
///   count over them.
/// - `openers` are the records of those that count now, whatever they ask: the phrase's,
///   where there is one, and those of the devices that count.
/// - `values` is what stands under `value/`, in the order in which it is held. A removed name
///   is passed over. Of the values the first `SECRETS_MAX` are sealed again, but for those that
///   the phrase cannot open. So names that a thief planted after the person's own push out
///   none of them.
///
/// Refused as a whole: a record that does not stand under this phrase, and a new opener that
/// has no place, since as many others open unasked as there can be.
pub fn set_up(
    phrase: &Phrase,
    new: &NewOpener,
    date: u64,
    openers: &[Named],
    values: &[Named],
) -> Result<SetUp, CryptoError> {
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
    let does_not_stand = || refused("a record that does not stand under this phrase");
    let stays = |(name, _): &&Named| !records.iter().any(|(made, _)| made == name);
    let all = openers.iter().filter(stays).chain(&records);
    let read = |(name, record): &Named| Opener::read(&follows, name, record);
    let all: Option<Vec<Opener>> = all.map(read).collect();
    let to = Opener::for_what_asks(SECRET_ASKS_NOTHING, all.ok_or_else(does_not_stand)?);
    // Its word is the latest, so it is the last of them, or it has no place.
    let last = to.last().map(|one| one.word().opener());
    if last != Some(&new.key) {
        return Err(refused("there are as many other openers as there can be"));
    }

    let (mut left, mut count) = (Vec::new(), 0);
    for (name, record) in values {
        let value = Native::read(&follows, name, record).ok_or_else(does_not_stand)?;
        if value.is_removed() {
            continue;
        }
        count += 1;
        if count > SECRETS_MAX {
            left.push((name.clone(), Left::PastTheMost));
            continue;
        }
        match value.opens(&opener) {
            Ok(opened) => {
                let again = value.seals_again(&opened, (&opener, &its_own), name, &to)?;
                records.push((name.clone(), again));
            }
            Err(why) => left.push((name.clone(), Left::NotOpened(why))),
        }
    }
    Ok(SetUp { records, left })
}
