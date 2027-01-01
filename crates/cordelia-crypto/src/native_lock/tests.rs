use super::setup::{Left, Named, NewOpener, NotSetUp, SetUp, Values, set_up};
use super::*;
use crate::phrase::Phrase;
use crate::vectors::WORDS;
use cordelia_core::protocol::{
    SECRET_GONE_RECORD_BYTES, SECRET_KEEPER_ENCLAVE, SECRET_KEEPER_TPM,
    SECRET_NATIVE_RECORD_MAX_BYTES, SECRET_OPENER_RECORD_BYTES, SECRETS_MAX,
};

const TOKEN: &str = "value/github-token";
const VALUE: &[u8] = b"example-token-0123456789";
/// 1 October 2026, 00:00:00 UTC.
const START: u64 = 1_790_812_800;
const DAY: u64 = 86_400;

fn identity(n: u8) -> NodeIdentity {
    NodeIdentity::from_seed([n; 32]).unwrap()
}

/// A person: the phrase's signing key, its opener, and one opener for each of
/// their devices, each with the word that the phrase gave for it.
struct Person {
    phrase: NodeIdentity,
    key: [u8; 32],
    of_the_phrase: (NodeIdentity, Word),
    of_a_device: Vec<(NodeIdentity, Word)>,
}

impl Person {
    /// With `devices` devices. The word for each is dated a second after the
    /// last.
    fn with(devices: u8) -> Self {
        let phrase = Phrase::parse(WORDS).unwrap();
        let (signing, opener) = (phrase.signing_key().unwrap(), phrase.opener().unwrap());
        let word = Word::by(&signing, START, Whose::ThePhrase, &opener.public_key());
        let of_a_device = (1..=devices)
            .map(|n| {
                let opener = identity(100 + n);
                (identity(100 + n), of_device(&signing, n, &opener))
            })
            .collect();
        Self {
            key: signing.public_key(),
            phrase: signing,
            of_the_phrase: (opener, word),
            of_a_device,
        }
    }

    /// Each opener's record, the phrase's first, with its entry's name.
    fn records(&self) -> Vec<(String, Vec<u8>)> {
        std::iter::once(&self.of_the_phrase)
            .chain(&self.of_a_device)
            .map(|(opener, word)| {
                let name = word.entry_name(&self.key).unwrap();
                (
                    name,
                    Opener::record(word, &opener.signed_kem_key().unwrap()).unwrap(),
                )
            })
            .collect()
    }

    /// The first `count` openers, the phrase first, as a writer reads them.
    fn openers(&self, count: usize) -> Vec<Opener> {
        let records = self.records();
        let read = records[..count].iter();
        read.map(|(name, record)| Opener::read(&self.key, name, record).unwrap())
            .collect()
    }

    /// The record of `VALUE`, set by the first device for the first `count`
    /// openers.
    fn value(&self, count: usize) -> Vec<u8> {
        let (writer, word) = &self.of_a_device[0];
        Native::set(writer, word, TOKEN, START, VALUE, &self.openers(count)).unwrap()
    }

    fn reads<'a>(&self, name: &str, record: &'a [u8]) -> Option<Native<'a>> {
        Native::read(&self.key, name, record)
    }
}

/// The word that `phrase` gives for the opener of device `n`, in a TPM.
fn of_device(phrase: &NodeIdentity, n: u8, opener: &NodeIdentity) -> Word {
    let whose = unasked(n, SECRET_KEEPER_TPM);
    Word::by(phrase, START + u64::from(n), whose, &opener.public_key())
}

/// Of device `n`, by what keeps the seed: an opener that opens unasked.
fn unasked(n: u8, keeper: u8) -> Whose {
    Whose::Device {
        key: identity(n).public_key(),
        keeper,
        asks: SECRET_ASKS_NOTHING,
    }
}

/// `said` as the record of a value under `name`, truly signed by `signer`.
fn truly_signed(signer: &NodeIdentity, name: &str, said: Vec<u8>) -> Vec<u8> {
    let hash = crate::sha256(name.as_bytes());
    let signature = signer.sign(&bound_to(LABEL_SECRET_SIGNED, &hash, &said));
    [said, signature.to_vec()].concat()
}

/// `head` of a record that the opener of `word` signs for its own device.
fn of_itself(word: &Word, date: u64, count: u8) -> Vec<u8> {
    head(word, &word.whose, SECRET_ASKS_NOTHING, date, count)
}

/// [`judge`], of the bytes themselves.
fn judged_as(
    key: &[u8; 32],
    name: &str,
    came: &Value,
    held: Option<&Value>,
    agreed: Option<i64>,
) -> Judged {
    let read = |value: &Value| Stands::read(key, name, value);
    judge(read(came).as_ref(), held.and_then(read).as_ref(), agreed)
}

/// Whether `stands` refuses `record` cut at each byte, with a byte more, and
/// with any one bit of it changed, and takes it as it is.
fn holds_byte_for_byte(record: &[u8], stands: impl Fn(&[u8]) -> bool) {
    assert!(stands(record));
    for end in 0..record.len() {
        assert!(!stands(&record[..end]), "cut at {end}");
    }
    for more in [0, 1, 0xff] {
        assert!(!stands(&[record, &[more]].concat()), "{more} after its end");
    }
    let mut changed = record.to_vec();
    for bit in 0..record.len() * 8 {
        changed[bit / 8] ^= 1 << (bit % 8);
        assert!(!stands(&changed), "bit {bit} changed");
        changed[bit / 8] ^= 1 << (bit % 8);
    }
}

// ── An opener's record ───────────────────────────────────────────────

/// Rule 3: the phrase's signature makes an opener, in the one slot that its
/// word names, and nothing else does. The name says what the opener asks: so a device can
/// have one of each kind, and none stands in the place of another.
#[test]
fn only_the_phrase_makes_an_opener_and_each_in_its_own_slot() {
    let person = Person::with(2);
    let records = person.records();
    assert_eq!(records[0].0, "opener/phrase");
    let laptop = encode_public_key(&identity(1).public_key()).unwrap();
    assert_eq!(records[1].0, format!("opener/{laptop}/1"));

    let read = |name: &str, record: &[u8]| Opener::read(&person.key, name, record);
    for (n, (name, record)) in records.iter().enumerate() {
        assert_eq!(record.len(), SECRET_OPENER_RECORD_BYTES);
        let opener = read(name, record).unwrap();
        assert_eq!(opener.is_the_phrase(), n == 0);
        // One in another's slot is none: a device's in the phrase's would have
        // each value sealed to that device in the phrase's place.
        for (other, _) in records.iter().filter(|(other, _)| other != name) {
            assert!(read(other, record).is_none(), "{name} under {other}");
        }
    }
    let of_the_phrase = read(&records[0].0, &records[0].1).unwrap();
    assert_eq!(of_the_phrase.word().device(), None);
    assert_eq!(of_the_phrase.word().keeper(), SECRET_KEEPER_PHRASE);
    let of_the_laptop = read(&records[1].0, &records[1].1).unwrap();
    let word = of_the_laptop.word();
    assert_eq!(word.device(), Some(&identity(1).public_key()));
    assert_eq!(word.keeper(), SECRET_KEEPER_TPM);
    assert_eq!(word.date(), START + 1);
    assert_eq!(*word.opener(), identity(101).public_key());

    // By another phrase, and by the device itself.
    for other in [identity(50), identity(1)] {
        let opener = identity(101);
        let forged = Opener::record(
            &of_device(&other, 1, &opener),
            &opener.signed_kem_key().unwrap(),
        )
        .unwrap();
        assert!(read(&records[1].0, &forged).is_none());
    }
    // The same record stands for whoever follows that other phrase.
    let (other, opener) = (identity(50), identity(101));
    let theirs = Opener::record(
        &of_device(&other, 1, &opener),
        &opener.signed_kem_key().unwrap(),
    )
    .unwrap();
    assert!(Opener::read(&other.public_key(), &records[1].0, &theirs).is_some());
    // A true word beside another key's ML-KEM key.
    let word = &person.of_a_device[0].1;
    let theirs = identity(102).signed_kem_key().unwrap().to_bytes();
    let mixed = [&[SECRET_FORM_OPENER][..], &word.to_bytes(), &theirs].concat();
    assert!(read(&records[1].0, &mixed).is_none());
    assert!(Opener::record(word, &identity(102).signed_kem_key().unwrap()).is_err());
    // Of a form that this version does not know.
    let mut later = records[1].1.clone();
    later[0] = 2;
    assert!(read(&records[1].0, &later).is_none());

    // The same device's, that asks for something: under a name of its own alone.
    for asks in [0, 100, 200] {
        let (opener, key) = (identity(110), identity(1).public_key());
        let whose = Whose::Device {
            key,
            keeper: 4,
            asks,
        };
        let word = Word::by(&person.phrase, START, whose, &opener.public_key());
        let record = Opener::record(&word, &opener.signed_kem_key().unwrap()).unwrap();
        let name = format!("opener/{laptop}/{asks}");
        assert_eq!(word.entry_name(&person.key).unwrap(), name);
        // One that asks 0 is none.
        assert_eq!(read(&name, &record).is_some(), asks != 0);
        for other in [
            &records[1].0,
            &format!("opener/{laptop}"),
            &format!("opener/{laptop}/0{asks}"),
            &format!("opener/{laptop}/+{asks}"),
        ] {
            assert!(read(other, &record).is_none(), "{asks} under {other}");
        }
    }
}

#[test]
fn an_openers_record_that_is_changed_anywhere_makes_none() {
    let person = Person::with(1);
    for (name, record) in person.records() {
        holds_byte_for_byte(&record, |bytes| {
            Opener::read(&person.key, &name, bytes).is_some()
        });
    }
}

/// Rule 3: a kind (but 0), a keeper, and what it asks, that this version does not know
/// are an opener's all the same. The phrase has signed for them, and an older device that
/// refused one would refuse its values too.
#[test]
fn an_opener_of_a_kind_that_is_not_known_is_an_opener() {
    let person = Person::with(1);
    for (of, keeper, asks) in [(2, 9, 200), (9, 1, 1), (7, 0, 33), (1, 200, 255)] {
        let (key, seed) = (identity(7), identity(8));
        let mut word = Word {
            date: START,
            whose: key.public_key(),
            of,
            keeper,
            asks,
            opener: seed.public_key(),
            signature: [0; 64],
        };
        word.signature = person.phrase.sign(&word.signed());
        let name = word.entry_name(&person.key).unwrap();
        let record = Opener::record(&word, &seed.signed_kem_key().unwrap()).unwrap();
        let opener = Opener::read(&person.key, &name, &record).unwrap();
        // Only one that is a device's goes with a device.
        let device = (of == SECRET_OPENER_OF_A_DEVICE).then_some(key.public_key());
        assert_eq!(opener.word().device().copied(), device);
        assert_eq!(
            (opener.word().keeper(), opener.word().asks()),
            (keeper, asks)
        );

        // And a value that it wrote stands.
        let value = Native::removed(&seed, &word, TOKEN, START).unwrap();
        let read = person.reads(TOKEN, &value).unwrap();
        assert_eq!((read.signer(), read.set_by()), (&word, &key.public_key()));
    }
}

/// **The phrase says that an opener is gone** (rule 3), as a key that was lost: by a later
/// word under the same name, alone in its record. It is no opener then, and that word signs
/// no value. The word from before does: no record says when it was made. Each kind of
/// record has its own length. A later word still, by a `setup`, makes one again.
#[test]
fn an_opener_that_is_gone_is_none_and_its_last_word_signs_nothing() {
    let person = Person::with(1);
    // The person's own, as a key that is plugged in is to be.
    let seed = identity(8);
    let kem = seed.signed_kem_key().unwrap().to_bytes();
    let by_hand = |of: u8, date: u64| {
        let word = Word {
            date,
            whose: seed.public_key(),
            of,
            keeper: 9,
            asks: 200,
            opener: seed.public_key(),
            signature: [0; 64],
        };
        word.signed_by(&person.phrase)
    };
    let word = by_hand(2, START);
    let name = word.entry_name(&person.key).unwrap();
    let record = Opener::record(&word, &seed.signed_kem_key().unwrap()).unwrap();
    let gone = word.gone(&person.phrase, START + 1);
    assert!(gone == by_hand(0, START + 1) && gone.is_gone() && !word.is_gone());
    assert_eq!(gone.gone_record().len(), SECRET_GONE_RECORD_BYTES);

    let stands = |record: &[u8]| Stands::read(&person.key, &name, &Value::Other(record.to_vec()));
    let (before, after) = (
        stands(&record).unwrap(),
        stands(&gone.gone_record()).unwrap(),
    );
    assert_eq!((before.what, after.what), (What::Opener, What::Gone));
    assert!(before.is_the_persons && after.is_the_persons);
    let now = Some(START as i64);
    assert_eq!(judge(Some(&after), Some(&before), now), Judged::Later);
    assert_eq!(judge(Some(&before), Some(&after), now), Judged::NotLater);
    assert!(Opener::read(&person.key, &name, &gone.gone_record()).is_none());
    holds_byte_for_byte(&gone.gone_record(), |bytes| stands(bytes).is_some());
    // One that is gone, with its ML-KEM key, and one that counts, without.
    let with_its_key = [gone.gone_record(), kem].concat();
    assert!(stands(&with_its_key).is_none());
    assert!(Opener::read(&person.key, &name, &with_its_key).is_none());
    assert!(stands(&word.gone_record()).is_none());

    // By its last word it signs nothing. By the one from before it does, also later.
    for date in [START, START + 5] {
        let value = Native::removed(&seed, &word, TOKEN, date).unwrap();
        assert!(person.reads(TOKEN, &value).is_some());
    }
    let value = Native::removed(&seed, &gone, TOKEN, START + 5).unwrap();
    assert!(person.reads(TOKEN, &value).is_none());
    let again = Opener::record(&by_hand(2, START + 2), &seed.signed_kem_key().unwrap()).unwrap();
    let again = stands(&again).unwrap();
    assert_eq!(judge(Some(&again), Some(&after), now), Judged::Later);
}

/// Anybody can sign for a key of small order. So a word for one makes no
/// opener, though the phrase signed it, and nothing under it stands.
#[test]
fn a_key_that_anybody_can_sign_for_is_no_opener() {
    let person = Person::with(1);
    let mut small = [0u8; 32];
    small[0] = 1;
    // The signature that holds for that key and any message.
    let mut by_anybody = [0u8; 64];
    by_anybody[0] = 1;
    assert!(verify_signature(&small, b"anything", &by_anybody));

    let word = Word::by(&person.phrase, START, unasked(1, SECRET_KEEPER_TPM), &small);
    let record = [&of_itself(&word, START, 0)[..], &by_anybody].concat();
    assert!(person.reads(TOKEN, &record).is_none());
}

// ── A value's record ─────────────────────────────────────────────────

/// Rule 1: each opener that a value is sealed to opens it, and nobody else. It
/// says who set it and when.
#[test]
fn a_value_opens_for_each_of_its_openers_and_for_nobody_else() {
    let person = Person::with(3);
    let record = person.value(3);
    // The phrase, the laptop and the desktop: 306 bytes and the value, and 1,212
    // for each.
    assert_eq!(record.len(), 306 + VALUE.len() + 3 * 1212);
    let value = person.reads(TOKEN, &record).unwrap();
    assert_eq!((value.date(), value.is_removed()), (START, false));
    assert_eq!(value.signer(), &person.of_a_device[0].1);
    assert_eq!(*value.set_by(), identity(1).public_key());
    assert_eq!(value.sealed_to().count(), 3);

    let (phrase, devices) = (&person.of_the_phrase.0, &person.of_a_device);
    for opener in [phrase, &devices[0].0, &devices[1].0] {
        assert_eq!(value.open(opener).unwrap()[..], *VALUE);
    }
    // The third opener has no copy. Nor do a device's own key and the key that
    // the phrase signs with.
    for other in [&devices[2].0, &identity(1), &person.phrase] {
        assert_eq!(value.open(other), Err(NotOpened::NoCopy));
    }
}

/// Where a record's parts are: its value begins behind 214 bytes, and its copies are
/// at its end, before the signature.
fn parts(record: &[u8]) -> (&[u8], &[u8], Vec<&[u8]>) {
    let copies = usize::from(record[181]) * SECRET_COPY_BYTES;
    let (above, rest) = record[..record.len() - 64].split_at(214);
    let (value, copies) = rest.split_at(rest.len() - copies);
    (above, value, copies.chunks(SECRET_COPY_BYTES).collect())
}

/// **All who can open a value read one** (rule 1), or see that their copy does not
/// open. Who has an opener can seal a key of another value to the desktop, but not
/// under the hash that is in the record. Nor does anything of an old record open in a
/// new one: not its value under a new date, by another signer or as set by another
/// device, nor a copy that is for another name or for another opener.
#[test]
fn a_record_says_one_value_and_nothing_of_an_old_one() {
    let person = Person::with(2);
    let (thief, word) = &person.of_a_device[1];
    let openers = person.openers(3);
    let (phrase, laptop) = (&person.of_the_phrase.0, &person.of_a_device[0].0);
    let set = |name: &str, said: &[u8]| Native::set(thief, word, name, START, said, &openers);
    let (one, two) = (set(TOKEN, b"one").unwrap(), set(TOKEN, b"two").unwrap());
    let elsewhere = set("value/other", b"one").unwrap();
    let hash = crate::sha256(TOKEN.as_bytes());
    let opens = |record: &[u8], by: &NodeIdentity| {
        let value = person.reads(TOKEN, record).unwrap();
        value.open(by).map(|value| value.to_vec())
    };
    let spliced = |parts: &[&[u8]]| truly_signed(thief, TOKEN, parts.concat());
    let ((above, value, copies), other) = (parts(&one), parts(&two));
    assert_eq!(spliced(&[above, value, &copies.concat()]), one);

    // The laptop's copy is of the other key: it does not open, whatever the value.
    for value in [value, other.1] {
        let record = spliced(&[above, value, copies[0], other.2[1], copies[2]]);
        assert_eq!(opens(&record, laptop), Err(NotOpened::DidNotOpen));
    }
    // And the phrase, whose copy is right, reads what the record says.
    let record = spliced(&[above, value, copies[0], other.2[1], copies[2]]);
    assert_eq!(opens(&record, phrase).unwrap(), b"one");
    // A copy that was sealed for another name, and one for another opener.
    let elsewhere = parts(&elsewhere).2[1];
    let to_the_phrase = [&copies[1][..32], &copies[0][32..]].concat();
    for copy in [elsewhere, &to_the_phrase] {
        let record = spliced(&[above, value, copies[0], copy, copies[2]]);
        assert_eq!(opens(&record, laptop), Err(NotOpened::DidNotOpen));
    }

    // A copy of a key that the value opens under, and a hash that is not of both: so he
    // could give the laptop and the desktop a key each, for one value that reads as two.
    // The hash is of the value too: also with the right key it opens for that one alone.
    let (key, purpose) = ([9; 32], Purpose::secret_key(&laptop.public_key(), &hash));
    let copy = hybrid::seal(&openers[1].x25519, &openers[1].kem, &purpose, &key).unwrap();
    let copy = [&laptop.public_key()[..], &copy].concat();
    for (of, is_its) in [
        (hash_of_both(&[8; 32], b"said"), false),
        (hash_of_both(&key, b"another"), false),
        (hash_of_both(&key, b"said"), true),
    ] {
        let above = [&above[..182], &of].concat();
        let bound = bound_to(LABEL_SECRET_VALUE, &hash, &above);
        let sealed = crate::item_encrypt(&key, b"said", &bound).unwrap();
        let record = spliced(&[&above, &sealed, copies[0], &copy, copies[2]]);
        assert_eq!(opens(&record, laptop).is_ok(), is_its);
    }

    // What the laptop set, said again by the thief, who has no copy: with a later
    // date, and in his own name.
    let (writer, own) = &person.of_a_device[0];
    let honest = Native::set(writer, own, TOKEN, START, b"mine", &person.openers(2)).unwrap();
    let (above, value, copies) = parts(&honest);
    let its_hash = &above[182..];
    let again = |signer: &NodeIdentity, said: Vec<u8>| {
        let said = [said, its_hash.to_vec(), value.to_vec(), copies.concat()].concat();
        truly_signed(signer, TOKEN, said)
    };
    assert_eq!(again(writer, of_itself(own, START, 2)), honest);
    let his = again(thief, of_itself(word, START, 2));
    let later = again(thief, of_itself(word, START + 9, 2));
    // Under his signature it opens for nobody, and so where the laptop itself
    // changes the date.
    let redated = again(writer, of_itself(own, START + 9, 2));
    for record in [his, later, redated] {
        for by in [phrase, laptop] {
            assert_eq!(opens(&record, by), Err(NotOpened::DidNotOpen));
        }
    }
}

/// **A record says who set the value** (rule 1). Only the phrase says it of another:
/// `setup` seals a value again, and the date, who set it and its key stay. Any other
/// opener says its own `whose`, a key of the person's own too: it can be in a thief's
/// hands, and nobody would see who set what.
#[test]
fn who_set_a_value_is_said_truly_or_by_the_phrase() {
    let person = Person::with(2);
    let (thief, word) = &person.of_a_device[1];
    let (laptop, desktop) = (identity(1).public_key(), identity(2).public_key());
    let removed = |signer: &(NodeIdentity, Word), set_by: &[u8; 32]| {
        let said = head(&signer.1, set_by, SECRET_ASKS_NOTHING, START, 0);
        truly_signed(&signer.0, TOKEN, said)
    };
    for of in [laptop, person.key, [0; 32]] {
        let record = removed(&person.of_a_device[1], &of);
        assert!(person.reads(TOKEN, &record).is_none());
    }
    assert!(
        person
            .reads(TOKEN, &removed(&person.of_a_device[1], &desktop))
            .is_some()
    );
    let by_the_phrase = removed(&person.of_the_phrase, &laptop);
    assert_eq!(
        *person.reads(TOKEN, &by_the_phrase).unwrap().set_by(),
        laptop
    );

    for of in [2, 9] {
        let own = identity(8);
        let word = Word {
            of,
            ..of_device(&person.phrase, 8, &own)
        };
        let (whose, own) = (word.whose, (own, word.signed_by(&person.phrase)));
        assert!(
            person.reads(TOKEN, &removed(&own, &laptop)).is_none(),
            "{of}"
        );
        assert!(
            person.reads(TOKEN, &removed(&own, &whose)).is_some(),
            "{of}"
        );
    }

    // `setup`: with a new word for the phrase, and for one opener more.
    let (phrase, _) = &person.of_the_phrase;
    let record = person.value(2);
    let value = person.reads(TOKEN, &record).unwrap();
    let new = Word::by(
        &person.phrase,
        START + 50,
        Whose::ThePhrase,
        &phrase.public_key(),
    );
    let again = value
        .sealed_again(phrase, &new, TOKEN, &person.openers(3))
        .unwrap();
    let read = person.reads(TOKEN, &again).unwrap();
    assert_eq!((*read.set_by(), read.date()), (laptop, START));
    assert_eq!(read.signer(), &new);
    assert_eq!(read.open(thief).unwrap()[..], *VALUE);
    assert_eq!(value.open(thief), Err(NotOpened::NoCopy));
    // It counts over the one from before, and is known for that value sealed again.
    let stands =
        |record: &[u8]| Stands::read(&person.key, TOKEN, &Value::Other(record.to_vec())).unwrap();
    let (old, new_seal) = (stands(&record), stands(&again));
    assert_eq!(
        judge(Some(&new_seal), Some(&old), Some(START as i64)),
        Judged::Later
    );
    assert!(new_seal.is_sealed_again(&old) && !old.is_sealed_again(&new_seal));
    // The key stays, and the hash with it: whoever has the first sees that it is the same
    // value. The seal is a new one.
    let (first, second) = (parts(&record), parts(&again));
    assert_eq!(first.0[182..], second.0[182..]);
    assert_ne!(first.1, second.1);
    // Not one of the same date and device that says another thing, nor one that the
    // device itself made again.
    let ((writer, own), to) = (&person.of_a_device[0], person.openers(1));
    let another = Native::set(writer, own, TOKEN, START, b"x", &to).unwrap();
    let another = person.reads(TOKEN, &another).unwrap();
    let another = another.sealed_again(phrase, &new, TOKEN, &to).unwrap();
    assert_eq!(stands(&another).place.1, old.place.1);
    assert!(!stands(&another).is_sealed_again(&old));
    let by_itself = [&of_itself(own, START, 2)[..], &first.0[182..], first.1].concat();
    let by_itself = [by_itself, first.2.concat()].concat();
    assert!(!stands(&truly_signed(writer, TOKEN, by_itself)).is_sealed_again(&old));

    // By a device's opener, by none that has a copy, and under another name.
    let to = person.openers(3);
    assert!(read.sealed_again(thief, word, TOKEN, &to).is_err());
    assert!(value.sealed_again(&identity(60), &new, TOKEN, &to).is_err());
    assert!(
        value
            .sealed_again(phrase, &new, "value/other", &to)
            .is_err()
    );
}

/// Rules 1 and 5: a value that asks for something which this version does not know stands,
/// and is judged. This version does not open it, and does not seal it again. One that asks
/// for 0 does not stand, **nor one that asks for more than the opener that signed it:** a
/// thief who took an opener that opens unasked would shut each name with it for good. It
/// goes by the phrase's word alone, whatever keeps the seed. The phrase may say anything.
#[test]
fn a_value_asks_for_no_more_than_the_opener_that_signed_it() {
    let person = Person::with(1);
    let (phrase, of_the_phrase) = &person.of_the_phrase;
    assert_eq!(of_the_phrase.asks(), SECRET_ASKS_THE_PHRASE);
    let (key, seed) = (identity(1).public_key(), identity(101));
    let asking = |keeper, asks| {
        let whose = Whose::Device { key, keeper, asks };
        Word::by(&person.phrase, START, whose, &seed.public_key())
    };
    for (signer, word) in [
        (&seed, asking(SECRET_KEEPER_TPM, 1)),
        (&seed, asking(SECRET_KEEPER_ENCLAVE, 1)),
        (&seed, asking(9, 1)),
        (&seed, asking(SECRET_KEEPER_ENCLAVE, 100)),
        (&seed, asking(200, 200)),
        (phrase, *of_the_phrase),
    ] {
        let record = Native::set(signer, &word, TOKEN, START, VALUE, &person.openers(2));
        let record = record.unwrap();
        let (above, value, copies) = parts(&record);
        for asks in [0, 1, 2, 99, 100, 101, 200, 201, 254, 255] {
            let mut above = above.to_vec();
            above[172] = asks;
            let said = [&above, value, &copies.concat()].concat();
            let record = truly_signed(signer, TOKEN, said);
            let read = person.reads(TOKEN, &record);
            let stands = asks != 0 && asks <= word.asks();
            assert_eq!(read.is_some(), stands, "{asks} by {}", word.asks());
            let Some(read) = read.filter(|_| asks != 1) else {
                continue;
            };
            assert!(read.is_of_a_later_version());
            for opener in [phrase, &seed] {
                assert_eq!(read.open(opener), Err(NotOpened::OfALaterVersion));
            }
            let again = read.sealed_again(phrase, of_the_phrase, TOKEN, &person.openers(1));
            assert!(again.is_err());
        }
    }
}

/// **What asks for more counts, whatever the dates** (rule 4), a removal that asks too: over
/// what asks nothing, and over what asks for less. Of two that ask the same it is as ever.
#[test]
fn what_asks_for_more_counts_whatever_the_dates() {
    let person = Person::with(1);
    let (phrase, word) = &person.of_the_phrase;
    let laptop = identity(1).public_key();
    let removed = |asks: u8, date: u64| {
        Value::Other(truly_signed(
            phrase,
            TOKEN,
            head(word, &laptop, asks, date, 0),
        ))
    };
    let now = Some((START + 100) as i64);
    let judged = |came: &Value, held: &Value| judged_as(&person.key, TOKEN, came, Some(held), now);
    let ordinary = Value::Other(person.value(2));
    let later = removed(1, START + 50);
    for (asks, less) in [(2, 1), (100, 1), (200, 100), (201, 200), (255, 254)] {
        let touch = removed(asks, START - 50);
        for of_less in [&ordinary, &later, &removed(less, START + 50)] {
            assert_eq!(judged(&touch, of_less), Judged::Later, "{asks}");
            assert_eq!(judged(of_less, &touch), Judged::NotLater, "{asks}");
        }
        let newer = removed(asks, START - 49);
        assert_eq!(judged(&newer, &touch), Judged::Later, "{asks}");
        assert_eq!(judged(&touch, &newer), Judged::NotLater, "{asks}");
        // Its date is held to the agreed time as any.
        let ahead = removed(asks, START + 100 + DAY + 1);
        assert!(matches!(judged(&ahead, &ordinary), Judged::NotYet { .. }));
    }
}

/// An opener's record asks what its word does, and is no value of a later version for
/// that: the phrase's, which asks for the most, and one that asks for a touch. So the phrase
/// can give each a later word.
#[test]
fn an_openers_record_is_no_value_of_a_later_version() {
    let person = Person::with(1);
    let opener = identity(101);
    let of_a_device = |date: u64, asks: u8| {
        let whose = Whose::Device {
            key: identity(1).public_key(),
            keeper: 4,
            asks,
        };
        (
            Word::by(&person.phrase, date, whose, &opener.public_key()),
            &opener,
        )
    };
    let of_the_phrase = |date: u64, _: u8| {
        let opener = &person.of_the_phrase.0;
        let word = Word::by(&person.phrase, date, Whose::ThePhrase, &opener.public_key());
        (word, opener)
    };
    for asks in [1, 100, 200, 255] {
        let read = |(word, opener): (Word, &NodeIdentity)| {
            let name = word.entry_name(&person.key).unwrap();
            let record =
                Value::Other(Opener::record(&word, &opener.signed_kem_key().unwrap()).unwrap());
            Stands::read(&person.key, &name, &record).unwrap()
        };
        for (old, new) in [
            (
                read(of_a_device(START, asks)),
                read(of_a_device(START + 1, asks)),
            ),
            (
                read(of_the_phrase(START, asks)),
                read(of_the_phrase(START + 1, asks)),
            ),
        ] {
            assert!(!old.is_of_a_later_version() && !new.is_of_a_later_version());
            let judged = judge(Some(&new), Some(&old), Some(START as i64 + 1));
            assert_eq!(judged, Judged::Later);
        }
        let asked = head(&person.of_the_phrase.1, &[7; 32], asks, START, 0);
        let asked = truly_signed(&person.of_the_phrase.0, TOKEN, asked);
        let asked = Stands::read(&person.key, TOKEN, &Value::Other(asked)).unwrap();
        assert_eq!(asked.is_of_a_later_version(), asks != 1);
    }
}

/// Rule 1: a record is for its own name, the kind of the name with it.
#[test]
fn a_value_under_another_name_does_not_stand() {
    let person = Person::with(1);
    let record = person.value(2);
    assert!(person.reads(TOKEN, &record).is_some());
    for name in [
        "value/gitlab-token",
        "github-token",
        "touch/github-token",
        "opener/github-token",
        "value/",
        "",
    ] {
        assert!(person.reads(name, &record).is_none(), "{name}");
    }
    // Truly signed, for a name that is no secret's.
    let (writer, word) = &person.of_a_device[0];
    for name in ["value/Not One", "value/a/b", "value/", "touch/token"] {
        let record = truly_signed(writer, name, of_itself(word, START, 0));
        assert!(person.reads(name, &record).is_none(), "{name}");
        assert!(Native::removed(writer, word, name, START).is_err());
    }
}

#[test]
fn a_value_that_is_changed_anywhere_does_not_stand() {
    let person = Person::with(1);
    let (writer, word) = &person.of_a_device[0];
    let removed = Native::removed(writer, word, TOKEN, START).unwrap();
    assert_eq!(removed.len(), 246);
    assert!(person.reads(TOKEN, &removed).unwrap().is_removed());
    for record in [removed, person.value(1)] {
        holds_byte_for_byte(&record, |bytes| person.reads(TOKEN, bytes).is_some());
    }
}

/// Rule 1: a value counts by the phrase's word for its writer, and by that
/// writer's signature. A true word does not serve another key.
#[test]
fn a_value_that_no_opener_signed_does_not_stand() {
    let person = Person::with(1);
    let (writer, word) = &person.of_a_device[0];
    let head = |word: &Word| of_itself(word, START, 0);
    assert!(
        person
            .reads(TOKEN, &truly_signed(writer, TOKEN, head(word)))
            .is_some()
    );
    // Another key's signature: the device's own, the phrase's, a stranger's.
    for other in [&identity(1), &person.phrase, &identity(60)] {
        let record = truly_signed(other, TOKEN, head(word));
        assert!(person.reads(TOKEN, &record).is_none());
        assert!(Native::removed(other, word, TOKEN, START).is_err());
    }
    // A stranger with a word by a phrase of their own.
    let (stranger, theirs) = (identity(60), identity(61));
    let own_word = of_device(&theirs, 1, &stranger);
    let record = Native::removed(&stranger, &own_word, TOKEN, START).unwrap();
    assert!(person.reads(TOKEN, &record).is_none());
    assert!(Native::read(&theirs.public_key(), TOKEN, &record).is_some());
    // A form that this version does not know, truly signed (rule 7).
    let mut later = head(word);
    later[0] = 2;
    assert!(
        person
            .reads(TOKEN, &truly_signed(writer, TOKEN, later))
            .is_none()
    );
}

/// The count and the length of a record are held to their bounds, also where an
/// opener truly signed it.
#[test]
fn a_count_or_a_length_past_its_bound_does_not_stand() {
    let person = Person::with(1);
    let (writer, word) = &person.of_a_device[0];
    let stands = |count: u8, value: usize, copies: &[u8]| {
        let mut said = of_itself(word, START, count);
        said.extend([5; 32]);
        said.extend(vec![6; value]);
        for to in copies {
            said.extend([&[*to; 32][..], &[7; 1180]].concat());
        }
        let record = truly_signed(writer, TOKEN, said);
        person.reads(TOKEN, &record).is_some()
    };
    let eight = [0, 1, 2, 3, 4, 5, 6, 7];
    // A value of one byte and of the most, and outside both ends.
    for (value, is_one) in [
        (0, false),
        (28, false),
        (29, true),
        (4124, true),
        (4125, false),
    ] {
        assert_eq!(stands(1, value, &eight[..1]), is_one, "{value}");
        assert_eq!(stands(8, value, &eight), is_one, "{value}");
    }
    // As many copies as this version writes, more, as many as it reads, and one more. One
    // opener twice.
    let many: Vec<u8> = (0..=40).collect();
    for (count, is_one) in [(8, true), (9, true), (40, true), (41, false)] {
        assert_eq!(stands(count, 4124, &many[..usize::from(count)]), is_one);
    }
    assert!(!stands(255, 29, &eight));
    assert!(!stands(2, 29, &[1, 1]));
    // A count that is not the copies': what is over is read as the value.
    assert!(!stands(2, 29, &eight[..1]) && stands(1, 29, &eight[..2]));
    assert!(!stands(1, 29, &eight[..5]));
    // A removed name has nothing behind its count.
    assert!(!stands(0, 0, &[]) && !stands(0, 29, &eight[..1]));
}

/// **This version reads more copies than it writes** (rule 1): a later version can seal to
/// a ninth opener. The value stands here, counts, and opens for each of them. Else this
/// version would keep the old value, and say nothing.
#[test]
fn a_value_for_more_openers_than_this_version_seals_to_opens_for_each() {
    let person = Person::with(8);
    let (writer, word) = &person.of_a_device[0];
    let (hash, key) = (crate::sha256(TOKEN.as_bytes()), [9; 32]);
    let above = [
        of_itself(word, START + 1, 9),
        hash_of_both(&key, VALUE).to_vec(),
    ]
    .concat();
    let bound = bound_to(LABEL_SECRET_VALUE, &hash, &above);
    let mut said = [above, crate::item_encrypt(&key, VALUE, &bound).unwrap()].concat();
    for to in person.openers(9) {
        let purpose = Purpose::secret_key(&to.word.opener, &hash);
        said.extend(to.word.opener);
        said.extend(hybrid::seal(&to.x25519, &to.kem, &purpose, &key).unwrap());
    }
    let record = truly_signed(writer, TOKEN, said);
    let value = person.reads(TOKEN, &record).unwrap();
    for (opener, _) in person.of_a_device.iter().chain([&person.of_the_phrase]) {
        assert_eq!(value.open(opener).unwrap()[..], *VALUE);
    }
    let old = Value::Other(person.value(9 - 1));
    let judged = judged_as(
        &person.key,
        TOKEN,
        &Value::Other(record.clone()),
        Some(&old),
        Some(START as i64),
    );
    assert_eq!(judged, Judged::Later);
}

/// Rules 1 and 3: what is not sealed. The value, the openers, and the phrase
/// among them.
#[test]
fn what_a_writer_may_not_seal_is_refused() {
    let person = Person::with(9);
    let (writer, word) = &person.of_a_device[0];
    let set = |value: &[u8], to: &[Opener]| Native::set(writer, word, TOKEN, START, value, to);
    let all = person.openers(9);
    assert!(set(b"", &all[..2]).is_err());
    assert!(set(&[7; 4097], &all[..2]).is_err());
    assert!(set(b"x", &[]).is_err());
    assert!(set(b"x", &all[1..3]).is_err(), "without the phrase");
    assert!(set(b"x", &all).is_err(), "nine openers");
    let twice = [all[0].clone(), all[1].clone(), all[1].clone()];
    assert!(set(b"x", &twice).is_err(), "one opener twice");

    // The most of everything stands. The longest that is read has 32 copies more.
    let largest = set(&[7; 4096], &all[..8]).unwrap();
    assert_eq!(largest.len(), 14_098);
    assert_eq!(
        SECRET_NATIVE_RECORD_MAX_BYTES,
        14_098 + 32 * SECRET_COPY_BYTES
    );
    let value = person.reads(TOKEN, &largest).unwrap();
    assert_eq!(value.open(&person.of_the_phrase.0).unwrap()[..], [7; 4096]);
    assert_eq!(set(b"x", &all[..1]).unwrap().len(), 306 + 1 + 1212);
}

// ── What `setup` makes ───────────────────────────────────────────────

/// The seed of the opener that `setup` makes on a device: new each time.
fn new_seed() -> NodeIdentity {
    identity(99)
}

/// [`set_up`] with the phrase of `person`, on device `n`, a day after the first word.
fn sets_up(person: &Person, n: u8, openers: &[Named], values: &[Named]) -> SetUp {
    let new = new_on(n);
    let values = Values::of(&person.key, values.to_vec()).unwrap();
    set_up(&phrase(), &new, START + DAY, openers, values).unwrap_or_else(|e| {
        panic!("{e}, of {} openers", person.of_a_device.len());
    })
}

fn phrase() -> Phrase {
    Phrase::parse(WORDS).unwrap()
}

fn new_on(n: u8) -> NewOpener {
    NewOpener {
        device: identity(n).public_key(),
        keeper: SECRET_KEEPER_TPM,
        key: new_seed().public_key(),
        kem: new_seed().signed_kem_key().unwrap(),
    }
}

fn named(name: &str, record: Vec<u8>) -> Named {
    (name.into(), record)
}

/// **A `setup` gives the new opener a copy of each value, and the one that the device had
/// none** (rule 3). The phrase, and the opener of the other device, have theirs. The value,
/// its date, who set it and its key stay, so every device sees that it is the same one.
/// And each record counts over the one that was held.
#[test]
fn setup_seals_each_value_again_to_the_new_opener_and_not_to_the_old() {
    let person = Person::with(2);
    let value = person.value(3);
    let made = sets_up(
        &person,
        2,
        &person.records(),
        &[named(TOKEN, value.clone())],
    );
    assert_eq!(made.left, []);
    let desktop = encode_public_key(&identity(2).public_key()).unwrap();
    let names: Vec<&str> = made.records.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(
        names,
        ["opener/phrase", &format!("opener/{desktop}/1"), TOKEN]
    );

    let held = [person.records().remove(0), person.records().remove(2)];
    let held = held.into_iter().chain([named(TOKEN, value.clone())]);
    let now = Some((START + DAY) as i64);
    for ((name, new), (_, old)) in made.records.iter().zip(held) {
        let (new, old) = (Value::Other(new.clone()), Value::Other(old));
        let judged = judged_as(&person.key, name, &new, Some(&old), now);
        assert_eq!(judged, Judged::Later, "{name}");
    }
    let read = |record| Stands::read(&person.key, TOKEN, &Value::Other(record)).unwrap();
    let again = &made.records[2].1;
    assert!(read(again.clone()).is_sealed_again(&read(value)));
    let again = person.reads(TOKEN, again).unwrap();
    assert_eq!(
        (again.date(), *again.set_by()),
        (START, identity(1).public_key())
    );
    assert_eq!(again.signer().date(), START + DAY);
    for opener in [&person.of_the_phrase.0, &identity(101), &new_seed()] {
        assert_eq!(again.open(opener).unwrap()[..], *VALUE);
    }
    assert_eq!(again.open(&identity(102)), Err(NotOpened::NoCopy));

    // The first `setup` of all has no opener and no value before it.
    let first = sets_up(&person, 1, &[], &[]);
    assert_eq!((first.records.len(), first.left.len()), (2, 0));
}

/// **One value that the phrase cannot open stops no `setup`.** It stays as it is, and is
/// named, with why: one that asks for what this version does not know, one whose copy for
/// the phrase is rubbish, and one with no copy for it. A thief with a stolen opener can make
/// the last two. A removed name is passed over, also one that asks. The others are sealed.
#[test]
fn setup_leaves_what_the_phrase_cannot_open_and_says_which() {
    let person = Person::with(1);
    let (thief, word) = &person.of_a_device[0];
    let (by_phrase, its_word) = &person.of_the_phrase;
    let of = |name: &str| Native::set(thief, word, name, START, VALUE, &person.openers(2)).unwrap();
    let asks = |name: &str, count: u8| {
        let laptop = identity(1).public_key();
        let mut said = head(its_word, &laptop, 100, START, count);
        if count != 0 {
            let record = of(name);
            said.extend(&record[head(word, &laptop, 1, START, 2).len()..record.len() - 64]);
        }
        truly_signed(by_phrase, name, said)
    };
    let rubbish = |name: &str| {
        let record = of(name);
        let (above, value, copies) = parts(&record);
        let mut copies = copies.concat();
        copies[SECRET_COPY_BYTES - 1] ^= 1;
        truly_signed(thief, name, [above, value, &copies[..]].concat())
    };
    let without = |name: &str| {
        let record = of(name);
        let (above, value, copies) = parts(&record);
        let mut above = above.to_vec();
        above[181] = 1;
        truly_signed(thief, name, [&above[..], value, copies[1]].concat())
    };
    let removed = Native::removed(thief, word, "value/e", START).unwrap();
    let values = [
        named("value/z", of("value/z")),
        named("value/a", asks("value/a", 2)),
        named("value/b", rubbish("value/b")),
        named("value/c", without("value/c")),
        named("value/d", asks("value/d", 0)),
        named("value/e", removed),
        named("value/f", of("value/f")),
    ];
    let made = sets_up(&person, 1, &person.records(), &values);
    let left = |name: &str, why| (name.to_string(), Left::NotOpened(why));
    assert_eq!(
        made.left,
        [
            left("value/a", NotOpened::OfALaterVersion),
            left("value/b", NotOpened::DidNotOpen),
            left("value/c", NotOpened::NoCopy),
        ]
    );
    // In the order in which they are held, and not in that of their names.
    let sealed: Vec<&str> = made.records[2..]
        .iter()
        .map(|(name, _)| &name[..])
        .collect();
    assert_eq!(sealed, ["value/z", "value/f"]);
}

/// **The bounds of a `setup`:** with 200 values held, the first 128 are sealed again, and the
/// others are named. Each has the most bytes and 8 copies: the phrase's, those of six other
/// devices, and that of the new opener, which stands in the place of the one from before. An
/// opener that asks for a touch has no copy, and takes no place.
#[test]
fn setup_holds_at_its_bounds() {
    let person = Person::with(7);
    let all = person.openers(8);
    let (writer, word) = &person.of_a_device[1];
    let of = |n: usize, value: &[u8], to: &[Opener]| {
        let name = format!("value/v{n}");
        let record = Native::set(writer, word, &name, START, value, to).unwrap();
        (name, record)
    };
    let largest = [7; SECRET_NATIVE_VALUE_MAX_BYTES];
    let mut values: Vec<Named> = (0..SECRETS_MAX).map(|n| of(n, &largest, &all)).collect();
    values.extend((SECRETS_MAX..200).map(|n| of(n, VALUE, &all[..1])));
    // Removed names among them take none of the places.
    let removed = Native::removed(writer, word, "value/gone", START).unwrap();
    values.insert(3, named("value/gone", removed));

    let touch = identity(98);
    let asks = Whose::Device {
        key: identity(3).public_key(),
        keeper: 4,
        asks: 100,
    };
    let its_word = Word::by(&person.phrase, START, asks, &touch.public_key());
    let its_record = Opener::record(&its_word, &touch.signed_kem_key().unwrap()).unwrap();
    let mut openers = person.records();
    openers.insert(1, (its_word.entry_name(&person.key).unwrap(), its_record));

    let made = sets_up(&person, 1, &openers, &values);
    assert_eq!(made.records.len(), 2 + SECRETS_MAX);
    let of_the_values: Vec<&String> = made.records[2..].iter().map(|(name, _)| name).collect();
    let expected: Vec<String> = (0..SECRETS_MAX).map(|n| format!("value/v{n}")).collect();
    assert!(of_the_values.into_iter().eq(&expected));
    let left = (SECRETS_MAX..200).map(|n| (format!("value/v{n}"), Left::PastTheMost));
    let left: Vec<(String, Left)> = left.collect();
    assert_eq!(made.left, left);
    // The node gives no more than that. And `setup` counts what it is given, by the same
    // function: more of it than the node may give makes no difference.
    let given = Values::of(&person.key, values.clone()).unwrap();
    assert_eq!((given.first.len(), given.others.len()), (SECRETS_MAX, 72));
    values.remove(3);
    let more = Values {
        first: values,
        others: Vec::new(),
    };
    let again = set_up(&phrase(), &new_on(1), START + DAY, &openers, more).unwrap();
    let names =
        |of: &SetUp| -> Vec<String> { of.records.iter().map(|(name, _)| name.clone()).collect() };
    assert_eq!((names(&again), &again.left), (names(&made), &left));

    let has_a_copy: Vec<NodeIdentity> = (102..=107).map(identity).chain([new_seed()]).collect();
    for (name, record) in &made.records[2..] {
        assert_eq!(record.len(), 14_098, "{name}");
        let value = person.reads(name, record).unwrap();
        let to: BTreeSet<[u8; 32]> = value.sealed_to().copied().collect();
        let mut expected: BTreeSet<[u8; 32]> =
            has_a_copy.iter().map(NodeIdentity::public_key).collect();
        expected.insert(person.of_the_phrase.0.public_key());
        assert_eq!(to, expected, "{name}");
    }
    let (name, last) = made.records.last().unwrap();
    let last = person.reads(name, last).unwrap();
    for opener in has_a_copy.iter().chain([&person.of_the_phrase.0]) {
        assert_eq!(last.open(opener).unwrap()[..], largest);
    }
    // What the command hands to the node in one call.
    let bytes: usize = made.records.iter().map(|(_, record)| record.len()).sum();
    assert_eq!(bytes, 2 * SECRET_OPENER_RECORD_BYTES + SECRETS_MAX * 14_098);
}

/// **A `setup` that would leave an opener out is refused as a whole:** where seven other
/// devices have one, and where the date is not later than each word. So is one with a record
/// of another phrase, and one whose ML-KEM key the new opener did not sign.
#[test]
fn setup_is_refused_whole_where_its_opener_has_no_place() {
    let person = Person::with(8);
    let made = |new: &NewOpener, date, openers: &[Named], values: &[Named]| {
        let values = Values {
            first: values.to_vec(),
            others: Vec::new(),
        };
        set_up(&phrase(), new, date, openers, values)
    };
    // Which of the two it is says whether a second run can help.
    let no_place = |new: &NewOpener, date, openers: &[Named]| {
        matches!(made(new, date, openers, &[]), Err(NotSetUp::NoPlace))
    };
    let not_understood = |new: &NewOpener, openers: &[Named], values: &[Named]| {
        let made = made(new, START + DAY, openers, values);
        matches!(made, Err(NotSetUp::NotUnderstood(_)))
    };
    let (all, later) = (person.records(), START + DAY);
    let of_7 = &all[..8];
    // Device 8 is new, beside seven: and so it is for each of eight that were set up apart.
    assert!(no_place(&new_on(8), later, of_7));
    assert!(no_place(&new_on(1), later, &all));
    assert!(no_place(&new_on(8), later, &all));
    // Device 7 is one of the seven: it takes its own place.
    assert!(made(&new_on(7), later, of_7, &[]).is_ok());
    // The word of device 7 is dated START + 7.
    assert!(no_place(&new_on(1), START + 6, of_7));
    assert!(made(&new_on(1), START + 8, of_7, &[]).is_ok());

    let of_another = NewOpener {
        kem: identity(98).signed_kem_key().unwrap(),
        ..new_on(7)
    };
    assert!(not_understood(&of_another, of_7, &[]));
    let another = Phrase::generate().unwrap();
    let theirs = set_up(&another, &new_on(1), START, &[], Values::default());
    let theirs = theirs.unwrap().records;
    assert!(not_understood(&new_on(7), &theirs[1..], &[]));
    let junk = [named(TOKEN, b"junk".to_vec())];
    assert!(not_understood(&new_on(7), of_7, &junk));
    assert!(Values::of(&person.key, junk).is_err());
}

// ── The judge ────────────────────────────────────────────────────────

/// A removed name's record, dated `date`, by device `by` with a word dated
/// `word`: the smallest record that has every date.
fn dated(person: &Person, by: u8, word: u64, date: u64) -> Value {
    let (opener, whose) = (identity(100 + by), unasked(by, SECRET_KEEPER_ENCLAVE));
    let word = Word::by(&person.phrase, word, whose, &opener.public_key());
    Value::Other(Native::removed(&opener, &word, TOKEN, date).unwrap())
}

/// Rule 4, each case: the date, then the writer's word, and then the bytes.
#[test]
fn the_later_of_two_values_counts() {
    let person = Person::with(1);
    let now = Some((START + 100) as i64);
    let judged =
        |came: &Value, held: Option<&Value>| judged_as(&person.key, TOKEN, came, held, now);
    let (old, new) = (
        &dated(&person, 1, START, START + 1),
        &dated(&person, 2, START, START + 2),
    );
    assert_eq!(judged(old, None), Judged::Later);
    assert_eq!(judged(new, Some(old)), Judged::Later);
    assert_eq!(judged(old, Some(new)), Judged::NotLater);
    // Of one date, by the writer's word: what a `setup` sealed again counts over
    // the seal from before it, and gives way to a value that was set meanwhile.
    let again = &dated(&person, 2, START + 5, START + 1);
    assert_eq!(judged(again, Some(old)), Judged::Later);
    assert_eq!(judged(old, Some(again)), Judged::NotLater);
    assert_eq!(judged(new, Some(again)), Judged::Later);
    assert_eq!(judged(again, Some(new)), Judged::NotLater);
    // Of one date and one word's date, one of the two on every device.
    let (one, two) = (
        &dated(&person, 1, START, START + 1),
        &dated(&person, 2, START, START + 1),
    );
    let either = [judged(one, Some(two)), judged(two, Some(one))];
    assert!(either.contains(&Judged::Later) && either.contains(&Judged::NotLater));
    // The very one that is held is no news.
    assert_eq!(judged(one, Some(one)), Judged::NotLater);
}

/// Rule 4: what no opener signed does not stand, whatever is held: an ordinary
/// delete and a text among it.
#[test]
fn what_does_not_stand_is_judged_so_whatever_is_held() {
    let person = Person::with(2);
    let now = Some((START + 100) as i64);
    let good = Value::Other(person.value(2));
    let Value::Other(bytes) = &good else {
        unreachable!()
    };
    let mut later_form = bytes.clone();
    later_form[0] = 2;
    let junk = [
        Value::Delete,
        Value::Text("junk".into()),
        Value::Text(String::new()),
        Value::Other(Vec::new()),
        Value::Other(b"junk".to_vec()),
        Value::Other(later_form),
        Value::Other(bytes[..bytes.len() - 1].to_vec()),
        // An opener's record is no value.
        Value::Other(person.records()[1].1.clone()),
    ];
    for value in &junk {
        for held in [None, Some(&good)] {
            let judged = judged_as(&person.key, TOKEN, value, held, now);
            assert_eq!(judged, Judged::DoesNotStand, "{value:?}");
        }
        // What is held and does not stand holds nothing back.
        let judged = judged_as(&person.key, TOKEN, &good, Some(value), now);
        assert_eq!(judged, Judged::Later);
    }
    // Another phrase's device judges none of it as its own.
    let other = identity(50).public_key();
    assert_eq!(
        judged_as(&other, TOKEN, &good, None, now),
        Judged::DoesNotStand
    );
    // A name that is not the judge's.
    for name in ["github-token", "device/x", "done/x", "value", "opener"] {
        assert!(!is_judged(name));
        assert_eq!(
            judged_as(&person.key, name, &good, None, now),
            Judged::DoesNotStand
        );
    }
    assert!(is_judged(TOKEN) && is_judged("opener/phrase") && is_judged("value/Not One"));
}

/// Rule 4: a date more than a day ahead of the agreed time does not count yet,
/// be it the value's or that of its signer's word. Without an agreed time
/// nothing new counts. What is held is not judged by the time again.
#[test]
fn what_is_dated_more_than_a_day_ahead_does_not_count_yet() {
    let person = Person::with(1);
    let by = identity(1).public_key();
    let judged = |came: &Value, held: Option<&Value>, agreed: Option<i64>| {
        judged_as(&person.key, TOKEN, came, held, agreed)
    };
    let now = Some(START as i64);
    let not_yet = |date| Judged::NotYet { date, by };

    let (at_most, ahead) = (
        dated(&person, 1, START, START + DAY),
        dated(&person, 1, START, START + DAY + 1),
    );
    assert_eq!(judged(&at_most, None, now), Judged::Later);
    assert_eq!(judged(&ahead, None, now), not_yet(START + DAY + 1));
    assert_eq!(
        judged(&ahead, Some(&at_most), now),
        not_yet(START + DAY + 1)
    );
    // It counts when its day comes.
    assert_eq!(
        judged(&ahead, Some(&at_most), Some(START as i64 + 1)),
        Judged::Later
    );
    // The largest date there is.
    let never = dated(&person, 1, START, u64::MAX);
    assert_eq!(judged(&never, None, now), not_yet(u64::MAX));
    assert_eq!(judged(&never, None, Some(i64::MAX)), not_yet(u64::MAX));

    // A word that is dated ahead would win every tie of its value's date.
    let by_its_word = dated(&person, 1, START + DAY + 1, START);
    let good = dated(&person, 1, START, START);
    assert_eq!(judged(&by_its_word, None, now), not_yet(START + DAY + 1));
    assert_eq!(
        judged(&by_its_word, Some(&good), now),
        not_yet(START + DAY + 1)
    );

    // No node has agreed to a time, or to one that is none.
    for agreed in [None, Some(-1)] {
        assert_eq!(judged(&good, None, agreed), not_yet(START));
        assert_eq!(judged(&at_most, Some(&good), agreed), not_yet(START + DAY));
    }
    // This device's clock was set back a week: what it holds stands, and what is
    // earlier is earlier. Of two that tie in both dates the one counts that
    // counts anywhere: the dates are those of what it holds.
    let back = Some((START - 7 * DAY) as i64);
    let twin = dated(&person, 2, START, START + DAY);
    for agreed in [back, None] {
        assert_eq!(judged(&at_most, Some(&at_most), agreed), Judged::NotLater);
        assert_eq!(judged(&good, Some(&at_most), agreed), Judged::NotLater);
        assert_eq!(judged(&at_most, Some(&good), agreed), not_yet(START + DAY));
        let either = [
            judged(&at_most, Some(&twin), agreed),
            judged(&twin, Some(&at_most), agreed),
        ];
        assert!(either.contains(&Judged::Later) && either.contains(&Judged::NotLater));
    }
}

/// Rule 4: an opener's record goes by the date in its word, in the same way.
#[test]
fn an_openers_record_goes_by_the_date_in_its_word() {
    let person = Person::with(1);
    let made = |date: u64, seed: u8| {
        let (opener, whose) = (identity(seed), unasked(1, SECRET_KEEPER_TPM));
        let word = Word::by(&person.phrase, date, whose, &opener.public_key());
        let name = word.entry_name(&person.key).unwrap();
        (
            name,
            Value::Other(Opener::record(&word, &opener.signed_kem_key().unwrap()).unwrap()),
        )
    };
    let (name, old) = made(START, 101);
    let (_, new) = made(START + 1, 102);
    let (_, ahead) = made(START + 2 * DAY, 103);
    let judged = |name: &str, came: &Value, held: Option<&Value>| {
        judged_as(&person.key, name, came, held, Some(START as i64))
    };
    assert_eq!(judged(&name, &old, None), Judged::Later);
    assert_eq!(judged(&name, &new, Some(&old)), Judged::Later);
    // The one from before this device was set up anew does not come back.
    assert_eq!(judged(&name, &old, Some(&new)), Judged::NotLater);
    assert_eq!(
        judged(&name, &ahead, Some(&new)),
        Judged::NotYet {
            date: START + 2 * DAY,
            by: identity(1).public_key()
        }
    );
    // In the phrase's slot it is none, nor is a delete one in its own.
    let phrase = SECRET_PHRASE_OPENER_NAME;
    assert_eq!(judged(phrase, &old, None), Judged::DoesNotStand);
    assert_eq!(
        judged(&name, &Value::Delete, Some(&old)),
        Judged::DoesNotStand
    );
}

/// Whichever order the same entries come in, the same one is held at the end:
/// ties of the date and of the word among them, one that is dated ahead, and
/// junk.
#[test]
fn the_same_one_counts_whichever_order_they_come_in() {
    let person = Person::with(1);
    let entries = [
        dated(&person, 1, START, START + 1),
        dated(&person, 2, START, START + 2),
        dated(&person, 1, START + 5, START + 2),
        dated(&person, 2, START + 5, START + 2),
        dated(&person, 3, START, START + 3 * DAY),
        Value::Delete,
    ];
    let now = Some(START as i64);
    let mut ends = std::collections::BTreeSet::new();
    let mut orders = 0;
    in_every_order(
        &mut (0..entries.len()).collect::<Vec<_>>(),
        0,
        &mut |order| {
            orders += 1;
            let mut held: Option<usize> = None;
            for n in order {
                let is_held = held.map(|n| &entries[n]);
                if judged_as(&person.key, TOKEN, &entries[*n], is_held, now) == Judged::Later {
                    held = Some(*n);
                }
            }
            ends.insert(held);
        },
    );
    assert_eq!(orders, 720);
    // One of the two that tie in all but their bytes.
    assert!(ends.len() == 1 && [Some(2), Some(3)].contains(ends.first().unwrap()));
}

fn in_every_order(of: &mut Vec<usize>, from: usize, each: &mut impl FnMut(&[usize])) {
    if from == of.len() {
        return each(of);
    }
    for with in from..of.len() {
        of.swap(from, with);
        in_every_order(of, from + 1, each);
        of.swap(from, with);
    }
}
