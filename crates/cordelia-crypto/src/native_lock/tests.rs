use super::*;
use crate::phrase::Phrase;
use crate::vectors::WORDS;
use cordelia_core::protocol::{
    SECRET_KEEPER_ENCLAVE, SECRET_KEEPER_TPM, SECRET_NATIVE_RECORD_MAX_BYTES,
    SECRET_OPENER_RECORD_BYTES,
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
                (name, Opener::record(word, opener).unwrap())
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
    let whose = Whose::Device {
        key: identity(n).public_key(),
        keeper: SECRET_KEEPER_TPM,
    };
    Word::by(phrase, START + u64::from(n), whose, &opener.public_key())
}

/// `said` as the record of a value under `name`, truly signed by `writer`.
fn truly_signed(writer: &NodeIdentity, name: &str, said: Vec<u8>) -> Vec<u8> {
    let signature = writer.sign(&bound_to(&crate::sha256(name.as_bytes()), &said));
    [said, signature.to_vec()].concat()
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
/// word names, and nothing else does.
#[test]
fn only_the_phrase_makes_an_opener_and_each_in_its_own_slot() {
    let person = Person::with(2);
    let records = person.records();
    assert_eq!(records[0].0, "opener/phrase");
    let laptop = encode_public_key(&identity(1).public_key()).unwrap();
    assert_eq!(records[1].0, format!("opener/{laptop}"));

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
        let forged = Opener::record(&of_device(&other, 1, &opener), &opener).unwrap();
        assert!(read(&records[1].0, &forged).is_none());
    }
    // The same record stands for whoever follows that other phrase.
    let (other, opener) = (identity(50), identity(101));
    let theirs = Opener::record(&of_device(&other, 1, &opener), &opener).unwrap();
    assert!(Opener::read(&other.public_key(), &records[1].0, &theirs).is_some());
    // A true word beside another key's ML-KEM key.
    let word = &person.of_a_device[0].1;
    let theirs = identity(102).signed_kem_key().unwrap().to_bytes();
    let mixed = [&[SECRET_FORM_OPENER][..], &word.to_bytes(), &theirs].concat();
    assert!(read(&records[1].0, &mixed).is_none());
    assert!(Opener::record(word, &identity(102)).is_err());
    // Of a form that this version does not know.
    let mut later = records[1].1.clone();
    later[0] = 2;
    assert!(read(&records[1].0, &later).is_none());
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

/// Rule 3: a kind, and a keeper, that this version does not know are an
/// opener's all the same. The phrase has signed for them, and an older device
/// that refused one would refuse its values too.
#[test]
fn an_opener_of_a_kind_that_is_not_known_is_an_opener() {
    let person = Person::with(1);
    for (of, keeper) in [(2, 9), (9, 1), (0, 0), (1, 200)] {
        let (key, seed) = (identity(7), identity(8));
        let mut word = Word {
            date: START,
            whose: key.public_key(),
            of,
            keeper,
            opener: seed.public_key(),
            signature: [0; 64],
        };
        word.signature = person.phrase.sign(&word.signed());
        let name = word.entry_name(&person.key).unwrap();
        let record = Opener::record(&word, &seed).unwrap();
        let opener = Opener::read(&person.key, &name, &record).unwrap();
        // Only one that is a device's goes with a device.
        let device = (of == SECRET_OPENER_OF_A_DEVICE).then_some(key.public_key());
        assert_eq!(opener.word().device().copied(), device);
        assert_eq!(opener.word().keeper(), keeper);

        // And a value that it wrote stands.
        let value = Native::removed(&seed, &word, TOKEN, START).unwrap();
        assert_eq!(person.reads(TOKEN, &value).unwrap().writer(), &word);
    }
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

    let whose = Whose::Device {
        key: identity(1).public_key(),
        keeper: SECRET_KEEPER_TPM,
    };
    let word = Word::by(&person.phrase, START, whose, &small);
    let said = [
        &[SECRET_FORM_NATIVE][..],
        &word.to_bytes(),
        &START.to_be_bytes(),
        &[0],
    ];
    let record = [&said.concat()[..], &by_anybody].concat();
    assert!(person.reads(TOKEN, &record).is_none());
}

// ── A value's record ─────────────────────────────────────────────────

/// Rule 1: each opener that a value is sealed to opens it, and nobody else. It
/// says who wrote it and when.
#[test]
fn a_value_opens_for_each_of_its_openers_and_for_nobody_else() {
    let person = Person::with(3);
    let record = person.value(3);
    // The phrase, the laptop and the desktop: 212 bytes, and for each 1,182
    // and the value.
    assert_eq!(record.len(), 212 + 3 * (1182 + VALUE.len()));
    let value = person.reads(TOKEN, &record).unwrap();
    assert_eq!((value.date(), value.is_removed()), (START, false));
    assert_eq!(value.writer(), &person.of_a_device[0].1);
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

    // A copy that a writer sealed for another name, or to another opener,
    // under this one's key.
    let (writer, word) = &person.of_a_device[0];
    let hash = crate::sha256(TOKEN.as_bytes());
    let (to, own) = (&person.openers(1)[0], phrase.public_key());
    for purpose in [
        Purpose::secret_value(&own, &crate::sha256(b"value/other")),
        Purpose::secret_value(&writer.public_key(), &hash),
    ] {
        let sealed = hybrid::seal(&to.x25519, &to.kem, &purpose, VALUE).unwrap();
        let record = Native::signed(writer, word, &hash, START, &[(own, sealed)]).unwrap();
        let value = person.reads(TOKEN, &record).unwrap();
        assert_eq!(value.open(phrase), Err(NotOpened::DidNotOpen));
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
        let hash = crate::sha256(name.as_bytes());
        let record = Native::signed(writer, word, &hash, START, &[]).unwrap();
        assert!(person.reads(name, &record).is_none(), "{name}");
        assert!(Native::removed(writer, word, name, START).is_err());
    }
}

#[test]
fn a_value_that_is_changed_anywhere_does_not_stand() {
    let person = Person::with(1);
    let (writer, word) = &person.of_a_device[0];
    let removed = Native::removed(writer, word, TOKEN, START).unwrap();
    assert_eq!(removed.len(), 212);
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
    let head = |word: &Word| {
        [
            &[SECRET_FORM_NATIVE][..],
            &word.to_bytes(),
            &START.to_be_bytes(),
            &[0],
        ]
        .concat()
    };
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

/// Every count and length of a record is held to its bound, also where an
/// opener truly signed it.
#[test]
fn a_count_or_a_length_past_its_bound_does_not_stand() {
    let person = Person::with(1);
    let (writer, word) = &person.of_a_device[0];
    let copy = |to: u8, said: usize, bytes: usize| {
        let length = u16::try_from(said).unwrap().to_be_bytes();
        [&[to; 32][..], &length, &vec![7; bytes]].concat()
    };
    let stands = |count: u8, copies: &[Vec<u8>]| {
        let said = [
            &[SECRET_FORM_NATIVE][..],
            &word.to_bytes(),
            &START.to_be_bytes(),
            &[count],
            &copies.concat(),
        ]
        .concat();
        let record = truly_signed(writer, TOKEN, said);
        person.reads(TOKEN, &record).is_some()
    };
    let (least, most) = (HYBRID_SEAL_OVERHEAD_BYTES + 1, COPY_MAX_BYTES);
    let of = |count: u8| {
        (0..count)
            .map(|to| copy(to, least, least))
            .collect::<Vec<_>>()
    };

    // As many openers as there can be, and one more.
    assert!(stands(0, &[]) && stands(1, &of(1)) && stands(8, &of(8)));
    assert!(!stands(9, &of(9)) && !stands(255, &of(8)));
    // A count that is not the copies'.
    assert!(!stands(2, &of(1)) && !stands(1, &of(2)) && !stands(0, &of(1)));
    // One opener twice.
    assert!(!stands(2, &[copy(1, least, least), copy(1, least, least)]));
    // A copy of nothing, of a value over its most, and of both ends.
    assert!(stands(1, &[copy(1, most, most)]));
    for length in [0, 1, least - 1, most + 1] {
        assert!(!stands(1, &[copy(1, length, length)]), "{length}");
    }
    // A length that is not the copy's.
    for (said, bytes) in [(least + 1, least), (least, least + 1), (most, least)] {
        assert!(!stands(1, &[copy(1, said, bytes)]), "{said}, {bytes}");
    }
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

    // The most of everything stands, and is as long as the constant says.
    let largest = set(&[7; 4096], &all[..8]).unwrap();
    assert_eq!(largest.len(), SECRET_NATIVE_RECORD_MAX_BYTES);
    let value = person.reads(TOKEN, &largest).unwrap();
    assert_eq!(value.open(&person.of_the_phrase.0).unwrap()[..], [7; 4096]);
    assert_eq!(set(b"x", &all[..1]).unwrap().len(), 212 + 1183);
}

// ── The judge ────────────────────────────────────────────────────────

/// A removed name's record, dated `date`, by device `by` with a word dated
/// `word`: the smallest record that has every date.
fn dated(person: &Person, by: u8, word: u64, date: u64) -> Value {
    let opener = identity(100 + by);
    let whose = Whose::Device {
        key: identity(by).public_key(),
        keeper: SECRET_KEEPER_ENCLAVE,
    };
    let word = Word::by(&person.phrase, word, whose, &opener.public_key());
    Value::Other(Native::removed(&opener, &word, TOKEN, date).unwrap())
}

/// Rule 4, each case: the date, then the writer's word, then the revision, and
/// then the bytes.
#[test]
fn the_later_of_two_values_counts_whatever_its_revision() {
    let person = Person::with(1);
    let now = Some((START + 100) as i64);
    let judged = |came: (&Value, u64), held: Option<(&Value, u64)>| {
        let at = |(value, rev)| At { value, rev };
        judge(&person.key, TOKEN, at(came), held.map(at), now)
    };
    let (old, new) = (
        &dated(&person, 1, START, START + 1),
        &dated(&person, 2, START, START + 2),
    );
    assert_eq!(judged((old, 1), None), Judged::Later);
    // By the date, above and below.
    for (one, other) in [(1, 1), (1, 9), (9, 1)] {
        assert_eq!(judged((new, one), Some((old, other))), Judged::Later);
        assert_eq!(judged((old, one), Some((new, other))), Judged::NotLater);
    }
    // Of one date, by the writer's word, above and below: what a `setup` sealed
    // again counts over the seal from before it.
    let again = &dated(&person, 2, START + 5, START + 1);
    for (one, other) in [(1, 1), (1, 9), (9, 1)] {
        assert_eq!(judged((again, one), Some((old, other))), Judged::Later);
        assert_eq!(judged((old, one), Some((again, other))), Judged::NotLater);
        // And it gives way to a value that was set meanwhile.
        assert_eq!(judged((new, one), Some((again, other))), Judged::Later);
        assert_eq!(judged((again, one), Some((new, other))), Judged::NotLater);
    }
    // Of one date and one word's date, by the revision, and then one of the two
    // on every device.
    let (one, two) = (
        &dated(&person, 1, START, START + 1),
        &dated(&person, 2, START, START + 1),
    );
    assert_eq!(judged((one, 2), Some((two, 1))), Judged::Later);
    assert_eq!(judged((one, 1), Some((two, 2))), Judged::NotLater);
    let either = [
        judged((one, 3), Some((two, 3))),
        judged((two, 3), Some((one, 3))),
    ];
    assert!(either.contains(&Judged::Later) && either.contains(&Judged::NotLater));
    // The very one that is held: only a higher revision of it is news.
    assert_eq!(judged((one, 3), Some((one, 3))), Judged::NotLater);
    assert_eq!(judged((one, 2), Some((one, 3))), Judged::NotLater);
    assert_eq!(judged((one, 4), Some((one, 3))), Judged::Later);
}

/// Rule 4: what no opener signed does not stand, above or below what is held,
/// or where nothing is: an ordinary delete and a text among it.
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
    let held = At {
        value: &good,
        rev: 5,
    };
    for value in &junk {
        for rev in [1, 5, 9] {
            let came = At { value, rev };
            for held in [None, Some(held)] {
                let judged = judge(&person.key, TOKEN, came, held, now);
                assert_eq!(judged, Judged::DoesNotStand, "{value:?} at {rev}");
            }
        }
        // What is held and does not stand holds nothing back.
        let above = At { value, rev: 9 };
        assert_eq!(
            judge(&person.key, TOKEN, held, Some(above), now),
            Judged::Later
        );
    }
    // Another phrase's device judges none of it as its own.
    let other = identity(50).public_key();
    assert_eq!(judge(&other, TOKEN, held, None, now), Judged::DoesNotStand);
    // A name that is not the judge's.
    for name in ["github-token", "device/x", "done/x", "value", "opener"] {
        assert!(!is_judged(name));
        assert_eq!(
            judge(&person.key, name, held, None, now),
            Judged::DoesNotStand
        );
    }
    assert!(is_judged(TOKEN) && is_judged("opener/phrase") && is_judged("value/Not One"));
}

/// Rule 4: a date more than a day ahead of the agreed time does not count yet,
/// be it the value's or that of its writer's word. Without an agreed time
/// nothing new counts. What is held is not judged by the time again.
#[test]
fn what_is_dated_more_than_a_day_ahead_does_not_count_yet() {
    let person = Person::with(1);
    let by = identity(1).public_key();
    let judged = |came: &Value, held: Option<&Value>, agreed: Option<i64>| {
        let at = |value, rev| At { value, rev };
        let held = held.map(|value| at(value, 1));
        judge(&person.key, TOKEN, at(came, 2), held, agreed)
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
    // This device's clock was set back a week: what it holds stands, and so
    // does the same one at a higher revision, and what is earlier is earlier.
    let back = Some((START - 7 * DAY) as i64);
    for agreed in [back, None] {
        assert_eq!(judged(&at_most, Some(&at_most), agreed), Judged::Later);
        assert_eq!(judged(&good, Some(&at_most), agreed), Judged::NotLater);
        assert_eq!(judged(&at_most, Some(&good), agreed), not_yet(START + DAY));
    }
}

/// Rule 4: an opener's record goes by the date in its word, in the same way.
#[test]
fn an_openers_record_goes_by_the_date_in_its_word() {
    let person = Person::with(1);
    let made = |date: u64, seed: u8| {
        let opener = identity(seed);
        let whose = Whose::Device {
            key: identity(1).public_key(),
            keeper: SECRET_KEEPER_TPM,
        };
        let word = Word::by(&person.phrase, date, whose, &opener.public_key());
        let name = word.entry_name(&person.key).unwrap();
        (name, Value::Other(Opener::record(&word, &opener).unwrap()))
    };
    let (name, old) = made(START, 101);
    let (_, new) = made(START + 1, 102);
    let (_, ahead) = made(START + 2 * DAY, 103);
    let judged = |name: &str, came: (&Value, u64), held: Option<(&Value, u64)>| {
        let at = |(value, rev)| At { value, rev };
        let now = Some(START as i64);
        judge(&person.key, name, at(came), held.map(at), now)
    };
    assert_eq!(judged(&name, (&old, 1), None), Judged::Later);
    assert_eq!(judged(&name, (&new, 1), Some((&old, 9))), Judged::Later);
    // The one from before this device was set up anew does not come back.
    assert_eq!(judged(&name, (&old, 9), Some((&new, 1))), Judged::NotLater);
    assert_eq!(
        judged(&name, (&ahead, 9), Some((&new, 1))),
        Judged::NotYet {
            date: START + 2 * DAY,
            by: identity(1).public_key()
        }
    );
    // In the phrase's slot it is none, nor is a delete one in its own.
    let phrase = SECRET_PHRASE_OPENER_NAME;
    assert_eq!(judged(phrase, (&old, 1), None), Judged::DoesNotStand);
    assert_eq!(
        judged(&name, (&Value::Delete, 9), Some((&old, 1))),
        Judged::DoesNotStand
    );
}

/// Whichever order the same entries come in, the same one is held at the end:
/// ties of the date, of the word and of the revision among them, and junk.
#[test]
fn the_same_one_counts_whichever_order_they_come_in() {
    let person = Person::with(1);
    let entries = [
        (dated(&person, 1, START, START + 1), 9),
        (dated(&person, 2, START, START + 2), 3),
        (dated(&person, 1, START + 5, START + 2), 2),
        (dated(&person, 2, START + 5, START + 2), 2),
        (dated(&person, 3, START + 5, START + 2), 1),
        (dated(&person, 3, START, START + 3 * DAY), 8),
        (Value::Delete, 10),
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
                let at = |n: usize| At {
                    value: &entries[n].0,
                    rev: entries[n].1,
                };
                if judge(&person.key, TOKEN, at(*n), held.map(at), now) == Judged::Later {
                    held = Some(*n);
                }
            }
            ends.insert(held);
        },
    );
    assert_eq!(orders, 5040);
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
