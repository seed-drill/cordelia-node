//! The published test vectors of the native lock's records (decision
//! 2026-12-22 (native lock), rules 1 and 3), in
//! `docs/reference/native-lock-test-vectors.json`, and the tests that hold the
//! code to them: the phrase as an opener, three openers' records, a value and a
//! removed name, and records that must be refused.
//!
//! The phrase and the two devices are those of `step4-test-vectors.json`. All of
//! it is made again when the file is read but the seals, which are random: they
//! are kept as they were published, and opened. A change here that changes the
//! rest fails a test until the file is written again, on purpose:
//!
//! ```text
//! CORDELIA_WRITE_VECTORS=1 cargo test -p cordelia-crypto native_lock_vectors
//! ```

use std::sync::OnceLock;

use serde_json::{Value as Json, json};

use cordelia_core::protocol::{
    LABEL_OPENER, LABEL_SECRET_SIGNED, SECRET_KEEPER_ENCLAVE, SECRET_KEEPER_TPM,
};

use crate::hybrid::Purpose;
use crate::identity::{NodeIdentity, verify_signature};
use crate::native_lock::{Native, NotOpened, Opener, Whose, Word};
use crate::phrase::Phrase;
use crate::vectors::{WORDS, as_written, counting, differences};

/// Where the vectors are published, from this crate.
const PUBLISHED: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../docs/reference/native-lock-test-vectors.json"
);

/// 1 October 2026, 00:00:00 UTC, and a day after.
const MADE_AT: u64 = 1_790_812_800;
const SET_AT: u64 = MADE_AT + 86_400;

const NAME: &str = "value/github-token";
const VALUE: &str = "example-token-0123456789";

fn device(seed: u8) -> NodeIdentity {
    NodeIdentity::from_seed(counting(seed)).unwrap()
}

/// Each opener, with the phrase's word for it: the phrase, the laptop with a
/// TPM, and the desktop with a Secure Enclave.
fn openers(phrase: &Phrase) -> [(NodeIdentity, Word); 3] {
    let signing = phrase.signing_key().unwrap();
    let with_word = |opener: NodeIdentity, date, whose| {
        let word = Word::by(&signing, date, whose, &opener.public_key());
        (opener, word)
    };
    let of_device = |seed, keeper| Whose::Device {
        key: device(seed).public_key(),
        keeper,
    };
    [
        with_word(phrase.opener().unwrap(), MADE_AT, Whose::ThePhrase),
        with_word(
            device(0x08),
            MADE_AT + 1,
            of_device(0x80, SECRET_KEEPER_TPM),
        ),
        with_word(
            device(0x28),
            MADE_AT + 2,
            of_device(0x60, SECRET_KEEPER_ENCLAVE),
        ),
    ]
}

/// The content of the published file, with the seals taken from `from`, or made
/// where they are not there.
fn vectors(from: &Json) -> Json {
    let phrase = Phrase::parse(WORDS).unwrap();
    let key = phrase.public_key().unwrap();
    let openers = openers(&phrase);
    let records: Vec<(String, Vec<u8>)> = openers
        .iter()
        .map(|(opener, word)| {
            let name = word.entry_name(&key).unwrap();
            (name, Opener::record(word, opener).unwrap())
        })
        .collect();
    let of_openers: Vec<Json> = openers
        .iter()
        .zip(&records)
        .map(|((opener, word), (name, record))| {
            json!({
                "name": name,
                "date": word.date(),
                "whose": hex::encode(word.whose()),
                "of": record[1 + 40],
                "keeper": word.keeper(),
                "opener_seed": hex::encode(opener.seed()),
                "opener": hex::encode(word.opener()),
                "word": hex::encode(word.to_bytes()),
                "record": hex::encode(record),
            })
        })
        .collect();

    // The value, which the laptop set for all three.
    let (laptop, word) = &openers[1];
    let name_hash = crate::sha256(NAME.as_bytes());
    let read: Vec<Opener> = records
        .iter()
        .map(|(name, record)| Opener::read(&key, name, record).unwrap())
        .collect();
    let made = Native::set(laptop, word, NAME, SET_AT, VALUE.as_bytes(), &read).unwrap();
    // Behind the 148 bytes of its head: a key, a length and a seal for each.
    let each = (made.len() - 212) / 3;
    let copies: Vec<([u8; 32], Vec<u8>)> = openers
        .iter()
        .enumerate()
        .map(|(n, (opener, _))| {
            let sealed = match from["value"]["copies"][n]["sealed"].as_str() {
                Some(hex) => hex::decode(hex).unwrap(),
                None => made[148 + n * each + 34..148 + (n + 1) * each].to_vec(),
            };
            (opener.public_key(), sealed)
        })
        .collect();
    let value = Native::signed(laptop, word, &name_hash, SET_AT, &copies).unwrap();
    let of_copies: Vec<Json> = copies
        .iter()
        .map(|(to, sealed)| {
            json!({
                "to": hex::encode(to),
                "purpose": hex::encode(Purpose::secret_value(to, &name_hash).as_bytes()),
                "sealed": hex::encode(sealed),
            })
        })
        .collect();
    let removed = Native::removed(laptop, word, NAME, SET_AT + 1).unwrap();

    // What does not stand.
    let refused = |why: &str, name: &str, record: &[u8]| json!({ "why": why, "name": name, "record": hex::encode(record) });
    let stranger = device(0x48);
    let theirs = device(0x58);
    let own_word = Word::by(
        &theirs,
        MADE_AT,
        Whose::Device {
            key: device(0x80).public_key(),
            keeper: SECRET_KEEPER_TPM,
        },
        &stranger.public_key(),
    );
    let by_the_stranger = Native::removed(&stranger, &own_word, NAME, SET_AT).unwrap();
    // The record without its signature, signed anew by `by`.
    let signed_by = |by: &NodeIdentity, said: &[u8]| {
        let signature = by.sign(&[LABEL_SECRET_SIGNED, &name_hash, said].concat());
        [said, &signature].concat()
    };
    let said = &removed[..removed.len() - 64];
    let mut later = said.to_vec();
    later[0] = 2;
    let refused = vec![
        refused(
            "the record is that of value, which was made for another name",
            "value/gitlab-token",
            &value,
        ),
        refused(
            "the laptop's word names the laptop's slot",
            "opener/phrase",
            &records[1].1,
        ),
        refused(
            "another phrase signed the word",
            &records[1].0,
            &Opener::record(&own_word, &stranger).unwrap(),
        ),
        refused(
            "another phrase signed the writer's word",
            NAME,
            &by_the_stranger,
        ),
        refused(
            "the word is the laptop's, and another key signed the record",
            NAME,
            &signed_by(&stranger, said),
        ),
        refused(
            "the form is 2, and the laptop's opener signed it",
            NAME,
            &signed_by(laptop, &later),
        ),
        refused(
            "a byte follows the last copy, and the laptop's opener signed it",
            NAME,
            &signed_by(laptop, &[said, &[0]].concat()),
        ),
    ];

    json!({
        "about": "Test vectors for the native lock's records (decision 2026-12-22 (native lock), \
                  rules 1 and 3; data-formats.md section 9.14): the recovery phrase as an opener, \
                  the records of three openers, the record of a value that the laptop set for \
                  them, and the record of the same name after it was removed. Bytes are in hex. \
                  The phrase, the desktop and the laptop are those of step4-test-vectors.json. An \
                  opener's seed is an Ed25519 seed. The phrase's signing key signs word_label and \
                  then the first 74 bytes of a word. The writer's opener signs record_label, \
                  name_hash and then the record up to its signature. A sealed copy is a hybrid \
                  seal of the value for the purpose beside it (encryption-test-vectors.md has one \
                  with its randomness). Each of refused does not stand under its name, and why \
                  says what is wrong with it. This file is written by \
                  crates/cordelia-crypto/src/native_lock_vectors.rs, and tests there check the \
                  code against it.",
        "word_label": std::str::from_utf8(LABEL_OPENER).unwrap(),
        "record_label": std::str::from_utf8(LABEL_SECRET_SIGNED).unwrap(),
        "phrase": {
            "words": WORDS,
            "public_key": hex::encode(key),
            "opener_seed": hex::encode(phrase.opener().unwrap().seed()),
        },
        "openers": of_openers,
        "value": {
            "name": NAME,
            "name_hash": hex::encode(name_hash),
            "date": SET_AT,
            "value": VALUE,
            "copies": of_copies,
            "record": hex::encode(&value),
        },
        "removed": {
            "name": NAME,
            "date": SET_AT + 1,
            "record": hex::encode(&removed),
        },
        "refused": refused,
    })
}

/// The published file, read once for the tests here. It is written first where
/// that was asked for, and keeps the seals in it.
fn published() -> &'static str {
    static READ: OnceLock<String> = OnceLock::new();
    READ.get_or_init(|| {
        if std::env::var_os("CORDELIA_WRITE_VECTORS").is_some() {
            let kept = std::fs::read_to_string(PUBLISHED)
                .ok()
                .and_then(|read| serde_json::from_str(&read).ok())
                .unwrap_or(Json::Null);
            std::fs::write(PUBLISHED, as_written(&vectors(&kept))).unwrap();
        }
        std::fs::read_to_string(PUBLISHED)
            .unwrap_or_else(|e| panic!("{PUBLISHED} cannot be read: {e}"))
    })
}

fn file() -> Json {
    serde_json::from_str(published()).unwrap()
}

fn bytes(from: &Json) -> Vec<u8> {
    hex::decode(from.as_str().unwrap()).unwrap()
}

fn array<const N: usize>(from: &Json) -> [u8; N] {
    bytes(from).try_into().unwrap()
}

/// The code gives the published vectors, each of them, and the file is as the
/// helper writes it. What is random in it is the file's own.
#[test]
fn the_code_gives_the_published_native_lock_vectors() {
    let read = file();
    let made = vectors(&read);
    let mut differ = Vec::new();
    differences("", &made, &read, &mut differ);
    assert!(
        differ.is_empty(),
        "the code no longer gives the published vectors at: {differ:?}"
    );
    assert_eq!(
        as_written(&made),
        published(),
        "not as the helper writes it"
    );
}

/// Each record, from the file's own fields by the published form alone: every
/// field at its place, and each signature. And the code reads it, and each
/// opener opens the value.
#[test]
fn the_native_lock_records_are_as_published() {
    let file = file();
    let phrase = Phrase::parse(file["phrase"]["words"].as_str().unwrap()).unwrap();
    let key: [u8; 32] = array(&file["phrase"]["public_key"]);
    assert_eq!(key, phrase.public_key().unwrap());
    let seed = crate::hkdf_sha256_of(&[0x7f; 16], &[], b"cordelia v2 phrase opener").unwrap();
    assert_eq!(bytes(&file["phrase"]["opener_seed"]), seed);

    // The openers: the word, and the ML-KEM key that the opener signed.
    let openers = file["openers"].as_array().unwrap();
    assert_eq!(openers.len(), 3);
    assert_eq!(bytes(&openers[0]["opener_seed"]), seed);
    let mut seeds = Vec::new();
    for (n, opener) in openers.iter().enumerate() {
        let word = bytes(&opener["word"]);
        let said = [
            &opener["date"].as_u64().unwrap().to_be_bytes()[..],
            &bytes(&opener["whose"]),
            &[
                if n == 0 { 2 } else { 1 },
                [3, 1, 2][n], // the phrase, a TPM, a Secure Enclave
            ],
            &bytes(&opener["opener"]),
        ]
        .concat();
        assert_eq!((said.len(), word.len()), (74, 138));
        assert_eq!(word[..74], said);
        assert_eq!(opener["of"], word[40]);
        assert_eq!(opener["keeper"], word[41]);
        let signed = [b"cordelia v2 opener", &said[..]].concat();
        let signature = word[74..].try_into().unwrap();
        assert!(verify_signature(&key, &signed, &signature));

        let seed = NodeIdentity::from_seed(array(&opener["opener_seed"])).unwrap();
        assert_eq!(bytes(&opener["opener"]), seed.public_key());
        let kem = seed.signed_kem_key().unwrap().to_bytes();
        let record = bytes(&opener["record"]);
        assert_eq!(record, [&[1][..], &word, &kem].concat());
        assert_eq!(record.len(), 1388);

        let name = opener["name"].as_str().unwrap();
        let whose = array(&opener["whose"]);
        match n {
            0 => assert_eq!((name, whose), ("opener/phrase", key)),
            _ => {
                let written = crate::bech32::encode_public_key(&whose).unwrap();
                assert_eq!(name, format!("opener/{written}"));
            }
        }
        let read = Opener::read(&key, name, &record).unwrap();
        assert_eq!(read.is_the_phrase(), n == 0);
        seeds.push(seed);
    }

    // The value: the laptop's word, the date, each copy, and the signature.
    let vector = &file["value"];
    let name = vector["name"].as_str().unwrap();
    let name_hash = crate::sha256(name.as_bytes());
    assert_eq!(bytes(&vector["name_hash"]), name_hash);
    let mut said = [&[1][..], &bytes(&openers[1]["word"])].concat();
    said.extend(vector["date"].as_u64().unwrap().to_be_bytes());
    let copies = vector["copies"].as_array().unwrap();
    said.push(copies.len() as u8);
    for copy in copies {
        let (to, sealed) = (bytes(&copy["to"]), bytes(&copy["sealed"]));
        let purpose = [b"cordelia v2 secret value", &to[..], &name_hash].concat();
        assert_eq!(bytes(&copy["purpose"]), purpose);
        said.extend(to);
        said.extend((sealed.len() as u16).to_be_bytes());
        said.extend(sealed);
    }
    let record = bytes(&vector["record"]);
    let (unsigned, signature) = record.split_last_chunk::<64>().unwrap();
    assert_eq!(unsigned, said);
    let laptop = seeds[1].public_key();
    let signs = |said: &[u8], signature: &[u8; 64]| {
        let signed = [b"cordelia v2 secret signed", &name_hash[..], said].concat();
        verify_signature(&laptop, &signed, signature)
    };
    assert!(signs(&said, signature));
    let read = Native::read(&key, name, &record).unwrap();
    for seed in &seeds {
        let opened = read.open(seed).unwrap();
        assert_eq!(opened[..], *vector["value"].as_str().unwrap().as_bytes());
    }
    assert_eq!(read.open(&device(0x80)), Err(NotOpened::NoCopy));

    // The same name, removed: the same head, a later date, and no copy.
    let vector = &file["removed"];
    let record = bytes(&vector["record"]);
    let mut gone = said[..139].to_vec();
    gone.extend(vector["date"].as_u64().unwrap().to_be_bytes());
    gone.push(0);
    let (unsigned, signature) = record.split_last_chunk::<64>().unwrap();
    assert_eq!((record.len(), unsigned), (212, &gone[..]));
    assert!(signs(&gone, signature));
    assert!(Native::read(&key, name, &record).unwrap().is_removed());

    // What must be refused.
    let refused = file["refused"].as_array().unwrap();
    assert_eq!(refused.len(), 7);
    for vector in refused {
        let (name, record) = (vector["name"].as_str().unwrap(), bytes(&vector["record"]));
        assert!(Native::read(&key, name, &record).is_none(), "{vector}");
        assert!(Opener::read(&key, name, &record).is_none(), "{vector}");
    }
}
