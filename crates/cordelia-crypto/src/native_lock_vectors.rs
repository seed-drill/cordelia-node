//! The published test vectors of the native lock's records (decision
//! 2026-12-22 (native lock), rules 1 and 3), in
//! `docs/reference/native-lock-test-vectors.json`, and the tests that hold the
//! code to them: the phrase as an opener, three openers' records and one that is
//! gone, a value, the same one sealed again by the phrase, a removed name, and records
//! that must be refused.
//!
//! The phrase and the two devices are those of `step4-test-vectors.json`. All of
//! it is made again when the file is read but the values' keys and the seals, which
//! are random: they are kept as they were published, and opened. A change here that changes the
//! rest fails a test until the file is written again, on purpose:
//!
//! ```text
//! CORDELIA_WRITE_VECTORS=1 cargo test -p cordelia-crypto native_lock_vectors
//! ```

use std::sync::OnceLock;

use serde_json::{Value as Json, json};

use cordelia_core::protocol::{
    LABEL_OPENER, LABEL_SECRET_HASH, LABEL_SECRET_SIGNED, LABEL_SECRET_VALUE,
    SECRET_KEEPER_ENCLAVE, SECRET_KEEPER_TPM,
};

use crate::entry::Value;
use crate::hybrid::{self, Purpose};
use crate::identity::{NodeIdentity, verify_signature};
use crate::native_lock::{Native, NotOpened, Opener, Stands, What, Whose, Word};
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

/// How long a record is up to its value, and one copy at its end.
const ABOVE: usize = 213;
const COPY: usize = 1212;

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

/// One value's record: `made`, with what is random in it as `from` has it, where it
/// has it: the value's key, the seal of the value, and the key's for each opener.
fn a_value(from: &Json, made: &[u8], signer: &NodeIdentity, openers: &[NodeIdentity]) -> Json {
    let name_hash = crate::sha256(NAME.as_bytes());
    let (made, _) = made.split_last_chunk::<64>().unwrap();
    let at = made.len() - openers.len() * COPY;
    let sealed_to = |n: usize| &made[at + n * COPY + 32..at + (n + 1) * COPY];
    let kept = |field: &Json, made: &[u8]| match field.as_str() {
        Some(hex) => hex::decode(hex).unwrap(),
        None => made.to_vec(),
    };
    let copies: Vec<Vec<u8>> = (0..openers.len())
        .map(|n| kept(&from["copies"][n]["sealed"], sealed_to(n)))
        .collect();
    let purpose = |to: &NodeIdentity| Purpose::secret_key(&to.public_key(), &name_hash);
    let key = {
        let (kem, x25519) = (openers[0].kem_secret_key(), openers[0].x25519_private_key());
        hybrid::open(&x25519, &kem.unwrap(), &purpose(&openers[0]), &copies[0]).unwrap()
    };
    let sealed = kept(&from["sealed"], &made[ABOVE..at]);
    let mut record = made[..ABOVE - 32].to_vec();
    let hash = crate::sha256(&[LABEL_SECRET_HASH, &key, VALUE.as_bytes()].concat());
    record.extend(hash);
    record.extend(&sealed);
    for (to, copy) in openers.iter().zip(&copies) {
        record.extend(to.public_key());
        record.extend(copy);
    }
    record.extend(signer.sign(&[LABEL_SECRET_SIGNED, &name_hash, &record].concat()));
    let of_copies: Vec<Json> = openers
        .iter()
        .zip(&copies)
        .map(|(to, sealed)| {
            json!({
                "to": hex::encode(to.public_key()),
                "purpose": hex::encode(purpose(to).as_bytes()),
                "sealed": hex::encode(sealed),
            })
        })
        .collect();
    json!({
        "name": NAME,
        "name_hash": hex::encode(name_hash),
        "set_by": hex::encode(&made[139..171]),
        "asks": made[171],
        "date": SET_AT,
        "value": VALUE,
        "key": hex::encode(&key),
        "hash": hex::encode(hash),
        "sealed": hex::encode(sealed),
        "copies": of_copies,
        "record": hex::encode(&record),
    })
}

/// The content of the published file, with what is random taken from `from`, or made
/// where it is not there.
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

    // The value, which the laptop set for the phrase and itself.
    let (laptop, word) = &openers[1];
    let name_hash = crate::sha256(NAME.as_bytes());
    let read: Vec<Opener> = records
        .iter()
        .map(|(name, record)| Opener::read(&key, name, record).unwrap())
        .collect();
    let to: Vec<NodeIdentity> = openers
        .iter()
        .map(|(opener, _)| NodeIdentity::from_seed(*opener.seed()).unwrap())
        .collect();
    let made = Native::set(laptop, word, NAME, SET_AT, VALUE.as_bytes(), &read[..2]).unwrap();
    let value = a_value(&from["value"], &made, laptop, &to[..2]);
    let record = bytes(&value["record"]);
    // And as `setup` on the desktop sealed it again, for all three.
    let signing = phrase.signing_key().unwrap();
    let (opener, _) = &openers[0];
    let later = Word::by(
        &signing,
        MADE_AT + 90_000,
        Whose::ThePhrase,
        &opener.public_key(),
    );
    let made = Native::read(&key, NAME, &record)
        .unwrap()
        .sealed_again(opener, &later, NAME, &read)
        .unwrap();
    let sealed_again = a_value(&from["sealed_again"], &made, opener, &to);
    let removed = Native::removed(laptop, word, NAME, SET_AT + 1).unwrap();
    // The desktop's opener is gone.
    let gone = openers[2].1.gone(&signing, MADE_AT + 100_000);
    let of_the_gone = json!({
        "name": records[2].0,
        "date": gone.date(),
        "record": hex::encode(gone.gone_record()),
    });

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
    let changed = |at: usize, to: u8| {
        let mut said = said.to_vec();
        said[at] = to;
        said
    };
    // Under a word that says that the laptop's opener is gone.
    let mut by_the_gone = said.to_vec();
    let its_last = word.gone(&signing, MADE_AT + 100_000);
    by_the_gone[1..139].copy_from_slice(&its_last.to_bytes());
    let mut by_another = said.to_vec();
    by_another[139..171].copy_from_slice(&device(0x60).public_key());
    let refused = vec![
        refused(
            "the record is that of value, which was made for another name",
            "value/gitlab-token",
            &record,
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
            &signed_by(laptop, &changed(0, 2)),
        ),
        refused(
            "the desktop is said to have set it, and the laptop's opener signed it",
            NAME,
            &signed_by(laptop, &by_another),
        ),
        refused(
            "it asks for 0, and the laptop's opener signed it",
            NAME,
            &signed_by(laptop, &changed(171, 0)),
        ),
        refused(
            "it asks for 2, and the laptop's opener, which a TPM keeps, signed it",
            NAME,
            &signed_by(laptop, &changed(171, 2)),
        ),
        refused(
            "the word says that the laptop's opener is gone, and that opener signed it",
            NAME,
            &signed_by(laptop, &by_the_gone),
        ),
        refused(
            "the word says that the opener is gone, and its ML-KEM key follows",
            &records[2].0,
            &[&gone.gone_record(), &records[2].1[139..]].concat(),
        ),
        refused(
            "the word is of an opener that counts, and no ML-KEM key follows",
            &records[1].0,
            &word.gone_record(),
        ),
        refused(
            "a byte follows the count of a removed name, and the laptop's opener signed it",
            NAME,
            &signed_by(laptop, &[said, &[0]].concat()),
        ),
    ];

    json!({
        "about": "Test vectors for the native lock's records (decision 2026-12-22 (native lock), \
                  rules 1 and 3; data-formats.md section 9.14): the recovery phrase as an opener, \
                  the records of three openers, the record of a value that the laptop set for \
                  the phrase and itself, that value as the phrase sealed it again for all three \
                  (its key, its hash and set_by stay, and the nonce is another), the record of \
                  the same name after it was removed, and the record that the desktop's opener is \
                  gone. Bytes are in hex. \
                  The phrase, the desktop and the laptop are those of step4-test-vectors.json. An \
                  opener's seed is an Ed25519 seed. The phrase's signing key signs word_label and \
                  then the first 74 bytes of a word. The opener signs record_label, name_hash and \
                  then the record up to its signature. The hash is the SHA-256 of hash_label, key \
                  and the value. The value is sealed under key (AES-256-GCM: \
                  a nonce of 12 bytes, the ciphertext and a tag of 16), bound to value_label, \
                  name_hash and the first 213 bytes of the record. A sealed copy is a hybrid seal \
                  of key for the purpose beside it (encryption-test-vectors.md has one with its \
                  randomness). Each of refused does not stand under its name, and why \
                  says what is wrong with it. This file is written by \
                  crates/cordelia-crypto/src/native_lock_vectors.rs, and tests there check the \
                  code against it.",
        "word_label": std::str::from_utf8(LABEL_OPENER).unwrap(),
        "record_label": std::str::from_utf8(LABEL_SECRET_SIGNED).unwrap(),
        "value_label": std::str::from_utf8(LABEL_SECRET_VALUE).unwrap(),
        "hash_label": std::str::from_utf8(LABEL_SECRET_HASH).unwrap(),
        "phrase": {
            "words": WORDS,
            "public_key": hex::encode(key),
            "opener_seed": hex::encode(phrase.opener().unwrap().seed()),
        },
        "openers": of_openers,
        "value": value,
        "sealed_again": sealed_again,
        "gone": of_the_gone,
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

    // Each value: who signed it, who set it, what it asks, the date, the key's hash,
    // the value, each copy, and the signature.
    let laptop = array::<32>(&openers[1]["whose"]);
    let name_hash = crate::sha256(NAME.as_bytes());
    let signs = |by: &NodeIdentity, said: &[u8], signature: &[u8; 64]| {
        let signed = [b"cordelia v2 secret signed", &name_hash[..], said].concat();
        verify_signature(&by.public_key(), &signed, signature)
    };
    for (vector, by, count) in [("value", 1, 2), ("sealed_again", 0, 3)] {
        let vector = &file[vector];
        assert_eq!(vector["name"], NAME);
        assert_eq!(bytes(&vector["name_hash"]), name_hash);
        assert_eq!(array::<32>(&vector["set_by"]), laptop);
        let record = bytes(&vector["record"]);
        // The phrase gave itself a new word when it sealed the value again.
        let word = &record[1..139];
        assert_eq!(word == bytes(&openers[by]["word"]), by == 1);
        let (value_key, sealed) = (array::<32>(&vector["key"]), bytes(&vector["sealed"]));
        let mut said = [&[1][..], word, &laptop, &[1]].concat();
        said.extend(vector["date"].as_u64().unwrap().to_be_bytes());
        said.push(count);
        let both = [b"cordelia v2 secret hash", &value_key[..], VALUE.as_bytes()].concat();
        said.extend(crate::sha256(&both));
        assert_eq!(bytes(&vector["hash"]), said[181..]);
        assert_eq!(said.len(), ABOVE);
        let bound = [b"cordelia v2 secret value", &name_hash[..], &said].concat();
        let value = crate::item_decrypt(&value_key, &sealed, &bound).unwrap();
        assert_eq!(value[..], *vector["value"].as_str().unwrap().as_bytes());
        said.extend(sealed);
        let copies = vector["copies"].as_array().unwrap();
        assert_eq!(copies.len(), usize::from(count));
        for copy in copies {
            let (to, sealed) = (bytes(&copy["to"]), bytes(&copy["sealed"]));
            let purpose = [b"cordelia v2 secret key", &to[..], &name_hash].concat();
            assert_eq!(bytes(&copy["purpose"]), purpose);
            assert_eq!(sealed.len(), 1180);
            said.extend([to, sealed].concat());
        }
        let (unsigned, signature) = record.split_last_chunk::<64>().unwrap();
        assert_eq!(unsigned, said);
        assert!(signs(&seeds[by], &said, signature));
        let read = Native::read(&key, NAME, &record).unwrap();
        for (n, seed) in seeds.iter().enumerate() {
            match n < copies.len() {
                true => assert_eq!(read.open(seed).unwrap(), value),
                false => assert_eq!(read.open(seed), Err(NotOpened::NoCopy)),
            }
        }
    }

    // Sealed again it is the same value under the same key, with another nonce.
    let (first, again) = (&file["value"], &file["sealed_again"]);
    for same in ["set_by", "date", "key", "hash"] {
        assert_eq!(first[same], again[same], "{same}");
    }
    assert_ne!(bytes(&first["sealed"])[..12], bytes(&again["sealed"])[..12]);

    // The desktop's opener, gone: the form, and a later word whose third field is 0.
    let vector = &file["gone"];
    assert_eq!(vector["name"], openers[2]["name"]);
    let before = bytes(&openers[2]["word"]);
    let date = vector["date"].as_u64().unwrap().to_be_bytes();
    let said = [&date[..], &before[8..40], &[0], &before[41..74]].concat();
    let record = bytes(&vector["record"]);
    assert_eq!(
        (record.len(), record[0], &record[1..75]),
        (139, 1, &said[..])
    );
    let signed = [b"cordelia v2 opener", &said[..]].concat();
    assert!(verify_signature(
        &key,
        &signed,
        record[75..].try_into().unwrap()
    ));
    let (name, value) = (vector["name"].as_str().unwrap(), Value::Other(record));
    assert_eq!(Stands::read(&key, name, &value).unwrap().what, What::Gone);

    // The same name, removed: a later date, and no more.
    let vector = &file["removed"];
    let record = bytes(&vector["record"]);
    let mut gone = [&[1][..], &bytes(&openers[1]["word"]), &laptop, &[1]].concat();
    gone.extend(vector["date"].as_u64().unwrap().to_be_bytes());
    gone.push(0);
    let (unsigned, signature) = record.split_last_chunk::<64>().unwrap();
    assert_eq!((record.len(), unsigned), (245, &gone[..]));
    assert!(signs(&seeds[1], &gone, signature));
    assert!(Native::read(&key, NAME, &record).unwrap().is_removed());

    // What must be refused.
    let refused = file["refused"].as_array().unwrap();
    assert_eq!(refused.len(), 13);
    for vector in refused {
        let (name, record) = (vector["name"].as_str().unwrap(), bytes(&vector["record"]));
        assert!(Native::read(&key, name, &record).is_none(), "{vector}");
        assert!(Opener::read(&key, name, &record).is_none(), "{vector}");
        let value = Value::Other(record);
        assert!(Stands::read(&key, name, &value).is_none(), "{vector}");
    }
}
