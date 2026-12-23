//! The published test vectors of what travels between two implementations
//! that must agree, in `docs/reference/entry-test-vectors.json`, and the
//! tests that hold the code to them:
//!
//! - ordinary entries whole, a text and the delete written over it, and one
//!   whose name and text are not all ASCII: the slot, the content, both
//!   signatures, the bytes on the wire and the ID (decision 2026-10-04
//!   §2.3);
//! - the proof that a connection holds a channel's key (§2.4, item 3), and
//!   proofs that must be refused, each for one part of the rule by which a
//!   signature is checked (`docs/security/threat-model.md`, "The limits of
//!   the cryptography");
//! - a hand-over (§6; decision 2026-12-16 (post-quantum seals), rule 16);
//! - a device's key channel (the same record, rule 7);
//! - a share, an offer, and an act of a device's list (decision 2026-10-10
//!   §3.1, §7, §3.4);
//! - a message and its ID (decision 2026-10-09 §2.2).
//!
//! The inputs are those of `step4-test-vectors.json`, and the hand-over's
//! change entry is the one in `change-entry-test-vectors.json`. Everything
//! but what is random is made again when the file is read, and a change
//! here that changes it fails a test until the file is written again, on
//! purpose:
//!
//! ```text
//! CORDELIA_WRITE_VECTORS=1 cargo test -p cordelia-crypto entry_vectors
//! ```
//!
//! What is random is a content's nonce, and a hybrid seal's keys and nonce.
//! So the contents and the seals are kept as they were published, and
//! opened. A content is also made again under its own nonce. A hybrid seal
//! with its randomness given is in
//! `docs/reference/encryption-test-vectors.md`.

use std::sync::OnceLock;

use serde_json::{Value as Json, json};

use cordelia_core::protocol::{
    AGENT_MESSAGE_VALUE_BYTES, HAND_OVER_NAME, HAND_OVER_SEALED_BYTES, LABEL_CHANNEL_PROOF,
    LABEL_ENTRY_AUTHOR, LABEL_ENTRY_CHANNEL, LABEL_ENTRY_CONTENT, LABEL_SHARED_ACT,
    SEALED_SECRET_BYTES, SHARE_SEALED_CARD_BYTES, SHARE_VALUE_BYTES, SHARED_ANEW_VALUE_BYTES,
};

use crate::acts::{Act, Came, Filing};
use crate::addition::{Addition, SignedAddition};
use crate::change_entry_vectors;
use crate::derive;
use crate::entry::{Entry, Inside, Link, Value, signed};
use crate::hand_over::{HandOver, Written};
use crate::hybrid::{KemKeys, Purpose};
use crate::identity::{NodeIdentity, is_usable_public_key, verify_signature};
use crate::key_channel;
use crate::message::{Message, To, message_id};
use crate::proof;
use crate::share::{Card, Relays, Share, share_name};
use crate::shared::{Anew, Offer, anew_name};
use crate::slots::slot_id;
use crate::statement::Device;
use crate::vectors::{as_written, counting, differences};

/// Where the vectors are published, from this crate.
const PUBLISHED: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../docs/reference/entry-test-vectors.json"
);

/// When what says a time was made: 1 October 2026, 00:00:00 UTC, and an
/// hour after.
const MADE_AT: u64 = 1_790_812_800;
const HANDED_AT: u64 = MADE_AT + 3600;

fn device(seed: u8) -> NodeIdentity {
    NodeIdentity::from_seed(counting(seed)).unwrap()
}

/// The devices of `step4-test-vectors.json`, and a tablet, which the
/// desktop adds.
fn desktop() -> NodeIdentity {
    device(0x60)
}

fn laptop() -> NodeIdentity {
    device(0x80)
}

fn tablet() -> NodeIdentity {
    device(0x90)
}

/// The shared channel of `step4-test-vectors.json`.
fn card() -> Card {
    let relays = [device(0x30).public_key(), device(0x70).public_key()];
    Card::of(counting(0x10), Relays::new(&relays).unwrap())
}

/// That channel made anew: another seed, at the same relays.
fn new_card() -> Card {
    Card::of(counting(0x18), card().relays().clone())
}

fn kem_keys() -> KemKeys {
    [desktop(), laptop()]
        .iter()
        .map(|device| (device.public_key(), device.kem_public_key().unwrap()))
        .collect()
}

/// The hex at `name` in what was published, or what `make` gives where the
/// file has none yet: what is random is made once.
fn kept(from: &Json, name: &str, make: impl FnOnce() -> Vec<u8>) -> Vec<u8> {
    match from[name].as_str() {
        Some(hex) => hex::decode(hex).unwrap(),
        None => make(),
    }
}

fn bytes(from: &Json) -> Vec<u8> {
    hex::decode(from.as_str().unwrap()).unwrap()
}

fn array<const N: usize>(from: &Json) -> [u8; N] {
    bytes(from).try_into().unwrap()
}

fn text(label: &[u8]) -> &str {
    std::str::from_utf8(label).unwrap()
}

// ── An ordinary entry ───────────────────────────────────────────────

/// The channel of `step4-test-vectors.json`.
const SECRET: u8 = 0x00;

/// What the entries hold: a file's first version; the delete of it, whose
/// chain names that version; and another file, whose name and text have
/// letters of more than one byte, so that a length counted in letters is
/// not the length.
fn insides() -> [(u64, Inside); 3] {
    let text = Value::Text("We test with real processes.\n".into());
    let link = Link::of(&text, desktop().public_key());
    let named = |name: &str, value, chain| Inside {
        name: name.into(),
        value,
        chain: Some(chain),
    };
    let accented = Value::Text("Zo\u{eb} says: 10 \u{20ac} a day.\n".into());
    [
        (1, named("testing.md", text, Vec::new())),
        (2, named("testing.md", Value::Delete, vec![link])),
        (1, named("caf\u{e9}.md", accented, Vec::new())),
    ]
}

/// One entry, with everything on the way from its secret to its bytes on
/// the wire.
fn entry_vector(rev: u64, inside: &Inside, from: &Json) -> Json {
    let secret = counting(SECRET);
    let content = kept(from, "content", || {
        Entry::seal(&secret, &desktop(), rev, inside)
            .unwrap()
            .content
    });
    let channel = derive::signing_key(&secret).unwrap();
    let slot = slot_id(&derive::slot_key(&secret).unwrap(), &inside.name);
    let delete = inside.value.is_delete();
    let entry = signed(&channel, &desktop(), slot, rev, delete, content);
    let chain: Vec<Json> = inside
        .chain
        .iter()
        .flatten()
        .map(|link| json!({ "hash": hex::encode(link.hash), "signer": hex::encode(link.signer) }))
        .collect();
    json!({
        "channel_secret": hex::encode(secret),
        "author_seed": hex::encode(desktop().seed()),
        "name": inside.name,
        "text": match &inside.value {
            Value::Text(text) => json!(text),
            _ => Json::Null,
        },
        "chain": chain,
        "channel": hex::encode(entry.channel),
        "slot": hex::encode(entry.slot),
        "author": hex::encode(entry.author),
        "revision": entry.rev,
        "delete": entry.delete,
        "inside": hex::encode(inside.to_bytes()),
        "associated_data": hex::encode(
            [LABEL_ENTRY_CONTENT, &entry.channel, &entry.slot, &rev.to_be_bytes()].concat()
        ),
        "content": hex::encode(&entry.content),
        "signed": hex::encode(entry.signed_bytes()),
        "author_signature": hex::encode(entry.author_signature),
        "channel_signature": hex::encode(entry.channel_signature),
        "wire": hex::encode(entry.to_wire()),
        "id": hex::encode(entry.id()),
    })
}

// ── The proof that a connection holds a channel's key ───────────────

fn proof_vector() -> Json {
    let (secret, session, prover) = (counting(SECRET), counting(0x50), desktop().public_key());
    let made = proof::make(&secret, &session, &prover).unwrap();
    let channel = derive::channel_id(&secret).unwrap();
    json!({
        "channel_secret": hex::encode(secret),
        "session": hex::encode(session),
        "prover": hex::encode(prover),
        "channel": hex::encode(channel),
        "signed": hex::encode([LABEL_CHANNEL_PROOF, &session, &prover, &channel].concat()),
        "signature": hex::encode(made),
    })
}

/// A proof as the prover of [`proof_vector`] would send it on that
/// connection for `channel`: what is signed, with `signature`.
fn refused(why: &str, channel: [u8; 32], signature: [u8; 64]) -> Json {
    let (session, prover) = (counting(0x50), desktop().public_key());
    json!({
        "why": why,
        "session": hex::encode(session),
        "prover": hex::encode(prover),
        "channel": hex::encode(channel),
        "signed": hex::encode([LABEL_CHANNEL_PROOF, &session, &prover, &channel].concat()),
        "signature": hex::encode(signature),
    })
}

/// Proofs that a channel is not to be handed for. A check that is looser
/// than the rule takes one of them.
fn refused_vectors() -> Vec<Json> {
    use curve25519_dalek::constants::{ED25519_BASEPOINT_POINT, EIGHT_TORSION};
    use curve25519_dalek::edwards::EdwardsPoint;
    use curve25519_dalek::scalar::Scalar;

    let secret = counting(SECRET);
    let (session, prover) = (counting(0x50), desktop().public_key());
    let good = proof::make(&secret, &session, &prover).unwrap();
    let channel = derive::channel_id(&secret).unwrap();
    // The scalar that the channel signs with, and a point of order 8.
    let key = derive::signing_key(&secret).unwrap().x25519_private_key();
    let key = Scalar::from_bytes_mod_order(key);
    let small = EIGHT_TORSION[1];

    // S raised by the order of the base point, which is minus one, as a
    // scalar, and one more.
    let mut raised = good;
    let mut carry = 1u16;
    for (byte, add) in raised[32..].iter_mut().zip((-Scalar::ONE).to_bytes()) {
        carry += u16::from(*byte) + u16::from(add);
        *byte = carry as u8;
        carry >>= 8;
    }

    // A signature for the key `at`, whose holder knows `scalar`, with
    // `first` added to its first half; and the number that the key is
    // multiplied by in the check.
    let signs = |at: [u8; 32], scalar: Scalar, once: Scalar, first: EdwardsPoint| {
        let r = (once * ED25519_BASEPOINT_POINT + first)
            .compress()
            .to_bytes();
        let form = [LABEL_CHANNEL_PROOF, &session, &prover, &at].concat();
        let hash = crate::sha512(&[&r[..], &at, &form].concat());
        let k = Scalar::from_bytes_mod_order_wide(&hash);
        let mut signature = [0u8; 64];
        signature[..32].copy_from_slice(&r);
        signature[32..].copy_from_slice((once + k * scalar).as_bytes());
        (signature, k)
    };
    // One for a key that is `scalar` times the base point and `small`: the
    // equation itself holds where the number is a multiple of 8, which
    // takes `small` out of it.
    let holds_for = |scalar: Scalar| {
        let at = (scalar * ED25519_BASEPOINT_POINT + small)
            .compress()
            .to_bytes();
        let signature = (1u8..=255)
            .map(|n| {
                signs(
                    at,
                    scalar,
                    Scalar::from_bytes_mod_order([n; 32]),
                    EIGHT_TORSION[0],
                )
            })
            .find(|(_, k)| k.to_bytes()[0] % 8 == 0)
            .unwrap()
            .0;
        (at, signature)
    };
    let (small_order, by_anyone) = holds_for(Scalar::ZERO);
    let (mixed_order, by_its_holder) = holds_for(key);
    let with_the_cofactor = signs(
        channel,
        key,
        Scalar::from_bytes_mod_order([0x5a; 32]),
        small,
    )
    .0;
    vec![
        refused(
            "S is not below L: it is the S of channel_proof with L added",
            channel,
            raised,
        ),
        refused(
            "the first half is not the point S*B - k*A: the two differ by a point of order 8, so \
             they agree only once both are multiplied by the cofactor",
            channel,
            with_the_cofactor,
        ),
        refused(
            "the key is a point of order 8, for which anyone can make this signature",
            small_order,
            by_anyone,
        ),
        refused(
            "the key is the channel's own with a point of order 8 added",
            mixed_order,
            by_its_holder,
        ),
    ]
}

// ── A device's key channel ──────────────────────────────────────────

fn key_channel_vector() -> Json {
    let device = desktop().public_key();
    json!({
        "device": hex::encode(device),
        "secret": hex::encode(key_channel::secret(&device).unwrap()),
        "channel": hex::encode(key_channel::id(&device).unwrap()),
    })
}

// ── A hand-over ─────────────────────────────────────────────────────

/// What the desktop hands the tablet, which it adds under the second
/// statement.
fn hand_over() -> HandOver {
    let (statement, secret, statement_key, change_entry) = change_entry_vectors::second();
    let tablet = Device::new(tablet().public_key(), "tablet").unwrap();
    let addition = Addition::under(
        &statement.statement,
        tablet,
        desktop().public_key(),
        MADE_AT,
    )
    .unwrap()
    .sign(&desktop())
    .unwrap();
    HandOver {
        made_at: HANDED_AT,
        statement,
        secret,
        statement_key,
        change_entry,
        addition: Some(addition),
        adders_own: None,
    }
}

fn written(hand_over: &HandOver) -> Written {
    let (to, kem) = (tablet().public_key(), tablet().kem_public_key().unwrap());
    hand_over
        .to_written(&desktop().public_key(), &to, &kem)
        .unwrap()
}

/// Where the seal lies in a hand-over's value: after the time, the
/// statement's length and the statement.
fn sealed_at(hand_over: &HandOver) -> usize {
    8 + 2 + hand_over.statement.to_bytes().unwrap().len()
}

fn hand_over_vector(from: &Json) -> Json {
    let hand_over = hand_over();
    let fresh = written(&hand_over);
    let at = sealed_at(&hand_over)..sealed_at(&hand_over) + HAND_OVER_SEALED_BYTES;
    let sealed = kept(from, "sealed", || fresh.value[at.clone()].to_vec());
    let mut value = fresh.value.clone();
    value[at].copy_from_slice(&sealed);

    let (adder, to) = (desktop().public_key(), tablet().public_key());
    let pair = derive::pair_secret(&desktop(), &to).unwrap();
    let entry = &hand_over.change_entry;
    let parts: Vec<Json> = fresh
        .parts
        .iter()
        .map(|(name, part)| {
            json!({
                "name": name,
                "bytes": part.len(),
                "sha256": crate::sha256_hex(part),
            })
        })
        .collect();
    json!({
        "adder_seed": hex::encode(desktop().seed()),
        "adder": hex::encode(adder),
        "new_device_seed": hex::encode(tablet().seed()),
        "new_device": hex::encode(to),
        "pair_channel_secret": hex::encode(pair),
        "pair_channel": hex::encode(derive::channel_id(&pair).unwrap()),
        "name": HAND_OVER_NAME,
        "made": hand_over.made_at,
        "statement": hex::encode(hand_over.statement.to_bytes().unwrap()),
        "secret": hex::encode(hand_over.secret),
        "statement_key": hex::encode(hand_over.statement_key),
        "purpose": hex::encode(Purpose::hand_over(&adder, &to).as_bytes()),
        "sealed": hex::encode(sealed),
        "change_entry": {
            "channel": hex::encode(entry.channel),
            "slot": hex::encode(entry.slot),
            "author_signature": hex::encode(entry.author_signature),
            "channel_signature": hex::encode(entry.channel_signature),
            "content": "entries.hybrid of change-entry-test-vectors.json",
        },
        "change_entry_sha256": hex::encode(fresh.parts_of()),
        "record": hex::encode(hand_over.addition.as_ref().unwrap().to_bytes().unwrap()),
        "value": hex::encode(value),
        "parts": parts,
    })
}

// ── A share ─────────────────────────────────────────────────────────

fn share() -> Share {
    Share {
        made: MADE_AT,
        for_key: laptop().public_key(),
        card: card(),
    }
}

/// Where the seal lies in a share's value: after the form, the time and
/// the taker's key.
const SHARE_SEALED_AT: usize = 1 + 8 + 32;

fn share_vector(from: &Json) -> Json {
    let (sharer, taker) = (desktop().public_key(), laptop().public_key());
    let mut value = share()
        .to_value(&sharer, &laptop().kem_public_key().unwrap())
        .unwrap();
    let at = SHARE_SEALED_AT..SHARE_SEALED_AT + SHARE_SEALED_CARD_BYTES;
    let sealed = kept(from, "sealed", || value[at.clone()].to_vec());
    value[at].copy_from_slice(&sealed);
    let channel = card().channel_id().unwrap();
    let pair = derive::share_pair_secret(&desktop(), &taker).unwrap();
    json!({
        "sharer_seed": hex::encode(desktop().seed()),
        "sharer": hex::encode(sharer),
        "taker_seed": hex::encode(laptop().seed()),
        "taker": hex::encode(taker),
        "share_pair_secret": hex::encode(pair),
        "share_pair_channel": hex::encode(derive::channel_id(&pair).unwrap()),
        "name": share_name(&channel),
        "made": MADE_AT,
        "card": hex::encode(card().to_bytes()),
        "channel": hex::encode(channel),
        "purpose": hex::encode(Purpose::share(&sharer, &taker, &channel).as_bytes()),
        "sealed": hex::encode(sealed),
        "value": hex::encode(value),
    })
}

// ── An offer ────────────────────────────────────────────────────────

/// The channel of the share made anew by the desktop, sealed to the
/// desktop and the laptop.
fn offer_vector(from: &Json) -> Json {
    let old = card().channel_id().unwrap();
    let keys = [desktop().public_key(), laptop().public_key()];
    let mut offer = Offer::make(MADE_AT, &old, &new_card(), &keys, &kem_keys()).unwrap();
    let seals: Vec<Json> = offer
        .seals
        .iter_mut()
        .enumerate()
        .map(|(n, seal)| {
            let sealed = kept(&from["seals"][n], "sealed", || seal.sealed.to_vec());
            seal.sealed = sealed.try_into().unwrap();
            json!({ "key": hex::encode(seal.key), "sealed": hex::encode(seal.sealed) })
        })
        .collect();
    let fields = 1 + 8 + 32 + 1 + 2 * 32 + 1 + seals.len() * (32 + SEALED_SECRET_BYTES);
    let new = offer.new_channel;
    let value = Anew::Offer(offer).to_value().unwrap();
    assert!(value[fields..].iter().all(|byte| *byte == 0));
    json!({
        "maker_seed": hex::encode(desktop().seed()),
        "name": anew_name(&desktop().public_key()).unwrap(),
        "made": MADE_AT,
        "old_channel": hex::encode(old),
        "new_seed": hex::encode(new_card().seed()),
        "relays_list": hex::encode(new_card().relays().to_bytes()),
        "new_channel": hex::encode(new),
        "purpose": hex::encode(Purpose::anew(&old, &new).as_bytes()),
        "seals": seals,
        "fields": hex::encode(&value[..fields]),
        "value_bytes": value.len(),
    })
}

// ── An act of a device's list ───────────────────────────────────────

/// The laptop files the shared channel, which it took from the desktop,
/// under a name.
fn act() -> Act<Filing> {
    let filing = Filing {
        channel: card().channel_id().unwrap(),
        card: card(),
        name: "review".into(),
        came: Came::Taken(desktop().public_key()),
    };
    Act::make(filing, MADE_AT, 0, &laptop(), |_| true).unwrap()
}

fn act_vector() -> Json {
    let act = act();
    let written = act.written().unwrap();
    let unsigned = &written[..written.len() - 64];
    json!({
        "maker_seed": hex::encode(laptop().seed()),
        "maker": hex::encode(act.maker),
        "kind": 1,
        "channel": hex::encode(act.item.channel),
        "card": hex::encode(act.item.card.to_bytes()),
        "name": act.item.name,
        "taken_from": hex::encode(desktop().public_key()),
        "time": act.time,
        "count": act.count,
        "signed": hex::encode([LABEL_SHARED_ACT, &[1], unsigned].concat()),
        "signature": hex::encode(act.signature),
        "written": hex::encode(written),
    })
}

// ── A message ───────────────────────────────────────────────────────

/// A message from an agent of the desktop's to one name, which answers
/// none.
fn message() -> Message {
    Message {
        asks: true,
        sent: MADE_AT,
        nonce: std::array::from_fn(|n| 0xb0 + n as u8),
        thread: [0; 16],
        answers: [0; 16],
        from: "github.com/owner/repo".into(),
        to: To::Name("~".into()),
        link: Some("owner/repo#7".into()),
        body: "Is the caf\u{e9} test green?".into(),
    }
}

fn message_vector() -> Json {
    let signer = desktop().public_key();
    let value = message().to_value(|_| true).unwrap();
    let fields = value.len() - value.iter().rev().take_while(|byte| **byte == 0).count();
    json!({
        "signer": hex::encode(signer),
        "fields": hex::encode(&value[..fields]),
        "value_bytes": value.len(),
        "id": hex::encode(message_id(&signer, &value)),
    })
}

// ── The file ────────────────────────────────────────────────────────

/// The content of the published file, with what is random taken from
/// `from`, or made where it is not there.
fn vectors(from: &Json) -> Json {
    let entries: Vec<Json> = insides()
        .iter()
        .enumerate()
        .map(|(n, (rev, inside))| entry_vector(*rev, inside, &from["entries"][n]))
        .collect();
    json!({
        "about": "Test vectors for what two implementations exchange: ordinary entries, which \
                  are a text, the delete written over it, and a text and a name that are not all \
                  ASCII (data-formats.md section 9.2); the proof that a connection holds a \
                  channel's key, and proofs that must be refused (section 9.9); a hand-over \
                  (9.8); a device's key channel (9.1); a share (9.10); an offer (9.11); an act of \
                  a device's list (9.12); and a message (9.13). Bytes are in hex. A number is \
                  eight bytes, the higher byte first. The desktop, the laptop, the statement, \
                  the phrase and the shared channel are those of step4-test-vectors.json. The \
                  new device and the new seed are this file's own. An entry's inside is \
                  what its content says, before the zeros that fill it to the content's size less \
                  28 bytes; its content is a nonce of 12 bytes, the ciphertext and a tag of 16. \
                  The author signs author_label and then signed, and the channel's signing key \
                  signs channel_label and then signed. A sealed value is a hybrid seal for the \
                  purpose beside it (encryption-test-vectors.md has one with its randomness). A \
                  hand-over's parts, joined, are the change entry's channel, slot, two signatures \
                  and content. An offer's value and a message's are their fields and then zeros \
                  to value_bytes. Each refused proof breaks one part of the rule by which a \
                  signature is checked (threat-model.md, the limits of the cryptography), and \
                  why says which: L is the order of the base point B, A the key, and k the hash. \
                  This file is written by crates/cordelia-crypto/src/entry_vectors.rs, and tests \
                  there check the code against it.",
        "author_label": text(LABEL_ENTRY_AUTHOR),
        "channel_label": text(LABEL_ENTRY_CHANNEL),
        "entries": entries,
        "channel_proof": proof_vector(),
        "refused_proofs": refused_vectors(),
        "key_channel": key_channel_vector(),
        "hand_over": hand_over_vector(&from["hand_over"]),
        "share": share_vector(&from["share"]),
        "offer": offer_vector(&from["offer"]),
        "act": act_vector(),
        "message": message_vector(),
    })
}

/// The published file, read once for the tests here. It is written first
/// where that was asked for, and keeps what is random in it.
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

/// The code gives the published vectors, each of them, and the file is as
/// the helper writes it. What is random in it is the file's own.
#[test]
fn the_code_gives_the_published_entry_vectors() {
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

/// Each published entry, from the file's own fields by the published form
/// alone: its slot, its content under its own nonce, what is signed, both
/// signatures, its bytes on the wire and its ID. And the code reads those
/// bytes, checks them and opens them to what the file says.
#[test]
fn an_ordinary_entry_is_as_published() {
    use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
    use ring::hmac;

    let file = file();
    let entries = file["entries"].as_array().unwrap();
    assert_eq!(entries.len(), insides().len());
    for (vector, (_, inside)) in entries.iter().zip(insides()) {
        let secret = array::<32>(&vector["channel_secret"]);
        let (channel, slot) = (
            array::<32>(&vector["channel"]),
            array::<32>(&vector["slot"]),
        );
        let author = array::<32>(&vector["author"]);
        let rev = vector["revision"].as_u64().unwrap();
        let delete = vector["delete"].as_bool().unwrap();

        let slot_key = hmac::Key::new(hmac::HMAC_SHA256, &derive::slot_key(&secret).unwrap());
        let named = [
            b"cordelia:slot:v1:",
            vector["name"].as_str().unwrap().as_bytes(),
        ]
        .concat();
        assert_eq!(hmac::sign(&slot_key, &named).as_ref(), slot);

        let content = bytes(&vector["content"]);
        assert_eq!(content.len(), 256);
        let bound = [
            &b"cordelia v2 content"[..],
            &channel,
            &slot,
            &rev.to_be_bytes(),
        ]
        .concat();
        assert_eq!(bytes(&vector["associated_data"]), bound);
        let mut filled = bytes(&vector["inside"]);
        filled.resize(content.len() - 28, 0);
        let entry_key = derive::entry_key(&secret).unwrap();
        LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &entry_key).unwrap())
            .seal_in_place_append_tag(
                Nonce::try_assume_unique_for_key(&content[..12]).unwrap(),
                Aad::from(&bound),
                &mut filled,
            )
            .unwrap();
        assert_eq!(content[12..], filled[..]);

        let clear = [
            &channel[..],
            &slot,
            &author,
            &rev.to_be_bytes(),
            &[u8::from(delete)],
        ]
        .concat();
        let form = [&clear[..], &crate::sha256(&content)].concat();
        assert_eq!(form.len(), 137);
        assert_eq!(bytes(&vector["signed"]), form);
        let (by_author, by_channel) = (
            array::<64>(&vector["author_signature"]),
            array::<64>(&vector["channel_signature"]),
        );
        let under = |label: &str| [file[label].as_str().unwrap().as_bytes(), &form].concat();
        assert!(verify_signature(
            &author,
            &under("author_label"),
            &by_author
        ));
        assert!(verify_signature(
            &channel,
            &under("channel_label"),
            &by_channel
        ));
        assert_eq!(bytes(&vector["id"]), crate::sha256(&form));

        let wire = [
            &clear[..],
            &(content.len() as u32).to_be_bytes(),
            &content,
            &by_author,
            &by_channel,
        ]
        .concat();
        assert_eq!(bytes(&vector["wire"]), wire);

        let read = Entry::from_wire(&wire).unwrap().check().unwrap();
        assert_eq!(read.open(&secret).unwrap(), inside);
        assert_eq!(delete, inside.value.is_delete());
        assert_eq!(vector["text"].is_null(), delete);
    }
    // The delete's one link names the version before it: the first half of
    // its text's hash, and of its author's key.
    let [first, second, accented] = &entries[..] else {
        panic!("three entries");
    };
    let hash = crate::sha256(first["text"].as_str().unwrap().as_bytes());
    let link = &second["chain"][0];
    assert_eq!(bytes(&link["hash"]), hash[..16]);
    assert_eq!(bytes(&link["signer"]), bytes(&first["author"])[..16]);
    // A length counts bytes, and the third entry's name and text have more
    // of them than letters.
    let inside = bytes(&accented["inside"]);
    let (name, text) = (&accented["name"], &accented["text"]);
    let (name, text) = (name.as_str().unwrap(), text.as_str().unwrap());
    assert!(name.len() > name.chars().count() && text.len() > text.chars().count());
    assert_eq!(inside[..2], (name.len() as u16).to_be_bytes());
    let at = 2 + name.len() + 1;
    assert_eq!(inside[at..at + 2], (text.len() as u16).to_be_bytes());
}

/// The published proof is the channel's signature over its label, the
/// session's value, the prover's key and the channel's ID, and the code
/// takes it for that connection, that prover and that channel.
#[test]
fn a_channel_proof_is_as_published() {
    let vector = &file()["channel_proof"];
    let (channel, session, prover) = (
        array::<32>(&vector["channel"]),
        array::<32>(&vector["session"]),
        array::<32>(&vector["prover"]),
    );
    let form = [&b"cordelia v2 proof"[..], &session, &prover, &channel].concat();
    assert_eq!(bytes(&vector["signed"]), form);
    let signature = array::<64>(&vector["signature"]);
    assert!(verify_signature(&channel, &form, &signature));
    assert!(proof::check(&channel, &session, &prover, &signature));
    assert!(!proof::check(&channel, &prover, &session, &signature));
}

/// Each proof of the published list is refused, and each for the part of
/// the rule that it is there for: the key, S, or the first half. So a
/// check that leaves out any one of them takes a proof that this refuses.
#[test]
fn a_proof_that_breaks_the_signature_rule_is_refused() {
    use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
    use curve25519_dalek::scalar::Scalar;

    let file = file();
    let good = array::<64>(&file["channel_proof"]["signature"]);
    let own = array::<32>(&file["channel_proof"]["channel"]);
    let [raised, cofactor, small, mixed] = &file["refused_proofs"].as_array().unwrap()[..] else {
        panic!("four refused proofs");
    };
    // Whether each part of the rule holds: the key's order, S below L, and
    // the equation with and without the cofactor, whatever S and the key's
    // order are.
    let parts = |vector: &Json| {
        let (channel, session, prover) = (
            array::<32>(&vector["channel"]),
            array::<32>(&vector["session"]),
            array::<32>(&vector["prover"]),
        );
        let signature = array::<64>(&vector["signature"]);
        assert!(
            !proof::check(&channel, &session, &prover, &signature),
            "{}",
            vector["why"]
        );
        let form = [&b"cordelia v2 proof"[..], &session, &prover, &channel].concat();
        assert_eq!(bytes(&vector["signed"]), form);
        let (r, s): ([u8; 32], [u8; 32]) = (
            signature[..32].try_into().unwrap(),
            signature[32..].try_into().unwrap(),
        );
        let point = |bytes| CompressedEdwardsY(bytes).decompress().unwrap();
        let hash = crate::sha512(&[&r[..], &channel, &form].concat());
        let k = Scalar::from_bytes_mod_order_wide(&hash);
        let left = EdwardsPoint::mul_base(&Scalar::from_bytes_mod_order(s));
        let right = point(r) + k * point(channel);
        (
            is_usable_public_key(&channel),
            bool::from(Scalar::from_canonical_bytes(s).is_some()),
            left == right,
            left.mul_by_cofactor() == right.mul_by_cofactor(),
        )
    };
    assert_eq!(parts(raised), (true, false, true, true));
    assert_eq!(parts(cofactor), (true, true, false, true));
    assert_eq!(parts(small), (false, true, true, true));
    assert_eq!(parts(mixed), (false, true, true, true));
    // The first differs from the good proof in S alone, and the first two
    // are for the channel's own key.
    assert_eq!(array::<64>(&raised["signature"])[..32], good[..32]);
    assert_eq!(array::<32>(&raised["channel"]), own);
    assert_eq!(array::<32>(&cofactor["channel"]), own);
}

/// The published key channel follows from the device's public key alone:
/// its secret is HKDF-SHA256 of the key under the channel's label.
#[test]
fn a_key_channel_is_as_published() {
    let vector = &file()["key_channel"];
    let device = array::<32>(&vector["device"]);
    let secret = crate::hkdf_sha256(&device, &[], b"cordelia v2 key channel").unwrap();
    assert_eq!(array::<32>(&vector["secret"]), secret);
    let channel = array::<32>(&vector["channel"]);
    assert_eq!(derive::channel_id(&secret).unwrap(), channel);
    assert!(key_channel::is_key_channel_of(&channel, &device));
}

/// The published act is its fields in their order, signed under its label
/// and its kind, and the code takes it.
#[test]
fn an_act_is_as_published() {
    let vector = &file()["act"];
    let name = vector["name"].as_str().unwrap();
    let maker = array::<32>(&vector["maker"]);
    let fields = [
        &bytes(&vector["channel"])[..],
        &bytes(&vector["card"]),
        &[name.len() as u8],
        name.as_bytes(),
        &[1],
        &bytes(&vector["taken_from"]),
        &vector["time"].as_u64().unwrap().to_be_bytes(),
        &vector["count"].as_u64().unwrap().to_be_bytes(),
        &maker,
    ]
    .concat();
    let signed = [&b"cordelia v2 act"[..], &[1], &fields].concat();
    assert_eq!(bytes(&vector["signed"]), signed);
    let signature = array::<64>(&vector["signature"]);
    assert!(verify_signature(&maker, &signed, &signature));
    assert_eq!(
        bytes(&vector["written"]),
        [&fields[..], &signature].concat()
    );
    assert!(act().holds());
    assert_eq!(act().signature, signature);
}

/// The published message reads back, and its ID is the first half of the
/// hash of the label, the signer's key and the value with all its zeros.
#[test]
fn a_message_is_as_published() {
    let vector = &file()["message"];
    let mut value = bytes(&vector["fields"]);
    assert_eq!(vector["value_bytes"], AGENT_MESSAGE_VALUE_BYTES);
    value.resize(AGENT_MESSAGE_VALUE_BYTES, 0);
    let read = Message::from_value(&Value::Other(value.clone()), |_| true).unwrap();
    assert_eq!(read, message());
    let signer = bytes(&vector["signer"]);
    let hash = crate::sha256(&[&b"cordelia v2 message id"[..], &signer, &value].concat());
    assert_eq!(bytes(&vector["id"]), hash[..16]);
}

/// The published hand-over is its fields in their order, and the new
/// device reads it, with the change entry joined from its parts, to what
/// the file says.
#[test]
fn a_hand_over_is_as_published() {
    let vector = &file()["hand_over"];
    let (statement, record) = (bytes(&vector["statement"]), bytes(&vector["record"]));
    let count = |bytes: &[u8]| (bytes.len() as u16).to_be_bytes();
    let hash = array::<32>(&vector["change_entry_sha256"]);
    let value = [
        &vector["made"].as_u64().unwrap().to_be_bytes()[..],
        &count(&statement),
        &statement,
        &bytes(&vector["sealed"]),
        &hash,
        &[1],
        &count(&record),
        &record,
    ]
    .concat();
    assert_eq!(bytes(&vector["value"]), value);

    // The parts: the change entry, cut in three.
    let entry = &vector["change_entry"];
    let mut whole: Vec<u8> = ["channel", "slot", "author_signature", "channel_signature"]
        .iter()
        .flat_map(|field| bytes(&entry[field]))
        .collect();
    whole.extend_from_slice(&change_entry_vectors::hybrid_content());
    assert_eq!(crate::sha256(&whole), hash);
    let each = whole.len().div_ceil(3);
    let parts: Vec<(String, &[u8])> = whole
        .chunks(each)
        .enumerate()
        .map(|(n, part)| (format!("hand-over/{}/{n}", hex::encode(hash)), part))
        .collect();
    let named = vector["parts"].as_array().unwrap();
    assert_eq!((parts.len(), named.len()), (3, 3));
    for ((name, part), said) in parts.iter().zip(named) {
        assert_eq!(said["name"], *name);
        assert_eq!(said["bytes"], part.len());
        assert_eq!(said["sha256"], crate::sha256_hex(part));
    }

    let part = |asked: &str| {
        let found = parts.iter().find(|(name, _)| name == asked);
        found.map(|(_, part)| part.to_vec())
    };
    let new_device = NodeIdentity::from_seed(array(&vector["new_device_seed"])).unwrap();
    let adder = array::<32>(&vector["adder"]);
    let read = HandOver::from_written(&value, part, &adder, &new_device).unwrap();
    assert_eq!(read, hand_over());
    assert_eq!(read.secret[..], bytes(&vector["secret"]));
    assert_eq!(read.statement_key[..], bytes(&vector["statement_key"]));
    assert_eq!(
        SignedAddition::from_bytes(&record).unwrap(),
        read.addition.unwrap()
    );
}

/// The published share is its fields in their order, filled with zeros,
/// and the taker opens it to the card the file says.
#[test]
fn a_share_is_as_published() {
    let vector = &file()["share"];
    let mut value = [
        &[1][..],
        &vector["made"].as_u64().unwrap().to_be_bytes(),
        &bytes(&vector["taker"]),
        &bytes(&vector["sealed"]),
    ]
    .concat();
    value.resize(SHARE_VALUE_BYTES, 0);
    assert_eq!(bytes(&vector["value"]), value);

    let channel = array::<32>(&vector["channel"]);
    assert_eq!(vector["name"], format!("share/{}", hex::encode(channel)));
    let taker = NodeIdentity::from_seed(array(&vector["taker_seed"])).unwrap();
    let sharer = array::<32>(&vector["sharer"]);
    let read = Share::from_value(&Value::Other(value), &channel, &sharer, &taker).unwrap();
    assert_eq!(read, share());
    assert_eq!(read.card.to_bytes(), bytes(&vector["card"]));
    assert_eq!(read.card.channel_id().unwrap(), channel);
}

/// The published offer is its fields in their order, filled with zeros,
/// and each key it seals to opens it to the new channel's card.
#[test]
fn an_offer_is_as_published() {
    let vector = &file()["offer"];
    let new = array::<32>(&vector["new_channel"]);
    let seals = vector["seals"].as_array().unwrap();
    let mut value = [
        &[5][..],
        &vector["made"].as_u64().unwrap().to_be_bytes(),
        &new,
        &bytes(&vector["relays_list"]),
        &[seals.len() as u8],
    ]
    .concat();
    for seal in seals {
        value.extend_from_slice(&bytes(&seal["key"]));
        value.extend_from_slice(&bytes(&seal["sealed"]));
    }
    assert_eq!(bytes(&vector["fields"]), value);
    assert_eq!(vector["value_bytes"], SHARED_ANEW_VALUE_BYTES);
    value.resize(SHARED_ANEW_VALUE_BYTES, 0);

    let Anew::Offer(offer) = Anew::from_value(&Value::Other(value)).unwrap() else {
        panic!("no offer");
    };
    assert_eq!(offer.made, MADE_AT);
    let old = array::<32>(&vector["old_channel"]);
    for device in [desktop(), laptop()] {
        let card = offer.open(&device, &old).unwrap();
        assert_eq!(card.seed()[..], bytes(&vector["new_seed"]));
        assert_eq!(card.channel_id().unwrap(), new);
    }
    // A key that the offer leaves out opens nothing.
    assert!(offer.open(&tablet(), &old).is_err());
}
