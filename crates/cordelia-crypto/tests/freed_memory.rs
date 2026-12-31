//! What a seal opened to is overwritten before its memory is given back
//! (decision 2026-10-04 §16): a change entry's part for the phrase holds
//! the person's secret and those before it.
//!
//! An allocator looks through each block of memory as it is freed, on the
//! thread that watches. Blocks are asked for as zeros, so every byte that
//! it reads was written.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use cordelia_crypto::change_entry::{Earlier, ForPhrase, entry_of, open_for_phrase};
use cordelia_crypto::ecies::{EciesEnvelope, ecies_decrypt_for, hkdf_sha256};
use cordelia_crypto::hybrid::{self, KemKeys, Purpose};
use cordelia_crypto::identity::NodeIdentity;
use cordelia_crypto::native_lock::setup::{NewOpener, Values, set_up};
use cordelia_crypto::native_lock::{Native, Opener, Whose, Word};
use cordelia_crypto::phrase::Phrase;
use cordelia_crypto::share::{Card, Relays, Share};
use cordelia_crypto::statement::{Device, Statement};
use cordelia_crypto::{item_decrypt, item_encrypt};

/// The secret that is looked for, of 32 bytes that no other value here has.
const SECRET: [u8; 32] = *b"the person's secret, in a test..";

struct Watching;

thread_local! {
    static WATCHES: Cell<bool> = const { Cell::new(false) };
    /// The blocks this thread freed with the secret in them.
    static LEFT: Cell<usize> = const { Cell::new(0) };
}

/// Whether the `size` bytes at `at` hold the secret.
///
/// # Safety
/// All `size` bytes at `at` can be read.
unsafe fn holds_the_secret(at: *const u8, size: usize) -> bool {
    (0..(size + 1).saturating_sub(SECRET.len())).any(|from| {
        (0..SECRET.len()).all(|n| unsafe { at.add(from + n).read_volatile() } == SECRET[n])
    })
}

// A block that grows is a new one here, and the old one is freed: that is
// what `GlobalAlloc::realloc` does where it is not written out.
unsafe impl GlobalAlloc for Watching {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
        if WATCHES.try_with(Cell::get).unwrap_or(false)
            && unsafe { holds_the_secret(at, layout.size()) }
        {
            let _ = LEFT.try_with(|left| left.set(left.get() + 1));
        }
        unsafe { System.dealloc(at, layout) };
    }
}

#[global_allocator]
static WATCHING: Watching = Watching;

/// How many blocks were freed with the secret in them while `f` ran and
/// what it gave back was dropped.
fn left_by<T>(f: impl FnOnce() -> T) -> usize {
    LEFT.with(|left| left.set(0));
    WATCHES.with(|watches| watches.set(true));
    drop(f());
    WATCHES.with(|watches| watches.set(false));
    LEFT.with(Cell::get)
}

/// The watch finds a secret that is freed as it is, and one left behind by
/// a list that grew.
#[test]
fn a_secret_that_is_freed_unwiped_is_found() {
    assert_eq!(left_by(|| SECRET.to_vec()), 1);
    assert_eq!(
        left_by(|| {
            let mut grows = SECRET.to_vec();
            grows.extend_from_slice(&[0; 64]);
            grows
        }),
        2
    );
    assert_eq!(left_by(|| zeroize::Zeroizing::new(SECRET.to_vec())), 0);
}

/// No copy of the person's secret is left in memory that is freed: not
/// where a change is made, not where its part for the phrase is opened,
/// and not where a seal to a device is, hybrid or of an old change. Nor is
/// one of the device's own key, where its file is read.
#[test]
fn what_a_seal_opens_to_is_overwritten_before_its_memory_is_freed() {
    let laptop = NodeIdentity::from_seed([1; 32]).unwrap();
    let kem: KemKeys = [(laptop.public_key(), laptop.kem_public_key().unwrap())].into();
    let phrase = Phrase::generate().unwrap();
    let device = || Device::new(laptop.public_key(), "laptop").unwrap();

    // The secret as the second statement's own, and as the one before it.
    let other = [9u8; 32];
    for (own, before) in [(SECRET, other), (other, SECRET)] {
        let first = Statement::first(device(), &before, phrase.public_key().unwrap()).unwrap();
        let second = first
            .next(laptop.public_key(), &own, vec![device()], &[])
            .unwrap()
            .sign(&phrase.signing_key().unwrap())
            .unwrap();
        let said = ForPhrase {
            secret: own,
            earlier: vec![Earlier {
                number: 1,
                secret: before,
            }],
        };
        let mut made = None;
        let left = left_by(|| {
            let entry = entry_of(&phrase, &second, &said, &kem, 1_790_000_000).unwrap();
            made = Some(entry.check().unwrap());
        });
        assert_eq!(left, 0, "making a change");
        let entry = made.unwrap();
        let (key, seal_key) = (phrase.public_key().unwrap(), phrase.seal_key().unwrap());
        let mut opened = false;
        let left = left_by(|| {
            let read = open_for_phrase(&entry, &key, &entry.channel, &seal_key).unwrap();
            opened = read == said;
            read
        });
        assert!(opened);
        assert_eq!(left, 0, "opening the part for the phrase");
    }

    let sealed = item_encrypt(&other, &SECRET, b"a slot").unwrap();
    let left = left_by(|| item_decrypt(&other, &sealed, b"a slot").unwrap());
    assert_eq!(left, 0, "opening a content");

    let to = laptop.x25519_public_key();
    let purpose = Purpose::hand_over(&laptop.public_key(), &laptop.public_key());
    let sealed = hybrid::seal(&to, &kem[&laptop.public_key()], &purpose, &SECRET).unwrap();
    let own = (
        laptop.x25519_private_key(),
        laptop.kem_secret_key().unwrap(),
    );
    let left = left_by(|| hybrid::open(&own.0, &own.1, &purpose, &sealed).unwrap());
    assert_eq!(left, 0, "opening a hybrid seal");

    // A seal of an old change: X25519 alone, made here by hand.
    let ephemeral = x25519_dalek::StaticSecret::from([7; 32]);
    let agreed = ephemeral.diffie_hellman(&to.into());
    let key = hkdf_sha256(agreed.as_bytes(), &[], b"an old change").unwrap();
    let mut sealed = x25519_dalek::PublicKey::from(&ephemeral)
        .to_bytes()
        .to_vec();
    sealed.extend_from_slice(&item_encrypt(&key, &SECRET, b"").unwrap());
    let envelope = EciesEnvelope::from_bytes(&sealed, SECRET.len()).unwrap();
    let left = left_by(|| ecies_decrypt_for(&own.0, &envelope, b"an old change").unwrap());
    assert_eq!(left, 0, "opening an old seal");

    // The device's own key, read from its file.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("identity.key");
    std::fs::write(&path, SECRET).unwrap();
    let left = left_by(|| NodeIdentity::from_file(&path).unwrap());
    assert_eq!(left, 0, "reading the key file");
}

/// The secrets that a change copies forward are left in no memory that is
/// freed, wherever the secret stands: as the last change's own, among the
/// eight before it, in each branch that a settlement joins, or in what is
/// left out for room.
#[test]
fn what_a_change_copies_forward_is_overwritten_before_its_memory_is_freed() {
    let before = |numbers: std::ops::RangeInclusive<u64>, secret| -> Vec<Earlier> {
        let newest_first = numbers.rev();
        newest_first
            .map(|number| Earlier { number, secret })
            .collect()
    };
    let part = |secret, earlier| ForPhrase { secret, earlier };
    let other = |n: u8| [n; 32];
    let cases: [(&str, Vec<(u64, ForPhrase)>); 5] = [
        (
            "the last change's own",
            vec![(2, part(SECRET, before(1..=1, other(8))))],
        ),
        (
            "all eight before it, and one is left out",
            vec![(9, part(other(7), before(1..=8, SECRET)))],
        ),
        (
            "the own secret of two branches",
            vec![
                (4, part(SECRET, before(1..=3, other(8)))),
                (5, part(SECRET, before(1..=4, other(6)))),
            ],
        ),
        (
            "the past that two branches share",
            vec![
                (5, part(other(5), before(1..=4, SECRET))),
                (5, part(other(6), before(1..=4, SECRET))),
            ],
        ),
        (
            "twenty branches, of which most are left out",
            (1..=20)
                .map(|n| (n, part(SECRET, before(1..=n.min(8), SECRET))))
                .collect(),
        ),
    ];
    for (case, entries) in &cases {
        let entries: Vec<(u64, &ForPhrase)> = entries.iter().map(|(n, said)| (*n, said)).collect();
        let mut copied = 0;
        let left = left_by(|| {
            let said = ForPhrase::following(other(9), &entries);
            copied = said
                .earlier
                .iter()
                .filter(|one| one.secret == SECRET)
                .count();
            said
        });
        assert!(copied > 0, "{case}");
        assert_eq!(left, 0, "{case}");
    }
}

/// A share is made with no copy of the channel's seed left in memory that
/// is freed, whether its card names one relay or two.
#[test]
fn a_share_leaves_no_seed_in_memory_that_is_freed() {
    let laptop = NodeIdentity::from_seed([1; 32]).unwrap();
    let kem = laptop.kem_public_key().unwrap();
    for relays in [&[[3; 32]][..], &[[3; 32], [4; 32]]] {
        let mut card = SECRET.to_vec();
        card.extend_from_slice(&Relays::new(relays).unwrap().to_bytes());
        let share = Share {
            made: 1_790_000_000,
            for_key: laptop.public_key(),
            card: Card::from_bytes(&card).unwrap(),
        };
        let left = left_by(|| share.to_value(&[2; 32], &kem).unwrap());
        assert_eq!(left, 0, "{} relays", relays.len());
    }
}

/// A secret's value is left in no memory that is freed, where it is sealed to
/// its openers and where one opens it (decision 2026-12-22 (native lock), rule
/// 1).
#[test]
fn a_value_of_the_native_lock_is_left_in_no_memory_that_is_freed() {
    let phrase = Phrase::generate().unwrap();
    let (signing, opener) = (phrase.signing_key().unwrap(), phrase.opener().unwrap());
    let word = Word::by(&signing, 1, Whose::ThePhrase, &opener.public_key());
    let record = Opener::record(&word, &opener.signed_kem_key().unwrap()).unwrap();
    let key = signing.public_key();
    let to = [Opener::read(&key, "opener/phrase", &record).unwrap()];
    let mut value = Vec::new();
    let left = left_by(|| {
        value = Native::set(&opener, &word, "value/token", 1, &SECRET, &to).unwrap();
    });
    assert_eq!(left, 0, "sealing a value");
    let read = Native::read(&key, "value/token", &value).unwrap();
    let mut opened = false;
    let left = left_by(|| {
        let value = read.open(&opener).unwrap();
        opened = value[..] == SECRET;
        value
    });
    assert!(opened);
    assert_eq!(left, 0, "opening a value");
    // And where `setup` seals it again to a new opener (rule 3).
    let chip = NodeIdentity::generate().unwrap();
    let new = NewOpener {
        device: [7; 32],
        keeper: 1,
        key: chip.public_key(),
        kem: chip.signed_kem_key().unwrap(),
    };
    let openers = [("opener/phrase".to_string(), record)];
    let values = [("value/token".to_string(), value.clone())];
    let values = Values::of(&key, values).unwrap();
    let mut made = None;
    let left = left_by(|| made = Some(set_up(&phrase, &new, 2, &openers, values).unwrap()));
    let again = &made.unwrap().records[2].1;
    let again = Native::read(&key, "value/token", again).unwrap();
    assert_eq!(again.open(&chip).unwrap()[..], SECRET);
    assert_eq!(left, 0, "sealing a value again");
}
