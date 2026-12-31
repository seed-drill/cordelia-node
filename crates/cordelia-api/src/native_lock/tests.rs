//! The native lock's rule 4 at each door (decision 2026-12-22 (native lock)):
//! what is planted, what is older and what is dated ahead takes no value, on
//! several devices and at two relays, in any order.

use super::*;

use std::collections::BTreeMap;

use cordelia_core::protocol::{MAX_FILE_ARRIVALS, REV_BAND_SIZE, SECRET_KEEPER_TPM};
use cordelia_crypto::entry::Link;
use cordelia_crypto::native_lock::{Whose, Word};
use cordelia_storage::at_relays as kept_rows;
use cordelia_storage::relay::Mark;

use crate::at_relays::{self as at, Kind, Most, Own, Page, PageTaken, Places, Pushed, Which};
use crate::carry::Allows;
use crate::carrying::{carry_name, look_from, take_from};
use crate::several::{EACH_UNREADABLE, Machine, Node, Several, entry_by, no_version, text};
use crate::take::{Taken, take};

const DAY: i64 = 24 * 60 * 60;
const TOKEN: &str = "value/github-token";

/// A person's openers: the phrase's, and one of each of their devices.
struct Openers {
    phrase: NodeIdentity,
    of_the_phrase: NodeIdentity,
    of_a_device: Vec<(NodeIdentity, Word)>,
}

impl Openers {
    /// Of `s`: the phrase and each device, the word for each dated a second after
    /// the last, from `at`.
    fn of(s: &Several, at: u64) -> Self {
        let phrase = s.phrase.signing_key().unwrap();
        let of_a_device = (0..s.machines.len())
            .map(|n| {
                let opener = NodeIdentity::from_seed([200 + n as u8; 32]).unwrap();
                let word = word_for(&phrase, s.key(n), &opener, at + n as u64);
                (opener, word)
            })
            .collect();
        Self {
            of_the_phrase: s.phrase.opener().unwrap(),
            phrase,
            of_a_device,
        }
    }

    /// The name and the record of the opener of device `n`.
    fn record(&self, n: usize) -> (String, Vec<u8>) {
        let (opener, word) = &self.of_a_device[n];
        let name = word.entry_name(&self.phrase.public_key()).unwrap();
        (
            name,
            Opener::record(word, &opener.signed_kem_key().unwrap()).unwrap(),
        )
    }

    fn of_the_phrase(&self) -> Vec<u8> {
        let (opener, phrase) = (&self.of_the_phrase, &self.phrase);
        let word = Word::by(phrase, 1, Whose::ThePhrase, &opener.public_key());
        Opener::record(&word, &opener.signed_kem_key().unwrap()).unwrap()
    }

    /// The record of `said`, set by the opener of device `by` at `date`, sealed to
    /// the phrase alone.
    fn value(&self, by: usize, name: &str, date: u64, said: &str) -> Vec<u8> {
        let (writer, word) = &self.of_a_device[by];
        self.value_by(writer, word, name, date, said)
    }

    fn value_by(
        &self,
        writer: &NodeIdentity,
        word: &Word,
        name: &str,
        date: u64,
        said: &str,
    ) -> Vec<u8> {
        let record = self.of_the_phrase();
        let key = self.phrase.public_key();
        let to = [Opener::read(&key, "opener/phrase", &record).unwrap()];
        Native::set(writer, word, name, date, said.as_bytes(), &to).unwrap()
    }

    /// What `setup` makes of `record`: sealed again by the phrase, under a word that it
    /// gave itself at `at`.
    fn sealed_again(&self, name: &str, record: &[u8], at: u64) -> Vec<u8> {
        let (opener, phrase) = (&self.of_the_phrase, &self.phrase);
        let word = Word::by(phrase, at, Whose::ThePhrase, &opener.public_key());
        let own = Opener::record(&word, &opener.signed_kem_key().unwrap()).unwrap();
        let to = [Opener::read(&phrase.public_key(), "opener/phrase", &own).unwrap()];
        let value = Native::read(&phrase.public_key(), name, record).unwrap();
        value.sealed_again(opener, &word, name, &to).unwrap()
    }

    /// The record that says that device `by` removed `name` at `date`.
    fn removed(&self, by: usize, name: &str, date: u64) -> Vec<u8> {
        let (opener, word) = &self.of_a_device[by];
        Native::removed(opener, word, name, date).unwrap()
    }

    /// The seed of the person's own opener `n`, as a key that is plugged in is to be.
    fn own_key(n: u8) -> NodeIdentity {
        NodeIdentity::from_seed([100 + n; 32]).unwrap()
    }

    /// The name and the record of that opener where it asks `asks`, by hand: no version
    /// makes one yet. `of` is 2 for one that counts, and 0 for one that is gone.
    fn of_the_persons_own(&self, (n, asks): (u8, u8), of: u8, date: u64) -> (String, Vec<u8>) {
        let seed = Self::own_key(n);
        let key = seed.public_key();
        let mut word = [&date.to_be_bytes()[..], &key, &[of, 9, asks], &key].concat();
        let label = cordelia_core::protocol::LABEL_OPENER;
        let signature = self.phrase.sign(&[label, &word].concat());
        word.extend(signature);
        let mut record = [&[1][..], &word].concat();
        if of != 0 {
            record.extend(seed.signed_kem_key().unwrap().to_bytes());
        }
        let key = cordelia_crypto::bech32::encode_public_key(&key).unwrap();
        (format!("opener/{key}/{asks}"), record)
    }

    /// The opener of device `n` that asks `asks`, with a seed of its own: no version makes
    /// one yet that asks for something.
    fn asking(&self, n: usize, asks: u8, date: u64) -> (NodeIdentity, Word) {
        let mut seed = [30 + n as u8; 32];
        seed[0] = asks;
        let opener = NodeIdentity::from_seed(seed).unwrap();
        let whose = Whose::Device {
            key: *self.of_a_device[n].1.whose(),
            keeper: 4,
            asks,
        };
        let word = Word::by(&self.phrase, date, whose, &opener.public_key());
        (opener, word)
    }

    /// The name and the record of that opener.
    fn asking_record(&self, n: usize, asks: u8, date: u64) -> (String, Vec<u8>) {
        let (opener, word) = self.asking(n, asks, date);
        let name = word.entry_name(&self.phrase.public_key()).unwrap();
        (
            name,
            Opener::record(&word, &opener.signed_kem_key().unwrap()).unwrap(),
        )
    }

    /// A record of a later version, by device `by`: it asks for `asks`, by an opener that
    /// asks as much.
    fn asks(&self, (by, asks): (usize, u8), name: &str, date: u64, is_removed: bool) -> Vec<u8> {
        let (opener, word) = &self.asking(by, asks, 5);
        let mut record = match is_removed {
            true => Native::removed(opener, word, name, date).unwrap(),
            false => self.value_by(opener, word, name, date, "at a touch"),
        };
        record.truncate(record.len() - 64);
        record[172] = asks;
        let label = cordelia_core::protocol::LABEL_SECRET_SIGNED;
        let hash = cordelia_crypto::sha256(name.as_bytes());
        let signature = opener.sign(&[label, &hash, &record].concat());
        record.extend(signature);
        record
    }

    /// What `record` says, as the phrase opens it: its date and its value.
    fn opens(&self, name: &str, record: &[u8]) -> (u64, String) {
        let value = Native::read(&self.phrase.public_key(), name, record).unwrap();
        let said = match value.is_removed() {
            true => Vec::new(),
            false => value.open(&self.of_the_phrase).unwrap().to_vec(),
        };
        (value.date(), String::from_utf8(said).unwrap())
    }

    /// What counts under `name` on `on`. The store reads the slot as that too,
    /// and holds nothing there that does not stand.
    fn counts(&self, on: &Machine, name: &str) -> Option<(u64, String)> {
        let counts = record(&on.conn, name).unwrap();
        let current = on.slot(SECRETS_CHANNEL_NAME, name).current;
        let read = current.map(|current| current.value.bytes().to_vec());
        assert!(read == counts, "{name} is not read as what counts");
        let key = self.phrase.public_key();
        for one in in_store(on, name) {
            let bytes = one.value.bytes();
            assert!(Native::read(&key, name, bytes).is_some(), "{name}: {one:?}");
        }
        counts.map(|record| self.opens(name, &record))
    }
}

fn word_for(phrase: &NodeIdentity, device: [u8; 32], opener: &NodeIdentity, date: u64) -> Word {
    let whose = Whose::Device {
        key: device,
        keeper: SECRET_KEEPER_TPM,
        asks: SECRET_ASKS_NOTHING,
    };
    Word::by(phrase, date, whose, &opener.public_key())
}

/// Every entry that `on` holds under `name`, as versions.
fn in_store(on: &Machine, name: &str) -> Vec<Version> {
    let secret = on.own(SECRETS_CHANNEL_NAME);
    let slot = on.slot_of(SECRETS_CHANNEL_NAME, name);
    let stored = on.stored_in(&secret).into_iter();
    stored
        .filter(|entry| entry.slot == slot)
        .filter_map(|entry| version_of(&entry, entry.open(&secret).ok()?, on.number()))
        .collect()
}

fn agreed(now: i64) -> When {
    When {
        now,
        agreed: Some(now),
    }
}

/// Device `n` keeps `record` under `name`, by a time that a node agreed to. It has the
/// phrase's opener: nothing is sealed without it (rule 3).
fn keeps(s: &mut Several, n: usize, name: &str, record: Vec<u8>) -> Kept {
    let now = s.tick();
    let (phrase, opener) = (s.phrase.signing_key().unwrap(), s.phrase.opener().unwrap());
    let word = Word::by(&phrase, 1, Whose::ThePhrase, &opener.public_key());
    let its = Value::Other(Opener::record(&word, &opener.signed_kem_key().unwrap()).unwrap());
    given(s, n, &planted(s, n, n, 1, "opener/phrase", its));
    keep(&s[n].conn, &s[n].identity, name, record, agreed(now)).unwrap()
}

/// Of `values`, the one that counts under [`TOKEN`].
fn best<'a>(openers: &Openers, values: impl IntoIterator<Item = &'a Value>) -> Option<&'a Value> {
    let key = openers.phrase.public_key();
    let place = |value: &Value| Stands::read(&key, TOKEN, value).map(|stands| stands.place);
    let stand = values.into_iter().filter(|value| place(value).is_some());
    stand.max_by_key(|value| place(value))
}

/// What device `n` holds in the channel, planted by the key of device `by`.
fn planted(s: &Several, n: usize, by: usize, rev: u64, name: &str, value: Value) -> CheckedEntry {
    let channel = s[n].own(SECRETS_CHANNEL_NAME);
    entry_by(&s[by].identity, &channel, rev, name, value, &[])
}

fn given(s: &Several, n: usize, entry: &CheckedEntry) -> Taken {
    take(&s[n].conn, &s[n].identity, entry, agreed(s.now)).unwrap()
}

fn refused_as(taken: &Taken) -> Option<Judged> {
    match taken {
        Taken::Refused(NotTaken::OfTheLock(judged)) => Some(*judged),
        _ => None,
    }
}

fn some(date: u64, said: &str) -> Option<(u64, String)> {
    Some((date, said.into()))
}

/// The highest revision that an entry may have under the change that `on`
/// follows: nothing is written above it until the next one.
fn top_on(on: &Machine) -> u64 {
    (on.number() + 1) * REV_BAND_SIZE - 1
}

/// What a relay keeps of the slot of `name` once it was sent all that `from` hold
/// and `more`: of each key the entry at the highest revision.
fn a_relay_keeps(
    s: &Several,
    from: &[usize],
    name: &str,
    more: &[CheckedEntry],
) -> Vec<CheckedEntry> {
    let mut kept: BTreeMap<[u8; 32], CheckedEntry> = BTreeMap::new();
    for n in from {
        let slot = s[*n].slot_of(SECRETS_CHANNEL_NAME, name);
        let stored = s[*n].stored_in(&s[*n].own(SECRETS_CHANNEL_NAME));
        for entry in stored.into_iter().chain(more.iter().cloned()) {
            let newer = kept.get(&entry.author).is_none_or(|it| it.rev < entry.rev);
            if entry.slot == slot && newer {
                kept.insert(entry.author, entry);
            }
        }
    }
    kept.into_values().collect()
}

/// **What no opener signed, and what is older, takes no value** (rule 4): junk, a
/// text, an ordinary delete, a form that this version does not know, a record of
/// another name, the value from before, and what nobody can read, each by each
/// device's key, below what is held, at its revision, above, at the top of the
/// band, and in a band above it. Nothing of it is stored. A device that comes
/// later, and is handed what the relay keeps, has the value too: but not where who has
/// the key of the device that set it signed so high that the relay takes no more of
/// that key. And then nothing more is written. Of what no version of Cordelia writes
/// the person is told who signed it, as anywhere (decision 2026-10-04 §2.3).
#[test]
fn what_is_planted_takes_no_value_whoever_signs_it() {
    const KINDS: usize = 8;
    let base = Openers::of(&Several::new(4), 1);
    let name = |kind: usize| format!("value/kind{kind}");
    for by in 0..3 {
        for how_high in 0..5 {
            let mut s = Several::of_one_person(4);
            for (date, said) in [(50, "old"), (90, "new")] {
                for kind in 0..KINDS {
                    let record = base.value(usize::from(date == 90), &name(kind), date, said);
                    assert_eq!(keeps(&mut s, 0, &name(kind), record), Kept::Yes);
                }
                s.meet(&[0, 1, 2]);
            }
            let above = (s[0].number() + 1) << cordelia_core::protocol::REV_COUNT_BITS;
            let mut bad = Vec::new();
            for kind in 0..KINDS {
                let name = name(kind);
                let held = in_store(&s[1], &name);
                let rev = held.iter().map(|one| one.rev).max().unwrap();
                let rev = [rev - 1, rev, rev + 1, top_on(&s[0]), above][how_high];
                let mut form = record(&s[0].conn, &name).unwrap().unwrap();
                form[0] = 2;
                let value = match kind {
                    0 => Value::Other(b"junk".to_vec()),
                    1 => text("junk"),
                    2 => Value::Delete,
                    3 => Value::Other(form),
                    4 => Value::Other(base.value(1, "value/other", 95, "other")),
                    5 => Value::Other(base.value(0, &name, 50, "old")),
                    n => {
                        let secret = s[0].own(SECRETS_CHANNEL_NAME);
                        let how = EACH_UNREADABLE[n - 6];
                        bad.push(no_version(&secret, &s[by].identity, &name, rev, how));
                        continue;
                    }
                };
                bad.push(planted(&s, 0, by, rev, &name, value));
            }
            let what = |kind: usize| format!("kind {kind} by {by}, {how_high}");
            for n in 0..3 {
                for (kind, bad) in bad.iter().enumerate() {
                    let why = match (how_high, kind) {
                        (4, _) => NotTaken::BandAboveTheStatements,
                        (_, 5) => NotTaken::OfTheLock(Judged::NotLater),
                        _ => NotTaken::OfTheLock(Judged::DoesNotStand),
                    };
                    assert_eq!(given(&s, n, bad), Taken::Refused(why), "{}", what(kind));
                    let is_it = |one: &CheckedEntry| one.id() == bad.id();
                    assert!(!s[n].stored().iter().any(is_it), "{}", what(kind));
                    let counts = base.counts(&s[n], &name(kind));
                    assert_eq!(counts, some(90, "new"), "{}", what(kind));
                }
                let told = crate::planted::all(&s[n].conn).unwrap();
                let told: Vec<_> = told.iter().map(|(key, of)| (*key, of.over.len())).collect();
                let of_it = if how_high == 4 { KINDS } else { 1 };
                assert_eq!(told, [(s.key(by), of_it)]);
            }
            for (kind, bad) in bad.into_iter().enumerate() {
                for entry in a_relay_keeps(&s, &[0, 1, 2], &name(kind), &[bad]) {
                    given(&s, 3, &entry);
                }
                let counts = base.counts(&s[3], &name(kind));
                let there = match (by, how_high, kind) {
                    // The old one is what the relay has of the key.
                    (0, 3, 5) => some(50, "old"),
                    (0, 3 | 4, _) => None,
                    _ => some(90, "new"),
                };
                assert_eq!(counts, there, "{}", what(kind));
            }
            // It settles.
            s.meet(&[0, 1, 2, 3]);
            let all = |s: &Several| {
                let of = |n: usize| (0..KINDS).map(move |kind| (n, kind));
                let of = (0..4).flat_map(of);
                of.map(|(n, kind)| in_store(&s[n], &name(kind)))
                    .collect::<Vec<_>>()
            };
            let before = all(&s);
            s.meet(&[0, 1, 2, 3]);
            assert!(before == all(&s), "by {by}, {how_high}");
        }
    }
}

/// **A device writes a value again only above what its own key signed** (rule 4), each
/// time, since a relay keeps the highest entry of one key alone. What any other key puts
/// at any revision has it write nothing.
#[test]
fn a_device_writes_again_only_above_what_its_own_key_signed() {
    let mut s = Several::of_one_person(3);
    let openers = Openers::of(&s, 1);
    keeps(&mut s, 0, TOKEN, openers.value(0, TOKEN, 90, "it"));
    s.pass(0, 1);
    let own = |s: &Several| {
        let mine = in_store(&s[1], TOKEN).into_iter();
        mine.filter(|one| one.entries[0].author == s.key(1))
            .map(|one| one.rev)
            .collect::<Vec<u64>>()
    };
    let junk = |s: &Several, by: usize, rev: u64| {
        planted(s, 1, by, rev, TOKEN, Value::Other(b"junk".to_vec()))
    };
    for rev in [1, 2, 3, 700, top_on(&s[1])] {
        given(&s, 1, &junk(&s, 0, rev));
        given(&s, 1, &junk(&s, 2, rev));
        assert!(own(&s).is_empty(), "{rev}");
    }
    for rev in [2, 9, 40] {
        given(&s, 1, &junk(&s, 1, rev));
        assert_eq!(own(&s), [rev + 1], "{rev}");
    }
    // At the top of the band there is nothing above.
    given(&s, 1, &junk(&s, 1, top_on(&s[1])));
    assert_eq!(own(&s), [41]);
    assert_eq!(openers.counts(&s[1], TOKEN), some(90, "it"));
}

/// **A machine that was put back from a backup gets its value to the relays** (rule 4).
/// It sets one before it has read what it wrote since the backup. The relay has a later
/// entry of its key, and takes nothing below that.
#[test]
fn a_machine_put_back_from_a_backup_gets_its_value_to_the_relay() {
    let mut s = Several::of_one_person(2);
    let openers = Openers::of(&s, 1);
    let mut relay = Relay::new(0xa1);
    let date = s.now as u64;
    keeps(&mut s, 0, TOKEN, openers.value(0, TOKEN, date, "before"));
    let secret = s[0].own(SECRETS_CHANNEL_NAME);
    let backup = s[0].stored_in(&secret);
    for n in 1..5 {
        keeps(&mut s, 0, TOKEN, openers.value(0, TOKEN, date + n, "since"));
        passes(&s[0], &mut relay, agreed(s.now));
    }
    // The database is as it was.
    let (channel, own) = (secrets_of(&s[0]).id, s.key(0));
    entries::remove_channel(&s[0].conn, &channel).unwrap();
    kept_rows::forget_channel(&s[0].conn, &channel).unwrap();
    for entry in &backup {
        entries::store(&s[0].conn, entry, s.now).unwrap();
    }
    assert_eq!(openers.counts(&s[0], TOKEN), some(date, "before"));
    let new = openers.value(0, TOKEN, date + 100, "set after it");
    assert_eq!(keeps(&mut s, 0, TOKEN, new), Kept::Yes);
    passes(&s[0], &mut relay, agreed(s.now));
    let read = a_new_device_reads(&openers, &relay, &secret);
    assert_eq!(read, some(date + 100, "set after it"));
    let of_the_key = relay.rows.iter().filter(|(_, entry)| entry.author == own);
    assert_eq!(of_the_key.count(), 2, "the value, and the phrase's opener");

    // One that is dated ahead is no such: the value that is held would take its place.
    let ahead = Value::Other(openers.value(0, TOKEN, date + 9 * DAY as u64, "ahead"));
    relay.pushed(&planted(&s, 0, 0, 90, TOKEN, ahead));
    passes(&s[0], &mut relay, agreed(s.now));
    assert!(relay.rows.iter().any(|(_, entry)| entry.rev == 90));
}

/// A copy of the database of `on` in a folder of its own, as a backup of the machine has it.
fn backup_of(on: &Machine) -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("backup.db");
    let to = [path.to_str().unwrap()];
    on.conn.execute("VACUUM INTO ?1", to).unwrap();
    (dir, path)
}

/// **Two machines with one key come to rest** (rule 4), as after a copy to a new computer
/// while the old one is on. After a change each carries the value, by the same key and at the
/// same revision. Each stores what the other wrote, and writes nothing above it.
#[test]
fn two_machines_with_one_key_come_to_rest() {
    for after_a_change in [false, true] {
        let mut s = Several::of_one_person(2);
        let openers = Openers::of(&s, 1);
        keeps(&mut s, 0, TOKEN, openers.value(0, TOKEN, 90, "it"));
        s.pass(0, 1);
        let (_dir, path) = backup_of(&s[1]);
        let twin = Machine {
            conn: cordelia_storage::db::open(&path).unwrap(),
            identity: NodeIdentity::from_seed(*s[1].identity.seed()).unwrap(),
            label: "twin".into(),
        };
        s.machines.push(twin);
        if after_a_change {
            let change = s.change(0, &[0, 1], &[]);
            for n in [1, 2] {
                given(&s, n, &change);
            }
        }
        let (secret, mut relay) = (s[0].own(SECRETS_CHANNEL_NAME), Relay::new(0xa1));
        for round in 0..4 {
            let now = agreed(s.now);
            for n in [1, 2] {
                assert_eq!(
                    passes(&s[n], &mut relay, now),
                    0,
                    "{after_a_change}, {round}"
                );
            }
            s.now += 60;
        }
        assert_eq!(at_the_relay(&relay, &secret).len(), 1);
        // A value that one of them sets is on the other, and at the relay.
        let record = openers.value(1, TOKEN, 95, "by the twin");
        assert_eq!(keeps(&mut s, 2, TOKEN, record), Kept::Yes);
        for n in [2, 1, 2, 1] {
            passes(&s[n], &mut relay, agreed(s.now));
        }
        for n in [1, 2] {
            assert_eq!(openers.counts(&s[n], TOKEN), some(95, "by the twin"));
        }
        assert_eq!(
            a_new_device_reads(&openers, &relay, &secret),
            some(95, "by the twin")
        );
    }
}

/// **A laptop that was put back from its backup takes its own newest value again** (rule 4),
/// whichever relay it meets first. One has an earlier value of the desktop's, which it takes
/// and writes over its own old one. The other has what it had set itself since the backup:
/// that counts, and stands no higher than what it just wrote. It writes it above.
#[test]
fn a_laptop_put_back_from_its_backup_takes_its_own_newest_value_again() {
    for own_first in [false, true] {
        let mut s = Several::of_one_person(3);
        let openers = Openers::of(&s, 1);
        let (mut a, mut b) = (Relay::new(0xa1), Relay::new(0xa2));
        for n in 0..4 {
            let record = openers.value(0, TOKEN, s.now as u64 + n, "old");
            assert_eq!(keeps(&mut s, 0, TOKEN, record), Kept::Yes);
        }
        let (_dir, path) = backup_of(&s[0]);
        s.now += DAY;
        let record = openers.value(1, TOKEN, s.now as u64, "the desktop's");
        assert_eq!(keeps(&mut s, 1, TOKEN, record), Kept::Yes);
        passes(&s[1], &mut b, agreed(s.now));
        s.now += DAY;
        let date = s.now as u64;
        let record = openers.value(0, TOKEN, date, "the newest");
        assert_eq!(keeps(&mut s, 0, TOKEN, record), Kept::Yes);
        passes(&s[0], &mut a, agreed(s.now));

        s.machines[0].conn = cordelia_storage::db::open(&path).unwrap();
        s.now += DAY;
        let now = agreed(s.now);
        for first in [own_first, !own_first] {
            passes(&s[0], if first { &mut a } else { &mut b }, now);
        }
        assert_eq!(openers.counts(&s[0], TOKEN), some(date, "the newest"));
        for n in [0, 1, 0, 1] {
            passes(&s[n], &mut a, now);
            passes(&s[n], &mut b, now);
        }
        assert_eq!(openers.counts(&s[1], TOKEN), some(date, "the newest"));
        let secret = s[0].own(SECRETS_CHANNEL_NAME);
        for relay in [&a, &b] {
            let read = a_new_device_reads(&openers, relay, &secret);
            assert_eq!(read, some(date, "the newest"), "{own_first}");
        }
    }
}

/// **Two devices whose clocks differ do not write above each other for ever**
/// (rule 4): a value that is within a day of the agreed time on one, and not on
/// the other. Each holds another one, and writes it once at most. When its day
/// comes, the later one counts on both, at the next read of it.
#[test]
fn two_devices_whose_clocks_differ_come_to_rest() {
    let mut s = Several::of_one_person(2);
    let start = s.now;
    let openers = Openers::of(&s, 1);
    keeps(&mut s, 0, TOKEN, openers.value(0, TOKEN, 90, "old"));
    s.meet(&[0, 1]);
    // Device 0's clock is 15 minutes ahead of device 1's.
    let (early, late) = (start + 1000, start + 100);
    let ahead = (late + DAY + 300) as u64;
    let record = openers.value(0, TOKEN, ahead, "ahead");
    let (own, there) = (&s[0].identity, &s[0].conn);
    let kept = keep(there, own, TOKEN, record, agreed(early)).unwrap();
    assert_eq!(kept, Kept::Yes);
    let pass = |from: usize, to: usize, at: i64| {
        let (secret, slot) = (
            s[from].own(SECRETS_CHANNEL_NAME),
            s[from].slot_of(SECRETS_CHANNEL_NAME, TOKEN),
        );
        let entries = s[from].stored_in(&secret).into_iter();
        for entry in entries.filter(|entry| entry.slot == slot) {
            take(&s[to].conn, &s[to].identity, &entry, agreed(at)).unwrap();
        }
    };
    let highest = || {
        let of = |n: usize| in_store(&s[n], TOKEN).iter().map(|one| one.rev).max();
        (of(0).unwrap(), of(1).unwrap())
    };
    for _ in 0..50 {
        pass(0, 1, late);
        pass(1, 0, early);
    }
    assert_eq!(openers.counts(&s[0], TOKEN), some(ahead, "ahead"));
    assert_eq!(openers.counts(&s[1], TOKEN), some(90, "old"));
    assert_eq!(highest(), (2, 1), "one entry each, and no more");
    pass(0, 1, late + 300);
    assert_eq!(openers.counts(&s[1], TOKEN), some(ahead, "ahead"));
}

/// **The value that was set last counts, whatever its revision** (rule 4): one that
/// a device set while it was away, below what the others hold. A `setup` that
/// seals a value again keeps its date, so it gives way to one that was set
/// meanwhile; and nobody brings back the seal from before it.
#[test]
fn a_later_value_counts_below_an_earlier_one() {
    let mut s = Several::of_one_person(4);
    let openers = Openers::of(&s, 1);
    for (date, said) in [(10, "a"), (20, "b"), (30, "c")] {
        let record = openers.value(0, TOKEN, date, said);
        assert_eq!(keeps(&mut s, 0, TOKEN, record), Kept::Yes);
    }
    s.meet(&[0, 1]);
    let record = openers.value(2, TOKEN, 40, "set while away");
    assert_eq!(keeps(&mut s, 2, TOKEN, record), Kept::Yes);
    s.meet(&[0, 1, 2]);
    s.meet(&[0, 1, 2]);
    for n in 0..3 {
        assert_eq!(openers.counts(&s[n], TOKEN), some(40, "set while away"));
    }
    // Device 1 is set up anew: a later word, and the value's own date.
    let seal = record_of(&s, 0);
    let again = openers.sealed_again(TOKEN, &seal, 100);
    assert_eq!(keeps(&mut s, 1, TOKEN, again.clone()), Kept::Yes);
    s.meet(&[0, 1, 2]);
    let old_seal = planted(&s, 0, 2, 500, TOKEN, Value::Other(seal));
    for n in 0..3 {
        given(&s, n, &old_seal);
        assert_eq!(record_of(&s, n), again, "{n}");
    }
    let meanwhile = openers.value(2, TOKEN, 41, "meanwhile");
    given(&s, 0, &planted(&s, 0, 3, 1, TOKEN, Value::Other(meanwhile)));
    assert_eq!(openers.counts(&s[0], TOKEN), some(41, "meanwhile"));
    // What is not later is not written here either.
    let older = openers.value(0, TOKEN, 41, "meanwhile");
    let kept = keeps(&mut s, 0, TOKEN, older);
    assert!(matches!(kept, Kept::Yes | Kept::Not(Judged::NotLater)));
    let older = openers.value(0, TOKEN, 40, "x");
    assert_eq!(keeps(&mut s, 0, TOKEN, older), Kept::Not(Judged::NotLater));
}

fn record_of(s: &Several, n: usize) -> Vec<u8> {
    record(&s[n].conn, TOKEN).unwrap().unwrap()
}

/// **A device that counts, and is no opener, cannot keep a value from being set**
/// (rule 4), on a device that has it, nor on one that comes later. It puts the
/// very value that is held, and the one from before, at the top of the band,
/// where nothing can be written above it, and what nobody can read under a name
/// that is not there yet. So it is where he signs with a copy of the key of the
/// device that comes later: what it holds is what counts.
#[test]
fn what_stands_at_the_top_of_the_band_holds_nothing_back() {
    for (replayed, by) in [("it", 2), ("old", 2), ("it", 1), ("old", 1)] {
        let mut s = Several::of_one_person(3);
        let openers = Openers::of(&s, 1);
        let old = openers.value(0, TOKEN, 50, "old");
        keeps(&mut s, 0, TOKEN, old.clone());
        keeps(&mut s, 0, TOKEN, openers.value(0, TOKEN, 90, "it"));
        let copy = match replayed {
            "it" => record_of(&s, 0),
            _ => old,
        };
        let copy = planted(&s, 0, by, top_on(&s[0]), TOKEN, Value::Other(copy));
        let secret = s[0].own(SECRETS_CHANNEL_NAME);
        let (top, how) = (top_on(&s[0]), EACH_UNREADABLE[0]);
        let unread = no_version(&secret, &s[2].identity, "value/new", top, how);
        // Device 1 hears of the thief's first.
        for n in 0..2 {
            given(&s, n, &copy);
            given(&s, n, &unread);
        }
        s.meet(&[0, 1]);
        for n in 0..2 {
            assert_eq!(openers.counts(&s[n], TOKEN), some(90, "it"), "{replayed}");
        }
        if (replayed, by) == ("it", 1) {
            // It has the value by its own key at the top: nothing goes above.
            continue;
        }
        let record = openers.value(1, TOKEN, 91, "set");
        assert_eq!(keeps(&mut s, 1, TOKEN, record), Kept::Yes, "{replayed}");
        let record = openers.value(1, "value/new", 91, "new");
        assert_eq!(keeps(&mut s, 1, "value/new", record), Kept::Yes);
        s.meet(&[0, 1]);
        for n in 0..2 {
            assert_eq!(openers.counts(&s[n], TOKEN), some(91, "set"));
            assert_eq!(openers.counts(&s[n], "value/new"), some(91, "new"));
        }
    }
}

/// **Without a time that another node agreed to nothing comes in** (rule 4), and
/// what is held stays. What is under any other name comes in as ever. A value
/// dated more than a day ahead is refused, and stays out until it is read again
/// after its day has come.
#[test]
fn a_value_needs_an_agreed_time_and_its_day() {
    let s = Several::of_one_person(2);
    let openers = Openers::of(&s, 1);
    let start = s.now;
    let value = |date: i64, said: &str| Value::Other(openers.value(0, TOKEN, date as u64, said));
    let good = planted(&s, 0, 0, 1, TOKEN, value(start, "good"));
    let on = &s[1];
    let gives = |entry: &CheckedEntry, when: When| {
        let taken = take(&on.conn, &on.identity, entry, when).unwrap();
        refused_as(&taken)
    };
    let not_yet = |date: i64| {
        Some(Judged::NotYet {
            date: date as u64,
            by: s.key(0),
        })
    };
    assert_eq!(gives(&good, When::from(start)), not_yet(start));
    assert_eq!(openers.counts(on, TOKEN), None);
    let other = Value::Other(vec![9]);
    let other = planted(&s, 0, 0, 1, "later/name", other);
    assert_eq!(gives(&other, When::from(start)), None);
    assert!(
        on.slot(SECRETS_CHANNEL_NAME, "later/name")
            .current
            .is_some()
    );

    assert_eq!(gives(&good, agreed(start)), None);
    let day = start + 3 * DAY;
    let ahead = planted(&s, 0, 0, 2, TOKEN, value(day, "ahead"));
    assert_eq!(gives(&ahead, agreed(start)), not_yet(day));
    assert_eq!(gives(&ahead, When::from(day)), not_yet(day));
    assert_eq!(openers.counts(on, TOKEN), some(start as u64, "good"));
    // Its day has come.
    assert_eq!(gives(&ahead, agreed(day - DAY)), None);
    assert_eq!(openers.counts(on, TOKEN), some(day as u64, "ahead"));

    let conn = &s[0].conn;
    let record = openers.value(0, TOKEN, start as u64, "good");
    let kept = keep(conn, &s[0].identity, TOKEN, record, When::from(start));
    assert!(matches!(kept.unwrap(), Kept::Not(Judged::NotYet { .. })));
}

// ── At a change of devices ───────────────────────────────────────────

/// **A value stands by the phrase's key alone, and goes along whoever signed it**
/// (rules 1 and 3), the removed device too. Of the openers, that of the removed
/// device does not go along: from then on no value is sealed to it. The others'
/// and the phrase's do. What the removed device brought in its last ten minutes
/// is cut.
#[test]
fn a_removal_takes_out_an_opener_and_no_value() {
    let mut s = Several::of_one_person(3);
    let openers = Openers::of(&s, 1);
    for n in 0..3 {
        let (name, record) = openers.record(n);
        assert_eq!(keeps(&mut s, n, &name, record), Kept::Yes);
    }
    keeps(
        &mut s,
        2,
        TOKEN,
        openers.value(2, TOKEN, 90, "by the removed"),
    );
    let gone = Native::removed(
        &openers.of_a_device[2].0,
        &openers.of_a_device[2].1,
        "value/gone",
        91,
    );
    keeps(&mut s, 2, "value/gone", gone.unwrap());
    s.meet(&[0, 1, 2]);
    let sealed_to = |s: &Several, n: usize| {
        let openers = super::openers(&s[n].conn).unwrap();
        let mut whose: Vec<Option<[u8; 32]>> = openers
            .iter()
            .map(|one| one.word().device().copied())
            .collect();
        whose.sort_unstable();
        whose
    };
    let all = |s: &Several, devices: &[usize]| {
        let mut all: Vec<_> = devices.iter().map(|n| Some(s.key(*n))).collect();
        all.push(None);
        all.sort_unstable();
        all
    };
    assert_eq!(sealed_to(&s, 0), all(&s, &[0, 1, 2]));

    // It is late when it sets one more.
    s.now += DAY;
    let date = s.now as u64;
    keeps(&mut s, 2, TOKEN, openers.value(2, TOKEN, date, "late"));
    keeps(
        &mut s,
        2,
        "value/late",
        openers.value(2, "value/late", date, "late"),
    );
    s.pass(2, 0);
    assert_eq!(openers.counts(&s[0], TOKEN), some(date, "late"));
    s.change(0, &[0, 1], &[2]);
    s.meet(&[0, 1]);
    for n in [0, 1] {
        assert_eq!(openers.counts(&s[n], TOKEN), some(90, "by the removed"));
        assert_eq!(openers.counts(&s[n], "value/gone"), some(91, ""));
        assert_eq!(openers.counts(&s[n], "value/late"), None);
        assert_eq!(sealed_to(&s, n), all(&s, &[0, 1]), "{n}");
        assert_eq!(record(&s[n].conn, &openers.record(2).0).unwrap(), None);
    }
    // A device that is left puts the opener of the removed one back: it is held,
    // and nobody seals to it.
    let (name, record) = openers.record(2);
    given(&s, 0, &planted(&s, 0, 1, 1, &name, Value::Other(record)));
    assert_eq!(sealed_to(&s, 0), all(&s, &[0, 1]));
}

/// **A thief who signs an honest value again takes it from nobody** (rules 1 and 4):
/// he signs the value's own record as an entry of his, with no chain, so that it
/// looks like his, again and again until he is removed. One device has the value
/// from him alone. Meanwhile the person sets a new one. After the removal each
/// device that is left has the value that counts, by itself, before it meets the
/// others: neither who signed an entry nor what its chain says decides, but what the
/// record says of who set it.
#[test]
fn an_honest_value_that_a_thief_signed_again_stands_after_his_removal() {
    for from_the_thief_first in [false, true] {
        for set_meanwhile in [false, true] {
            let mut s = Several::of_one_person(4);
            let openers = Openers::of(&s, 1);
            keeps(&mut s, 0, TOKEN, openers.value(0, TOKEN, 90, "honest"));
            if !from_the_thief_first {
                s.meet(&[0, 1, 2]);
            }
            s.now += DAY;
            let honest = Value::Other(record_of(&s, 0));
            let signs = |s: &mut Several, rev: u64, value: &Value| {
                let again = planted(s, 0, 3, rev, TOKEN, value.clone());
                s.tick();
                for n in 0..3 {
                    given(s, n, &again);
                }
            };
            signs(&mut s, 7, &honest);
            let (date, said) = match set_meanwhile {
                true => {
                    let date = s.now as u64;
                    let new = openers.value(0, TOKEN, date, "new");
                    assert_eq!(keeps(&mut s, 0, TOKEN, new), Kept::Yes);
                    let new = Value::Other(record_of(&s, 0));
                    // Device 2 has the new one from the thief alone.
                    s.pass(0, 1);
                    signs(&mut s, 8, &new);
                    (date, "new")
                }
                false => (90, "honest"),
            };
            let what = format!("{from_the_thief_first}, {set_meanwhile}");
            let change = s.change(0, &[0, 1, 2], &[3]);
            for n in 0..3 {
                given(&s, n, &change);
                assert_eq!(
                    openers.counts(&s[n], TOKEN),
                    some(date, said),
                    "{what}: {n}"
                );
            }
            s.meet(&[0, 1, 2]);
            for n in 0..3 {
                assert_eq!(
                    openers.counts(&s[n], TOKEN),
                    some(date, said),
                    "{what}: {n}"
                );
            }
        }
    }
}

/// **What a removed device set, and what came in its last ten minutes, is cut** (decision
/// 2026-10-24 (removal), rule 7), whichever key brought it, one after the other, to
/// the value from before. What another device set over it stays, also where it was set
/// in those minutes. (A person removes a lost laptop first, and then sets new values:
/// until the removal each is sealed to it.)
#[test]
fn a_removal_cuts_what_the_removed_device_set_last_and_nothing_over_it() {
    let sets = |s: &mut Several, openers: &Openers, by: usize, signed_by: usize, said: &str| {
        let date = s.tick() as u64;
        let value = Value::Other(openers.value(by, TOKEN, date, said));
        let rev = date - 1_790_000_000;
        let entry = planted(s, 0, signed_by, rev, TOKEN, value);
        for n in 0..2 {
            given(s, n, &entry);
        }
        (date, said.to_string())
    };
    for over_it in [false, true] {
        let mut s = Several::of_one_person(4);
        let openers = Openers::of(&s, 1);
        // Set long ago by the opener that is removed: it stays.
        let before = sets(&mut s, &openers, 3, 3, "from before");
        s.now += DAY;
        for (signed_by, said) in [(3, "late"), (2, "later"), (3, "last")] {
            sets(&mut s, &openers, 3, signed_by, said);
        }
        let stays = match over_it {
            true => sets(&mut s, &openers, 2, 2, "mended"),
            false => before,
        };
        let change = s.change(0, &[0, 1, 2], &[3]);
        for n in 0..2 {
            given(&s, n, &change);
            assert_eq!(openers.counts(&s[n], TOKEN), Some(stays.clone()), "{n}");
        }
    }
}

/// What came in by a carry by command, and not at the door, is no such value: the
/// last that came at the door says nothing of it.
#[test]
fn a_removal_does_not_cut_what_the_person_brought_in() {
    let mut s = Several::of_one_person(4);
    let openers = Openers::of(&s, 1);
    let date = s.now as u64;
    let of_the_desktop = Value::Other(openers.value(1, TOKEN, date, "at the door"));
    given(&s, 0, &planted(&s, 0, 1, 1, TOKEN, of_the_desktop));
    let brought = openers.value(3, TOKEN, date + 1, "brought in");
    assert_eq!(keeps(&mut s, 0, TOKEN, brought), Kept::Yes);
    let change = s.change(0, &[0, 1, 2], &[3]);
    given(&s, 0, &change);
    assert_eq!(openers.counts(&s[0], TOKEN), some(date + 1, "brought in"));
}

/// **A value that Cordelia keeps asks for nothing at a vault** (rule 6). So where a
/// person has no name in one, a removal reminds of no device, and else of each.
#[test]
fn a_native_value_alone_reminds_of_nothing_at_a_vault() {
    for has_a_name in [false, true] {
        let mut s = Several::of_one_person(3);
        let openers = Openers::of(&s, 1);
        keeps(&mut s, 0, TOKEN, openers.value(0, TOKEN, 90, "it"));
        let (name, record) = openers.record(2);
        keeps(&mut s, 0, &name, record);
        if has_a_name {
            let place = Value::Other(b"a place".to_vec());
            given(&s, 0, &planted(&s, 0, 1, 1, "github", place));
        }
        s.change(0, &[0, 1], &[2]);
        let reminds = cordelia_storage::secret_devices::waits(&s[0].conn).unwrap();
        let of_it = [s.key(2)];
        assert_eq!(reminds, of_it[..usize::from(has_a_name)]);
    }
}

/// **A value that `setup` seals again is no new one** (rule 4). After a theft a person adds
/// a new machine, sets it up, and removes the lost laptop, all in ten minutes. Every value
/// of the laptop's came to the new machine in those minutes, so it goes from there. The
/// desktop has had them for long: it keeps the new seals, and the new machine has them from
/// there, and opens them. What the laptop set in those minutes goes, sealed again too.
#[test]
fn a_value_that_was_sealed_again_just_before_the_removal_stays() {
    for was_set_late in [false, true] {
        let mut s = Several::of_one_person(3);
        let openers = Openers::of(&s, 1);
        let by_the_laptop = |s: &Several, date: u64, said: &str| {
            let record = openers.value(2, TOKEN, date, said);
            let entry = planted(s, 0, 2, date, TOKEN, Value::Other(record.clone()));
            (record, entry)
        };
        let (mut record, first) = by_the_laptop(&s, 10, "by the laptop");
        given(&s, 0, &first);
        s.now += DAY;
        given(&s, 1, &first);
        if was_set_late {
            let late;
            (record, late) = by_the_laptop(&s, 11, "late");
            given(&s, 0, &late);
            given(&s, 1, &late);
        }
        let word = s.tick() as u64;
        let again = openers.sealed_again(TOKEN, &record, word);
        assert_eq!(keeps(&mut s, 1, TOKEN, again.clone()), Kept::Yes);
        s.meet(&[0, 1]);
        let change = s.change(0, &[0, 1], &[2]);
        given(&s, 1, &change);
        s.meet(&[0, 1]);
        for n in 0..2 {
            assert_eq!(openers.counts(&s[n], TOKEN), some(10, "by the laptop"));
            assert_eq!(record_of(&s, n) == again, !was_set_late, "{n}");
        }
    }
}

/// **What `setup` seals is known by its hash** (rule 1). A thief makes a second value of the
/// date of one that he set long ago. The others refuse it, since it is no later, and a new
/// machine reads it at the relay. `setup` there seals it for all, and it counts by its later
/// word. It is an arrival of his, and no value sealed again: his removal takes it back.
#[test]
fn another_value_of_the_same_date_is_no_value_sealed_again() {
    let mut s = Several::of_one_person(4);
    let openers = Openers::of(&s, 1);
    let first = Value::Other(openers.value(2, TOKEN, 90, "set long ago"));
    let second = loop {
        let it = Value::Other(openers.value(2, TOKEN, 90, "the thief's"));
        if it.hash() < first.hash() {
            break it;
        }
    };
    for n in [0, 1] {
        given(&s, n, &planted(&s, 0, 2, 1, TOKEN, first.clone()));
    }
    s.now += DAY;
    let late = planted(&s, 0, 2, 2, TOKEN, second);
    let refused = Some(Judged::NotLater);
    assert_eq!(
        [0, 1].map(|n| refused_as(&given(&s, n, &late))),
        [refused; 2]
    );
    given(&s, 3, &late);
    let again = openers.sealed_again(TOKEN, &record_of(&s, 3), s.now as u64);
    assert_eq!(keeps(&mut s, 3, TOKEN, again), Kept::Yes);
    s.meet(&[3, 0, 1]);
    assert_eq!(openers.counts(&s[0], TOKEN), some(90, "the thief's"));
    let change = s.change(0, &[0, 1, 3], &[2]);
    for n in [1, 3] {
        given(&s, n, &change);
    }
    s.meet(&[0, 1, 3]);
    for n in [0, 1, 3] {
        assert_eq!(
            openers.counts(&s[n], TOKEN),
            some(90, "set long ago"),
            "{n}"
        );
    }
}

/// So many of them that the device forgets some hide nothing: the honest value that came
/// before stays the one to go back to, though its arrival is the oldest of all.
#[test]
fn a_flood_of_values_before_a_removal_is_cut_whole() {
    let mut s = Several::of_one_person(3);
    let openers = Openers::of(&s, 1);
    let date = s.now as u64;
    keeps(&mut s, 0, TOKEN, openers.value(0, TOKEN, date, "before"));
    s.pass(0, 1);
    s.now += DAY;
    for n in 1..=MAX_FILE_ARRIVALS as u64 + 5 {
        let late = Value::Other(openers.value(2, TOKEN, date + n, "late"));
        given(&s, 1, &planted(&s, 0, 2, 1 + n, TOKEN, late));
    }
    s.tick();
    let change = s.change(0, &[0, 1], &[2]);
    given(&s, 1, &change);
    assert_eq!(openers.counts(&s[1], TOKEN), some(date, "before"));
}

/// **128 names that a thief plants push out nothing of the person's** (the review's first
/// finding): not at his removal, though his were held longer, and a name that is removed
/// makes room for a new one. Removed names are counted apart, so an honest person who
/// removes as many as they set always has room.
#[test]
fn what_a_thief_plants_pushes_out_nothing_of_the_persons() {
    let mut s = Several::of_one_person(3);
    let openers = Openers::of(&s, 1);
    for n in 0..SECRETS_MAX {
        let name = format!("value/p{n:03}");
        let record = openers.value(2, &name, 90, "planted");
        given(&s, 0, &planted(&s, 0, 2, 1, &name, Value::Other(record)));
    }
    let mine: Vec<String> = (0..10).map(|n| format!("value/mine{n}")).collect();
    for name in &mine {
        // The door of this device has places for them, and those of the others too.
        let record = Value::Other(openers.value(1, name, 91, "mine"));
        assert!(matches!(
            given(&s, 0, &planted(&s, 0, 1, 1, name, record)),
            Taken::Own { .. }
        ));
    }
    // And one that the person set with a key of their own, which no change lists: the
    // record says that key of who set it.
    let key = Openers::own_key(9);
    let word = word_for(&openers.phrase, key.public_key(), &key, 5);
    let by_the_key = openers.value_by(&key, &word, "value/mine9", 92, "by the key");
    let entry = planted(&s, 0, 1, 2, "value/mine9", Value::Other(by_the_key));
    assert!(matches!(given(&s, 0, &entry), Taken::Own { .. }));
    s.now += DAY;
    s.change(0, &[0, 1], &[2]);
    for name in &mine[..9] {
        assert_eq!(openers.counts(&s[0], name), some(91, "mine"));
    }
    assert_eq!(openers.counts(&s[0], "value/mine9"), some(92, "by the key"));
    let values = |s: &Several| {
        let names = (0..SECRETS_MAX).map(|n| format!("value/p{n:03}"));
        names
            .filter(|name| openers.counts(&s[0], name).is_some())
            .count()
    };
    assert_eq!(values(&s), SECRETS_MAX - 10);

    // Each that the person removes makes room for one.
    let more = |s: &Several| openers.value(0, "value/more", s.now as u64, "more");
    let record = more(&s);
    assert_eq!(keeps(&mut s, 0, "value/more", record), Kept::NoRoom);
    let gone = openers.removed(0, "value/p000", s.now as u64);
    assert_eq!(keeps(&mut s, 0, "value/p000", gone), Kept::Yes);
    let record = more(&s);
    assert_eq!(keeps(&mut s, 0, "value/more", record), Kept::Yes);

    // And so for years: each name is set once, and removed.
    for n in 0..SECRETS_MAX + 40 {
        let name = format!("value/once{n:03}");
        let date = s.now as u64;
        let gone = match n {
            0 => "value/more".to_string(),
            n => format!("value/once{:03}", n - 1),
        };
        let removed = openers.removed(0, &gone, date + 1);
        assert_eq!(keeps(&mut s, 0, &gone, removed), Kept::Yes, "{n}");
        let record = openers.value(0, &name, date, "once");
        assert_eq!(keeps(&mut s, 0, &name, record), Kept::Yes, "{n}");
    }
    s.now += DAY;
    s.change(0, &[0, 1], &[]);
    assert!(openers.counts(&s[0], "value/once167").is_some());
}

/// **What was taken away last goes along first** (rule 4), of the removed names and of the
/// openers that are gone. A laptop that was off has a value still that was removed since,
/// after more names than there are places for: it brings nothing back.
#[test]
fn a_name_that_was_removed_last_stays_removed() {
    let mut s = Several::of_one_person(3);
    let openers = Openers::of(&s, 1);
    let leaked = "value/leaked";
    keeps(&mut s, 0, leaked, openers.value(0, leaked, 90, "leaked"));
    s.meet(&[0, 1, 2]);
    let date = s.now as u64;
    let last = SECRET_OPENERS_MAX as u8 + 2;
    for n in 0..last {
        let (name, record) = openers.of_the_persons_own((n, 1), 2, 5);
        assert_eq!(keeps(&mut s, 0, &name, record), Kept::Yes, "{n}");
        assert_eq!(super::openers(&s[0].conn).unwrap().len(), 2, "{n}");
        let (name, record) = openers.of_the_persons_own((n, 1), 0, date + u64::from(n));
        assert_eq!(keeps(&mut s, 0, &name, record), Kept::Yes, "{n}");
        assert_eq!(super::openers(&s[0].conn).unwrap().len(), 1, "{n}");
    }
    for n in 0..SECRETS_MAX as u64 + 2 {
        let name = format!("value/n{n:03}");
        let record = openers.removed(0, &name, date + n);
        assert_eq!(keeps(&mut s, 0, &name, record), Kept::Yes, "{n}");
    }
    s.now += DAY;
    let at_last = openers.removed(0, leaked, s.now as u64);
    assert_eq!(keeps(&mut s, 0, leaked, at_last), Kept::Yes);

    s.now += DAY;
    let change = s.change(0, &[0, 1, 2], &[]);
    given(&s, 2, &change);
    s.meet(&[0, 2]);
    for n in [0, 2] {
        assert_eq!(openers.counts(&s[n], leaked).unwrap().1, "", "{n}");
    }
    let has = |name: &str| record(&s[0].conn, name).unwrap().is_some();
    assert!(!has("value/n000") && !has("value/n002") && has("value/n003"));
    // Of the openers too: whoever brings back the record from before, nothing is sealed to
    // the eight that went last.
    for n in 0..last {
        let (name, before) = openers.of_the_persons_own((n, 1), 2, 5);
        assert_eq!(has(&name), n >= 2, "{n}");
        given(&s, 0, &planted(&s, 0, 2, 9, &name, Value::Other(before)));
    }
    let named = super::openers(&s[0].conn).unwrap();
    let mut whose: Vec<_> = named.iter().map(|one| one.word().opener()).collect();
    whose.retain(|key| **key != openers.of_the_phrase.public_key());
    whose.sort_unstable();
    let mut back = [0, 1].map(|n| Openers::own_key(n).public_key());
    back.sort_unstable();
    assert_eq!(whose, back.iter().collect::<Vec<_>>());
}

/// **A device has an opener of each kind,** each under a name of its own (rule 3): the
/// laptop one that opens unasked, one for a touch that lasts for a day, and one for a touch
/// each time. A value that asks nothing is sealed to those that ask nothing and to the
/// phrase. Each of them, and the phrase, can have a later word. One that is gone takes no
/// other with it. All go along at a change, and none of a removed device.
#[test]
fn a_device_has_an_opener_of_each_kind() {
    let mut s = Several::of_one_person(3);
    let openers = Openers::of(&s, 1);
    let date = s.now as u64;
    let all: Vec<(usize, u8)> = (0..3)
        .flat_map(|n| [1, 100, 200].map(|asks| (n, asks)))
        .collect();
    for later in [0, 1] {
        for (n, asks) in &all {
            let (name, record) = openers.asking_record(*n, *asks, date + later);
            assert_eq!(keeps(&mut s, 0, &name, record), Kept::Yes, "{name}");
        }
        let opener = &openers.of_the_phrase;
        let word = Word::by(
            &openers.phrase,
            date + later,
            Whose::ThePhrase,
            &opener.public_key(),
        );
        let record = Opener::record(&word, &opener.signed_kem_key().unwrap()).unwrap();
        assert_eq!(keeps(&mut s, 0, "opener/phrase", record), Kept::Yes);
    }
    let named = |s: &Several| {
        let named = super::openers(&s[0].conn).unwrap().into_iter();
        let named = named.map(|one| (one.word().device().copied(), one.word().asks()));
        named.collect::<BTreeSet<_>>()
    };
    let of = |s: &Several, devices: &[usize]| {
        let mut of: BTreeSet<_> = devices.iter().map(|n| (Some(s.key(*n)), 1)).collect();
        of.insert((None, 255));
        of
    };
    assert_eq!(named(&s), of(&s, &[0, 1, 2]));
    // A value that asks nothing is kept for those alone.
    let read = |n: usize, asks: u8| {
        let (name, record) = openers.asking_record(n, asks, date);
        Opener::read(&openers.phrase.public_key(), &name, &record).unwrap()
    };
    let (writer, word) = &openers.of_a_device[0];
    let phrase = super::openers(&s[0].conn).unwrap();
    let phrase = phrase.into_iter().find(Opener::is_the_phrase).unwrap();
    for (asks, kept) in [(200, Kept::ForAnother), (1, Kept::Yes)] {
        let to = [phrase.clone(), read(0, asks)];
        let record = Native::set(writer, word, TOKEN, date, b"it", &to).unwrap();
        assert_eq!(keeps(&mut s, 0, TOKEN, record), kept, "{asks}");
    }

    // The phrase says that one of the laptop's is gone.
    let has = |s: &Several, n: usize, asks: u8| {
        let name = openers.asking_record(n, asks, 1).0;
        let its = record(&s[0].conn, &name).unwrap();
        its.is_some_and(|its| Opener::read(&openers.phrase.public_key(), &name, &its).is_some())
    };
    let (name, _) = openers.asking_record(0, 100, 1);
    let gone = openers.asking(0, 100, 1).1.gone(&openers.phrase, date + 2);
    assert_eq!(keeps(&mut s, 0, &name, gone.gone_record()), Kept::Yes);
    s.now += DAY;
    s.change(0, &[0, 1], &[2]);
    for (n, asks) in all {
        assert_eq!(
            has(&s, n, asks),
            n != 2 && (n, asks) != (0, 100),
            "{n} {asks}"
        );
    }
    assert!(record(&s[0].conn, &name).unwrap().is_some());
    assert_eq!(named(&s), of(&s, &[0, 1]));
}

/// **At most 8 openers that ask the same, and the phrase has its place among them**
/// (rule 3), also where its record comes last: nothing is sealed without it. The three
/// kinds that there are to be go along at a change, each with as many.
#[test]
fn the_phrase_has_its_place_among_the_openers_of_each_kind() {
    let mut s = Several::of_one_person(2);
    let openers = Openers::of(&s, 1);
    let keeps_it = |s: &mut Several, (name, record): (String, Vec<u8>)| {
        let when = agreed(s.tick());
        keep(&s[0].conn, &s[0].identity, &name, record, when).unwrap()
    };
    let most = SECRET_OPENERS_MAX as u8;
    for asks in [1, 100, 200] {
        for n in 1..most {
            let one = openers.of_the_persons_own((n, asks), 2, 5);
            assert_eq!(keeps_it(&mut s, one), Kept::Yes, "{n} {asks}");
        }
        let one = openers.of_the_persons_own((most, asks), 2, 5);
        assert_eq!(keeps_it(&mut s, one), Kept::NoRoom, "{asks}");
        // One that is there takes a later word.
        let one = openers.of_the_persons_own((1, asks), 2, 6);
        assert_eq!(keeps_it(&mut s, one), Kept::Yes, "{asks}");
    }
    let phrase = ("opener/phrase".to_string(), openers.of_the_phrase());
    assert_eq!(keeps_it(&mut s, phrase), Kept::Yes);
    let named = |s: &Several| {
        let to = super::openers(&s[0].conn).unwrap();
        assert_eq!(to.iter().filter(|one| one.is_the_phrase()).count(), 1);
        let (writer, word) = &openers.of_a_device[0];
        assert!(Native::set(writer, word, TOKEN, 90, b"it", &to).is_ok());
        to.len()
    };
    assert_eq!(named(&s), SECRET_OPENERS_MAX);
    s.now += DAY;
    s.change(0, &[0, 1], &[]);
    assert_eq!(named(&s), SECRET_OPENERS_MAX);
    let has = |s: &Several, n: u8, asks: u8| {
        let (name, _) = openers.of_the_persons_own((n, asks), 2, 5);
        record(&s[0].conn, &name).unwrap().is_some()
    };
    for asks in [1, 100, 200] {
        assert!((1..most).all(|n| has(&s, n, asks)), "{asks}");
    }

    // More than there can be, from devices that were set up apart: the phrase goes along,
    // whose word is the latest, and those with the earliest words.
    let opener = &openers.of_the_phrase;
    let word = Word::by(&openers.phrase, 100, Whose::ThePhrase, &opener.public_key());
    let phrase = Opener::record(&word, &opener.signed_kem_key().unwrap()).unwrap();
    let phrase = ("opener/phrase".to_string(), phrase);
    assert_eq!(keeps_it(&mut s, phrase), Kept::Yes);
    for asks in [1, 100, 200] {
        for n in most..50 {
            let (name, record) = openers.of_the_persons_own((n, asks), 2, 90 - u64::from(n));
            given(&s, 0, &planted(&s, 0, 1, 1, &name, Value::Other(record)));
        }
    }
    s.now += DAY;
    s.change(0, &[0, 1], &[]);
    assert_eq!(named(&s), SECRET_OPENERS_MAX);
    let each = [1, 100, 200].into_iter();
    let others = each.flat_map(|asks| (1..50).map(move |n| (n, asks)));
    let others = others.filter(|(n, asks)| has(&s, *n, *asks)).count();
    assert_eq!(others, SECRET_OPENERS_CARRIED_MAX - 1);
    for asks in [1, 100, 200] {
        assert!(has(&s, 1, asks) && has(&s, 49, asks) && !has(&s, most, asks));
    }
}

/// **Two devices that were set up apart make one opener too many** (rule 3). Each device
/// leaves out the same one, that with the latest word, and never the phrase, whose word is
/// later still. So a value can be sealed. The one left out has its place once another goes.
#[test]
fn one_opener_too_many_is_left_out_by_every_device() {
    let mut s = Several::of_one_person(2);
    let openers = Openers::of(&s, 1);
    let most = SECRET_OPENERS_MAX as u8;
    let keeps_it = |s: &mut Several, on: usize, (name, record): (String, Vec<u8>)| {
        let kept = keeps(s, on, &name, record);
        assert_eq!(kept, Kept::Yes, "{name} on {on}");
    };
    for n in 1..most - 1 {
        keeps_it(&mut s, 0, openers.of_the_persons_own((n, 1), 2, 5));
    }
    s.meet(&[0, 1]);
    let date = s.now as u64;
    for (on, n) in [(1, most - 1), (0, most)] {
        let word = date + u64::from(n);
        keeps_it(&mut s, on, openers.of_the_persons_own((n, 1), 2, word));
        let opener = &openers.of_the_phrase;
        let word = Word::by(
            &openers.phrase,
            word + 20,
            Whose::ThePhrase,
            &opener.public_key(),
        );
        let record = Opener::record(&word, &opener.signed_kem_key().unwrap()).unwrap();
        keeps_it(&mut s, on, ("opener/phrase".into(), record));
    }
    s.meet(&[0, 1]);
    let named = |s: &Several, on: usize| {
        let to = super::openers(&s[on].conn).unwrap();
        let (writer, word) = &openers.of_a_device[on];
        assert!(Native::set(writer, word, TOKEN, 90, b"it", &to).is_ok());
        let named = to.iter().map(|one| *one.word().opener());
        named.collect::<BTreeSet<_>>()
    };
    let of = |own: &[u8]| {
        let own = own.iter().map(|n| Openers::own_key(*n).public_key());
        let phrase = openers.of_the_phrase.public_key();
        own.chain([phrase]).collect::<BTreeSet<_>>()
    };
    for on in [0, 1] {
        assert_eq!(named(&s, on), of(&[1, 2, 3, 4, 5, 6, 7]), "{on}");
    }
    let (name, record) = openers.of_the_persons_own((most + 1, 1), 2, date);
    assert_eq!(keeps(&mut s, 0, &name, record), Kept::NoRoom);

    s.now += DAY;
    let change = s.change(0, &[0, 1], &[]);
    given(&s, 1, &change);
    keeps_it(&mut s, 0, openers.of_the_persons_own((3, 1), 0, date + 1));
    s.meet(&[0, 1]);
    for on in [0, 1] {
        assert_eq!(named(&s, on), of(&[1, 2, 4, 5, 6, 7, 8]), "{on}");
    }
}

/// **What a `setup` makes is kept, in the order in which it makes it** (rule 3): the
/// phrase's opener, the new one, and the values. Values that came first would have a copy
/// for an opener that nobody knows yet. An opener that asks for a touch gets no copy, so
/// what `setup` seals to and what the node takes are one rule. **And what changed between
/// the two is seen:** a value that was set meanwhile, and a device that was removed.
#[test]
fn what_setup_makes_is_kept_in_its_order() {
    use cordelia_crypto::native_lock::setup::{Named, NewOpener, SetUp, set_up};
    let mut s = Several::of_one_person(3);
    let openers = Openers::of(&s, 1);
    let of_devices = [0, 1, 2].map(|n| openers.record(n));
    let asks = openers.asking_record(1, 100, 5);
    for (name, record) in of_devices.iter().chain([&asks]) {
        assert_eq!(keeps(&mut s, 0, name, record.clone()), Kept::Yes, "{name}");
    }
    let sealed = |s: &Several, name: &str, date: u64, said: &[u8]| {
        let to = super::openers(&s[0].conn).unwrap();
        let (writer, word) = &openers.of_a_device[0];
        Native::set(writer, word, name, date, said, &to).unwrap()
    };
    let names = ["value/z", "value/a"];
    for name in names {
        let value = sealed(&s, name, 90, b"a value");
        assert_eq!(keeps(&mut s, 0, name, value), Kept::Yes);
    }
    let held = |s: &Several, names: &mut dyn Iterator<Item = &str>| -> Vec<Named> {
        let of = |name: &str| {
            record(&s[0].conn, name)
                .unwrap()
                .map(|it| (name.into(), it))
        };
        names.filter_map(of).collect()
    };
    let chip = NodeIdentity::from_seed([77; 32]).unwrap();
    // `setup` on device 0, by what it holds now.
    let made = |s: &Several| -> SetUp {
        let new = NewOpener {
            device: s.key(0),
            keeper: SECRET_KEEPER_TPM,
            key: chip.public_key(),
            kem: chip.signed_kem_key().unwrap(),
        };
        let of_devices = of_devices.iter().chain([&asks]).map(|(name, _)| &name[..]);
        let its = held(s, &mut ["opener/phrase"].into_iter().chain(of_devices));
        let values = held(s, &mut names.into_iter());
        set_up(&s.phrase, &new, s.now as u64, &its, &values).unwrap()
    };

    let its = made(&s);
    let (name, value) = its.records.last().unwrap().clone();
    assert_eq!(keeps(&mut s, 0, &name, value), Kept::ForAnother);
    for (name, record) in its.records {
        assert_eq!(keeps(&mut s, 0, &name, record), Kept::Yes, "{name}");
    }
    let opens = |s: &Several, name: &str| {
        let held = record(&s[0].conn, name).unwrap().unwrap();
        let value = Native::read(&openers.phrase.public_key(), name, &held).unwrap();
        assert_eq!((value.date(), *value.set_by()), (90, s.key(0)), "{name}");
        value.open(&chip).unwrap().to_vec()
    };
    for name in names {
        assert_eq!(opens(&s, name), b"a value");
    }

    // A value that is set while the phrase is typed stays, and is not lost to its old one.
    let its = made(&s);
    let newer = sealed(&s, "value/a", 91, b"a newer value");
    assert_eq!(keeps(&mut s, 0, "value/a", newer.clone()), Kept::Yes);
    let kept: Vec<Kept> = its
        .records
        .into_iter()
        .map(|(name, record)| keeps(&mut s, 0, &name, record))
        .collect();
    let not = Kept::Not(Judged::NotLater);
    assert_eq!(kept, [Kept::Yes, Kept::Yes, Kept::Yes, not]);
    assert_eq!(record(&s[0].conn, "value/a").unwrap(), Some(newer));

    // And no value is kept that a device could open which was removed meanwhile.
    let its = made(&s);
    s.change(0, &[0, 1], &[2]);
    let kept = its.records.into_iter().skip(2);
    for (name, record) in kept.collect::<Vec<_>>() {
        assert_eq!(keeps(&mut s, 0, &name, record), Kept::ForAnother, "{name}");
    }
}

/// A record that was sealed before a removal is not kept after it, where it has a copy for
/// the removed device (the review's ninth finding). And a value that a newer version of
/// Cordelia set, which asks for something that this one does not know, is not written over
/// (rule 5): it is kept and carried like any other.
#[test]
fn a_record_for_a_removed_opener_and_one_over_a_later_kind_are_refused() {
    let mut s = Several::of_one_person(3);
    let openers = Openers::of(&s, 1);
    let phrase = openers.of_the_phrase();
    keeps(&mut s, 0, "opener/phrase", phrase);
    for n in 0..3 {
        let (name, record) = openers.record(n);
        assert_eq!(keeps(&mut s, 0, &name, record), Kept::Yes);
    }
    let sealed = |s: &Several, name: &str| {
        let to = super::openers(&s[0].conn).unwrap();
        let (writer, word) = &openers.of_a_device[0];
        Native::set(writer, word, name, s.now as u64, b"new", &to).unwrap()
    };
    let before = sealed(&s, TOKEN);
    s.change(0, &[0, 1], &[2]);
    assert_eq!(keeps(&mut s, 0, TOKEN, before), Kept::ForAnother);
    let after = sealed(&s, TOKEN);
    assert_eq!(keeps(&mut s, 0, TOKEN, after), Kept::Yes);

    // Of a value, and of a removal: that asks too, or it would not count over the value.
    given(&s, 1, &s[0].latest());
    for (name, is_removed) in [("value/asks", false), ("value/asked", true)] {
        let later = openers.asks((0, 100), name, 95, is_removed);
        let entry = planted(&s, 0, 0, 1, name, Value::Other(later.clone()));
        assert!(matches!(given(&s, 1, &entry), Taken::Own { .. }));
        assert_eq!(record(&s[1].conn, name).unwrap(), Some(later));
        // Whatever this version says is later, and does not count over it.
        let date = s.now as u64 + 5;
        for over in [
            openers.value(1, name, date, "x"),
            openers.removed(1, name, date),
        ] {
            assert_eq!(keeps(&mut s, 1, name, over), Kept::OfALaterVersion);
        }
    }
}

/// **A device of a later version beside two of this one** (rules 5 and 7). It puts a touch
/// on a value, removes one that asked for a touch, and writes under names of its own. This
/// version keeps all of it and carries it, and neither `set`, `rm` nor `setup` goes over
/// it. After the removal of that device what the lock knows stays, and what this version
/// does not know goes with its maker.
#[test]
fn what_a_later_version_set_is_kept_and_carried() {
    let mut s = Several::of_one_person(3);
    let openers = Openers::of(&s, 1);
    let date = s.now as u64;
    keeps(&mut s, 0, TOKEN, openers.value(0, TOKEN, date, "old"));
    let of_the_db = openers.value(0, "value/db", date, "db");
    keeps(&mut s, 0, "value/db", of_the_db);
    s.meet(&[0, 1, 2]);
    s.now += DAY;
    let at = s.now as u64;
    let asks = |asks: u8, name: &str, is_removed: bool| {
        Value::Other(openers.asks((1, asks), name, at, is_removed))
    };
    let there = [
        (TOKEN, asks(200, TOKEN, false)),
        ("value/db", asks(100, "value/db", true)),
        ("policy/github-token", Value::Other(vec![7; 40])),
        ("session/x", text("a text")),
    ];
    for (name, value) in &there {
        let entry = planted(&s, 0, 1, 5, name, value.clone());
        for n in [0, 2] {
            given(&s, n, &entry);
        }
    }
    let reads = |s: &Several, n: usize| {
        there.each_ref().map(|(name, value)| {
            let current = s[n].slot(SECRETS_CHANNEL_NAME, name).current;
            current.is_some_and(|it| it.value == *value)
        })
    };
    assert_eq!([reads(&s, 0), reads(&s, 2)], [[true; 4]; 2]);
    for name in [TOKEN, "value/db"] {
        for over in [
            openers.value(0, name, at + 9, "x"),
            openers.removed(0, name, at + 9),
        ] {
            assert_eq!(keeps(&mut s, 0, name, over), Kept::OfALaterVersion);
        }
    }
    let held = record(&s[0].conn, TOKEN).unwrap().unwrap();
    let native = Native::read(&openers.phrase.public_key(), TOKEN, &held).unwrap();
    let (opener, phrase) = (&openers.of_the_phrase, &openers.phrase);
    let word = Word::by(phrase, at + 9, Whose::ThePhrase, &opener.public_key());
    let its = Opener::record(&word, &opener.signed_kem_key().unwrap()).unwrap();
    let to = [Opener::read(&phrase.public_key(), "opener/phrase", &its).unwrap()];
    assert!(native.sealed_again(opener, &word, TOKEN, &to).is_err());

    s.now += DAY;
    let change = s.change(0, &[0, 1, 2], &[]);
    given(&s, 2, &change);
    assert_eq!([reads(&s, 0), reads(&s, 2)], [[true; 4]; 2]);
    s.now += DAY;
    let change = s.change(0, &[0, 2], &[1]);
    given(&s, 2, &change);
    let of_the_lock = [true, true, false, false];
    assert_eq!([reads(&s, 0), reads(&s, 2)], [of_the_lock; 2]);
}

/// **The values and the openers have places of their own** (decision 2026-12-22
/// (secrets), rule 8): at the door and at a change, no flood under any other name
/// keeps one out, and 128 values, as many removed names and 8 openers push out no name.
#[test]
fn values_and_names_do_not_push_each_other_out() {
    let mut s = Several::of_one_person(2);
    let openers = Openers::of(&s, 1);
    let secret = s[1].own(SECRETS_CHANNEL_NAME);
    let floods = |s: &Several, called: &str, many: usize| {
        let mut taken = 0;
        for n in 0..many {
            let value = Value::Other(vec![9, 9]);
            let name = format!("{called}{n:04}");
            let entry = entry_by(&s[1].identity, &secret, 1, &name, value, &[]);
            taken += usize::from(matches!(given(s, 0, &entry), Taken::Own { .. }));
        }
        taken
    };
    keeps(&mut s, 0, TOKEN, openers.value(0, TOKEN, 90, "first"));
    // The channel is full of what nobody here knows, beside that and the phrase.
    assert_eq!(
        floods(&s, "x/", SECRETS_HELD_MAX + 20),
        SECRETS_HELD_MAX - 2
    );
    for n in 0..2 * SECRETS_MAX - 1 {
        let name = format!("value/n{n:03}");
        let record = match n < SECRETS_MAX - 1 {
            true => openers.value(1, &name, 90, "it"),
            false => openers.removed(1, &name, 90),
        };
        let entry = planted(&s, 0, 1, 1, &name, Value::Other(record));
        assert!(matches!(given(&s, 0, &entry), Taken::Own { .. }), "{n}");
    }
    for n in 0..2 {
        let (name, record) = openers.record(n);
        given(&s, 0, &planted(&s, 0, 1, 1, &name, Value::Other(record)));
    }
    // One value more is refused here, and a value that is held can be set.
    let more = openers.value(0, "value/more", 95, "more");
    assert_eq!(keeps(&mut s, 0, "value/more", more), Kept::NoRoom);
    let again = openers.value(0, TOKEN, 95, "again");
    assert_eq!(keeps(&mut s, 0, TOKEN, again), Kept::Yes);

    s.now += DAY;
    s.change(0, &[0, 1], &[]);
    let held = |s: &Several, prefix: &str| {
        let secret = s[0].own(SECRETS_CHANNEL_NAME);
        let names = s[0].stored_in(&secret).into_iter();
        names
            .filter(|entry| entry.open(&secret).unwrap().name.starts_with(prefix))
            .count()
    };
    assert_eq!(held(&s, "value/"), 2 * SECRETS_MAX);
    assert_eq!(held(&s, "opener/"), 3);
    let others = cordelia_core::protocol::SECRETS_OTHERS_CARRIED_MAX;
    assert_eq!(held(&s, "x/"), others);

    // And the other way round: more values than there can be, by an opener that
    // was stolen, and then the names of secrets.
    let mut s = Several::of_one_person(2);
    let secret = s[1].own(SECRETS_CHANNEL_NAME);
    for n in 0..SECRETS_MAX + 40 {
        let name = format!("value/n{n:03}");
        let record = openers.value(1, &name, 90, "it");
        given(&s, 0, &planted(&s, 0, 1, 1, &name, Value::Other(record)));
    }
    for n in 0..SECRETS_MAX {
        let to = cordelia_core::secrets::Reference::of("work", "secret", "a", "token");
        let value = Value::Other(to.unwrap().to_entry());
        let entry = entry_by(&s[1].identity, &secret, 1, &format!("n{n:03}"), value, &[]);
        assert!(matches!(given(&s, 0, &entry), Taken::Own { .. }), "{n}");
    }
    s.now += DAY;
    s.change(0, &[0, 1], &[]);
    assert_eq!(held(&s, "value/"), SECRETS_MAX);
    assert_eq!(held(&s, "n"), SECRETS_MAX);
    // Those that were held longest.
    assert!(openers.counts(&s[0], "value/n127").is_some());
    assert!(openers.counts(&s[0], "value/n128").is_none());
}

// ── A carry by command ───────────────────────────────────────────────

/// Three devices, the laptop, the desktop and the tablet, and what a relay has of
/// `:secrets` from before the laptop removed the tablet. The node of the laptop,
/// which another node agreed to a time with where `agreed` says so.
struct AfterARemoval {
    node: Node,
    openers: Openers,
    /// The keys of the three.
    keys: Vec<[u8; 32]>,
    at: u64,
}

fn after_a_removal(is_agreed: bool) -> AfterARemoval {
    let mut s = Several::of_one_person(3);
    // A command goes by the wall clock: the fixture's is set behind it.
    s.now = chrono::Utc::now().timestamp() - 3600;
    let at = s.now as u64;
    let openers = Openers::of(&s, at);
    keeps(&mut s, 0, TOKEN, openers.value(0, TOKEN, at, "held"));
    keeps(
        &mut s,
        0,
        "value/other",
        openers.value(0, "value/other", at + 9, "held"),
    );
    let old = s[0].own(SECRETS_CHANNEL_NAME);
    let again = |name: &str, record: Vec<u8>| openers.sealed_again(name, &record, at + 1);
    let by = |n: usize, rev: u64, name: &str, value: Vec<u8>| {
        entry_by(&s[n].identity, &old, rev, name, Value::Other(value), &[])
    };
    let value = |n: usize, name: &str, date: u64, said: &str| openers.value(n, name, date, said);
    let of = |n: usize| openers.record(n);
    // Two that the desktop had from the tablet: one was set by the desktop, and one
    // by the tablet. And one of the desktop's that the tablet alone signed.
    let through = |by: usize, name: &str| {
        let it = Value::Other(value(by, name, at, "it"));
        let of_the_tablet = Link::of(&it, s.key(2));
        entry_by(&s[1].identity, &old, 1, name, it, &[of_the_tablet])
    };
    let there = [
        through(1, "value/through"),
        through(2, "value/its"),
        by(2, 1, "value/alone", value(1, "value/alone", at, "it")),
        // One that the tablet set, and the phrase sealed again since.
        by(
            1,
            1,
            "value/again",
            again("value/again", value(2, "value/again", at, "it")),
        ),
        // A later value, below an older one and below junk.
        by(1, 2, TOKEN, value(1, TOKEN, at + 5, "later")),
        by(0, 9, TOKEN, value(0, TOKEN, at - 5, "older")),
        by(2, 30, TOKEN, value(2, TOKEN, at + 6, "by the tablet")),
        by(1, 7, "value/other", value(1, "value/other", at, "older")),
        by(1, 1, "value/only", value(1, "value/only", at, "only there")),
        by(1, 1, "value/junk", b"junk".to_vec()),
        by(
            2,
            5,
            "value/theirs",
            value(2, "value/theirs", at - 9, "its first"),
        ),
        by(
            2,
            1,
            "value/theirs",
            value(2, "value/theirs", at, "its last"),
        ),
        by(
            2,
            2,
            "value/ahead",
            value(2, "value/ahead", at + 9 * DAY as u64, "x"),
        ),
        by(1, 1, &of(1).0, of(1).1),
        by(1, 1, &of(2).0, of(2).1),
        by(0, 1, "value/theirs", b"junk".to_vec()),
    ];
    s.change(0, &[0, 1], &[2]);
    let keys = (0..3).map(|n| s.key(n)).collect();
    let node = Node::of(s.machines.remove(0));
    node.relay_holds(&old, &there);
    if is_agreed {
        node.state.sync_control.agreed();
    }
    AfterARemoval {
        node,
        openers,
        keys,
        at,
    }
}

impl AfterARemoval {
    fn counts(&self, name: &str) -> Option<(u64, String)> {
        let conn = self.node.state.db.lock().unwrap();
        let counts = record(&conn, name).unwrap();
        counts.map(|record| self.openers.opens(name, &record))
    }
}

/// **At a carry by command the judge decides too** (rule 4), and not whether the
/// channel has the name: a value that is later than the one held comes in, from
/// below an older one and below junk, and none that is earlier. An opener comes in
/// where its device counts. What the removed device signed does not. A second run
/// brings in nothing, and nor does a first with no time that a node agreed to.
#[actix_web::test]
async fn a_carry_by_command_brings_in_what_counts() {
    let there = after_a_removal(false);
    let state = &there.node.state;
    let done = carry_name(state, SECRETS_CHANNEL_NAME, false)
        .await
        .unwrap();
    assert_eq!(done.tally.carried, 0, "{done:?}");
    assert_eq!(there.counts("value/only"), None);

    let there = after_a_removal(true);
    let (state, at) = (&there.node.state, there.at);
    let done = carry_name(state, SECRETS_CHANNEL_NAME, false)
        .await
        .unwrap();
    // Of the tablet's: under four names, and its opener.
    assert_eq!((done.tally.carried, done.tally.cut), (5, 5), "{done:?}");
    assert_eq!(there.counts("value/through"), some(at, "it"));
    assert_eq!(there.counts("value/alone"), some(at, "it"));
    assert_eq!(there.counts(TOKEN), some(at + 5, "later"));
    assert_eq!(there.counts("value/other"), some(at + 9, "held"));
    assert_eq!(there.counts("value/only"), some(at, "only there"));
    for name in [
        "value/junk",
        "value/theirs",
        "value/ahead",
        "value/its",
        "value/again",
    ] {
        assert_eq!(there.counts(name), None, "{name}");
    }
    let whose = {
        let conn = state.db.lock().unwrap();
        super::openers(&conn).unwrap()
    };
    let whose: Vec<_> = whose
        .iter()
        .map(|one| one.word().device().copied())
        .collect();
    assert_eq!(whose, [None, Some(there.keys[1])]);
    let again = carry_name(state, SECRETS_CHANNEL_NAME, false)
        .await
        .unwrap();
    assert_eq!(again.tally.carried, 0, "{again:?}");
}

/// **What a removed device set comes in with the phrase, and only where there is
/// nothing** (section 7, item 1): what a person is shown, and then taken, is under
/// each name the one that counts, and none that is dated ahead.
#[actix_web::test]
async fn what_a_removed_device_set_comes_in_with_the_phrase_where_there_is_none() {
    let there = after_a_removal(true);
    let (state, at) = (&there.node.state, there.at);
    let named = [crate::carry::naming_words(&there.keys[2])];
    let found = look_from(state, SECRETS_CHANNEL_NAME, &named)
        .await
        .unwrap();
    assert_eq!(
        (&found["empty"], &found["above"][0]),
        (&3.into(), &TOKEN.into()),
        "{found}"
    );
    let allows = Allows::From {
        name: SECRETS_CHANNEL_NAME.into(),
        keys: vec![hex::encode(there.keys[2])],
        above: Vec::new(),
    };
    let phrase = cordelia_crypto::phrase::Phrase::parse(crate::several::WORDS).unwrap();
    let word = there.node.word(&phrase, &allows);
    let done = take_from(state, &word).await.unwrap();
    assert_eq!(done["carried"], 3, "{done}");
    assert_eq!(there.counts("value/theirs"), some(at, "its last"));
    // The desktop alone signed the entry of this one.
    assert_eq!(there.counts("value/its"), some(at, "it"));
    assert_eq!(there.counts("value/again"), some(at, "it"));
    // And the tablet that one of the desktop's: it is not what the person named.
    assert_eq!(there.counts("value/alone"), None);
    assert_eq!(there.counts(TOKEN), some(at, "held"));
    assert_eq!(there.counts("value/ahead"), None);
}

/// `--from` counts each value once, through however many changes of devices it went: it asks
/// for as many as it then copies.
#[actix_web::test]
async fn a_value_that_went_through_several_changes_is_counted_once() {
    let mut s = Several::of_one_person(3);
    s.now = chrono::Utc::now().timestamp() - 60 * DAY;
    let openers = Openers::of(&s, 1);
    let names = [TOKEN, "value/db", "value/mail"];
    for name in names {
        let record = openers.value(2, name, s.now as u64, "of the laptop");
        assert_eq!(keeps(&mut s, 2, name, record), Kept::Yes);
    }
    s.meet(&[0, 1, 2]);
    let mut there = Vec::new();
    for _ in 0..3 {
        let secret = s[1].own(SECRETS_CHANNEL_NAME);
        there.push((secret, s[1].stored_in(&secret)));
        s.now += 5 * DAY;
        let change = s.change(1, &[0, 1, 2], &[]);
        for n in [0, 2] {
            given(&s, n, &change);
        }
    }
    let laptop = s.key(2);
    s.change(0, &[0, 1], &[2]);
    // It has none of them, whatever the reason.
    let id = secrets_of(&s[0]).id;
    entries::remove_channel(&s[0].conn, &id).unwrap();
    let node = Node::of(s.machines.remove(0));
    for (secret, entries) in &there {
        node.relay_holds(secret, entries);
    }
    node.state.sync_control.agreed();
    let named = [crate::carry::naming_words(&laptop)];
    let found = look_from(&node.state, SECRETS_CHANNEL_NAME, &named).await;
    assert_eq!(found.unwrap()["empty"], 3);
    let allows = Allows::From {
        name: SECRETS_CHANNEL_NAME.into(),
        keys: vec![hex::encode(laptop)],
        above: Vec::new(),
    };
    let phrase = cordelia_crypto::phrase::Phrase::parse(crate::several::WORDS).unwrap();
    let done = take_from(&node.state, &node.word(&phrase, &allows))
        .await
        .unwrap();
    assert_eq!(
        (&done["carried"], &done["held"]),
        (&3.into(), &0.into()),
        "{done}"
    );
}

/// **No other channel is read by the lock's rules** (the review's fourth finding). What
/// an agent keeps under such a name in an ordinary one is read by its revisions: one
/// version, the last.
#[test]
fn an_ordinary_channel_is_read_by_no_rule_of_the_locks() {
    let s = Several::of_one_person(1);
    let openers = Openers::of(&s, 1);
    let entry = planted(
        &s,
        0,
        0,
        1,
        TOKEN,
        Value::Other(openers.value(0, TOKEN, 90, "it")),
    );
    let read = [Generation {
        number: s[0].number(),
        change: None,
        secret: s[0].own(SECRETS_CHANNEL_NAME).into(),
        entries: vec![entry],
        said: Vec::new(),
        swept: 0,
        swept_names: Default::default(),
    }];
    for (name, many) in [("lab", 0), (SECRETS_CHANNEL_NAME, 1)] {
        let set = last_set(&s[0].conn, name, &read, Some(s.now)).unwrap();
        assert_eq!(set.len(), many, "{name}");
    }
    let version = Version {
        rev: 1,
        name: "value/limit".into(),
        value: Value::Other(b"{}".to_vec()),
        entries: Vec::new(),
    };
    assert!(!is_of("lab", &version) && is_of(SECRETS_CHANNEL_NAME, &version));
    let (conn, own) = (&s[0].conn, &s[0].identity);
    let of_it = ("lab", &version, Rule::Counts(None));
    assert_eq!(
        brought(conn, Some(own), of_it, &[], agreed(s.now)).unwrap(),
        None
    );
}

// ── Two relays, and any order ────────────────────────────────────────

/// A relay: of each key in each slot the entry at the highest revision, each at a
/// place of its own, which it hands in pages.
struct Relay {
    key: [u8; 32],
    rows: Vec<(u64, CheckedEntry)>,
    last: u64,
    /// How many entries it has room for.
    room: usize,
}

const MARK: Mark = [7; 8];

impl Relay {
    fn new(key: u8) -> Self {
        Self {
            key: [key; 32],
            rows: Vec::new(),
            last: 0,
            room: usize::MAX,
        }
    }

    fn pushed(&mut self, entry: &CheckedEntry) -> Pushed {
        let is_its = |(_, held): &(u64, CheckedEntry)| {
            held.author == entry.author && held.slot == entry.slot
        };
        if let Some(at) = self.rows.iter().position(is_its) {
            let held = &self.rows[at].1;
            if held.rev > entry.rev {
                return Pushed::HoldsLater;
            }
            if held.rev == entry.rev {
                return match held.id() == entry.id() {
                    true => Pushed::Holds,
                    false => Pushed::HoldsAnother,
                };
            }
            self.rows.remove(at);
        } else if self.rows.len() >= self.room {
            return Pushed::NoRoom;
        }
        self.last += 1;
        self.rows.push((self.last, entry.clone()));
        Pushed::Holds
    }
}

fn secrets_of(on: &Machine) -> Own {
    let mut all = at::channels(&on.conn, &on.identity).unwrap().into_iter();
    all.find(|own| own.kind == Kind::Secrets).unwrap()
}

/// `on` makes a pass at `relay`: it pulls the channel to its end, and then sends
/// what it has. Returns how many entries of its own it wrote.
fn passes(on: &Machine, relay: &mut Relay, when: When) -> usize {
    let channel = secrets_of(on);
    let own_ones = |on: &Machine| {
        let stored = on.stored_in(&on.own(SECRETS_CHANNEL_NAME)).into_iter();
        let mine = stored.filter(|entry| entry.author == on.key());
        mine.map(|entry| (entry.slot, entry.rev))
            .collect::<Vec<_>>()
    };
    let before = own_ones(on);
    loop {
        let (mark, after) = at::place(&on.conn, &relay.key, &channel.id).unwrap();
        let after = if mark == MARK { after } else { 0 };
        let rows = relay.rows.iter().filter(|(place, _)| *place > after);
        let page: Vec<&(u64, CheckedEntry)> = rows.take(3).collect();
        let next = page.last().map_or(after, |(place, _)| *place);
        let entries: Vec<CheckedEntry> = page.iter().map(|(_, entry)| entry.clone()).collect();
        let page = Page {
            relay: &relay.key,
            channel: &channel,
            entries: &entries,
            mark: MARK,
            next,
        };
        let (now, by_age) = (when.now, when.agreed);
        let taken = at::take_page(&on.conn, &on.identity, &page, Places::Kept, now, by_age);
        assert!(matches!(taken.unwrap(), PageTaken::Taken { .. }));
        if entries.is_empty() {
            break;
        }
    }
    let wrote = own_ones(on)
        .iter()
        .filter(|one| !before.contains(one))
        .count();
    let most = Most {
        entries: 100,
        bytes: 1_000_000,
    };
    for which in [Which::Since, Which::Carried] {
        let mut again = true;
        loop {
            let (conn, own) = (&on.conn, &on.identity);
            let batch = at::to_send(conn, own, &relay.key, &channel, which, most, again).unwrap();
            if batch.is_empty() {
                break;
            }
            // What it had no room for is offered once in a pass.
            again = false;
            let sent = batch
                .entries
                .iter()
                .map(|entry| entry.clone().check().unwrap());
            let answers: Vec<Pushed> = sent.map(|entry| relay.pushed(&entry)).collect();
            at::sent(&on.conn, &relay.key, &channel, &batch, &answers).unwrap();
        }
    }
    wrote
}

/// The keys that signed what `relay` has under [`TOKEN`], and the revisions.
fn at_the_relay(relay: &Relay, secret: &[u8; 32]) -> Vec<([u8; 32], u64)> {
    let rows = relay.rows.iter().map(|(_, entry)| entry);
    let of_it = rows.filter(|entry| entry.open(secret).is_ok_and(|it| it.name == TOKEN));
    of_it.map(|entry| (entry.author, entry.rev)).collect()
}

/// What a device that comes now reads at `relay` alone.
fn a_new_device_reads(
    openers: &Openers,
    relay: &Relay,
    secret: &[u8; 32],
) -> Option<(u64, String)> {
    let values: Vec<Value> = relay
        .rows
        .iter()
        .filter_map(|(_, entry)| entry.open(secret).ok())
        .filter(|inside| inside.name == TOKEN)
        .map(|inside| inside.value)
        .collect();
    Some(openers.opens(TOKEN, best(openers, &values)?.bytes()))
}

/// How many orders the test below tries.
const ORDERS: u64 = 24;

/// Numbers that look like chance, the same for one seed.
struct Chance(u64);

impl Chance {
    fn below(&mut self, most: usize) -> usize {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 33) as usize % most
    }
}

/// **Whatever the order, it comes to rest, and every device and each relay has the
/// one that counts** (rule 4). Three devices, whose agreed times are up to fifteen
/// minutes apart, set values, seal one again, and pass at two relays in any order.
/// A thief has a fourth device, and copies of the keys of two of the three. He puts
/// junk, old records, copies and what nobody can read at the relays, at any
/// revision: at the top of the band by his own device, since a relay takes nothing
/// more of a key that signed there (decision 2026-10-04 §2.3). Once he stops, the
/// devices write no more after a few passes. After the next weekly read all hold
/// the same, a value dated ahead among them, and so does each relay alone. (Of what
/// he alone planted, with a stolen opener, the devices hold the same, and a relay can
/// lack it.)
#[test]
fn in_any_order_it_comes_to_rest_with_one_value_everywhere() {
    let mut written_at_most = 0;
    for seed in 1..=ORDERS {
        let mut chance = Chance(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let mut s = Several::of_one_person(4);
        let openers = Openers::of(&s, s.now as u64);
        let secret = s[0].own(SECRETS_CHANNEL_NAME);
        let mut relays = [Relay::new(0xa1), Relay::new(0xa2)];
        let clocks = [-450, 0, 450];
        let when = |s: &Several, n: usize| agreed(s.now + clocks[n]);
        let mut ever: Vec<Vec<u8>> = Vec::new();
        let mut by_the_thief: Vec<Vec<u8>> = Vec::new();
        for n in 0..3 {
            let its = Value::Other(openers.of_the_phrase());
            given(&s, n, &planted(&s, n, n, 1, "opener/phrase", its));
        }
        for step in 0..60 {
            s.now += chance.below(400) as i64;
            let n = chance.below(3);
            match chance.below(10) {
                0 | 1 => {
                    // Rule 4's date: the agreed time, or a second after what it
                    // replaces.
                    let now = when(&s, n);
                    let held = record(&s[n].conn, TOKEN).unwrap();
                    let after = held.map_or(0, |held| openers.opens(TOKEN, &held).0 + 1);
                    let far = [0, 0, DAY - 200, 2 * DAY][chance.below(4)];
                    let date = (now.agreed.unwrap() + far).max(after as i64) as u64;
                    let made = openers.value(n, TOKEN, date, &format!("{seed}-{step}"));
                    let kept = keep(&s[n].conn, &s[n].identity, TOKEN, made.clone(), now);
                    if kept.unwrap() == Kept::Yes {
                        ever.push(made);
                    } else {
                        // One that is dated ahead, by an opener that was stolen.
                        let at = chance.below(2);
                        let rev = 1 + chance.below(9) as u64;
                        let value = Value::Other(made.clone());
                        relays[at].pushed(&planted(&s, 0, 2, rev, TOKEN, value));
                        by_the_thief.push(made.clone());
                        ever.push(made);
                    }
                }
                2 => {
                    // A `setup`: the value and its date, under a later word.
                    if let Some(held) = record(&s[n].conn, TOKEN).unwrap() {
                        let at = s.now as u64 + 1000 + step;
                        let made = openers.sealed_again(TOKEN, &held, at);
                        let kept =
                            keep(&s[n].conn, &s[n].identity, TOKEN, made.clone(), when(&s, n));
                        assert_eq!(kept.unwrap(), Kept::Yes);
                        ever.push(made);
                    }
                }
                3..=5 => {
                    let (by, at) = (1 + chance.below(3), chance.below(2));
                    let rows = relays[at].rows.iter().map(|(_, entry)| entry.rev);
                    let high = rows.max().unwrap_or(1) & (REV_BAND_SIZE - 1);
                    let rev = [1, high, high + 1, high + 7, top_on(&s[0])][chance.below(5)];
                    let top = top_on(&s[0]);
                    let by = if rev == top { 3 } else { by };
                    let old = match ever.len() {
                        0 => Vec::new(),
                        many => ever[chance.below(many)].clone(),
                    };
                    let bad = match chance.below(5) {
                        0 => planted(&s, 0, by, rev.max(1), TOKEN, Value::Other(vec![1, 2])),
                        1 => planted(&s, 0, by, rev.max(1), TOKEN, Value::Delete),
                        2 => {
                            let how = EACH_UNREADABLE[0];
                            no_version(&secret, &s[by].identity, TOKEN, rev.max(1), how)
                        }
                        _ => planted(&s, 0, by, rev.max(1), TOKEN, Value::Other(old)),
                    };
                    relays[at].pushed(&bad);
                }
                _ => {
                    let now = when(&s, n);
                    passes(&s[n], &mut relays[chance.below(2)], now);
                }
            }
        }
        // Nobody plants any more: it comes to rest.
        let mut rounds = 0;
        loop {
            rounds += 1;
            let mut written = 0;
            for n in 0..3 {
                for relay in &mut relays {
                    let now = when(&s, n);
                    written += passes(&s[n], relay, now);
                }
            }
            written_at_most = written_at_most.max(written);
            if written == 0 {
                break;
            }
            assert!(rounds < 6, "seed {seed}: it goes on");
        }
        // The weekly read from the start, after every day has come.
        s.now += 8 * DAY;
        for _ in 0..2 {
            for n in 0..3 {
                for relay in &mut relays {
                    let (channel, now) = (secrets_of(&s[n]).id, when(&s, n));
                    kept_rows::from_the_start(&s[n].conn, &relay.key, &channel, now.now).unwrap();
                    passes(&s[n], relay, now);
                }
            }
        }
        // The one that counts of all that a relay or a device has.
        let there: Vec<Value> = ever.iter().map(|one| Value::Other(one.clone())).collect();
        let have = |value: &Value| {
            let at_a_relay = relays.iter().flat_map(|relay| &relay.rows);
            let mut at_a_relay = at_a_relay.filter_map(|(_, entry)| entry.open(&secret).ok());
            at_a_relay.any(|inside| inside.value == *value)
                || (0..3).any(|n| in_store(&s[n], TOKEN).iter().any(|one| one.value == *value))
        };
        let there: Vec<Value> = there.into_iter().filter(have).collect();
        let best = best(&openers, &there);
        let has = |record: Option<Vec<u8>>| record.map(|record| openers.opens(TOKEN, &record));
        let on = |n: usize| record(&s[n].conn, TOKEN).unwrap();
        let (same, held) = ((1..3).all(|n| on(n) == on(0)), on(0));
        assert!(same, "seed {seed}: {:?}", [0, 1, 2].map(|n| has(on(n))));
        let is_his = |record: &Vec<u8>| by_the_thief.contains(record);
        if let Some(best) = best.map(|best| best.bytes().to_vec())
            && !is_his(&best)
        {
            assert!(held.as_ref() == Some(&best), "seed {seed}: {:?}", has(held));
        }
        if held.as_ref().is_some_and(|held| !is_his(held)) {
            for relay in &relays {
                let read = a_new_device_reads(&openers, relay, &secret);
                assert_eq!(read, has(held.clone()), "seed {seed}, a relay");
            }
        }
        for n in 0..3 {
            // The store reads the slot as that too.
            openers.counts(&s[n], TOKEN);
        }
    }
    assert!(written_at_most > 0, "something was written again");
}

/// **After a change each device sends its own copy of each value** (rule 4), whoever sent
/// one before. The first to carry it can be a thief: he sets a value of his over his own
/// entry, or puts junk there, and the relay has the person's still. And one `set` is one
/// entry, however many devices have one of their own: it is written above what they hold.
#[test]
fn each_device_sends_its_own_copy_after_a_change_and_a_set_is_one_entry() {
    let mut s = Several::of_one_person(4);
    let openers = Openers::of(&s, 1);
    let date = s.now as u64;
    keeps(&mut s, 0, TOKEN, openers.value(0, TOKEN, date, "it"));
    s.meet(&[0, 1, 2, 3]);
    let change = s.change(0, &[0, 1, 2, 3], &[]);
    for n in 1..4 {
        given(&s, n, &change);
    }
    let mut relay = Relay::new(0xa1);
    let (secret, now) = (s[0].own(SECRETS_CHANNEL_NAME), agreed(s.now));
    for n in [3, 0, 1, 2, 3, 0, 1, 2] {
        assert_eq!(passes(&s[n], &mut relay, now), 0, "nothing is written");
    }
    let rev = in_store(&s[0], TOKEN)[0].rev;
    let each = [3, 0, 1, 2].map(|n| (s.key(n), rev));
    assert_eq!(at_the_relay(&relay, &secret), each);

    // The first was the thief's. He removes the name.
    let gone = Value::Other(openers.removed(3, TOKEN, date + 9));
    assert_eq!(
        relay.pushed(&planted(&s, 0, 3, rev + 1, TOKEN, gone)),
        Pushed::Holds
    );
    let rows = relay
        .rows
        .iter()
        .filter_map(|(_, entry)| entry.open(&secret).ok());
    let of_it = rows.filter(|it| it.name == TOKEN);
    let still = of_it.filter(|it| openers.opens(TOKEN, it.value.bytes()).1 == "it");
    assert_eq!(still.count(), 3);

    passes(&s[3], &mut relay, now);

    // Three sets, each on another device, and every device passes after each.
    for (n, at) in [(0, 10), (1, 11), (2, 12)] {
        let before = at_the_relay(&relay, &secret);
        passes(&s[n], &mut relay, now);
        let record = openers.value(n, TOKEN, date + at, "set");
        assert_eq!(keeps(&mut s, n, TOKEN, record), Kept::Yes);
        let now = agreed(s.now);
        passes(&s[n], &mut relay, now);
        for other in 0..4 {
            assert_eq!(passes(&s[other], &mut relay, now), 0, "{n}: {other}");
        }
        let after = at_the_relay(&relay, &secret);
        let new = after.iter().filter(|one| !before.contains(one)).count();
        assert_eq!(new, 1, "{n}");
    }
    assert_eq!(
        a_new_device_reads(&openers, &relay, &secret),
        some(date + 12, "set")
    );
}

/// Two values that were set apart: the device whose own entry is read above the later one
/// writes that over it, and the same pass sends it.
#[test]
fn a_device_writes_what_counts_over_its_own_earlier_one() {
    let mut s = Several::of_one_person(2);
    let openers = Openers::of(&s, 1);
    let mut relay = Relay::new(0xa1);
    for date in [10, 20, 30] {
        keeps(&mut s, 0, TOKEN, openers.value(0, TOKEN, date, "earlier"));
    }
    keeps(&mut s, 1, TOKEN, openers.value(1, TOKEN, 40, "later"));
    let (secret, now) = (s[0].own(SECRETS_CHANNEL_NAME), agreed(s.now));
    // Nothing else waits to be sent when the page comes that brings it about.
    passes(&s[0], &mut relay, now);
    assert_eq!(passes(&s[1], &mut relay, now), 0);
    assert_eq!(passes(&s[0], &mut relay, now), 1);
    assert_eq!(openers.counts(&s[0], TOKEN), some(40, "later"));
    assert_eq!(
        at_the_relay(&relay, &secret),
        [(s.key(1), 1), (s.key(0), 4)]
    );
    assert_eq!(
        a_new_device_reads(&openers, &relay, &secret),
        some(40, "later")
    );
}

/// **A value that is dated ahead is met again when its day has come** (the review's eighth
/// finding), and not at the next weekly read alone. A thief dates one at the edge, and the
/// person sets another over it. A device whose time is five minutes behind refuses both.
/// Each relay that handed one is read from its start a day later, and no sooner.
#[test]
fn a_value_that_is_dated_ahead_is_met_again_a_day_later() {
    let mut s = Several::of_one_person(3);
    let openers = Openers::of(&s, 1);
    let mut relay = Relay::new(0xa1);
    let start = s.now;
    keeps(&mut s, 0, TOKEN, openers.value(0, TOKEN, 90, "stolen"));
    let behind = |at: i64| When {
        now: at,
        agreed: Some(at - 300),
    };
    passes(&s[0], &mut relay, agreed(start));
    passes(&s[1], &mut relay, behind(start));
    let edge = (start + DAY) as u64;
    let his = Value::Other(openers.value(2, TOKEN, edge, "his"));
    relay.pushed(&planted(&s, 0, 2, 5, TOKEN, his));
    passes(&s[0], &mut relay, agreed(start));
    let over = openers.value(0, TOKEN, edge + 1, "new");
    assert_eq!(keeps(&mut s, 0, TOKEN, over), Kept::Yes);
    passes(&s[0], &mut relay, agreed(start + 60));

    passes(&s[1], &mut relay, behind(start + 60));
    assert_eq!(openers.counts(&s[1], TOKEN), some(90, "stolen"));
    let (own, key) = ([secrets_of(&s[1])], relay.key);
    let due = |at: i64| {
        let begun = at::from_start::begin_one(&s[1].conn, &key, &own, at);
        begun.unwrap().is_some()
    };
    assert!(!due(start + 60 + DAY - 1));
    assert!(due(start + 60 + DAY));
    passes(&s[1], &mut relay, behind(start + 60 + DAY));
    assert_eq!(openers.counts(&s[1], TOKEN), some(edge + 1, "new"));
    // It has come in: the next such read is a week from now.
    assert!(!due(start + 3 * DAY) && !due(start + 7 * DAY));
}

/// **A device that slept for five weeks takes in what was set meanwhile** (the review's
/// finding B6), and calls none of it dated ahead. While it slept, the time that it goes by
/// stood still. No page comes before a node has agreed to a time again: a connection does
/// not outlast such a sleep, and the handshake of the next one gives it.
#[test]
fn a_device_that_slept_for_weeks_takes_in_what_was_set_meanwhile() {
    let mut s = Several::of_one_person(2);
    let openers = Openers::of(&s, 1);
    let control = crate::state::SyncControl::default();
    let start = s.now;
    control.set_now(Some(start));
    control.agreed();
    keeps(
        &mut s,
        0,
        TOKEN,
        openers.value(0, TOKEN, start as u64, "before"),
    );
    s.pass(0, 1);

    let woke = start + 35 * DAY;
    control.set_now(Some(woke));
    let set = Value::Other(openers.value(0, TOKEN, (woke - DAY) as u64, "meanwhile"));
    let entry = planted(&s, 0, 0, 9, TOKEN, set);
    let when = || When {
        now: control.now(),
        agreed: control.by_age(),
    };
    let on = &s[1];
    let gives = || take(&on.conn, &on.identity, &entry, when()).unwrap();
    assert!(matches!(refused_as(&gives()), Some(Judged::NotYet { .. })));
    control.agreed();
    assert!(matches!(gives(), Taken::Own { .. }));
    assert_eq!(
        openers.counts(on, TOKEN),
        some((woke - DAY) as u64, "meanwhile")
    );
}

/// **A relay with no room keeps the value waiting,** and gets it once it has room.
/// The other relay, and the other devices, have it meanwhile.
#[test]
fn a_value_waits_for_a_relay_with_no_room() {
    let mut s = Several::of_one_person(2);
    let openers = Openers::of(&s, 1);
    let (mut full, mut other) = (Relay::new(0xa1), Relay::new(0xa2));
    full.room = 0;
    let opener = Value::Other(openers.of_the_phrase());
    given(&s, 0, &planted(&s, 0, 0, 1, "opener/phrase", opener));
    keeps(&mut s, 0, TOKEN, openers.value(0, TOKEN, 90, "it"));
    let (secret, now) = (s[0].own(SECRETS_CHANNEL_NAME), agreed(s.now));
    for _ in 0..3 {
        passes(&s[0], &mut full, now);
        passes(&s[0], &mut other, now);
    }
    assert_eq!(a_new_device_reads(&openers, &full, &secret), None);
    let (channel, own) = (secrets_of(&s[0]), &s[0].identity);
    let most = Most {
        entries: 9,
        bytes: 1_000_000,
    };
    let waits = at::to_send(
        &s[0].conn,
        own,
        &full.key,
        &channel,
        Which::Since,
        most,
        false,
    );
    assert!(waits.unwrap().waits, "it is offered again");
    passes(&s[1], &mut other, now);
    assert_eq!(openers.counts(&s[1], TOKEN), some(90, "it"));
    full.room = 2;
    passes(&s[0], &mut full, now);
    assert_eq!(a_new_device_reads(&openers, &full, &secret), some(90, "it"));
}
