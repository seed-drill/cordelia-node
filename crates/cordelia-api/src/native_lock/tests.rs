//! The native lock's rule 4 at each door (decision 2026-12-22 (native lock)):
//! what is planted, what is older and what is dated ahead takes no value, on
//! several devices and at two relays, in any order.

use super::*;

use std::collections::BTreeMap;

use cordelia_core::protocol::{MAX_FILE_ARRIVALS, REV_BAND_SIZE, SECRET_KEEPER_TPM};
use cordelia_crypto::entry::Link;
use cordelia_crypto::native_lock::{Whose, Word};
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
        (name, Opener::record(word, opener).unwrap())
    }

    fn of_the_phrase(&self) -> Vec<u8> {
        let (opener, phrase) = (&self.of_the_phrase, &self.phrase);
        let word = Word::by(phrase, 1, Whose::ThePhrase, &opener.public_key());
        Opener::record(&word, opener).unwrap()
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

/// Device `n` keeps `record` under `name`, by a time that a node agreed to.
fn keeps(s: &mut Several, n: usize, name: &str, record: Vec<u8>) -> Kept {
    let now = s.tick();
    keep(&s[n].conn, &s[n].identity, name, record, agreed(now)).unwrap()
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
/// later, and is handed what the relay keeps, has the value too. And then nothing
/// more is written. Of what no version of Cordelia writes the person is told who
/// signed it, as anywhere (decision 2026-10-04 §2.3).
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
                assert_eq!(counts, some(90, "new"), "{}", what(kind));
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

/// **A device writes what counts again once at most** (rule 4): where something
/// took the place of the entry that said it, and it has no entry of its own that
/// does. What another key puts beside that entry, at any revision, has it write
/// nothing. Where its own key signed what came in, it writes above that each time,
/// since a relay keeps the highest entry of one key alone.
#[test]
fn a_value_is_written_again_once_and_above_what_its_own_key_signed() {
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
    for rev in [1, 2, 700, top_on(&s[1])] {
        given(&s, 1, &junk(&s, 2, rev));
        assert!(own(&s).is_empty(), "{rev}");
    }
    for rev in [1, 2, 3, 700, top_on(&s[1])] {
        given(&s, 1, &junk(&s, 0, rev));
        given(&s, 1, &junk(&s, 2, rev));
        assert_eq!(own(&s), [1], "{rev}");
    }
    // It says who set it, as a carry does.
    let mine = in_store(&s[1], TOKEN).into_iter();
    let mut mine = mine.filter(|one| one.entries[0].author == s.key(1));
    let mine = mine.next().unwrap();
    let from = Link::of(&mine.value, s.key(0));
    assert_eq!(mine.entries[0].chain, Some(vec![from]));
    // By its own: above it, each time.
    for rev in [2, 9, 40] {
        given(&s, 1, &junk(&s, 1, rev));
        assert_eq!(own(&s), [rev + 1], "{rev}");
    }
    // At the top of the band there is nothing above.
    given(&s, 1, &junk(&s, 1, top_on(&s[1])));
    assert_eq!(own(&s), [41]);
    assert_eq!(openers.counts(&s[1], TOKEN), some(90, "it"));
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
    let (seal, opener) = (record_of(&s, 0), NodeIdentity::from_seed([99; 32]).unwrap());
    let word = word_for(&openers.phrase, s.key(1), &opener, 100);
    let again = openers.value_by(&opener, &word, TOKEN, 40, "set while away");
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

/// So it does below the last entry of the very key that signs it: two write with
/// one key where somebody has a copy of a device. The store lets the earlier one
/// go. Where it is this device's own key, the device writes the later one above
/// what it wrote, so that a relay takes it.
#[test]
fn a_later_value_counts_below_the_last_entry_of_its_own_key() {
    let mut s = Several::of_one_person(2);
    let openers = Openers::of(&s, 1);
    for date in [10, 20, 30] {
        keeps(&mut s, 0, TOKEN, openers.value(0, TOKEN, date, "earlier"));
    }
    s.pass(0, 1);
    let later = Value::Other(openers.value(1, TOKEN, 40, "later"));
    let later = planted(&s, 0, 0, 1, TOKEN, later);
    for n in [1, 0] {
        assert!(matches!(given(&s, n, &later), Taken::Own { .. }), "{n}");
        assert_eq!(openers.counts(&s[n], TOKEN), some(40, "later"), "{n}");
    }
    let revs = |n: usize| {
        let all = in_store(&s[n], TOKEN).into_iter();
        all.map(|one| one.rev).collect::<Vec<_>>()
    };
    assert_eq!((revs(0), revs(1)), (vec![4], vec![1]));
    // The earlier one, handed again, takes nothing back.
    let earlier = Value::Other(openers.value(0, TOKEN, 30, "earlier"));
    given(&s, 1, &planted(&s, 0, 0, 3, TOKEN, earlier));
    assert_eq!(openers.counts(&s[1], TOKEN), some(40, "later"));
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
            // It holds the value with its own key at the top: nothing goes above.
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
    let phrase = openers.of_the_phrase();
    assert_eq!(keeps(&mut s, 2, "opener/phrase", phrase), Kept::Yes);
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
/// others: neither who signed an entry nor what its chain says decides, but the
/// opener that wrote the value.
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

/// **What a removed device's opener set in its last ten minutes is cut** (decision
/// 2026-10-24 (removal), rule 7), whichever key brought it, one after the other, to
/// the value from before. What another opener set over it stays, also where it was
/// set in those minutes: who loses a laptop sets new values first, and then removes
/// it.
#[test]
fn a_removal_cuts_what_the_removed_opener_set_last_and_nothing_over_it() {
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

/// So many of them that the device forgets the first ones hide nothing: the value
/// from before is kept with what it forgot. And one that was set long before stays,
/// however often its device signs it again in those minutes.
#[test]
fn a_flood_of_values_before_a_removal_is_cut_whole() {
    for signs_again in [false, true] {
        let mut s = Several::of_one_person(3);
        let openers = Openers::of(&s, 1);
        let date = s.now as u64;
        let of_the_removed = |date: u64, said: &str| {
            let value = Value::Other(openers.value(2, TOKEN, date, said));
            move |s: &Several, rev: u64| planted(s, 0, 2, rev, TOKEN, value.clone())
        };
        match signs_again {
            true => {
                let before = of_the_removed(date, "before")(&s, 1);
                given(&s, 0, &before);
            }
            false => {
                keeps(&mut s, 0, TOKEN, openers.value(0, TOKEN, date, "before"));
            }
        }
        s.now += DAY;
        let again = of_the_removed(date, "before");
        for n in 1..=MAX_FILE_ARRIVALS as u64 + 5 {
            let late = match signs_again {
                true => again(&s, 1 + n),
                false => of_the_removed(date + n, "late")(&s, 1 + n),
            };
            given(&s, 0, &late);
        }
        s.tick();
        let change = s.change(0, &[0, 1], &[2]);
        given(&s, 0, &change);
        assert_eq!(openers.counts(&s[0], TOKEN), some(date, "before"));
    }
}

/// **The values and the openers have places of their own** (decision 2026-12-22
/// (secrets), rule 8): at the door and at a change, no flood under any other name
/// keeps one out, and 128 values and 8 openers push out no name.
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
    // The channel is full of what nobody here knows.
    assert_eq!(floods(&s, "x/", 1_300), SECRETS_HELD_MAX - 1);
    for n in 0..SECRETS_MAX - 1 {
        let name = format!("value/n{n:03}");
        let record = openers.value(1, &name, 90, "it");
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
    assert_eq!(held(&s, "value/"), SECRETS_MAX);
    assert_eq!(held(&s, "opener/"), 2);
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
        // A later value, below an older one and below junk.
        by(1, 2, TOKEN, value(1, TOKEN, at + 5, "later")),
        by(0, 9, TOKEN, value(0, TOKEN, at - 5, "older")),
        by(2, 30, TOKEN, value(2, TOKEN, at + 6, "by the tablet")),
        by(1, 7, "value/other", value(1, "value/other", at, "older")),
        by(1, 1, "value/only", value(1, "value/only", at, "only there")),
        by(1, 1, "value/junk", b"junk".to_vec()),
        by(
            2,
            1,
            "value/theirs",
            value(2, "value/theirs", at, "its last"),
        ),
        by(
            2,
            5,
            "value/theirs",
            value(2, "value/theirs", at - 9, "its first"),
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
    assert_eq!((done.tally.carried, done.tally.cut), (5, 1), "{done:?}");
    assert_eq!(there.counts("value/through"), some(at, "it"));
    assert_eq!(there.counts("value/alone"), some(at, "it"));
    assert_eq!(there.counts(TOKEN), some(at + 5, "later"));
    assert_eq!(there.counts("value/other"), some(at + 9, "held"));
    assert_eq!(there.counts("value/only"), some(at, "only there"));
    for name in ["value/junk", "value/theirs", "value/ahead", "value/its"] {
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
    assert_eq!(whose, [Some(there.keys[1])]);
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
    assert_eq!(there.counts(TOKEN), some(at, "held"));
    assert_eq!(there.counts("value/ahead"), None);
}

/// A carry reads a slot by its revisions, and under a name of the lock's it hands
/// on whatever stands there, also from command to node (`Handed`): the newest of
/// each name is not said by a revision. Of every other name it is one.
#[test]
fn a_carry_hands_on_each_value_of_a_name() {
    let s = Several::of_one_person(2);
    let openers = Openers::of(&s, 1);
    let secret = s[0].own(SECRETS_CHANNEL_NAME);
    let by = |n: usize, rev: u64, name: &str, value: Value| {
        entry_by(&s[n].identity, &secret, rev, name, value, &[])
    };
    let of = |date: u64| Value::Other(openers.value(0, TOKEN, date, "it"));
    let (one, two) = (of(1), of(2));
    let entries = [
        by(0, 1, TOKEN, two.clone()),
        by(1, 5, TOKEN, one.clone()),
        by(0, 1, "github", Value::Other(vec![1])),
        by(1, 5, "github", Value::Other(vec![2])),
        by(0, 1, "value/a.md", text("a memory file")),
        by(1, 5, "value/a.md", text("its newest text")),
    ];
    let was = crate::carry::read(&entries, &secret, 1, |_| true).unwrap();
    let newest = crate::carry::newest(was.versions);
    let said = |name: &str| {
        let of_it = newest.iter().filter(|one| one.name == name);
        of_it.map(|one| one.value.clone()).collect::<Vec<_>>()
    };
    let values = said(TOKEN);
    assert!(values.len() == 2 && values.contains(&one) && values.contains(&two));
    assert_eq!(said("github"), [Value::Other(vec![2])]);
    assert_eq!(said("value/a.md"), [text("its newest text")]);
    let handed: Vec<Version> = newest
        .iter()
        .map(|one| {
            crate::carry::Handed::of(one, &s.key(0))
                .unwrap()
                .version()
                .unwrap()
        })
        .collect();
    let (conn, own) = (&s[0].conn, &s[0].identity);
    for version in &handed {
        let rule = Rule::Counts(None);
        let when = agreed(s.now);
        crate::carry::bring_by_command(conn, own, SECRETS_CHANNEL_NAME, version, rule, when)
            .unwrap();
    }
    assert_eq!(openers.counts(&s[0], TOKEN), some(2, "it"));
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
    let at = which_counts(&openers.phrase.public_key(), TOKEN, &values)?;
    Some(openers.opens(TOKEN, values[at].bytes()))
}

/// How many orders the test below tries. A thousand were tried once.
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
/// the same, a value dated ahead among them, and so does each relay alone.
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
        let mut words = 0;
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
                        ever.push(made);
                    }
                }
                2 => {
                    // A `setup`: the value and its date, under a later word.
                    if let Some(held) = record(&s[n].conn, TOKEN).unwrap() {
                        words += 1;
                        let (date, said) = openers.opens(TOKEN, &held);
                        let opener = NodeIdentity::from_seed([words; 32]).unwrap();
                        let at = s.now as u64 + 1000 + u64::from(words);
                        let word = word_for(&openers.phrase, s.key(n), &opener, at);
                        let made = openers.value_by(&opener, &word, TOKEN, date, &said);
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
        let key = openers.phrase.public_key();
        let best = which_counts(&key, TOKEN, &there).map(|at| there[at].bytes().to_vec());
        let best = best.map(|record| openers.opens(TOKEN, &record));
        for n in 0..3 {
            assert_eq!(
                openers.counts(&s[n], TOKEN),
                best,
                "seed {seed}, device {n}"
            );
        }
        for relay in &relays {
            let read = a_new_device_reads(&openers, relay, &secret);
            assert_eq!(read, best, "seed {seed}, a relay");
        }
    }
    assert!(written_at_most > 0, "something was written again");
}

/// **A copy that a device carried, and held back for another's, goes to the relay
/// once that other is gone from there** (decision 2026-10-04 §7.3): a key that
/// counts wrote junk in its place. It is no new entry. And what the door has a
/// device write is sent to the relay whose page brought it about.
#[test]
fn a_relay_that_lost_a_value_is_sent_it_again() {
    let mut s = Several::of_one_person(3);
    let openers = Openers::of(&s, 1);
    keeps(&mut s, 0, TOKEN, openers.value(0, TOKEN, 90, "it"));
    s.meet(&[0, 1, 2]);
    let change = s.change(0, &[0, 1, 2], &[]);
    for n in [1, 2] {
        given(&s, n, &change);
    }
    let mut relay = Relay::new(0xa1);
    let now = agreed(s.now);
    passes(&s[2], &mut relay, now);
    passes(&s[1], &mut relay, now);
    let authors = |relay: &Relay| relay.rows.iter().map(|(_, e)| e.author).collect::<Vec<_>>();
    assert_eq!(authors(&relay), [s.key(2)], "one copy of what each carried");

    // The key of device 2 is in somebody else's hands.
    let held = in_store(&s[1], TOKEN)[0].rev;
    let junk = planted(&s, 1, 2, held + 1, TOKEN, Value::Other(vec![1]));
    assert_eq!(relay.pushed(&junk), Pushed::Holds);
    let secret = s[1].own(SECRETS_CHANNEL_NAME);
    assert_eq!(a_new_device_reads(&openers, &relay, &secret), None);
    assert_eq!(passes(&s[1], &mut relay, now), 0, "nothing new is written");
    assert_eq!(
        a_new_device_reads(&openers, &relay, &secret),
        some(90, "it")
    );
    assert_eq!(authors(&relay), [s.key(2), s.key(1)]);

    // A device with no entry of its own writes one, and the same pass sends it.
    let mut s = Several::of_one_person(2);
    let mut relay = Relay::new(0xa1);
    keeps(&mut s, 0, TOKEN, openers.value(0, TOKEN, 90, "it"));
    let now = agreed(s.now);
    passes(&s[0], &mut relay, now);
    passes(&s[1], &mut relay, now);
    let junk = planted(&s, 1, 0, 2, TOKEN, Value::Other(vec![1]));
    relay.pushed(&junk);
    assert_eq!(passes(&s[1], &mut relay, now), 1);
    let secret = s[1].own(SECRETS_CHANNEL_NAME);
    assert_eq!(
        a_new_device_reads(&openers, &relay, &secret),
        some(90, "it")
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
    full.room = 1;
    passes(&s[0], &mut full, now);
    assert_eq!(a_new_device_reads(&openers, &full, &secret), some(90, "it"));
}
