//! Random histories of three devices of one person and one relay that keeps
//! a relay's rules (decision 2026-10-04 §2.4, §16): edits and deletes, also
//! made apart; pulls and pushes that stop part-way; changes of the person's
//! devices; devices that are off for long; days that go by, with each
//! node's sweep of old deletes; and reads from the start at any moment.
//!
//! An honest relay lacks nothing that it stored but what it swept, so what
//! a device would send it again is known: no text that it stored, and no
//! copy that was held back. One text may go that the relay never stored: a
//! file made again after this device swept its own delete of it, and before
//! the relay did. The relay refused it for the delete, and has it once the
//! delete is swept there too. The histories here do not come to that. They
//! are the same at each run.

use super::*;

use std::collections::{BTreeMap, HashSet};

/// The files that the devices write.
const FILES: u64 = 5;
const DEVICES: usize = 3;
/// What each history is made from. In all but the first, copies are held
/// back when they are to be sent: most histories do not come to that.
const SEEDS: [u64; 4] = [1, 10, 17, 24];
const STEPS: usize = 140;

/// Numbers that look random, and are the same for one seed (xorshift).
struct Random(u64);

impl Random {
    fn of(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) % n
    }
}

/// What an honest relay holds of one channel.
#[derive(Default)]
struct Relay {
    /// Another at each holding.
    mark: u8,
    /// Each entry by its place, with when the relay stored it.
    held: BTreeMap<u64, (CheckedEntry, i64)>,
    /// The highest place it has given out in this holding.
    highest: u64,
    /// Every entry that it was ever given, by its ID.
    given: HashSet<[u8; 32]>,
}

impl Relay {
    fn marked(&self) -> Mark {
        [self.mark; 8]
    }

    /// It keeps the newest revision of each author in each slot.
    fn takes(&mut self, entry: &CheckedEntry, now: i64) -> Pushed {
        let of_its_place = |(held, _): &(CheckedEntry, i64)| {
            held.slot == entry.slot && held.author == entry.author
        };
        let there = self.held.iter().find(|(_, held)| of_its_place(held));
        if let Some((place, rev, id)) = there.map(|(at, (e, _))| (*at, e.rev, e.id())) {
            if rev > entry.rev {
                return Pushed::HoldsLater;
            }
            if rev == entry.rev {
                return match id == entry.id() {
                    true => Pushed::Holds,
                    false => Pushed::HoldsAnother,
                };
            }
            self.held.remove(&place);
        } else if self.held.is_empty() {
            self.mark += 1;
            self.highest = 0;
        }
        self.highest += 1;
        self.held.insert(self.highest, (entry.clone(), now));
        self.given.insert(entry.id());
        Pushed::Holds
    }

    /// At most `most` entries after the place asked from, and the next.
    fn page(&self, (mark, after): (Mark, u64), most: usize) -> (Vec<CheckedEntry>, u64) {
        let after = match mark == self.marked() && after <= self.highest {
            true => after,
            false => 0,
        };
        let page: Vec<_> = self.held.range(after + 1..).take(most).collect();
        let next = page.last().map_or(after, |(place, _)| **place);
        let entries = page.into_iter().map(|(_, (entry, _))| entry.clone());
        (entries.collect(), next)
    }

    /// Each slot that holds nothing but deletes of 90 days ago goes. The
    /// last entry left takes the highest place there was.
    fn sweeps(&mut self, now: i64) {
        let mut goes: BTreeMap<[u8; 32], bool> = BTreeMap::new();
        for (entry, at) in self.held.values() {
            *goes.entry(entry.slot).or_insert(true) &= entry.delete && *at <= now - 90 * DAY;
        }
        self.held.retain(|_, (entry, _)| !goes[&entry.slot]);
        if let Some((_, last)) = self.held.pop_last() {
            self.held.insert(self.highest, last);
        }
    }
}

struct History {
    s: Several,
    /// What the relay holds of `lab`, of each generation, by its channel.
    relay: HashMap<[u8; 32], Relay>,
    /// The person's latest change, and which device has applied it.
    change: Option<CheckedEntry>,
    applied: [bool; DEVICES],
    changes: usize,
    on: [bool; DEVICES],
    /// What each device was handed since a read from the start began, and
    /// whether its last pull came to the end.
    handed: [Option<Handed>; DEVICES],
    pulled: [bool; DEVICES],
    written: u64,
    /// Each entry that a device would send again: whether the relay was ever
    /// given it, and whether it is a delete.
    again: Vec<(bool, bool)>,
}

impl History {
    fn new() -> Self {
        let mut s = Several::of_one_person(DEVICES as u16);
        s.hold(&[0, 1, 2], "lab");
        Self {
            s,
            relay: HashMap::new(),
            change: None,
            applied: [true; DEVICES],
            changes: 0,
            on: [true; DEVICES],
            handed: [const { None }; DEVICES],
            pulled: [false; DEVICES],
            written: 0,
            again: Vec::new(),
        }
    }

    fn writes(&mut self, n: usize, file: u64, delete: bool) {
        let file = format!("{file}.md");
        if !delete {
            self.written += 1;
            let said = format!("text {}", self.written);
            self.s.publish(n, "lab", &file, &said);
            return;
        }
        let text = self.s[n].slot("lab", &file).current;
        if text.is_some_and(|current| current.value != Value::Delete) {
            deletes(&mut self.s, n, &file);
        }
    }

    /// Device `n` applies the latest change, as it does before it takes or
    /// sends anything.
    fn applies(&mut self, n: usize) {
        if let Some(change) = self.change.clone().filter(|_| !self.applied[n]) {
            let now = self.s.tick();
            let on = &self.s[n];
            crate::person::shown(&on.conn, &on.identity, &change, now).unwrap();
            self.applied[n] = true;
            self.handed[n] = None;
        }
    }

    fn changes(&mut self, maker: usize) {
        self.applies(maker);
        self.change = Some(self.s.change(maker, &[0, 1, 2], &[]));
        self.changes += 1;
        self.applied = [false; DEVICES];
        self.applied[maker] = true;
        self.handed[maker] = None;
        self.pulled = [false; DEVICES];
    }

    /// Device `n` pulls the channel to its end, in pages of `most`, and does
    /// at the end of a read from the start what a pass does.
    fn pulls(&mut self, n: usize, most: usize) {
        self.applies(n);
        let now = self.s.tick();
        let on = &self.s[n];
        let lab = lab(on);
        self.pulled[n] = true;
        let relay = self.relay.entry(lab.id).or_default();
        if relay.held.is_empty() {
            holds_none(on, &lab, now);
            self.handed[n] = None;
            return;
        }
        loop {
            let asked = place(&on.conn, &RELAY, &lab.id).unwrap();
            let (entries, next) = relay.page(asked, most);
            let page = Page {
                relay: &RELAY,
                channel: &lab,
                entries: &entries,
                mark: relay.marked(),
                next,
            };
            takes(on, &page, now);
            self.handed[n] = Handed::after_page(self.handed[n].take(), asked, &page);
            if !entries.is_empty() {
                continue;
            }
            let Some(handed) = self.handed[n].take() else {
                return;
            };
            let waiting = || kept_rows::waiting_refused(&on.conn, &RELAY, &lab.id).unwrap();
            let before = waiting();
            let more = ended(&on.conn, &on.identity, &RELAY, &lab, &handed).unwrap();
            let new: Vec<i64> = waiting()
                .into_iter()
                .filter(|seq| !before.contains(seq))
                .collect();
            assert_eq!(new.len(), more);
            for held in entries::channel_entries_after(&on.conn, &lab.id, 0, 1_000).unwrap() {
                if new.contains(&held.seq) {
                    let given = relay.given.contains(&held.entry.id());
                    self.again.push((given, held.entry.delete));
                }
            }
            return;
        }
    }

    /// Device `n` pushes what waits, in at most `batches` batches of `most`
    /// entries: what was carried only after a pull to the end.
    fn pushes(&mut self, n: usize, batches: usize, most: usize) {
        let now = self.s.tick();
        let on = &self.s[n];
        let lab = lab(on);
        let relay = self.relay.entry(lab.id).or_default();
        let most = Most {
            entries: most,
            bytes: 1_000_000,
        };
        let pulled = std::mem::take(&mut self.pulled[n]);
        let mut left = batches;
        for which in [Which::Since, Which::Carried] {
            if which == Which::Carried && !pulled {
                return;
            }
            loop {
                let batch =
                    to_send(&on.conn, &on.identity, &RELAY, &lab, which, most, true).unwrap();
                if batch.is_empty() {
                    break;
                }
                if left == 0 {
                    return;
                }
                left -= 1;
                let answers: Vec<Pushed> = batch
                    .entries
                    .iter()
                    .map(|entry| relay.takes(&entry.clone().check().unwrap(), now))
                    .collect();
                sent(&on.conn, &RELAY, &lab, &batch, &answers).unwrap();
            }
        }
    }

    fn reads_again(&mut self, n: usize) {
        self.applies(n);
        let on = &self.s[n];
        kept_rows::from_the_start(&on.conn, &RELAY, &lab(on).id, self.s.now).unwrap();
    }

    fn days_go_by(&mut self, days: i64) {
        self.s.now += days * DAY;
        let now = self.s.now;
        for relay in self.relay.values_mut() {
            relay.sweeps(now);
        }
        for n in (0..DEVICES).filter(|n| self.on[*n]) {
            let on = &self.s[n];
            crate::swept::sweep_deletes(&on.conn, &on.key(), now).unwrap();
        }
    }

    fn step(&mut self, random: &mut Random) {
        let n = random.below(DEVICES as u64) as usize;
        let what = random.below(100);
        // A device goes off, or comes back: never all off.
        if what >= 95 {
            if !self.on[n] || self.on.iter().filter(|on| **on).count() > 1 {
                self.on[n] = !self.on[n];
                self.pulled[n] = false;
            }
            return;
        }
        if (84..92).contains(&what) {
            self.days_go_by(1 + random.below(60) as i64);
            return;
        }
        if !self.on[n] {
            return;
        }
        match what {
            0..18 => self.writes(n, random.below(FILES), false),
            18..31 => self.writes(n, random.below(FILES), true),
            31..54 => self.pulls(n, 1 + random.below(4) as usize),
            54..75 if self.applied[n] => {
                let batches = 1 + random.below(6) as usize;
                self.pushes(n, batches, 1 + random.below(4) as usize);
            }
            75..84 => self.reads_again(n),
            92..95 if self.changes < 3 => self.changes(n),
            _ => {}
        }
    }

    /// Every device is on, and each reads the channel from its start and
    /// sends what waits, until all are in step.
    fn comes_in_step(&mut self) {
        self.on = [true; DEVICES];
        for _ in 0..4 {
            for n in 0..DEVICES {
                self.reads_again(n);
                self.pulls(n, 3);
                self.pushes(n, usize::MAX, 3);
            }
        }
    }

    /// Of what a device carried, what is held back when it is sent at first
    /// is not sent again. Returns how many it found held back.
    fn held_back_stays_so(&self) -> usize {
        let mut found = 0;
        for n in 0..DEVICES {
            let on = &self.s[n];
            let (lab, own) = (lab(on), on.key());
            let carried_up_to = kept_rows::carried_up_to(&on.conn).unwrap();
            for named in entries::named_by(&on.conn, &lab.id, &own).unwrap() {
                if named.seq > carried_up_to {
                    continue;
                }
                let held = entries::author_entry(&on.conn, &lab.id, &named.slot, &own);
                let entry = held.unwrap().unwrap().entry;
                if super::super::super::held_back(&on.conn, &lab, &entry, &own).unwrap() {
                    assert!(
                        !stands(&on.conn, &lab, &own, &named, true).unwrap(),
                        "{entry:?}"
                    );
                    found += 1;
                }
            }
        }
        found
    }
}

/// **With an honest relay a device sends no text again** (decision
/// 2026-10-04 §16): so no deleted file comes back by it,
/// and no copy that was held back goes out late. What may be sent again is a
/// delete that the relay was given and swept, where an older text of the
/// file came back there since. And every copy that was held back when it was
/// to be sent at first is one that the rule does not send.
#[test]
fn an_honest_relay_is_sent_again_no_text() {
    let mut held_back = 0;
    for seed in SEEDS {
        let mut random = Random::of(seed);
        let mut history = History::new();
        let before = held_back;
        for step in 0..STEPS {
            history.step(&mut random);
            if step % 20 == 0 {
                held_back += history.held_back_stays_so();
            }
        }
        history.comes_in_step();
        history.days_go_by(91);
        history.comes_in_step();
        for (given, delete) in &history.again {
            assert!(
                *given && *delete,
                "seed {seed}: given before {given}, a delete {delete}"
            );
        }
        // The histories come to what they are for.
        assert!(held_back > before || seed == SEEDS[0], "seed {seed}");
    }
}
