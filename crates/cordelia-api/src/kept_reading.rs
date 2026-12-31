//! What `cordelia sync carry --from` reads at the relays, over as many
//! readings as it takes (decision 2026-10-17 (recovery), rule 14.13).
//!
//! A relay hands a device so much in a minute, and one reading ends after
//! CARRY_READ_MAX_SECS. What a removed device wrote may stand behind far
//! more than that, which another device wrote before it. So the command
//! reads on, a reading at a time, each from the place that the last one
//! reached at each relay, until every relay has handed all of it.
//!
//! **The node keeps what was read, and the command names it.** What a
//! person is shown and says yes to is what is taken then: nothing of the
//! generations that were left is read again after the yes, so the word of
//! the phrase covers a read of any length. Only the new channel is read
//! again, since what is taken is judged against it.
//!
//! It is kept in memory, the last few of them, and for KEPT_FOR after it was
//! last asked for. Where nothing could be taken from it, it stays: no relay
//! that goes away after the phrase was typed costs the person a reading of
//! many minutes.

use std::collections::{BTreeSet, HashSet};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use zeroize::Zeroizing;

use cordelia_core::protocol::{
    CARRY_READ_MAX_SECS, RECOVERY_READ_ON_MIN_BYTES, RECOVERY_READ_ON_READS, SECRETS_CHANNEL_NAME,
    entry_cost,
};
use cordelia_crypto::derive;
use cordelia_crypto::entry::CheckedEntry;
use cordelia_storage::relay::NO_MARK;

use crate::carrying::{
    self, Generation, NewRead, Sweeps, ToRead, fell_short, fetched_new, new_read_of, read_in_turns,
};
use crate::person::PersonError;
use crate::publish::Standing;
use crate::state::{AppState, LeftAt, LeftRead};

/// How long a reading is kept after it was last asked for: long enough for a
/// person to read what was found and to type the phrase.
const KEPT_FOR: Duration = Duration::from_secs(60 * 60);

/// How many readings are kept at once: a person can run a command for
/// another name while one waits for their yes. Each can hold as much as the
/// channels of one name do.
pub(crate) const KEPT_AT_ONCE: usize = 3;

/// What is read for `--from`, and how far it is.
pub(crate) struct KeptReading {
    /// What the command names it by: no other reading of this node's has
    /// the number.
    pub(crate) id: u64,
    pub(crate) asked_at: Instant,
    /// The name that is read. `None` where it is the lists of names of
    /// every generation that was left.
    pub(crate) name: Option<String>,
    /// The removed keys that a person named.
    pub(crate) keys: Vec<[u8; 32]>,
    /// Where the relays stand with the name's new channel.
    pub(crate) new: NewRead,
    /// What they hold of it, where the device does not hold the name.
    pub(crate) new_entries: Option<Vec<CheckedEntry>>,
    /// What they hold in each generation that was left, of the keys that
    /// are removed.
    pub(crate) left: Vec<Generation>,
    /// How many of `left`, the first of them, are of the name, or are lists
    /// of names. The rest are what each generation has of the names of the
    /// person's secrets, which no device lists (decision 2026-12-22 (secrets),
    /// rule 8): they are read beside the lists.
    pub(crate) lists: usize,
    /// The relays that fell short in the last reading ([`fell_short`]).
    pub(crate) short: Vec<String>,
    /// Every removed key: the entries of any other are not kept, but in the channel
    /// `:secrets`. There another device can have signed what a removed one set (decision
    /// 2026-12-22 (native lock), rule 4).
    removed: HashSet<[u8; 32]>,
    /// How far the new channel is read, where it is read through the door.
    new_over: Option<Over>,
    /// How far each of `left` is read, in their order.
    over: Vec<Over>,
    readings: u64,
}

/// One channel, over every reading of it.
struct Over {
    to_read: ToRead,
    /// The entries that some relay handed, by their IDs: each is looked at
    /// once.
    held: HashSet<[u8; 32]>,
    at: Vec<AtOne>,
}

/// How far one channel is read at one relay.
struct AtOne {
    relay: String,
    /// The entries that it handed, by their IDs: one that it hands again
    /// counts for nothing.
    handed: HashSet<[u8; 32]>,
    bytes: u64,
    /// What is said of it, as [`carrying::handed`] says it of one reading.
    read: String,
    /// Whether nothing more is to be had there.
    done: bool,
    out_of_time: bool,
    /// Whether it was not reached when it was last asked.
    away: bool,
    key: Option<Value>,
    /// What it handed in the last reading, that it had not handed before.
    last: u64,
}

impl Over {
    fn of(to_read: ToRead) -> Self {
        Self {
            to_read,
            held: HashSet::new(),
            at: Vec::new(),
        }
    }

    /// Whether every relay has handed all of it, once it was read.
    fn is_done(&self) -> bool {
        !self.at.is_empty() && self.at.iter().all(|at| at.done)
    }

    /// What is read of it next: at each relay that has more, on from the
    /// place reached there.
    fn next(&self) -> ToRead {
        let mut next = self.to_read.clone();
        if !self.at.is_empty() {
            let more = self.at.iter().filter(|at| !at.done);
            next.at = Some(more.map(|at| at.relay.clone()).collect());
        }
        next
    }

    /// Take what the relays handed in one reading. What was not handed
    /// before, and that `keeps` keeps, goes to `entries`. `keeps` is asked
    /// of each entry once, whichever relays hand it, and in whichever
    /// reading: so it can count what it leaves out.
    fn takes(
        &mut self,
        read: &[LeftAt],
        entries: &mut Vec<CheckedEntry>,
        mut keeps: impl FnMut(&CheckedEntry) -> Result<bool, PersonError>,
    ) -> Result<(), PersonError> {
        for one in read {
            let (handed, said) = carrying::handed(std::slice::from_ref(one));
            let place = match self.at.iter().position(|at| at.relay == one.relay) {
                Some(place) => place,
                None => {
                    self.at.push(AtOne::of(&one.relay));
                    self.at.len() - 1
                }
            };
            let at = &mut self.at[place];
            for entry in handed {
                let id = entry.id();
                if at.handed.insert(id) {
                    at.last += entry_cost(entry.content.len());
                }
                if self.held.insert(id) && keeps(&entry)? {
                    entries.push(entry);
                }
            }
            at.bytes += at.last;
            at.stands(&one.read, said[0]["read"].as_str().unwrap_or_default());
            at.out_of_time = one.out_of_time;
            at.away = one.away;
            if !said[0]["key"].is_null() {
                at.key = Some(said[0]["key"].clone());
            }
            if let LeftRead::Read { reached, .. } = &one.read {
                self.to_read.from.insert(one.relay.clone(), *reached);
            }
        }
        Ok(())
    }

    /// What is said of each relay, as of one reading.
    fn said(&self) -> Vec<Value> {
        self.at.iter().map(AtOne::said).collect()
    }
}

impl AtOne {
    fn of(relay: &str) -> Self {
        Self {
            relay: relay.to_string(),
            handed: HashSet::new(),
            bytes: 0,
            read: String::new(),
            done: false,
            out_of_time: false,
            away: false,
            key: None,
            last: 0,
        }
    }

    /// Where it stands after a reading that came to `read`, of which `says`
    /// is said. **What was handed stays read, in part, whatever a later
    /// reading came to.** A relay that handed some of the channel, and now
    /// holds none, has nothing more of it.
    fn stands(&mut self, read: &LeftRead, says: &str) {
        let has_none = match read {
            LeftRead::NotHeld => true,
            LeftRead::Read {
                whole: true,
                reached,
                ..
            } => reached.mark == NO_MARK,
            _ => false,
        };
        self.done = has_none || matches!(read, LeftRead::Read { whole: true, .. });
        let in_part = !self.handed.is_empty() && (has_none || !self.done);
        self.read = match in_part {
            true => "part".to_string(),
            false => says.to_string(),
        };
    }

    fn said(&self) -> Value {
        let mut said = json!({
            "relay": self.relay,
            "read": self.read,
            "entries": self.handed.len(),
            "bytes": self.bytes,
        });
        if self.out_of_time && self.read == "part" {
            said["out_of_time"] = true.into();
        }
        if self.away && self.read == "part" {
            said["away"] = true.into();
        }
        if let Some(key) = &self.key {
            said["key"] = key.clone();
        }
        said
    }
}

impl KeptReading {
    /// What is to be read of `name`, or of the lists of names where it is
    /// `None`, in each generation of `left`. Nothing is read yet. `removed`
    /// are the removed keys, and `keys` those that a person named: with
    /// none of them, nothing is judged against the name's new channel, and
    /// it is not read.
    pub(crate) fn of(
        state: &AppState,
        name: Option<&str>,
        keys: &[[u8; 32]],
        removed: impl Iterator<Item = [u8; 32]>,
        left: &[(u64, Zeroizing<[u8; 32]>)],
    ) -> Result<Self, PersonError> {
        let conn = state.db.lock().unwrap_or_else(|e| e.into_inner());
        let cuts = crate::cut::Cuts::read(&conn)?;
        let mut generations = Vec::new();
        let mut over = Vec::new();
        // Each with the person secret of its generation, and with its own.
        let mut channels = Vec::new();
        for (number, person) in left {
            let secret = match name {
                Some(name) => derive::own_secret(person, name)?,
                None => derive::personal_secret(person)?,
            };
            channels.push((*number, person, Zeroizing::new(secret)));
        }
        let lists = channels.len();
        for (number, person) in left.iter().filter(|_| name.is_none()) {
            let secret = derive::own_secret(person, SECRETS_CHANNEL_NAME)?;
            channels.push((*number, person, Zeroizing::new(secret)));
        }
        for (number, person, secret) in channels {
            over.push(Over::of(ToRead::of_a_secret(&secret)?));
            generations.push(Generation {
                number,
                change: cuts.generation_of(number, person),
                secret,
                entries: Vec::new(),
                said: Vec::new(),
                swept: 0,
                swept_names: BTreeSet::new(),
            });
        }
        Ok(Self {
            id: state.own_channels.next_kept_reading(),
            asked_at: Instant::now(),
            name: name.map(str::to_string),
            keys: keys.to_vec(),
            new: NewRead {
                read: true,
                not_at: Vec::new(),
            },
            new_entries: None,
            left: generations,
            lists,
            short: Vec::new(),
            removed: removed.collect(),
            new_over: None,
            over,
            readings: 0,
        })
    }

    /// Whether the name's new channel is read: what the keys named wrote is
    /// judged against it.
    fn is_judged(&self) -> bool {
        self.name.is_some() && !self.keys.is_empty()
    }

    /// Make one reading, of CARRY_READ_MAX_SECS at most ([`Self::reads`]).
    pub(crate) async fn one_reading(&mut self, state: &AppState) -> Result<(), PersonError> {
        let until = Instant::now() + Duration::from_secs(CARRY_READ_MAX_SECS);
        self.reads(state, until).await
    }

    /// Make one reading, until `until`: of each channel at each relay that
    /// has more of it, in turns, on from the place reached there. In the
    /// first reading the relays are asked for the new channel too
    /// ([`Self::asks_for_the_new_channel`]).
    pub(crate) async fn reads(
        &mut self,
        state: &AppState,
        until: Instant,
    ) -> Result<(), PersonError> {
        if self.readings == 0 && self.is_judged() {
            self.asks_for_the_new_channel(state, until).await?;
        }
        self.readings += 1;
        let new = self.new_over.iter().filter(|over| !over.is_done());
        let mut channels: Vec<ToRead> = new.map(Over::next).collect();
        let has_new = !channels.is_empty();
        let more: Vec<usize> = (0..self.over.len())
            .filter(|n| !self.over[*n].is_done())
            .collect();
        channels.extend(more.iter().map(|n| self.over[*n].next()));
        let mut read = read_in_turns(state, &channels, until).await.into_iter();
        for at in self.every_over_mut().flat_map(|over| &mut over.at) {
            at.last = 0;
        }
        if has_new {
            self.takes_of_the_new(&read.next().unwrap_or_default())?;
        }
        let removed = &self.removed;
        let of_secrets = self.name.as_deref() == Some(SECRETS_CHANNEL_NAME);
        let conn = state.db.lock().unwrap_or_else(|e| e.into_inner());
        for (n, read) in more.iter().zip(read) {
            let (over, of_it) = (&mut self.over[*n], &mut self.left[*n]);
            let mut sweeps = Sweeps {
                secret: &of_it.secret,
                left_out: &mut of_it.swept,
                names: &mut of_it.swept_names,
            };
            // What a sweep took is left out of every carry, whoever signed
            // it, and is counted: so it is looked at before the keys are,
            // since an entry of any other key is counted nowhere.
            over.takes(&read, &mut of_it.entries, |entry| {
                Ok(!sweeps.took(&conn, entry)? && (of_secrets || removed.contains(&entry.author)))
            })?;
            of_it.said = over.said();
        }
        drop(conn);
        let last = more.iter().map(|n| &self.over[*n]);
        let last: Vec<Value> = last
            .chain(self.new_over.iter().filter(|_| has_new))
            .flat_map(|over| &over.at)
            .map(|at| json!({ "relay": at.relay, "read": at.read, "bytes": at.last }))
            .collect();
        self.short = fell_short(last.iter());
        Ok(())
    }

    /// Ask the relays for what they hold of the name's new channel, which
    /// what is taken is judged against, until `until` at most.
    ///
    /// **Where the device holds the name,** its store is brought up to it
    /// ([`fetched_new`]). **Where it does not,** the channel is read through
    /// the door, as a channel that was left is, in turns with those, and
    /// stored nowhere: the device comes to hold a name, and to list it, only
    /// once something is taken.
    async fn asks_for_the_new_channel(
        &mut self,
        state: &AppState,
        until: Instant,
    ) -> Result<(), PersonError> {
        let secret = {
            let conn = state.db.lock().unwrap_or_else(|e| e.into_inner());
            match self.name.as_deref() {
                Some(name) if crate::names::channel_held(&conn, name)?.is_none() => {
                    let standing = Standing::to_write(&conn)?;
                    Some(Zeroizing::new(derive::own_secret(&standing.secret, name)?))
                }
                _ => None,
            }
        };
        let Some(secret) = secret else {
            (self.new_over, self.new_entries) = (None, None);
            self.new = fetched_new(state, until).await;
            return Ok(());
        };
        self.new_entries.get_or_insert_default();
        match state.networked {
            true if self.new_over.is_none() => {
                self.new_over = Some(Over::of(ToRead::of_a_secret(&secret)?));
            }
            true => {}
            // A node with no network has no relay to read: nothing is all
            // there is.
            false => self.new = fetched_new(state, until).await,
        }
        Ok(())
    }

    /// Ask the relays for the new channel again, and for nothing else: after
    /// the yes, for what came there since. Where it is read through the
    /// door, it is read on from the place reached at each relay.
    pub(crate) async fn reads_the_new_channel_again(
        &mut self,
        state: &AppState,
    ) -> Result<(), PersonError> {
        let until = Instant::now() + Duration::from_secs(CARRY_READ_MAX_SECS);
        self.asks_for_the_new_channel(state, until).await?;
        if let Some(over) = &self.new_over {
            let channel = over.to_read.clone();
            let read = read_in_turns(state, &[channel], until).await;
            self.takes_of_the_new(&read.concat())?;
        }
        Ok(())
    }

    /// Take what the relays handed of the new channel in one reading.
    fn takes_of_the_new(&mut self, read: &[LeftAt]) -> Result<(), PersonError> {
        if let Some(over) = &mut self.new_over {
            let entries = self.new_entries.get_or_insert_default();
            over.takes(read, entries, |_| Ok(true))?;
            self.new = new_read_of(&over.said());
        }
        Ok(())
    }

    /// Every channel that is read through the door.
    fn every_over(&self) -> impl Iterator<Item = &Over> {
        self.new_over.iter().chain(&self.over)
    }

    fn every_over_mut(&mut self) -> impl Iterator<Item = &mut Over> {
        self.new_over.iter_mut().chain(&mut self.over)
    }

    /// Whether the command reads on by itself: a relay that has more handed
    /// RECOVERY_READ_ON_MIN_BYTES in the last reading. **After every
    /// RECOVERY_READ_ON_READS readings the person is asked, whatever the
    /// pace:** a device that is gone and still writes always has more, and
    /// holds nobody.
    pub(crate) fn goes_on(&self) -> bool {
        let asks = self.readings.is_multiple_of(RECOVERY_READ_ON_READS);
        let paced = |sent: u64| sent >= RECOVERY_READ_ON_MIN_BYTES;
        !asks && self.sent().iter().any(|(_, at)| at.more && paced(at.sent))
    }

    /// Whether reading on may bring more: a relay that has more handed
    /// something in the last reading.
    pub(crate) fn may_go_on(&self) -> bool {
        self.sent().iter().any(|(_, at)| at.more && at.sent > 0)
    }

    /// What each relay handed, of every channel.
    fn sent(&self) -> Vec<(&str, Sent)> {
        let mut sent: Vec<(&str, Sent)> = Vec::new();
        for at in self.every_over().flat_map(|over| &over.at) {
            let place = sent.iter().position(|(relay, _)| *relay == at.relay);
            let place = place.unwrap_or_else(|| {
                sent.push((&at.relay, Sent::default()));
                sent.len() - 1
            });
            let of = &mut sent[place].1;
            of.bytes += at.bytes;
            of.sent += at.last;
            of.more |= !at.done;
        }
        sent
    }

    /// What the command is told after a reading: what to name it by, how
    /// far each relay is, and whether it is read on.
    pub(crate) fn says(&self) -> Value {
        let relays: Vec<Value> = self
            .sent()
            .iter()
            .map(|(relay, at)| {
                json!({
                    "relay": relay, "bytes": at.bytes, "sent": at.sent, "more": at.more,
                })
            })
            .collect();
        json!({
            "read": self.id,
            "readings": self.readings,
            "relays": relays,
            "goes_on": self.goes_on(),
            "may_go_on": self.may_go_on(),
        })
    }

    /// Whether every channel was read to its end at every relay.
    pub(crate) fn read_all(&self) -> bool {
        self.left.iter().all(Generation::read_all)
    }

    /// Keep it, until it is asked for again or KEPT_FOR has gone by
    /// ([`let_go_in_time`]).
    pub(crate) fn keep(mut self, state: &AppState) {
        self.asked_at = Instant::now();
        state.own_channels.keep_reading(self);
    }
}

/// Whatever is kept now goes once KEPT_FOR has gone by, where no command has
/// asked for it since.
pub(crate) fn let_go_in_time(state: &actix_web::web::Data<AppState>) {
    let state = state.clone();
    actix_web::rt::spawn(async move {
        tokio::time::sleep(KEPT_FOR + Duration::from_secs(1)).await;
        if let Some(before) = Instant::now().checked_sub(KEPT_FOR) {
            state.own_channels.let_kept_reading_go(before);
        }
    });
}

/// What one relay handed, of every channel that is read.
#[derive(Default)]
struct Sent {
    bytes: u64,
    /// In the last reading.
    sent: u64,
    more: bool,
}

/// What is said of a reading that the node keeps no more.
pub(crate) const NOT_KEPT: &str = "The node no longer has what it read for this command, because it started again or made \
     other reads since. Run it again";

#[cfg(test)]
mod tests {
    use super::*;

    use cordelia_crypto::entry::Value as Held;

    use crate::several::{Node, Several, Slow, entry_by};

    const LAB: &str = "lab";
    const MIB: u64 = 1024 * 1024;

    /// The node of device 0, which removed device 1; what device 1 wrote in
    /// `lab` before that, five files, as they travel; and its key.
    fn after_a_removal() -> (Node, Vec<Vec<u8>>, [u8; 32]) {
        let mut s = Several::of_one_person(3);
        s.hold(&[0], LAB);
        let old = s[0].own(LAB);
        let entries: Vec<_> = (0..5)
            .map(|n| {
                let text = Held::Text(format!("text {n}"));
                entry_by(&s[1].identity, &old, 1, &format!("{n}.md"), text, &[])
            })
            .collect();
        s.change(0, &[0, 2], &[1]);
        let removed = s.key(1);
        let node = Node::of(s.machines.remove(0));
        node.relay_holds(&old, &entries);
        let wire = entries.iter().map(|entry| entry.to_wire()).collect();
        (node, wire, removed)
    }

    /// What is read of `lab` for `keys`, with nothing read yet.
    fn of_lab(node: &Node, removed: [u8; 32], keys: &[[u8; 32]]) -> KeptReading {
        let left = {
            let conn = node.state.db.lock().unwrap_or_else(|e| e.into_inner());
            carrying::left_secrets(&conn).unwrap()
        };
        let removed = [removed].into_iter();
        KeptReading::of(&node.state, Some(LAB), keys, removed, &left).unwrap()
    }

    /// **A reading goes on from the place that the last one reached** at
    /// each relay, and what stands behind the first is reached (decision
    /// 2026-10-17 (recovery), rule 14.13). A relay that has handed all of it
    /// is not asked again. A slow relay is one that the person is asked
    /// about: it is not read on by itself.
    #[actix_web::test]
    async fn test_a_reading_goes_on_from_the_place_reached() {
        let (node, wire, removed) = after_a_removal();
        let long = Duration::from_millis(400);
        *node.slow.lock().unwrap() = Some(Slow::Hands(long, wire));
        let mut kept = of_lab(&node, removed, &[]);
        kept.reads(&node.state, Instant::now() + 2 * long)
            .await
            .unwrap();
        // The one relay has handed all of it, and the other some.
        let sent = |kept: &KeptReading| -> Vec<(String, bool, bool)> {
            let relays = kept.says()["relays"].as_array().unwrap().clone();
            relays
                .iter()
                .map(|at| {
                    let sent = at["sent"].as_u64().unwrap() > 0;
                    (
                        at["relay"].as_str().unwrap().into(),
                        sent,
                        at["more"] == true,
                    )
                })
                .collect()
        };
        assert_eq!(
            sent(&kept),
            [("relay".into(), true, false), ("slow".into(), true, true)]
        );
        let first = kept.over[0].at[1].handed.len();
        assert!((1..5).contains(&first), "{first}");
        assert!(kept.may_go_on() && !kept.goes_on());
        assert!(!kept.read_all());
        assert_eq!(kept.short, ["slow"]);
        let asked = node.asked.lock().unwrap().len();
        while kept.may_go_on() {
            kept.reads(&node.state, Instant::now() + 2 * long)
                .await
                .unwrap();
        }
        assert!(kept.read_all(), "{:?}", kept.left[0].said);
        assert_eq!(kept.over[0].at[1].handed.len(), 5);
        assert_eq!(kept.left[0].said[1]["entries"], 5);
        assert!(kept.short.is_empty(), "{:?}", kept.short);
        // Each entry once, though both relays handed it; and the first relay
        // was asked nothing more.
        assert_eq!(kept.left[0].entries.len(), 5);
        assert_eq!(node.asked.lock().unwrap().len(), asked);
    }

    /// When a reading is followed by another without a question: where a
    /// relay that has more handed RECOVERY_READ_ON_MIN_BYTES that it had not
    /// handed before, and not after every RECOVERY_READ_ON_READS readings.
    /// An entry that is handed again counts for nothing.
    #[actix_web::test]
    async fn test_a_reading_is_followed_by_another_where_a_relay_sends_as_it_should() {
        let (node, wire, removed) = after_a_removal();
        let mut kept = of_lab(&node, removed, &[]);
        let mut at = AtOne::of("one");
        (at.last, at.bytes) = (MIB, 3 * MIB);
        kept.over[0].at = vec![at];
        // After every so many the person says, whatever the pace: a device
        // that is gone and still writes has always more.
        for readings in 1..=3 * RECOVERY_READ_ON_READS {
            kept.readings = readings;
            let asked = readings % RECOVERY_READ_ON_READS == 0;
            assert_eq!(kept.goes_on(), !asked, "after {readings}");
            assert!(kept.may_go_on());
        }
        kept.readings = 1;
        kept.over[0].at[0].last = MIB - 1;
        assert!(!kept.goes_on() && kept.may_go_on());
        kept.over[0].at[0].last = 0;
        assert!(!kept.goes_on() && !kept.may_go_on());
        kept.over[0].at[0].last = MIB;
        kept.over[0].at[0].done = true;
        assert!(!kept.goes_on() && !kept.may_go_on());

        // The same entries again, from a relay that says there is more.
        let again = |next: u64| LeftAt {
            relay: "two".into(),
            read: LeftRead::Read {
                entries: wire.clone(),
                whole: false,
                reached: crate::state::LeftPlace {
                    mark: crate::several::RELAY_MARK,
                    next,
                },
            },
            key: None,
            out_of_time: true,
            away: false,
        };
        let (over, of_it) = (&mut kept.over[0], &mut kept.left[0]);
        over.takes(&[again(5)], &mut of_it.entries, |_| Ok(true))
            .unwrap();
        assert!(over.at[1].last > 0);
        over.at[1].last = 0;
        over.takes(&[again(10)], &mut of_it.entries, |_| Ok(true))
            .unwrap();
        assert_eq!(over.at[1].last, 0);
        assert_eq!(of_it.entries.len(), 5);

        // It is said of one that was away as the last reading ended, and
        // no more once it hands something.
        let away = LeftAt {
            read: LeftRead::NotReached,
            away: true,
            ..again(10)
        };
        for (reading, is_away) in [(away, Some(&json!(true))), (again(15), None)] {
            over.takes(&[reading], &mut of_it.entries, |_| Ok(true))
                .unwrap();
            let said = &over.said()[1];
            assert_eq!((&said["read"], said.get("away")), (&json!("part"), is_away));
        }
    }

    /// The last few readings are kept, each by its number: the one of
    /// another command does not push one out that waits for a yes. Beyond
    /// KEPT_AT_ONCE the one kept longest ago goes.
    #[actix_web::test]
    async fn test_the_last_few_readings_are_kept() {
        let (node, _, removed) = after_a_removal();
        let own = &node.state.own_channels;
        let kept = || {
            let kept = of_lab(&node, removed, &[]);
            let id = kept.id;
            kept.keep(&node.state);
            id
        };
        let ids: Vec<u64> = (0..KEPT_AT_ONCE).map(|_| kept()).collect();
        // The first, asked for and kept again, is now the last.
        own.take_kept_reading(ids[0]).unwrap().keep(&node.state);
        let more = kept();
        assert!(own.take_kept_reading(ids[1]).is_none());
        for id in [ids[2], ids[0], more] {
            assert!(own.take_kept_reading(id).is_some(), "{id}");
            assert!(own.take_kept_reading(id).is_none(), "{id}");
        }
        kept();
        own.let_kept_reading_go(Instant::now() + Duration::from_secs(1));
        assert!(own.take_kept_reading(more + 1).is_none());
    }

    /// What was handed stays read, in part, whatever a later reading came
    /// to; and a relay that has let go of the channel since has no more.
    #[test]
    fn test_what_was_handed_stays_read_in_part() {
        let mut at = AtOne::of("one");
        at.stands(&LeftRead::NotReached, "not reached");
        assert_eq!((at.read.as_str(), at.done), ("not reached", false));
        at.handed.insert([1; 32]);
        at.stands(&LeftRead::NotReached, "not reached");
        assert_eq!((at.read.as_str(), at.done), ("part", false));
        at.stands(&LeftRead::NotHeld, "not held");
        assert_eq!((at.read.as_str(), at.done), ("part", true));
        let whole = |mark| LeftRead::Read {
            entries: Vec::new(),
            whole: true,
            reached: crate::state::LeftPlace { mark, next: 1 },
        };
        at.stands(&whole(NO_MARK), "whole");
        assert_eq!((at.read.as_str(), at.done), ("part", true));
        at.stands(&whole([1; 8]), "whole");
        assert_eq!((at.read.as_str(), at.done), ("whole", true));
    }
}
