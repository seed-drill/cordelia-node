//! The node's half of a carry that a person asks for (decision 2026-10-04
//! §7.3, §7.5): `cordelia sync carry`, with and without the recovery
//! phrase, and what `cordelia sync map` carries for a name that the
//! device comes to sync.
//!
//! A carry by command reads the name's channel in each generation that
//! the device left and still holds the secret of, the newest first, at
//! each relay it reaches ([`read_in_turns`], through the node's one door
//! for that), and takes from each what keys that count signed there. Each
//! version goes to the one function that judges it
//! ([`crate::carry::bring`]): it comes in as this device's own entry, at
//! its revision, where the new channel holds neither that version nor a
//! version at a higher revision.
//!
//! **What a key that does not count signed is not read by that at all.**
//! It comes in only by the command that names the key and asks for the
//! phrase (`--from`, [`from_look`] and [`from_take`]): the node reads for
//! as long as it takes (decision 2026-10-17 (recovery), rule 14.13), says
//! what it found, takes nothing, and then takes only what a word that the
//! phrase signed allows ([`crate::carry::Word`]), into slots where the new
//! channel holds nothing, and above a version that it holds only for the
//! files that a second yes named.
//!
//! **A generation whose secret this device never held** is read by the
//! command that was typed the phrase, in its own process (`--phrase`):
//! the node is handed no secret. It proves the channel's key with proofs
//! that the command made ([`read_proved`]), hands back what the relays
//! handed, as it came, and is then handed the versions in the clear
//! ([`handed_take`]), again under a word that the phrase signed: a batch
//! at a time, each signed by the key that the word names for its run.
//!
//! **A word is taken once** ([`carry::take_once`]), and under the word of
//! `--phrase` each batch is ([`carry::take_batch_once`]): in the
//! transaction that brings in what the word allows.
//!
//! The device's own store is brought up to what the relays hold of the
//! new channel first (a whole pass), so that what is judged against is
//! what the new channel holds now. **It goes by the relays that gave it**
//! ([`fetched_new`]): one is enough, and each other that is connected is
//! named. Where none did, nothing is taken: which slots of the new channel
//! hold nothing is not known. The command says that the new channel could
//! not be read. What is carried waits in the store and is
//! sent like anything the device writes.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

use actix_web::{HttpRequest, HttpResponse, web};
use serde::Deserialize;
use serde_json::json;
use zeroize::Zeroizing;

use cordelia_core::protocol::{
    CARRY_PART_MAX_BYTES, CARRY_READ_MAX_SECS, CARRY_TURN_BYTES, CARRY_WORD_SECS,
    FIRST_FETCH_WAIT_SECS, OUTBOX_FLUSH_INTERVAL_SECS, RECOVERY_MAX_LEFT_SECRETS,
    RECOVERY_READ_ON_MIN_BYTES, SECRETS_CHANNEL_NAME, entry_cost,
};
use cordelia_crypto::derive;
use cordelia_crypto::entry::{CheckedEntry, Entry};
use cordelia_crypto::fingerprint;
use cordelia_crypto::version::Version;
use cordelia_storage::entries;
use cordelia_storage::person::{self as held_rows, State};
use cordelia_storage::relay::Mark;

use crate::carry::{self, Allows, Handed, Removed, Rule, Tally, WasRead, Word};
use crate::commands;
use crate::error::ApiError;
use crate::kept_reading::{KeptReading, NOT_KEPT, let_go_in_time};
use crate::names;
use crate::native_lock::{self, When};
use crate::person::{self, Held, PersonError};
use crate::state::{
    AppState, DoorAsk, LeftAt, LeftPlace, LeftRead, OWN_CHANNEL, ProofMade, ProvedBy, ReadingAt,
};
use crate::take::take;

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

fn db(state: &AppState) -> cordelia_core::lock::TimedGuard<'_, rusqlite::Connection> {
    state.db.lock().unwrap_or_else(|e| e.into_inner())
}

/// A channel that a command reads at the relays: of a generation that the
/// device has left, or never followed.
#[derive(Clone)]
pub struct ToRead {
    /// Its ID.
    pub channel: [u8; 32],
    /// How its key is proved.
    pub by: ProvedBy,
    /// The place to read on from at each relay named here (decision
    /// 2026-10-17 §3.2): at any other it is read from the start.
    pub from: HashMap<String, LeftPlace>,
    /// The relays that it is read at, by their names: every relay, where it
    /// names none. A relay that has handed all of it is not asked again.
    pub at: Option<Vec<String>>,
}

impl ToRead {
    /// The channel whose secret is `secret`, which the node holds, from
    /// its start.
    pub(crate) fn of_a_secret(secret: &Zeroizing<[u8; 32]>) -> Result<Self, PersonError> {
        Ok(Self {
            channel: derive::channel_id(secret)?,
            by: ProvedBy::Secret(secret.clone()),
            from: HashMap::new(),
            at: None,
        })
    }

    /// Whether its key can be proved to the relay called `relay` once that
    /// is back: the node makes a proof for each connection, and a command
    /// made its own for the relays that were connected then. Of any other
    /// it said that it is not reached.
    fn can_be_proved_again_at(&self, relay: &str) -> bool {
        match &self.by {
            ProvedBy::Secret(_) => true,
            ProvedBy::Proofs(made) => made.iter().any(|made| made.relay == relay),
        }
    }

    /// Whether it is read at the relay called `relay`.
    fn is_read_at(&self, relay: &str) -> bool {
        self.at
            .as_ref()
            .is_none_or(|at| at.iter().any(|one| one == relay))
    }
}

/// Read each of `channels` at each relay that the device is set up with,
/// until `until`, through the node's one door for a carry (decision
/// 2026-10-04 §7.3, §9). Returns, for each channel in their order, what
/// each relay handed of it.
///
/// **Each relay is read by itself, beside the others** (decision
/// 2026-10-17 (recovery), rule 14.1): what one does, slowly, wrongly or
/// not at all, takes no time and no entry from another.
///
/// **At each relay the channels have turns** (rule 14.2): each is read for
/// one turn, of about a page, and then the next, and each goes on at its
/// next turn from the place it reached, until it is at its end or `until`
/// has come. So what fills one of them does not keep the read from the
/// others. A channel whose turn did not come is said to be not read.
///
/// **A relay that is away for a moment is asked again until `until`** (rule
/// 14.2): a channel that it did not answer for goes back into its turns
/// ([`ASKED_AGAIN_AFTER`]). So it is with a relay that is connected as the
/// read begins, or was lately ([`AWAY_FOR`]). One that has been away for
/// longer is not waited for, and nor is one that a command made no proof
/// for.
///
/// A node with no network has nobody to ask: nothing is read, of no
/// relay.
///
/// **Where a connection has no room left for a channel's proof, it is
/// made again, and the read goes on there** (decision 2026-10-04 §16): a
/// relay remembers the proofs of so many channels for one connection,
/// and a new connection starts with none remembered. The node holding
/// the channel's secret proves it anew on the new connection. Proofs
/// that a command made were made for the connection that is gone: the
/// relay is then answered for as one whose connection changed, and the
/// command makes them again.
pub async fn read_in_turns(
    state: &AppState,
    channels: &[ToRead],
    until: Instant,
) -> Vec<Vec<LeftAt>> {
    let own = &state.own_channels;
    let now = Instant::now();
    // Each relay, and whether it is asked again where it is away.
    let relays: Vec<(String, bool)> = match state.networked {
        true => sessions(state).await,
        false => Vec::new(),
    }
    .into_iter()
    .filter(|(relay, _)| channels.iter().any(|of| of.is_read_at(relay)))
    .map(|(relay, session)| {
        let lately = session.is_some() || own.connected_lately(&relay, now, AWAY_FOR);
        (relay, lately)
    })
    .collect();
    let begins = |(relay, _): &(String, bool)| ReadingAt {
        relay: relay.clone(),
        done: 0,
        of: channels.iter().filter(|of| of.is_read_at(relay)).count(),
        bytes: 0,
        away: false,
    };
    own.set_reading(relays.iter().map(begins).collect());
    let reads = relays.iter().map(|(relay, lately)| -> ReadsAt<'_> {
        Box::pin(read_in_turns_at(state, relay, *lately, channels, until))
    });
    let read = beside_one_another(reads.collect()).await;
    own.set_reading(Vec::new());
    // By channel, each at every relay that it is read at.
    let mut by_channel: Vec<Vec<LeftAt>> = vec![Vec::new(); channels.len()];
    for (channel, at) in read.into_iter().flatten() {
        by_channel[channel].push(at);
    }
    by_channel
}

/// How long after a relay did not answer for a channel it is asked for it
/// again, in the same read: a connection that a relay lost is made again in
/// about this time.
const ASKED_AGAIN_AFTER: Duration = Duration::from_secs(2);

/// How long ago a relay may have been connected at most to be asked again
/// where it is away: as long as a word of the phrase stands, so that one
/// that was there as a command began is still waited for at its end.
const AWAY_FOR: Duration = Duration::from_secs(CARRY_WORD_SECS as u64);

/// The reads at one relay, one of those that run beside one another: what
/// came of each channel that is read there, by its place among them.
type ReadsAt<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Vec<(usize, LeftAt)>> + Send + 'a>>;

/// Run `reads` beside one another, a few, and give what each came to, in
/// their order.
async fn beside_one_another(mut reads: Vec<ReadsAt<'_>>) -> Vec<Vec<(usize, LeftAt)>> {
    let mut done: Vec<Option<Vec<(usize, LeftAt)>>> = reads.iter().map(|_| None).collect();
    std::future::poll_fn(|cx| {
        for (read, done) in reads.iter_mut().zip(&mut done) {
            if done.is_none()
                && let std::task::Poll::Ready(read) = read.as_mut().poll(cx)
            {
                *done = Some(read);
            }
        }
        match done.iter().all(Option::is_some) {
            true => std::task::Poll::Ready(()),
            false => std::task::Poll::Pending,
        }
    })
    .await;
    done.into_iter().flatten().collect()
}

/// What is said of a channel whose turn did not come at a relay before
/// the time for the read was over.
const NO_TURN_CAME: &str = "Cordelia had no time left for it";

/// What is said of a relay that a read had no answer from in its time.
const NO_ANSWER_CAME: &str = "it did not answer in time";

/// How far a channel was read at one relay, over its turns.
struct InTurns {
    entries: Vec<Vec<u8>>,
    place: LeftPlace,
    /// Whether the relay handed a page of it, in a turn.
    begun: bool,
    key: Option<[u8; 32]>,
    /// What the relay last said, where it did not answer for the channel.
    not_answered: Option<LeftRead>,
    /// What came of the read there, once it has ended.
    ended: Option<LeftRead>,
    /// Whether the time was over when it ended.
    out_of_time: bool,
    /// Whether the relay was not reached when it was last asked for it.
    away: bool,
}

impl InTurns {
    fn from(place: LeftPlace) -> Self {
        Self {
            entries: Vec::new(),
            place,
            begun: false,
            key: None,
            not_answered: None,
            ended: None,
            out_of_time: false,
            away: false,
        }
    }

    /// Take what the relay handed in one turn: `None` where no answer
    /// came. The channel has another turn where it was read in part and
    /// the read moved on; and, with `again`, where the relay was not
    /// reached or did not answer for it. Any other answer ends it here.
    /// **What was handed before an answer that hands nothing is kept:** the
    /// channel is then read in part.
    ///
    /// Says whether the relay handed something, or was not to be asked
    /// again: where it did not, it is asked for the channel after a while.
    fn take(&mut self, turn: Option<LeftAt>, again: bool) -> bool {
        let (read, key) = match turn {
            Some(at) => (at.read, at.key),
            None => (LeftRead::NotRead(NO_ANSWER_CAME.into()), None),
        };
        self.key = key.or(self.key);
        self.away = read == LeftRead::NotReached;
        match read {
            LeftRead::Read {
                entries,
                whole,
                reached,
            } => {
                let moved = reached != self.place;
                self.entries.extend(entries);
                (self.place, self.begun) = (reached, true);
                if whole || !moved {
                    self.ends(whole);
                }
            }
            other if again && may_be_back(&other) => {
                self.not_answered = Some(other);
                return false;
            }
            _ if self.begun => self.ends(false),
            other => self.ended = Some(other),
        }
        true
    }

    /// The time for the read is over: what was read of the channel is read
    /// in part, and where nothing was, it is said why.
    fn is_out_of_time(&mut self) {
        self.out_of_time = true;
        match self.begun {
            true => self.ends(false),
            false => {
                let why = self.not_answered.take();
                self.ended = Some(why.unwrap_or(LeftRead::NotRead(NO_TURN_CAME.into())));
            }
        }
    }

    /// The read of the channel ends here, at its end where `whole`.
    fn ends(&mut self, whole: bool) {
        self.ended = Some(LeftRead::Read {
            entries: std::mem::take(&mut self.entries),
            whole,
            reached: self.place,
        });
    }
}

/// Whether a relay that gave this for a channel may give another answer in
/// a moment: it is away, or it did not answer.
fn may_be_back(read: &LeftRead) -> bool {
    match read {
        LeftRead::NotReached => true,
        LeftRead::NotRead(why) => why != OWN_CHANNEL,
        _ => false,
    }
}

/// The next of `turns` that may be asked for now: each is a channel, by its
/// place, with from when. Where none may be yet, this waits for the first
/// that may, until `until` at most. `None` where there is none.
async fn next_turn(turns: &mut VecDeque<(usize, Instant)>, until: Instant) -> Option<usize> {
    let first = turns.iter().map(|(_, from)| *from).min()?;
    let now = Instant::now();
    if first > now {
        tokio::time::sleep(first.min(until).saturating_duration_since(now)).await;
    }
    let now = Instant::now();
    let ready = turns.iter().position(|(_, from)| *from <= now);
    turns.remove(ready.unwrap_or(0)).map(|(next, _)| next)
}

/// [`read_in_turns`], at the relay called `relay`. With `again`, a relay
/// that is away is asked again.
async fn read_in_turns_at(
    state: &AppState,
    relay: &str,
    again: bool,
    channels: &[ToRead],
    until: Instant,
) -> Vec<(usize, LeftAt)> {
    let place = |of: &ToRead| of.from.get(relay).copied().unwrap_or(LeftPlace::START);
    let mut at: Vec<InTurns> = channels.iter().map(|of| InTurns::from(place(of))).collect();
    let is_read = |n: &usize| channels[*n].is_read_at(relay);
    let began = Instant::now();
    let all = (0..channels.len()).filter(is_read);
    let mut turns: VecDeque<(usize, Instant)> = all.map(|n| (n, began)).collect();
    while let Some(next) = next_turn(&mut turns, until).await {
        let (channel, of_it) = (&channels[next], &mut at[next]);
        if Instant::now() >= until {
            of_it.is_out_of_time();
            state.own_channels.read_one_more_at(relay);
            continue;
        }
        let mut turn = one_turn(state, relay, channel, of_it.place, until).await;
        if turn.as_ref().is_some_and(|at| at.read == LeftRead::NoRoom) {
            let remade = made_again(state, relay, until).await;
            match &channel.by {
                ProvedBy::Secret(_) if remade => {
                    turns.push_front((next, Instant::now()));
                    continue;
                }
                ProvedBy::Secret(_) => {}
                ProvedBy::Proofs(_) => {
                    turn = turn.map(|at| LeftAt {
                        read: LeftRead::Changed,
                        ..at
                    })
                }
            }
        }
        let again = again && channel.can_be_proved_again_at(relay) && Instant::now() < until;
        let answered = of_it.take(turn, again);
        of_it.out_of_time = Instant::now() >= until;
        state.own_channels.is_away_now(relay, of_it.away);
        match of_it.ended {
            Some(_) => state.own_channels.read_one_more_at(relay),
            None => {
                let from = match answered {
                    true => Instant::now(),
                    false => Instant::now() + ASKED_AGAIN_AFTER,
                };
                turns.push_back((next, from));
            }
        }
    }
    let said = |of_it: InTurns| LeftAt {
        relay: relay.to_string(),
        read: of_it.ended.unwrap_or(LeftRead::NotReached),
        key: of_it.key,
        out_of_time: of_it.out_of_time,
        away: of_it.away,
    };
    at.into_iter()
        .enumerate()
        .filter(|(n, _)| is_read(n))
        .map(|(n, of_it)| (n, said(of_it)))
        .collect()
}

/// One asking of the door: a turn of `channel` at the relay called
/// `relay`, from `place`. `None` where the relay, or the node, did not
/// answer in the time.
async fn one_turn(
    state: &AppState,
    relay: &str,
    channel: &ToRead,
    place: LeftPlace,
    until: Instant,
) -> Option<LeftAt> {
    let (answer, answered) = tokio::sync::oneshot::channel();
    state.own_channels.ask_door(DoorAsk::Read {
        channel: channel.channel,
        by: channel.by.clone(),
        only: Some(vec![relay.to_string()]),
        from: HashMap::from([(relay.to_string(), place)]),
        one_turn: true,
        until,
        answer,
    });
    // A little longer than the reading itself may take: the last page
    // that was asked for before `until` is still waited for.
    let wait = until.saturating_duration_since(Instant::now()) + Duration::from_secs(30);
    let read = tokio::time::timeout(wait, answered).await.ok()?.ok()?;
    read.into_iter().find(|at| at.relay == relay)
}

/// How often the node is asked whether a connection that is being made
/// again is there.
const REMADE_ASKED_EVERY: Duration = Duration::from_millis(200);

/// Have the connection to the relay called `relay` made again (decision
/// 2026-10-04 §16), and wait, until `until` at most, for it to have a
/// connection that is another than the one it had: one with another
/// session. Returns whether it has one.
async fn made_again(state: &AppState, relay: &str, until: Instant) -> bool {
    let session_of = |all: Vec<(String, Option<[u8; 32]>)>| {
        let of_it = all.into_iter().find(|(name, _)| name == relay);
        of_it.and_then(|(_, session)| session)
    };
    let before = session_of(sessions(state).await);
    let (answer, answered) = tokio::sync::oneshot::channel();
    state.own_channels.ask_door(DoorAsk::Remake {
        relay: relay.to_string(),
        peer: None,
        answer,
    });
    let _ = tokio::time::timeout(Duration::from_secs(30), answered).await;
    loop {
        tokio::time::sleep(REMADE_ASKED_EVERY).await;
        let now = session_of(sessions(state).await);
        if now.is_some() && now != before {
            return true;
        }
        if Instant::now() >= until {
            return false;
        }
    }
}

/// Each relay that the device is set up with, by its name, with the value
/// of the session of its connection, where it has one: what a proof for
/// that connection is made over.
pub async fn sessions(state: &AppState) -> Vec<(String, Option<[u8; 32]>)> {
    if !state.networked {
        return Vec::new();
    }
    let (answer, answered) = tokio::sync::oneshot::channel();
    state.own_channels.ask_door(DoorAsk::Sessions { answer });
    match tokio::time::timeout(Duration::from_secs(30), answered).await {
        Ok(Ok(sessions)) => sessions,
        _ => Vec::new(),
    }
}

/// Wait until a relay is connected, until `until` at most: each relay by its
/// name, where none was. `None` where one is, and where there is none to
/// wait for.
pub(crate) async fn none_connected_until(state: &AppState, until: Instant) -> Option<Vec<String>> {
    loop {
        let relays = sessions(state).await;
        if relays.is_empty() || relays.iter().any(|(_, session)| session.is_some()) {
            return None;
        }
        if Instant::now() >= until {
            return Some(relays.into_iter().map(|(relay, _)| relay).collect());
        }
        tokio::time::sleep(REMADE_ASKED_EVERY).await;
    }
}

/// What is said of a relay whose connection is another than the one
/// that a command made its proof for (decision 2026-10-04 §16): the
/// command then asks for the sessions again, and makes its proofs again.
pub const CONNECTION_CHANGED: &str = "not read: the connection changed";

/// Where the relays stand with the new channel of a name, just before a
/// carry (decision 2026-10-17 (recovery), rule 14.4): what the carry
/// brings is judged against what these handed of it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct NewRead {
    /// Whether it was read to its end at one relay, or there is no relay
    /// to read: only then is it judged which of its slots hold nothing.
    pub(crate) read: bool,
    /// The relays that are connected and where it was not, by their names.
    pub(crate) not_at: Vec<String>,
}

/// What is said where the new channel was read to its end at no relay
/// before a carry ([`fetched_new`]), with each relay that is connected.
pub(crate) fn new_not_read_says(not_at: &[String]) -> String {
    let why = match not_at.is_empty() {
        true => "No relay is connected.".to_string(),
        false => format!("It did not read it to its end at {}.", not_at.join(", ")),
    };
    format!(
        "Cordelia could not read the new channel at any relay. {why} So Cordelia cannot tell \
         where the new channel has nothing, and nothing was copied in. Run this again when a \
         relay can be read"
    )
}

/// Bring the device's store up to what the relays hold of its channels,
/// the new channel of a name that it has just come to hold among them,
/// and say at which relays that was done by `deadline` (decision
/// 2026-10-04 §7.3): a whole pass that began after this was asked read
/// every channel to its end there. **Which slots of a new channel hold
/// nothing is judged only where one relay at least is among them.**
///
/// **It goes by the relays that gave it** (decision 2026-10-17 (recovery),
/// rule 14.4). A relay that is connected and does not hand its channels,
/// or gives no leave, is as one that is out of reach: it holds no carry
/// up, and is named. Once one relay has handed everything, each other has
/// FIRST_FETCH_WAIT_SECS more, as at a folder's first cycle.
///
/// - Where no relay is connected, no relay answers: nothing is waited
///   for.
/// - A pass that ends early is asked for again, after the time between
///   two sends, for as long as this waits: a turn that it found running
///   at a relay has ended by then, and a device that has just woken has
///   heard from each relay or waited its time.
/// - A node with no network has no relay to read, and nothing to wait
///   for: what it holds is all there is.
pub(crate) async fn fetched_new(state: &AppState, deadline: Instant) -> NewRead {
    if !state.networked {
        return NewRead {
            read: true,
            not_at: Vec::new(),
        };
    }
    let at = fetched_at(state, deadline).await;
    NewRead {
        read: at.iter().any(|(_, read)| *read),
        not_at: at
            .into_iter()
            .filter_map(|(relay, read)| (!read).then_some(relay))
            .collect(),
    }
}

/// [`fetched_new`], as each relay that was connected as it began, and whether the pass read
/// every channel to its end there.
pub(crate) async fn fetched_at(state: &AppState, deadline: Instant) -> Vec<(String, bool)> {
    let own = &state.own_channels;
    let connected: Vec<String> = sessions(state)
        .await
        .into_iter()
        .filter_map(|(relay, session)| session.map(|_| relay))
        .collect();
    if connected.is_empty() {
        return Vec::new();
    }
    let (begun, _) = own.whole_passes();
    let mut asked_after = begun;
    let _wants = own.wants_everything();
    own.ask_whole();
    let mut until = deadline;
    let mut again = Instant::now() + Duration::from_secs(OUTBOX_FLUSH_INTERVAL_SECS);
    loop {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let at: Vec<(String, bool)> = connected
            .iter()
            .map(|relay| (relay.clone(), own.last_pass_read_all_at(relay) > begun))
            .collect();
        let now = Instant::now();
        if at.iter().any(|(_, read)| *read) && until == deadline {
            until = deadline.min(now + Duration::from_secs(FIRST_FETCH_WAIT_SECS));
        }
        if at.iter().all(|(_, read)| *read) || now >= until {
            return at;
        }
        if own.whole_passes().1 > asked_after && now >= again {
            asked_after = own.whole_passes().0;
            again = now + Duration::from_secs(OUTBOX_FLUSH_INTERVAL_SECS);
            own.ask_whole();
        }
    }
}

/// What the relays handed of one channel, as entries that pass the check,
/// and what is said of each relay: `whole` where it handed the channel to
/// its end, `part` where it did not, `not held`, `not reached`, or why
/// nothing was read there.
///
/// **With how many entries of the channel the relay handed** (decision
/// 2026-10-04 §16): a read that is said to be in `part` ended before the
/// channel's end, and may have ended before any entry of it was handed.
/// Whoever goes on with what was read in part asks how many. **And with
/// how many bytes they come to, as a relay counts them against a
/// channel's cap** (decision 2026-10-17 §3.3): each entry's content and
/// ENTRY_OVERHEAD_BYTES, so that a recovery that reads on says how far
/// it has read. **An entry that a relay handed twice in one read counts
/// once** (decision 2026-10-17 (recovery), rule 14.6). Of a read in part it
/// is said whether the time was over (`out_of_time`), and whether the relay
/// was away then (`away`).
pub fn handed(read: &[LeftAt]) -> (Vec<CheckedEntry>, Vec<serde_json::Value>) {
    let mut entries: Vec<CheckedEntry> = Vec::new();
    let mut said = Vec::new();
    for at in read {
        let mut of_the_channel = 0;
        let mut bytes = 0u64;
        let how = match &at.read {
            LeftRead::NotReached => "not reached".to_string(),
            LeftRead::NotHeld => NOT_HELD.to_string(),
            LeftRead::NotRead(why) => format!("not read: {why}"),
            LeftRead::Changed => CONNECTION_CHANGED.to_string(),
            LeftRead::NoRoom => "not read: the connection has no room left for a proof".to_string(),
            LeftRead::Read {
                entries: wire,
                whole,
                ..
            } => {
                let mut once: HashSet<&[u8]> = HashSet::new();
                let checked = wire
                    .iter()
                    .filter(|bytes| once.insert(bytes))
                    .filter_map(|bytes| Entry::from_wire(bytes).ok()?.check().ok());
                let before = entries.len();
                entries.extend(checked);
                of_the_channel = entries.len() - before;
                let costs = entries[before..].iter();
                bytes = costs.map(|entry| entry_cost(entry.content.len())).sum();
                match whole {
                    true => "whole".to_string(),
                    false => "part".to_string(),
                }
            }
        };
        let mut of_it = json!({
            "relay": at.relay,
            "read": how,
            "entries": of_the_channel,
            "bytes": bytes,
        });
        if matches!(at.read, LeftRead::Read { whole: false, .. }) {
            for (field, is_so) in [("out_of_time", at.out_of_time), ("away", at.away)] {
                if is_so {
                    of_it[field] = true.into();
                }
            }
        }
        // The key of the connection that it was read on, as a key is
        // written (decision 2026-10-19 §4, rule 10).
        if let Some(key) = at
            .key
            .and_then(|key| cordelia_crypto::bech32::encode_public_key(&key).ok())
        {
            of_it["key"] = key.into();
        }
        said.push(of_it);
    }
    (entries, said)
}

/// Whether a relay answered for a channel, by what is said of the read: it
/// handed an entry, or said that there is none, or no more. A read in part
/// that brought nothing ended before an answer came.
pub(crate) fn answered(said: &serde_json::Value) -> bool {
    read_to_its_end(said) || said["entries"].as_u64().unwrap_or(0) > 0
}

/// Whether what a relay said of a read is that nothing more could be
/// had there: it handed the channel whole, or holds none of it.
fn read_to_its_end(said: &serde_json::Value) -> bool {
    matches!(said["read"].as_str(), Some("whole" | NOT_HELD))
}

/// The relays that fell short in one reading, by their names, of what is
/// said of each channel at each relay (decision 2026-10-17 (recovery), rule
/// 14.8): those that a person is told how to take out, where they stay so.
/// A relay falls short where it did not answer for a channel, or where the
/// time was over and it had sent less than RECOVERY_READ_ON_MIN_BYTES. **One
/// that was sending as it should when the time was over does not:** nor does
/// one that had handed as many channels, each to its end, as that much
/// takes turns.
pub fn fell_short<'a>(said: impl Iterator<Item = &'a serde_json::Value>) -> Vec<String> {
    const TURNS: u64 = RECOVERY_READ_ON_MIN_BYTES / CARRY_TURN_BYTES as u64;
    #[derive(Default)]
    struct At {
        in_part: bool,
        not_answered: bool,
        to_the_end: u64,
        bytes: u64,
    }
    let no_turn = format!("not read: {NO_TURN_CAME}");
    let mut at: BTreeMap<&str, At> = BTreeMap::new();
    for said in said {
        let of = at
            .entry(said["relay"].as_str().unwrap_or_default())
            .or_default();
        of.bytes += said["bytes"].as_u64().unwrap_or(0);
        match said["read"].as_str() {
            _ if read_to_its_end(said) => of.to_the_end += 1,
            Some(read) if read == "part" || read == no_turn => of.in_part = true,
            _ => of.not_answered = true,
        }
    }
    at.into_iter()
        .filter(|(_, of)| {
            let sent = of.bytes >= RECOVERY_READ_ON_MIN_BYTES || of.to_the_end >= TURNS;
            of.not_answered || (of.in_part && !sent)
        })
        .map(|(relay, _)| relay.to_string())
        .collect()
}

/// This device's key, as a key is written.
fn this_device(state: &AppState) -> Result<String, PersonError> {
    cordelia_crypto::bech32::encode_public_key(&state.identity.public_key())
        .map_err(|e| PersonError::Held(format!("this device's key: {e}")))
}

/// What this device holds of its person, where it may carry: it follows a
/// phrase, and has not stopped.
fn applied(conn: &rusqlite::Connection) -> Result<Held, PersonError> {
    let held = person::held(conn)?.ok_or(PersonError::FollowsNoPhrase)?;
    if held.state != State::Applied {
        return Err(PersonError::Stopped(held.state));
    }
    Ok(held)
}

/// Generations, each by its statement's number, with its secret.
pub(crate) type Secrets = Vec<(u64, Zeroizing<[u8; 32]>)>;

/// The generations that this device left and still holds the secret of,
/// the newest first: each by its statement's number, with its secret.
pub(crate) fn left_secrets(conn: &rusqlite::Connection) -> Result<Secrets, PersonError> {
    Ok(held_rows::secrets(conn)?
        .into_iter()
        .filter(|secret| secret.left_at.is_some())
        .map(|secret| (secret.number, Zeroizing::new(secret.secret)))
        .collect())
}

/// What is said where a device holds the secret of no generation that it
/// left.
///
/// Each is forgotten 90 days after the device left it (decision 2026-12-23
/// (forgetting), rule 2). The recovery phrase still opens what the person's
/// own devices wrote in those changes, for as long as a relay has it.
const HOLDS_NO_LEFT_SECRET: &str = "This device has the secret of no earlier change that it was \
                                    in. It forgets each after 90 days. To read an earlier change \
                                    with your recovery phrase, run cordelia sync carry <name> \
                                    --phrase";

/// What the node says of a relay that holds none of a channel: a value
/// that the commands compare, and do not print.
pub const NOT_HELD: &str = "not held";

/// What the relays handed of a name's channel in one generation that the
/// device left.
pub(crate) struct Generation {
    /// The number of the generation's statement.
    pub(crate) number: u64,
    /// Its change, where the device noted it with its commitment: what a
    /// version read there is judged by ([`Rule::Counts`]). `None` where
    /// it is not known.
    pub(crate) change: Option<carry::Generation>,
    /// The secret of the name's channel in it.
    pub(crate) secret: Zeroizing<[u8; 32]>,
    pub(crate) entries: Vec<CheckedEntry>,
    /// What is said of each relay.
    pub(crate) said: Vec<serde_json::Value>,
    /// How many entries the relays handed that are left out, older than
    /// a delete that this device swept ([`Sweeps::took`]).
    pub(crate) swept: usize,
    /// The files that those entries are of, where they could be opened.
    pub(crate) swept_names: BTreeSet<String>,
}

impl Generation {
    /// Whether it was read to its end at every relay.
    pub(crate) fn read_all(&self) -> bool {
        !self.said.is_empty() && self.said.iter().all(read_to_its_end)
    }

    /// What a command is told of it, with how many of its entries keys
    /// signed that are not read by a carry of the keys that count.
    fn says(&self, by_other_keys: usize) -> serde_json::Value {
        json!({
            "number": self.number,
            "relays": self.said,
            "by_other_keys": by_other_keys,
            "swept": self.swept,
        })
    }

    /// Where what a sweep took of it is counted.
    fn sweeps(&mut self) -> Sweeps<'_> {
        Sweeps {
            secret: &self.secret,
            left_out: &mut self.swept,
            names: &mut self.swept_names,
        }
    }
}

/// What a carry leaves out of a generation, older than a delete that this
/// device swept: counted, with the files it is of.
pub(crate) struct Sweeps<'a> {
    /// The secret of the name's channel there.
    pub(crate) secret: &'a [u8; 32],
    pub(crate) left_out: &'a mut usize,
    pub(crate) names: &'a mut BTreeSet<String>,
}

impl Sweeps<'_> {
    /// Whether the store would refuse `entry`, read of the generation at a
    /// relay, for a revision that a sweep took (decision 2026-10-04 §2.3,
    /// "What a sweep keeps"): a carry reads nothing that the door would
    /// refuse. Such an entry is counted, and the file it is of is noted,
    /// which the command says: a file made again since on another device
    /// can be among them. Called once for each entry.
    pub(crate) fn took(
        &mut self,
        conn: &rusqlite::Connection,
        entry: &CheckedEntry,
    ) -> Result<bool, PersonError> {
        let took = cordelia_storage::entries::refused_as_swept(conn, entry)?;
        if took {
            *self.left_out += 1;
            if let Ok(inside) = entry.open(self.secret) {
                self.names.insert(inside.name);
            }
        }
        Ok(took)
    }
}

/// Read the channel of each of `names` in each generation of `left`, at
/// each relay, until `until`: the node holds each secret, and proves each
/// channel's key itself. Returns, for each name in their order, what each
/// generation handed, in theirs.
///
/// They are read in turns ([`read_in_turns`]): the newest generation of
/// every name first, and then the one before it.
pub(crate) async fn read_generations_of(
    state: &AppState,
    names: &[String],
    left: &[(u64, Zeroizing<[u8; 32]>)],
    until: Instant,
) -> Result<Vec<Vec<Generation>>, PersonError> {
    let cuts = crate::cut::Cuts::read(&db(state))?;
    let mut read: Vec<Vec<Generation>> = names.iter().map(|_| Vec::new()).collect();
    let mut channels: Vec<ToRead> = Vec::new();
    for (number, secret) in left {
        let change = cuts.generation_of(*number, secret);
        for (name, read) in names.iter().zip(&mut read) {
            let of_the_name = Zeroizing::new(derive::own_secret(secret, name)?);
            channels.push(ToRead::of_a_secret(&of_the_name)?);
            read.push(Generation {
                number: *number,
                change,
                secret: of_the_name,
                entries: Vec::new(),
                said: Vec::new(),
                swept: 0,
                swept_names: BTreeSet::new(),
            });
        }
    }
    let by_channel = read_in_turns(state, &channels, until).await;
    let conn = db(state);
    for (at, by_relay) in by_channel.iter().enumerate() {
        let of_it = &mut read[at % names.len()][at / names.len()];
        let (entries, said) = handed(by_relay);
        of_it.said = said;
        for entry in entries {
            if !of_it.sweeps().took(&conn, &entry)? {
                of_it.entries.push(entry);
            }
        }
    }
    Ok(read)
}

/// [`read_generations_of`], of one name.
async fn read_generations(
    state: &AppState,
    name: &str,
    left: &[(u64, Zeroizing<[u8; 32]>)],
    until: Instant,
) -> Result<Vec<Generation>, PersonError> {
    let read = read_generations_of(state, &[name.to_string()], left, until).await?;
    Ok(read.into_iter().next().unwrap_or_default())
}

/// The device holds `name`, so that its new channel is fetched and what
/// is carried into it is sent. Says whether it came to hold it now.
fn holds(state: &AppState, name: &str) -> Result<bool, PersonError> {
    let anew = {
        let conn = db(state);
        match names::channel_held(&conn, name)? {
            Some(_) => false,
            None => {
                names::hold_for_a_carry(&conn, &state.identity, name, now())?;
                true
            }
        }
    };
    if anew {
        state.own_channels.written();
    }
    Ok(anew)
}

#[derive(Deserialize)]
pub struct CarryRequest {
    /// The name to carry.
    pub name: String,
}

/// What a carry of one name did (decision 2026-10-04 §7.3).
#[derive(Debug, Default)]
pub struct Carried {
    /// Whether the device came to hold the name for this carry.
    pub held_anew: bool,
    /// What was read: for each generation, its statement's number, what
    /// each relay handed, and how many entries keys that do not count
    /// signed there.
    pub generations: Vec<serde_json::Value>,
    pub tally: Tally,
    /// How many entries were left behind that other keys signed.
    pub by_other_keys: usize,
    /// How many entries were left out, older than a delete that this
    /// device swept (decision 2026-10-04 §2.3, "What a sweep keeps").
    pub swept: usize,
    /// The files that they are of.
    pub swept_names: BTreeSet<String>,
    /// Whether every channel was read to its end at every relay.
    pub read_all: bool,
    /// The relays that are connected and that did not hand the new
    /// channel to its end ([`NewRead::not_at`]): what is brought in was
    /// judged by the others.
    pub new_not_at: Vec<String>,
    /// The relays that fell short in the read ([`fell_short`]).
    pub short: Vec<String>,
    /// Why nothing was carried, where nothing was tried.
    pub nothing: Option<String>,
}

impl Carried {
    /// What a command is told of it.
    pub(crate) fn says(&self, name: &str) -> serde_json::Value {
        json!({
            "name": name,
            "held_anew": self.held_anew,
            "generations": self.generations,
            "carried": self.tally.carried,
            "held": self.tally.held,
            "higher": self.tally.higher,
            "ties": self.tally.ties,
            "above": self.tally.above,
            "deletes": self.tally.deletes,
            "cut": self.tally.cut,
            "by_other_keys": self.by_other_keys,
            "swept": self.swept,
            "swept_names": self.swept_names,
            "read_all": self.read_all,
            "new_not_at": self.new_not_at,
            "short": self.short,
            "nothing": self.nothing,
        })
    }
}

/// Carry the name `name` by command (see the module's documentation).
/// With `only_where_empty`, nothing is carried where the new channel
/// holds anything for the name: that is the carry of a device that comes
/// to sync a name (§7.3).
///
/// Refused on a device that follows no phrase or has stopped, and for a
/// name that is none in its one spelling.
pub async fn carry_name(
    state: &AppState,
    name: &str,
    only_where_empty: bool,
) -> Result<Carried, PersonError> {
    let mut done = Carried {
        read_all: true,
        ..Default::default()
    };
    // The generations it left and still holds the secret of, the newest
    // first; and the name is held, so that its new channel is fetched.
    let (left, counting) = {
        let conn = db(state);
        applied(&conn)?;
        if !names::is_carried(name) {
            return Err(PersonError::NameNotHeld(name.to_string()));
        }
        (left_secrets(&conn)?, person::who_counts(&conn)?)
    };
    if left.is_empty() {
        // Nothing can be read of what a change left behind any more.
        if name == SECRETS_CHANNEL_NAME {
            person::secrets_were_carried(&db(state))?;
        }
        done.nothing = Some(HOLDS_NO_LEFT_SECRET.into());
        return Ok(done);
    }
    done.held_anew = holds(state, name)?;

    // What the relays hold of the new channel is fetched first: what a
    // version is judged against is what the new channel holds now. Where
    // no relay handed it to its end, nothing is taken.
    let deadline = Instant::now() + Duration::from_secs(CARRY_READ_MAX_SECS);
    let new = fetched_new(state, deadline).await;
    done.read_all = new.read && new.not_at.is_empty();
    if !new.read {
        done.nothing = Some(new_not_read_says(&new.not_at));
    }
    done.new_not_at = new.not_at;
    if !new.read {
        return Ok(done);
    }

    let counts = |key: &[u8; 32]| counting.counts(key);
    let mut read: Vec<(WasRead, Option<carry::Generation>)> = Vec::new();
    let generations = read_generations(state, name, &left, deadline).await?;
    done.short = fell_short(generations.iter().flat_map(|of| &of.said));
    // Each generation was handed to its end by a relay, or no relay holds any
    // of it: what a change left behind is as well here as it can be.
    let was_read = |of: &Generation| {
        let mut said = of.said.iter().map(|at| at["read"].as_str());
        said.any(|read| matches!(read, Some("whole" | NOT_HELD)))
    };
    let all_were_read = generations.iter().all(was_read);
    let of_the_lock = native_lock::last_set(db(state), name, &generations, When::of(state).agreed)?;
    for generation in generations {
        done.read_all &= generation.read_all();
        let mut was = carry::read(
            &generation.entries,
            &generation.secret,
            generation.number,
            counts,
        )?;
        was.versions.retain(|one| !native_lock::is_of(name, one));
        let other_keys = was.signed_by(|key| !counts(key));
        done.by_other_keys += other_keys;
        done.swept += generation.swept;
        done.swept_names
            .extend(generation.swept_names.iter().cloned());
        done.generations.push(generation.says(other_keys));
        read.push((was, generation.change));
    }

    // Each version to the one function that judges it, the newest
    // generation first.
    {
        let conn = db(state);
        let channel = names::channel_held(&conn, name)?
            .ok_or_else(|| PersonError::NameNotHeld(name.to_string()))?;
        if only_where_empty && !entries::channel_slots(&conn, &channel)?.is_empty() {
            // A command says "nothing was copied in", and then this.
            done.nothing = Some("The new channel already has something for this name".into());
            return Ok(done);
        }
        // The carry of `cordelia sync map` brings into the folder's own
        // name; any other is a carry by command (decision 2026-10-17 §4.3).
        let bring: fn(&_, &_, &str, &Version, Rule, When) -> _ = match only_where_empty {
            true => carry::bring,
            false => carry::bring_by_command,
        };
        // Each judged where it was read: what the cut would leave out of
        // that generation is not brought into this one (decision 2026-10-24
        // (removal), rule 7).
        let read = read.iter().flat_map(|(was, read_in)| {
            let versions = was.versions.iter();
            versions.map(move |version| (version, *read_in))
        });
        let of_the_lock = of_the_lock.iter().map(|one| (&one.version, one.read_in));
        for (version, read_in) in read.chain(of_the_lock) {
            let (rule, when) = (Rule::Counts(read_in), When::of(state));
            let brought = bring(&conn, &state.identity, name, version, rule, when)?;
            done.tally.count(&version.name, brought);
        }
    }
    if name == SECRETS_CHANNEL_NAME && all_were_read {
        person::secrets_were_carried(&db(state))?;
    }
    if done.tally.carried > 0 {
        state.own_channels.written();
    }
    Ok(done)
}

/// `POST /api/v1/carry`: carry one name by command, with no phrase
/// (decision 2026-10-04 §7.3). Answers with what was read at which relay
/// in which generation, how many versions were brought in, and how many
/// were left and why.
pub async fn carry(
    req: HttpRequest,
    state: web::Data<AppState>,
    body: web::Json<CarryRequest>,
) -> Result<HttpResponse, ApiError> {
    commands::asked(&req, &state)?;
    let done = carry_name(&state, &body.name, false)
        .await
        .map_err(commands::refused)?;
    Ok(HttpResponse::Ok().json(done.says(&body.name)))
}

// ── What a removed key signed: `--from` ──────────────────────────────

/// The keys that the statement applied lists as removed, each with the
/// label that this device knew it by, where it knew it by one.
fn removed_keys(conn: &rusqlite::Connection, held: &Held) -> Result<Vec<Removed>, PersonError> {
    let labels = crate::look::removed_labels(conn)?;
    let label_of = |key: &[u8; 32]| {
        let known = labels.iter().find(|(known, _)| known == key);
        known.map(|(_, label)| label.clone()).unwrap_or_default()
    };
    let removed = &held.statement.statement.removed;
    Ok(removed
        .iter()
        .map(|key| Removed {
            key: *key,
            label: label_of(key),
        })
        .collect())
}

/// A removed key, as a command is told of one: its key in hex, the first
/// six words of its fingerprint, its label, and whether those words name
/// it and no other among `all`, the removed keys that this device knows
/// of ([`carry::words_tell`]): where they do not, a command names the key
/// written whole.
fn removed_says(removed: &Removed, all: &[Removed]) -> serde_json::Value {
    json!({
        "key": hex::encode(removed.key),
        "words": carry::naming_words(&removed.key),
        "shown": fingerprint::shown(&removed.key),
        "label": removed.label,
        "by_words": carry::words_tell(&removed.key, all),
    })
}

/// Whether the channel of `name` in the generation applied holds already
/// all of `versions`, which one key signed in generations that were left
/// (decision 2026-10-04 §7.3): each is there as it is, or its slot holds
/// a later revision written by the same author
/// ([`carry::later_by_its_author`]). Such a key's work is not missing,
/// and a command says so of it. **A version that lies under a later
/// revision that another key wrote is not held:** it was not brought
/// back. A delete that a removed key signed is never taken, and is not
/// counted. `false` where no version is held so.
///
/// It is judged in the device's own store, with nothing written.
fn held_in_full(
    conn: &rusqlite::Connection,
    identity: &cordelia_crypto::identity::NodeIdentity,
    name: &str,
    versions: &[Version],
    agreed: Option<i64>,
) -> Result<bool, PersonError> {
    let mut held = 0;
    for version in versions {
        match carry::would_bring(conn, identity, name, version, Rule::EmptySlots, agreed)? {
            carry::Brought::Held => held += 1,
            carry::Brought::Higher if carry::later_by_its_author(conn, name, version)? => held += 1,
            carry::Brought::Delete => {}
            _ => return Ok(false),
        }
    }
    Ok(held > 0)
}

/// Of what was read in the generations, the newest version of each file
/// among what the keys in `keys` signed (decision 2026-10-04 §7.3): with
/// several keys named, a carry judges once, and takes for each slot the
/// newest version among them.
pub(crate) fn newest_of(
    read: &[Generation],
    keys: &[[u8; 32]],
) -> Result<Vec<Version>, PersonError> {
    let mut all = Vec::new();
    for generation in read {
        let was = carry::read(
            &generation.entries,
            &generation.secret,
            generation.number,
            |key| keys.contains(key),
        )?;
        all.extend(was.versions);
    }
    Ok(carry::newest(all))
}

/// A version, with each generation it was read in ([`newest_read_in`]).
pub(crate) type ReadIn = (Version, Vec<Option<carry::Generation>>);

/// [`newest_of`], each with every generation it was read in, by its change
/// where this device knows it ([`Generation::change`]): what `--from`
/// brings is judged by the cut where it was read ([`left_out_from`]).
///
/// Of the native lock's names it is the last that one of `keys` set, whoever signed the
/// entry. It is read in no generation here: the cut has nothing to say of what the person
/// named.
pub(crate) fn newest_read_in(
    conn: &rusqlite::Connection,
    name: &str,
    read: &[Generation],
    keys: &[[u8; 32]],
    agreed: Option<i64>,
) -> Result<Vec<ReadIn>, PersonError> {
    let of_the_lock = native_lock::last_set(conn, name, read, agreed)?.into_iter();
    let mut seen = BTreeSet::new();
    let of_the_lock = of_the_lock.filter(|one| keys.contains(&one.stands.by));
    let of_the_lock = of_the_lock.filter(|one| seen.insert(one.version.name.clone()));
    let of_the_lock: Vec<ReadIn> = of_the_lock.map(|one| (one.version, Vec::new())).collect();
    let mut all: Vec<(Version, Option<carry::Generation>)> = Vec::new();
    for generation in read {
        let was = carry::read(
            &generation.entries,
            &generation.secret,
            generation.number,
            |key| keys.contains(key),
        )?;
        all.extend(was.versions.into_iter().map(|v| (v, generation.change)));
    }
    let newest = carry::newest(all.iter().map(|(version, _)| version.clone()).collect());
    let newest = newest
        .into_iter()
        .filter(|one| !native_lock::is_of(name, one));
    Ok(of_the_lock
        .into_iter()
        .chain(newest.map(|version| {
            let same = |other: &Version| {
                other.name == version.name
                    && other.rev == version.rev
                    && other.value == version.value
            };
            let read_in = all
                .iter()
                .filter(|(other, _)| same(other))
                .map(|(_, change)| *change)
                .collect();
            (version, read_in)
        }))
        .collect())
}

/// Whether the cut leaves out `version`, which `--from` would bring for
/// the removed keys `named`, read in each generation of `read_in` (the
/// third read of slice 8, its first low finding): it judges every key
/// that signed it, or that its chain names, but those the person named,
/// as a carry by command does ([`crate::cut::Cuts::leaves_out`]). So
/// `--from <one device>` brings only what the keys named wrote: a version
/// of theirs over what another removed key wrote late is left out, and
/// naming that key too brings it.
fn left_out_from(
    conn: &rusqlite::Connection,
    version: &Version,
    read_in: &[Option<carry::Generation>],
    named: &[[u8; 32]],
) -> Result<bool, PersonError> {
    let cuts = crate::cut::Cuts::read(conn)?;
    let signers: Vec<[u8; 32]> = version.entries.iter().map(|one| one.author).collect();
    let chains: Vec<Option<&[cordelia_crypto::entry::Link]>> = version
        .entries
        .iter()
        .map(|one| one.chain.as_deref())
        .collect();
    let now = now();
    Ok(read_in.iter().any(|change| {
        cuts.leaves_out(
            &signers,
            &version.name,
            &chains,
            change.as_ref(),
            now,
            named,
        )
    }))
}

/// Where the relays stand with a new channel, from what is said of the
/// read at each (decision 2026-10-17 (recovery), rule 14.4): it was read
/// where one relay at least handed it to its end or holds none of it. A
/// relay that was not reached says nothing of it, as it says nothing to a
/// pass, and any other is named.
pub(crate) fn new_read_of(said: &[serde_json::Value]) -> NewRead {
    NewRead {
        read: said.iter().any(read_to_its_end),
        not_at: said
            .iter()
            .filter(|said| !read_to_its_end(said) && said["read"] != "not reached")
            .filter_map(|said| Some(said["relay"].as_str()?.to_string()))
            .collect(),
    }
}

/// What is said to undo what was written for a judgement.
const UNDONE: &str = "undone";

/// What `judge` finds in the store as it would be with `name` held and
/// `new` taken, which is what the relays hold of the name's new channel:
/// **all of it in a transaction that is undone.** Nothing is held, listed
/// or stored by it.
fn judged_as_if_held<T>(
    state: &AppState,
    conn: &rusqlite::Connection,
    name: &str,
    new: &[CheckedEntry],
    judge: impl FnOnce() -> Result<T, PersonError>,
) -> Result<T, PersonError> {
    let mut judged = None;
    let undone = person::in_one(conn, || {
        person::hold_name(conn, name, now())?;
        for entry in new {
            take(conn, &state.identity, entry, now())?;
        }
        judged = Some(judge()?);
        Err::<(), _>(PersonError::NotCarried(UNDONE.into()))
    });
    match (judged, undone) {
        (Some(judged), _) => Ok(judged),
        (None, Err(e)) => Err(e),
        (None, Ok(())) => Err(PersonError::NotCarried(UNDONE.into())),
    }
}

/// Bring versions into the channel of a name that this device does not
/// hold (decision 2026-10-04 §7.3): the device holds the name and lists
/// it ([`names::hold_for_a_carry`]), `new` is taken, which is what the
/// relays hold of the name's new channel, and `brings` brings in what it
/// may. **All of it stands where something was carried, and all of it is
/// undone where nothing was:** the device then holds the name no more
/// than it did. Returns what `brings` counted, and whether the device
/// came to hold the name.
fn brought_holding(
    state: &AppState,
    conn: &rusqlite::Connection,
    name: &str,
    new: &[CheckedEntry],
    brings: impl FnOnce() -> Result<Tally, PersonError>,
) -> Result<(Tally, bool), PersonError> {
    let mut nothing = None;
    let kept = person::in_one(conn, || {
        let anew = names::channel_held(conn, name)?.is_none();
        names::hold_for_a_carry(conn, &state.identity, name, now())?;
        for entry in new {
            take(conn, &state.identity, entry, now())?;
        }
        let tally = brings()?;
        if anew && tally.carried == 0 {
            nothing = Some(tally);
            return Err(PersonError::NotCarried(UNDONE.into()));
        }
        Ok((tally, anew))
    });
    match nothing {
        Some(tally) => Ok((tally, false)),
        None => kept,
    }
}

#[derive(Deserialize)]
pub struct FromLookRequest {
    /// The name. With none, the lists of names are read, for the names that
    /// the removed keys listed.
    #[serde(default)]
    pub name: Option<String>,
    /// The removed keys that a person named, each by a label or by the
    /// first six words of its key's fingerprint. With none, the removed
    /// keys that signed there are listed, and nothing more is looked at.
    #[serde(default)]
    pub from: Vec<String>,
    /// The reading to read on with, by what the node named it: the rest of
    /// the request is then not looked at.
    #[serde(default)]
    pub on: Option<u64>,
    /// The reading of which to say what was found, with nothing more read.
    #[serde(default)]
    pub found: Option<u64>,
}

/// What `--from` is asked of: nothing, where this device holds no secret of
/// a generation that it left, and otherwise what is to be read.
enum Asked {
    /// What the command is told.
    Nothing(serde_json::Value),
    ToRead(Box<KeptReading>),
}

/// Judge what a person asks of `--from`: the name, where there is one, and
/// the removed keys that they named. A key is named by the label that this
/// device knew it by, or by the first six words of its key's fingerprint:
/// refused where either matches two removed keys, or none
/// ([`carry::named_key`]).
fn asked_from(state: &AppState, name: Option<&str>, from: &[String]) -> Result<Asked, PersonError> {
    let (left, removed) = {
        let conn = db(state);
        let held = applied(&conn)?;
        if let Some(name) = name
            && !names::is_carried(name)
        {
            return Err(PersonError::NameNotHeld(name.to_string()));
        }
        (left_secrets(&conn)?, removed_keys(&conn, &held)?)
    };
    let mut keys: Vec<[u8; 32]> = Vec::new();
    for named in from {
        let key = carry::named_key(named, &removed).map_err(PersonError::NotCarried)?;
        if !keys.contains(&key) {
            keys.push(key);
        }
    }
    if left.is_empty() {
        return Ok(Asked::Nothing(json!({
            "name": name,
            "this_device": this_device(state)?,
            "nothing": HOLDS_NO_LEFT_SECRET,
        })));
    }
    let removed = removed.iter().map(|one| one.key);
    let kept = KeptReading::of(state, name, &keys, removed, &left)?;
    Ok(Asked::ToRead(Box::new(kept)))
}

/// What `cordelia sync carry <name> --from` says before it asks for the
/// phrase (decision 2026-10-04 §7.3), of what `kept` holds. **It takes
/// nothing.**
///
/// The name's channel was read in each generation that the device left and
/// still holds the secret of ([`KeptReading`]). This answers with:
///
/// - each removed key that signed there, with how many entries, and
///   whether the new channel holds already all that it signed
///   (`brought_back`);
/// - where keys were named: those keys; how many of their versions would
///   go into slots where the new channel holds nothing; the files of
///   which a version of theirs stands above a version that the new
///   channel holds; and whether a folder of this device's is mapped to
///   the name, without which none of those comes in.
///
/// What is judged against is what the relays hold of the name's new
/// channel. Where the device holds the name, its store was brought up to
/// that first ([`fetched_new`]). **Where it does not, it is not made to
/// hold it:** the new channel was read through the door, and is judged
/// against in a transaction that is undone ([`judged_as_if_held`]). After a
/// no, nothing is held, and nothing was done.
fn found_from(
    state: &AppState,
    name: &str,
    kept: &KeptReading,
) -> Result<serde_json::Value, PersonError> {
    let (removed, under) = {
        let conn = db(state);
        let held = applied(&conn)?;
        let under = person::followed_entry(&conn)?.id();
        (removed_keys(&conn, &held)?, under)
    };
    let this_device = this_device(state)?;
    let (keys, read) = (&kept.keys, &kept.left);

    // Each removed key that signed there, with how much.
    let mut signed: BTreeMap<[u8; 32], usize> = BTreeMap::new();
    for generation in read {
        let was = carry::read(
            &generation.entries,
            &generation.secret,
            generation.number,
            |_| false,
        )?;
        for (key, entries) in was.signed {
            *signed.entry(key).or_default() += entries;
        }
    }
    // Which of those keys has all that it signed in the new channel
    // already ([`held_in_full`]): it is marked, so that its work is not
    // taken for missing. Judged only for a name that the device holds,
    // in its own store: nothing is fetched for it, and nothing written.
    let mut brought_back: Vec<[u8; 32]> = Vec::new();
    {
        let conn = db(state);
        if names::channel_held(&conn, name)?.is_some() {
            for one in removed.iter().filter(|one| signed.contains_key(&one.key)) {
                let versions = newest_of(read, &[one.key])?;
                let agreed = When::of(state).agreed;
                if held_in_full(&conn, &state.identity, name, &versions, agreed)? {
                    brought_back.push(one.key);
                }
            }
        }
    }
    let signed_there: Vec<serde_json::Value> = removed
        .iter()
        .filter_map(|one| {
            let entries = *signed.get(&one.key)?;
            let mut says = removed_says(one, &removed);
            says["entries"] = entries.into();
            says["brought_back"] = brought_back.contains(&one.key).into();
            Some(says)
        })
        .collect();

    // What the named keys signed, judged against the new channel, with
    // nothing written: and not judged at all where the new channel could
    // not be read.
    let (tally, has_folder) = {
        let conn = db(state);
        let agreed = When::of(state).agreed;
        let versions = newest_read_in(&conn, name, read, keys, agreed)?;
        let judge = || -> Result<Tally, PersonError> {
            let mut tally = Tally::default();
            for (version, read_in) in versions.iter().filter(|_| kept.new.read) {
                let would = match left_out_from(&conn, version, read_in, keys)? {
                    true => carry::Brought::Cut,
                    false => {
                        let (own, rule) = (&state.identity, Rule::EmptySlots);
                        carry::would_bring(&conn, own, name, version, rule, agreed)?
                    }
                };
                tally.count(&version.name, would);
            }
            Ok(tally)
        };
        // A name that the device has come to hold since is judged in
        // its store, as any name that it holds.
        let tally = match &kept.new_entries {
            Some(new) if names::channel_held(&conn, name)?.is_none() => {
                judged_as_if_held(state, &conn, name, new, judge)?
            }
            _ => judge()?,
        };
        (tally, names::has_folder(&conn, name)?)
    };
    let named: Vec<serde_json::Value> = removed
        .iter()
        .filter(|one| keys.contains(&one.key))
        .map(|one| removed_says(one, &removed))
        .collect();
    Ok(json!({
        "name": name,
        "this_device": this_device,
        // What the word is given under: the change entry that the device
        // keeps now.
        "under": hex::encode(under),
        "signed": signed_there,
        "keys": named,
        // Would go into slots where the new channel holds nothing.
        "empty": tally.carried,
        // Stand above a version that the new channel holds, by file.
        "above": tally.above,
        "held": tally.held,
        "higher": tally.higher,
        "ties": tally.ties,
        "deletes": tally.deletes,
        // Left out by the cut: another removed key wrote them, or what
        // they were written over.
        "cut": tally.cut,
        // Left out as older than a delete that this device swept, with
        // the files they are of.
        "swept": read.iter().map(|g| g.swept).sum::<usize>(),
        "swept_names": read.iter().flat_map(|g| g.swept_names.iter()).collect::<BTreeSet<_>>(),
        "has_folder": has_folder,
        "generations": read.iter().map(|g| g.says(0)).collect::<Vec<_>>(),
        "read_all": kept.read_all(),
        // Whether the new channel was read at one relay: where it was
        // not, nothing above was judged, and nothing is taken. And the
        // relays that are connected and did not hand it.
        "new_read": kept.new.read,
        "new_not_at": kept.new.not_at,
        "short": kept.short,
        "nothing": null,
    }))
}

/// What `cordelia sync carry --from` says with no name (decision 2026-10-17
/// (recovery), rule 14.13), of what `kept` holds of the lists of names in
/// each generation that this device left: for each removed key that was
/// named, or each where none was, the names that it listed there, and which
/// of them this device holds. **It says all of them,** so that no number of
/// names that another device lists hides one.
///
/// A list is the word of whoever signed it. It is read from what each key
/// itself signed there ([`crate::recover::names_listed`]).
///
/// **No device lists the names of its person's secrets** (decision 2026-12-22
/// (secrets), rule 8). So they are looked for, and how many of them each key set
/// is said where it set one.
fn found_names(state: &AppState, kept: &KeptReading) -> Result<serde_json::Value, PersonError> {
    let (removed, held) = {
        let conn = db(state);
        let held = applied(&conn)?;
        let names: Vec<String> = held_rows::names(&conn)?
            .into_iter()
            .map(|name| name.name)
            .collect();
        (removed_keys(&conn, &held)?, names)
    };
    let is_asked = |key: &[u8; 32]| kept.keys.is_empty() || kept.keys.contains(key);
    let (lists, of_secrets) = kept.left.split_at(kept.lists);
    let mut devices = Vec::new();
    for one in removed.iter().filter(|one| is_asked(&one.key)) {
        let mut listed: BTreeSet<String> = BTreeSet::new();
        for generation in lists {
            listed.extend(crate::recover::names_listed(
                &generation.entries,
                &generation.secret,
                generation.number,
                |key| *key == one.key,
            )?);
        }
        let secrets = newest_of(of_secrets, &[one.key])?;
        let set = |version: &&Version| {
            !version.value.is_delete()
                && cordelia_core::secrets::SecretName::of(&version.name).is_ok()
        };
        let secrets = secrets.iter().filter(set).count();
        if listed.is_empty() && secrets == 0 && kept.keys.is_empty() {
            continue;
        }
        let (here, not_here): (Vec<String>, Vec<String>) =
            listed.into_iter().partition(|name| held.contains(name));
        let mut says = removed_says(one, &removed);
        says["here"] = here.into();
        says["not_here"] = not_here.into();
        if secrets > 0 {
            says["secrets"] = secrets.into();
        }
        devices.push(says);
    }
    Ok(json!({
        "name": null,
        "this_device": this_device(state)?,
        "devices": devices,
        "generations": lists.iter().map(|g| g.says(0)).collect::<Vec<_>>(),
        "read_all": kept.read_all(),
        "short": kept.short,
        "nothing": null,
    }))
}

/// `POST /api/v1/carry/from/look`: what `cordelia sync carry [<name>]
/// --from` asks before it asks for the phrase, a reading at a time
/// ([`KeptReading`]; decision 2026-10-17 (recovery), rule 14.13). It answers
/// how far each relay is, and whether it is read on; and, with `found`,
/// what was found in what was read ([`found_from`], [`found_names`]).
pub async fn from_look(
    req: HttpRequest,
    state: web::Data<AppState>,
    body: web::Json<FromLookRequest>,
) -> Result<HttpResponse, ApiError> {
    commands::asked(&req, &state)?;
    let kept = |id: u64| {
        let kept = state.own_channels.take_kept_reading(id);
        kept.ok_or_else(|| commands::refused(PersonError::NotCarried(format!("{NOT_KEPT}."))))
    };
    if let Some(id) = body.found {
        let kept = kept(id)?;
        let found = match kept.name.as_deref() {
            Some(name) => found_from(&state, name, &kept),
            None => found_names(&state, &kept),
        };
        // What was found of the lists is said once, and nothing is taken
        // from them: they need not be kept.
        if kept.name.is_some() {
            kept.keep(&state);
            let_go_in_time(&state);
        }
        return Ok(HttpResponse::Ok().json(found.map_err(commands::refused)?));
    }
    let mut kept = match body.on {
        Some(id) => kept(id)?,
        None => {
            let asked = asked_from(&state, body.name.as_deref(), &body.from);
            match asked.map_err(commands::refused)? {
                Asked::Nothing(says) => return Ok(HttpResponse::Ok().json(says)),
                Asked::ToRead(kept) => *kept,
            }
        }
    };
    let read = kept.one_reading(&state).await;
    let says = kept.says();
    kept.keep(&state);
    let_go_in_time(&state);
    read.map_err(commands::refused)?;
    Ok(HttpResponse::Ok().json(says))
}

/// What `cordelia sync carry <name> --from` finds in one reading.
#[cfg(test)]
pub(crate) async fn look_from(
    state: &AppState,
    name: &str,
    from: &[String],
) -> Result<serde_json::Value, PersonError> {
    match asked_from(state, Some(name), from)? {
        Asked::Nothing(says) => Ok(says),
        Asked::ToRead(mut kept) => {
            kept.one_reading(state).await?;
            found_from(state, name, &kept)
        }
    }
}

#[derive(Deserialize)]
pub struct WordRequest {
    /// The word that the phrase gave: what it allows is read from it.
    pub word: Word,
    /// The reading that the person was shown, by what the node named it:
    /// what it holds is what is taken. With none, the node makes one
    /// reading of its own.
    #[serde(default)]
    pub read: Option<u64>,
}

/// What `word` allows, where it holds: the phrase that this device
/// follows signed it, for this device, under the change entry that the
/// device keeps now, within its ten minutes ([`Word::holds`]).
fn allowed(state: &AppState, word: &Word) -> Result<Allows, PersonError> {
    let conn = db(state);
    allowed_still(&conn, state, word)?;
    Allows::of(word).ok_or(PersonError::NoWord)
}

/// Whether `word` holds, asked under the lock in which what it allows is
/// done: a change that reached the device since it was given ends it.
fn allowed_still(
    conn: &rusqlite::Connection,
    state: &AppState,
    word: &Word,
) -> Result<(), PersonError> {
    let held = applied(conn)?;
    let under = person::followed_entry(conn)?.id();
    let own = state.identity.public_key();
    match word.holds(&held.following.phrase_key, &own, &under, now()) {
        true => Ok(()),
        false => Err(PersonError::NoWord),
    }
}

/// What is said where a version was named to come in above one that the
/// new channel holds, for a name with no folder on this device.
pub const NO_FOLDER_FOR_ABOVE: &str = "No folder of this device is mapped to that name. Cordelia \
    copies in no version newer than the one in the new channel there. The text that it replaces \
    would be lost";

/// Take what the named removed keys signed (decision 2026-10-04 §7.3),
/// as the word that the phrase gave allows ([`Allows::From`]), and
/// nothing beyond it.
///
/// **What is taken is what the person was shown** (decision 2026-10-17
/// (recovery), rule 14.13): the reading named `read`, of the name's channel in
/// each generation that the device left. Nothing of it is read again, so
/// the word covers a read of any length, and nothing that came to a relay
/// since comes in unseen. **Where nothing is taken it is kept**, so that a
/// relay that went away meanwhile costs the person no second reading. For
/// each file the newest version among the named
/// keys is judged once ([`carry::bring`]): it comes in where the new channel
/// holds nothing in that slot; and above a version that it holds only for a
/// file that the word names, which a second yes named. A delete of theirs is
/// never taken. With no `read`, the node makes one reading of its own.
///
/// **The word is taken once** (decision 2026-10-04 §16), in the
/// transaction that brings the versions in: posted again, it is refused,
/// and nothing is read for it.
///
/// **A name that the device does not hold is held only once something
/// is taken** ([`brought_holding`]): what the relays hold of its new
/// channel is read through the door, and where nothing comes in the
/// device holds and lists the name no more than it did.
///
/// Refused, with nothing taken: a word that does not hold, or that was
/// taken before; a reading of another name; a key that the statement
/// applied does not list as removed; and a file named to come in above a version, for a name that
/// no folder of this device's is mapped to: nothing would be kept of the
/// text that it replaces.
async fn take_what_was_read(
    state: &AppState,
    word: &Word,
    read: Option<u64>,
) -> Result<serde_json::Value, PersonError> {
    let not = |why: &str| PersonError::NotCarried(why.to_string());
    let Allows::From { name, keys, above } = allowed(state, word)? else {
        return Err(PersonError::NoWord);
    };
    let name = name.as_str();
    let (left, keys, removed) = {
        let conn = db(state);
        if carry::is_taken(&conn, word, now())? {
            return Err(not(&format!("{}.", carry::WORD_TAKEN)));
        }
        let held = applied(&conn)?;
        if !names::is_carried(name) {
            return Err(PersonError::NameNotHeld(name.to_string()));
        }
        let mut named: Vec<[u8; 32]> = Vec::new();
        for key in &keys {
            let key = carry::key_named(key).ok_or_else(|| not("A named device ID is not valid"))?;
            if !held.statement.statement.removes(&key) {
                return Err(not(
                    "A named device is not a removed device. This copies in only what a removed \
                     device wrote",
                ));
            }
            named.push(key);
        }
        if !above.is_empty() && !names::has_folder(&conn, name)? {
            return Err(not(NO_FOLDER_FOR_ABOVE));
        }
        let removed = held.statement.statement.removed.clone();
        (left_secrets(&conn)?, named, removed)
    };
    let mut done = Carried {
        read_all: true,
        ..Default::default()
    };
    if left.is_empty() || keys.is_empty() {
        done.nothing = Some(match keys.is_empty() {
            true => "No device was named".into(),
            false => HOLDS_NO_LEFT_SECRET.into(),
        });
        return Ok(done.says(name));
    }
    // Which slots are empty is judged only where the new channel was read
    // at one relay just before (§7.3): where it could not be, nothing is
    // taken.
    let was_shown = read.is_some();
    let mut kept = match read {
        Some(id) => state
            .own_channels
            .take_kept_reading(id)
            .ok_or_else(|| not(&format!("{NOT_KEPT}.")))?,
        None => KeptReading::of(state, Some(name), &keys, removed.into_iter(), &left)?,
    };
    // Where nothing is taken from what the person was shown, it is kept: they
    // waited for it, and it is asked for again by its number.
    let put_back = |kept: KeptReading| {
        if was_shown {
            kept.keep(state);
        }
    };
    if kept.name.as_deref() != Some(name) {
        put_back(kept);
        return Err(not("What was read is of another name"));
    }
    let asked = match was_shown {
        true => kept.reads_the_new_channel_again(state).await,
        false => kept.one_reading(state).await,
    };
    if let Err(e) = asked {
        put_back(kept);
        return Err(e);
    }
    let (new_read, new, read) = (&kept.new, &kept.new_entries, &kept.left);
    done.read_all = new_read.read && new_read.not_at.is_empty();
    done.short = kept.short.clone();
    if !new_read.read {
        done.nothing = Some(new_not_read_says(&new_read.not_at));
    }
    done.new_not_at = new_read.not_at.clone();
    if !new_read.read {
        let mut says = done.says(name);
        says["kept"] = was_shown.into();
        put_back(kept);
        return Ok(says);
    }
    for generation in read {
        done.read_all &= generation.read_all();
        done.swept += generation.swept;
        done.swept_names
            .extend(generation.swept_names.iter().cloned());
        done.generations.push(generation.says(0));
    }
    let taken = (|| -> Result<(Tally, bool), PersonError> {
        let conn = db(state);
        // The word was given under the change entry that the device kept
        // then: where it keeps another by now, nothing is taken. And it
        // is taken once, as one with what it brings in.
        allowed_still(&conn, state, word)?;
        let when = When::of(state);
        let versions = newest_read_in(&conn, name, read, &keys, when.agreed)?;
        let brings = || -> Result<Tally, PersonError> {
            let mut tally = Tally::default();
            for (version, read_in) in &versions {
                if left_out_from(&conn, version, read_in, &keys)? {
                    tally.count(&version.name, carry::Brought::Cut);
                    continue;
                }
                let rule = match above.contains(&version.name) {
                    true => Rule::Above,
                    false => Rule::EmptySlots,
                };
                let brought =
                    carry::bring_by_command(&conn, &state.identity, name, version, rule, when)?;
                tally.count(&version.name, brought);
            }
            Ok(tally)
        };
        person::in_one(&conn, || {
            carry::take_once(&conn, word, now())?;
            match new {
                Some(new) => brought_holding(state, &conn, name, new, brings),
                None => Ok((brings()?, false)),
            }
        })
    })();
    (done.tally, done.held_anew) = match taken {
        Ok(taken) => taken,
        Err(e) => {
            put_back(kept);
            return Err(e);
        }
    };
    if done.tally.carried > 0 {
        state.own_channels.written();
    }
    Ok(done.says(name))
}

/// [`take_what_was_read`], of one reading that the node makes for it.
#[cfg(test)]
pub(crate) async fn take_from(
    state: &AppState,
    word: &Word,
) -> Result<serde_json::Value, PersonError> {
    take_what_was_read(state, word, None).await
}

/// `POST /api/v1/carry/from` ([`take_what_was_read`]).
pub async fn from_take(
    req: HttpRequest,
    state: web::Data<AppState>,
    body: web::Json<WordRequest>,
) -> Result<HttpResponse, ApiError> {
    commands::asked(&req, &state)?;
    let done = take_what_was_read(&state, &body.word, body.read).await;
    let_go_in_time(&state);
    Ok(HttpResponse::Ok().json(done.map_err(commands::refused)?))
}

// ── A generation that this device never held: `--phrase` ─────────────

/// What `cordelia sync carry <name> --phrase` is handed before it asks
/// for the phrase (decision 2026-10-04 §7.3): the change entry that the
/// device keeps, whose part for the phrase the command opens in its own
/// process; the ID of the name's channel in each generation whose secret
/// this device holds, which the plain command reads; the keys that
/// count; and each relay with the value of its connection's session,
/// over which the command makes its proofs.
///
/// The device comes to hold the name, and fetches its new channel, so
/// that what is handed to it afterwards is judged against what the
/// relays hold now. Refused where the new channel could not be read at
/// any relay ([`fetched_new`]): the command is handed nothing, and gives
/// no word.
pub async fn look_for_phrase(
    state: &AppState,
    name: &str,
) -> Result<serde_json::Value, PersonError> {
    {
        let conn = db(state);
        applied(&conn)?;
        if !names::is_carried(name) {
            return Err(PersonError::NameNotHeld(name.to_string()));
        }
    }
    let held_anew = holds(state, name)?;
    // What the command hands back is judged against the new channel:
    // where that could not be fetched whole, nothing is handed out, and
    // so nothing is taken.
    let deadline = Instant::now() + Duration::from_secs(CARRY_READ_MAX_SECS);
    let new = fetched_new(state, deadline).await;
    if !new.read {
        let why = new_not_read_says(&new.not_at);
        return Err(PersonError::NotCarried(format!("{why}.")));
    }
    let sessions = sessions(state).await;
    let conn = db(state);
    let entry = person::followed_entry(&conn)?;
    let mut held_channels: Vec<String> = Vec::new();
    for secret in held_rows::secrets(&conn)? {
        let of_the_name = Zeroizing::new(derive::own_secret(&secret.secret, name)?);
        held_channels.push(hex::encode(derive::channel_id(&of_the_name)?));
    }
    let counting = person::who_counts(&conn)?;
    Ok(json!({
        "name": name,
        "this_device": this_device(state)?,
        "held_anew": held_anew,
        "entry": hex::encode(entry.to_wire()),
        "under": hex::encode(entry.id()),
        "held": held_channels,
        "counts": counting.keys().iter().map(hex::encode).collect::<Vec<_>>(),
        "new_not_at": new.not_at,
        "sessions": sessions_say(&sessions),
    }))
}

/// `POST /api/v1/carry/phrase/look` ([`look_for_phrase`]).
pub async fn phrase_look(
    req: HttpRequest,
    state: web::Data<AppState>,
    body: web::Json<CarryRequest>,
) -> Result<HttpResponse, ApiError> {
    commands::asked(&req, &state)?;
    let handed = look_for_phrase(&state, &body.name).await;
    Ok(HttpResponse::Ok().json(handed.map_err(commands::refused)?))
}

/// The sessions, as a command is told them: each relay by its name, with
/// the value of its connection's session in hex, where it has one.
pub(crate) fn sessions_say(sessions: &[(String, Option<[u8; 32]>)]) -> Vec<serde_json::Value> {
    sessions
        .iter()
        .map(|(relay, session)| json!({ "relay": relay, "session": session.map(hex::encode) }))
        .collect()
}

#[derive(Deserialize)]
pub struct ProofFor {
    /// The relay, by its name.
    pub relay: String,
    /// The value of the session that the proof was made over, in hex,
    /// as the node said it ([`sessions`]): the proof is for the
    /// connection with that session, and for no other.
    pub session: String,
    /// The proof for the connection to it, in hex.
    pub proof: String,
}

#[derive(Deserialize)]
pub struct PlaceFor {
    /// The relay, by its name.
    pub relay: String,
    /// The mark of the relay's holding of the channel, in hex, as the
    /// node said it ([`places_reached`]).
    pub mark: String,
    /// The place after which the next page begins.
    pub place: u64,
}

/// A channel that a command asks the node to read, with its proofs.
#[derive(Deserialize)]
pub struct ChannelToRead {
    /// The ID of the channel, in hex.
    pub channel: String,
    /// The proof of its key for each relay's connection: made by whoever
    /// holds the channel's secret, which the node does not.
    pub proofs: Vec<ProofFor>,
    /// The place to read on from at each relay that it names, as an
    /// earlier read said it reached there (decision 2026-10-17 §3.2). A
    /// relay that it does not name is read from the start.
    #[serde(default)]
    pub from: Vec<PlaceFor>,
}

#[derive(Deserialize)]
pub struct ReadRequest {
    /// The channels, which are read in turns ([`read_in_turns`]).
    pub channels: Vec<ChannelToRead>,
    /// How many seconds the read takes at most: CARRY_READ_MAX_SECS, and
    /// no more, where it says nothing or more than that.
    #[serde(default)]
    pub secs: Option<u64>,
}

/// The most channels that one request asks to read: what a recovery reads
/// in one, the personal channel of each generation before (decision
/// 2026-10-04 §9).
const MAX_CHANNELS_IN_A_READ: usize = RECOVERY_MAX_LEFT_SECRETS;

/// The place that the read reached at each relay where it read the
/// channel, to its end or in part: its name, the mark of its holding in
/// hex, and the place (decision 2026-10-17 §3.2). **A relay that is not
/// among them read nothing** (it was not reached, holds none, or did not
/// answer): whoever asked keeps the place it had there. A command
/// asks from it to read on where the read stopped.
fn places_reached(read: &[LeftAt]) -> Vec<serde_json::Value> {
    read.iter()
        .filter_map(|at| match &at.read {
            LeftRead::Read { reached, .. } => Some(json!({
                "relay": at.relay,
                "mark": hex::encode(reached.mark),
                "place": reached.next,
            })),
            _ => None,
        })
        .collect()
}

/// Read, at each relay, channels whose secrets the node does not hold,
/// with proofs that the command made in its own process (decision
/// 2026-10-04 §7.3, §9), for `secs` at most. It is how the command that
/// was typed the phrase reads the phrase's own channel, and the channels
/// of generations that this device never held: **the node is handed no
/// secret, and learns none.** It proves and pulls, through the one door
/// for a carry, and hands back what each relay handed, as it came.
///
/// **Each proof goes with the value of the session that it was made
/// over** (decision 2026-10-04 §16). Where the connection to a relay has
/// another session by now, or there was none when the proofs were made,
/// the relay is said to be one whose connection changed: the command
/// asks for the sessions again ([`sessions_now`]) and makes its proofs
/// again. It is never said to hold none for that.
///
/// **At each relay that a channel gives a place for, the read goes on
/// from it, and it says the place it reached at each relay it read**
/// (decision 2026-10-17 §3.2): so a channel larger than one read is read
/// on, a read at a time, by whoever holds its proofs. The node keeps no
/// place of its own.
///
/// Answers, of each channel in their order, with what is said of each
/// relay and the place reached at each relay it read; and with how many
/// entries were handed of them all, and what the reading is named by: the
/// entries themselves are handed a part at a time ([`read_part`]). A
/// channel of this device's own is not read this way.
pub async fn read_with_proofs(
    state: &AppState,
    channels: &[ToRead],
    secs: u64,
) -> serde_json::Value {
    let until = Instant::now() + Duration::from_secs(secs.min(CARRY_READ_MAX_SECS));
    let read = read_in_turns(state, channels, until).await;
    let says = |at: &Vec<LeftAt>| {
        let (_, said) = handed(at);
        json!({ "relays": said, "reached": places_reached(at) })
    };
    let said: Vec<serde_json::Value> = read.iter().map(says).collect();
    // Each entry once, as it came: the command checks each itself. A
    // channel read on may be handed in thousands of entries, so what was
    // handed already is looked up, not searched for.
    let mut entries: Vec<Vec<u8>> = Vec::new();
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    for relay in read.into_iter().flatten() {
        if let LeftRead::Read { entries: wire, .. } = relay.read {
            for bytes in wire {
                if seen.insert(bytes.clone()) {
                    entries.push(bytes);
                }
            }
        }
    }
    let count = entries.len();
    let id = state.own_channels.shelve(entries);
    json!({ "channels": said, "read": id, "entries": count })
}

impl ChannelToRead {
    /// The channel as the node reads it, where all that it holds is what
    /// it is to be.
    fn to_read(&self) -> Result<ToRead, ApiError> {
        let bad = |what: &str| ApiError::BadRequest(format!("{what} is not as many bytes in hex"));
        let channel: [u8; 32] = carry::key_named(&self.channel).ok_or_else(|| bad("channel"))?;
        let mut proofs: Vec<ProofMade> = Vec::new();
        for made in &self.proofs {
            let proof: [u8; 64] = hex::decode(&made.proof)
                .ok()
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or_else(|| bad("a proof"))?;
            let session = carry::key_named(&made.session).ok_or_else(|| bad("a session"))?;
            proofs.push(ProofMade {
                relay: made.relay.clone(),
                session,
                proof,
            });
        }
        let mut from = HashMap::new();
        for place in &self.from {
            let mark: Mark = hex::decode(&place.mark)
                .ok()
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or_else(|| bad("a mark"))?;
            let at = LeftPlace {
                mark,
                next: place.place,
            };
            if from.insert(place.relay.clone(), at).is_some() {
                let twice = format!("{} is given two places to read from", place.relay);
                return Err(ApiError::BadRequest(twice));
            }
        }
        Ok(ToRead {
            channel,
            by: ProvedBy::Proofs(proofs),
            from,
            at: None,
        })
    }
}

/// `POST /api/v1/carry/read` ([`read_with_proofs`]).
pub async fn read_proved(
    req: HttpRequest,
    state: web::Data<AppState>,
    body: web::Json<ReadRequest>,
) -> Result<HttpResponse, ApiError> {
    commands::asked(&req, &state)?;
    if body.channels.len() > MAX_CHANNELS_IN_A_READ {
        return Err(ApiError::BadRequest(format!(
            "one read is of {MAX_CHANNELS_IN_A_READ} channels at most"
        )));
    }
    let channels: Result<Vec<ToRead>, ApiError> =
        body.channels.iter().map(ChannelToRead::to_read).collect();
    let secs = body.secs.unwrap_or(CARRY_READ_MAX_SECS);
    let read = read_with_proofs(&state, &channels?, secs).await;
    Ok(HttpResponse::Ok().json(read))
}

/// `POST /api/v1/carry/sessions`: each relay that the device is set up
/// with, with the value of the session of its connection now, where it
/// has one ([`sessions`]). A command that was told that a connection
/// changed asks here, and makes its proofs again over what it is told
/// (decision 2026-10-04 §16). It is asked on a device that follows no
/// phrase too: a recovery reads so.
pub async fn sessions_now(
    req: HttpRequest,
    state: web::Data<AppState>,
) -> Result<HttpResponse, ApiError> {
    commands::asked(&req, &state)?;
    let sessions = sessions(&state).await;
    Ok(HttpResponse::Ok().json(json!({ "sessions": sessions_say(&sessions) })))
}

#[derive(Deserialize)]
pub struct PartRequest {
    /// What the reading is named by.
    pub read: u64,
    /// The first entry to hand, counted from none.
    pub from: usize,
}

/// `POST /api/v1/carry/read/part`: a part of what [`read_with_proofs`]
/// read, from the entry numbered `from` on: as many entries as fit a
/// part, each as the hex of its bytes, and where the next part begins,
/// where there is one. Only the last reading is kept: an older one is
/// answered as gone.
pub async fn read_part(
    req: HttpRequest,
    state: web::Data<AppState>,
    body: web::Json<PartRequest>,
) -> Result<HttpResponse, ApiError> {
    commands::asked(&req, &state)?;
    let part = state
        .own_channels
        .shelved(body.read, body.from, CARRY_PART_MAX_BYTES);
    let Some((entries, next)) = part else {
        return Err(ApiError::BadRequest(
            "that read is no longer kept, because another read started since".into(),
        ));
    };
    let entries: Vec<String> = entries.iter().map(hex::encode).collect();
    Ok(HttpResponse::Ok().json(json!({ "entries": entries, "next": next })))
}

#[derive(Deserialize)]
pub struct HandedRequest {
    /// The word that the phrase gave ([`Allows::Handed`]).
    pub word: Word,
    /// The number of this batch under the word: each is taken once.
    pub number: u64,
    /// The signature of the key that the word names for its run, over
    /// the batch's number and the hash of its versions, in hex
    /// ([`carry::batch_signed`]).
    pub signature: String,
    /// The versions that the command read, each in the clear.
    pub versions: Vec<Handed>,
}

/// One batch of versions that a command hands the node under its word:
/// its number, the signature of the key of the run over it, in hex, and
/// the versions.
#[derive(Debug, Clone, Copy)]
pub struct Batch<'a> {
    pub number: u64,
    pub signature: &'a str,
    pub versions: &'a [Handed],
}

/// Take the versions that the command read in generations whose secret
/// this device never held (decision 2026-10-04 §7.3), under the word
/// that the phrase gave for the name.
///
/// **What is handed is bound to the word** (decision 2026-10-04 §16):
/// the word names a key that the command made for that one run, the
/// batch is signed by that key over its number and its hash, and each
/// number is taken once under the word. So whoever sees the word cross
/// to the node can hand in no version of their own, and nothing twice.
///
/// Each version is judged as a carry by command judges a version that it
/// read itself ([`carry::bring`]): it comes in as this device's own
/// entry, at its revision, where the new channel holds neither that
/// version nor a version at a higher revision. **One whose signer does not
/// count is not taken:** it is counted, and that is all.
///
/// Refused, with nothing taken: a word that does not hold; a batch that
/// the key of the run did not sign; a batch whose number was taken
/// before; and a batch that holds a version at a revision which no entry
/// may have under the statement applied ([`Handed::may_be_under`]).
pub fn take_handed(
    state: &AppState,
    word: &Word,
    batch: Batch,
) -> Result<serde_json::Value, PersonError> {
    let not = |why: &str| PersonError::NotCarried(format!("{why}."));
    let Allows::Handed { name, run } = allowed(state, word)? else {
        return Err(PersonError::NoWord);
    };
    let run = carry::key_named(&run).ok_or(PersonError::NoWord)?;
    if !carry::batch_holds(&run, batch.number, batch.versions, batch.signature) {
        return Err(not(carry::BATCH_NOT_SIGNED));
    }
    let mut done = Carried {
        read_all: true,
        ..Default::default()
    };
    {
        let conn = db(state);
        allowed_still(&conn, state, word)?;
        let number = applied(&conn)?.statement.statement.number;
        if !batch.versions.iter().all(|one| one.may_be_under(number)) {
            return Err(not(carry::REVISION_MAY_NOT_BE));
        }
        let counting = person::who_counts(&conn)?;
        (done.tally, done.by_other_keys) = person::in_one(&conn, || {
            carry::take_batch_once(&conn, word, batch.number, now())?;
            let (mut tally, mut by_other_keys) = (Tally::default(), 0);
            for handed in batch.versions {
                let version = handed.version()?;
                let counts = version.entries.iter().all(|e| counting.counts(&e.author));
                if !counts {
                    by_other_keys += 1;
                    continue;
                }
                // Read in a generation this device never held: not known,
                // so nothing a removed key signed or a chain names of one
                // comes in by it (decision 2026-10-24 (removal), rule 7).
                let brought = carry::bring_by_command(
                    &conn,
                    &state.identity,
                    &name,
                    &version,
                    Rule::Counts(None),
                    When::of(state),
                )?;
                tally.count(&version.name, brought);
            }
            Ok((tally, by_other_keys))
        })?;
    }
    if done.tally.carried > 0 {
        state.own_channels.written();
    }
    Ok(done.says(&name))
}

/// `POST /api/v1/carry/handed` ([`take_handed`]).
pub async fn handed_take(
    req: HttpRequest,
    state: web::Data<AppState>,
    body: web::Json<HandedRequest>,
) -> Result<HttpResponse, ApiError> {
    commands::asked(&req, &state)?;
    let batch = Batch {
        number: body.number,
        signature: &body.signature,
        versions: &body.versions,
    };
    let done = take_handed(&state, &body.word, batch);
    Ok(HttpResponse::Ok().json(done.map_err(commands::refused)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    use cordelia_core::protocol::{ENTRY_OVERHEAD_BYTES, MIN_ENTRY_CONTENT_BYTES};

    use cordelia_crypto::entry::Value;
    use cordelia_crypto::phrase::Phrase;

    use crate::several::{Machine, Node, OTHER_WORDS, SESSION, Several, Slow, entry_by};

    const LAB: &str = "lab";

    /// What `n` entries of the smallest size come to, as a relay counts
    /// them against a channel's cap: what is said a relay handed of a
    /// channel of short files.
    fn smallest(n: u64) -> u64 {
        n * (MIN_ENTRY_CONTENT_BYTES + ENTRY_OVERHEAD_BYTES) as u64
    }

    /// Devices 0 and 2 sync a name, and device 2 writes there what only
    /// the relay is sent: over a file that device 0 holds, a file of its
    /// own, and a delete. It is then removed, on device 0. Returns the
    /// node of device 0, the phrase, and the key of the removed device.
    fn after_a_removal() -> (Node, Phrase, [u8; 32], [u8; 32]) {
        let mut s = Several::of_one_person(3);
        s.hold(&[0, 2], LAB);
        s.write(0, LAB, "kept.md", "of device 0");
        s.meet(&[0, 2]);
        let old = s[2].own(LAB);
        s.write(2, LAB, "kept.md", "over it");
        s.write(2, LAB, "only.md", "of device 2");
        let now = s.tick();
        let deleted = entry_by(&s[2].identity, &old, 1, "deleted.md", Value::Delete, &[]);
        cordelia_storage::entries::store(&s[2].conn, &deleted, now).unwrap();
        let at_the_relay = s[2].stored_in(&old);
        s.change(0, &[0, 1], &[2]);
        let (removed, counts) = (s.key(2), s.key(1));
        let phrase = Phrase::parse(crate::several::WORDS).unwrap();
        let node = Node::of(s.machines.remove(0));
        node.relay_holds(&old, &at_the_relay);
        (node, phrase, removed, counts)
    }

    /// `--from <one device>` brings only what the keys named wrote (the
    /// third read of slice 8, its first low finding). The desktop (0)
    /// removes the tablet (2) and the phone (3). The phone wrote `a.md` in
    /// the generation left, and the tablet wrote over it; the tablet also
    /// wrote `b.md` alone. `--from` the tablet brings `b.md`, and leaves
    /// `a.md` out, as the look says before the phrase: the phone wrote what
    /// it was written over, and the person did not name the phone. Named
    /// with the phone, it comes in.
    #[actix_web::test]
    async fn test_from_one_removed_device_brings_only_what_the_keys_named_wrote() {
        let mut s = Several::of_one_person(4);
        // `--from` judges by the wall clock: the fixture's is set behind it.
        s.now = now() - 3600;
        s.hold(&[0, 2, 3], LAB);
        let old = s[2].own(LAB);
        s.write(3, LAB, "a.md", "the phone's text");
        s.pass(3, 2);
        s.write(2, LAB, "a.md", "the phone's text, and the tablet's line");
        s.write(2, LAB, "b.md", "the tablet's own");
        let mut at_the_relay = s[2].stored_in(&old);
        at_the_relay.extend(s[3].stored_in(&old));
        s.change(0, &[0, 1], &[2, 3]);
        let (tablet, phone) = (s.key(2), s.key(3));
        let phrase = Phrase::parse(crate::several::WORDS).unwrap();
        let node = Node::of(s.machines.remove(0));
        node.relay_holds(&old, &at_the_relay);
        node.maps_a_folder(LAB);

        let named = [carry::naming_words(&tablet)];
        let found = look_from(&node.state, LAB, &named).await.unwrap();
        assert_eq!(
            (&found["empty"], &found["cut"]),
            (&json!(1), &json!(1)),
            "{found}"
        );
        let word = node.word(&phrase, &from(&[tablet], &[]));
        let done = take_from(&node.state, &word).await.unwrap();
        assert_eq!(
            (&done["carried"], &done["cut"]),
            (&json!(1), &json!(1)),
            "{done}"
        );
        assert_eq!(node.text(LAB, "b.md").as_deref(), Some("the tablet's own"));
        assert_eq!(node.text(LAB, "a.md"), None);

        let word = node.word(&phrase, &from(&[tablet, phone], &[]));
        let done = take_from(&node.state, &word).await.unwrap();
        assert_eq!(
            (&done["carried"], &done["cut"]),
            (&json!(1), &json!(0)),
            "{done}"
        );
        assert_eq!(
            node.text(LAB, "a.md").as_deref(),
            Some("the phone's text, and the tablet's line")
        );
    }

    /// A carry by command reads nothing that a sweep took (decision
    /// 2026-10-04 §2.3, "What a sweep keeps"). The laptop (1) writes a
    /// file and deletes it, and the desktop (0) sweeps the delete after
    /// its 90 days. After a change of devices, a relay still hands an
    /// older revision of that file in the generation left. The look and
    /// the carry pass over it, and say so, with the file. The carry brings
    /// in a file that the desktop never had.
    #[actix_web::test]
    async fn test_a_carry_by_command_reads_nothing_that_a_sweep_took() {
        const DAY: i64 = 24 * 60 * 60;
        let mut s = Several::of_one_person(3);
        s.hold(&[0, 1], LAB);
        let old = s[1].own(LAB);
        let first = s.write(1, LAB, "gone.md", "a first text");
        s.meet(&[0, 1]);
        let now = s.tick();
        let on = &s[1];
        let write = crate::publish::Write {
            name: LAB,
            file: "gone.md",
            value: Value::Delete,
            planned: crate::publish::PlannedAgainst::what_is_in(&on.slot(LAB, "gone.md")),
            merge: None,
        };
        crate::publish::publish(&on.conn, &on.identity, &write, now).unwrap();
        s.meet(&[0, 1]);
        let late = s.write(1, LAB, "late.md", "only at the relay");
        let swept = s[0].sweeps(s.now + 90 * DAY);
        assert_eq!(swept.slots, 1);
        s.change(0, &[0, 1], &[2]);
        let node = Node::of(s.machines.remove(0));
        node.relay_holds(&old, &[first, late]);

        // The look that `--from` makes says it too: no removed device
        // signed there, and one version was left out.
        let found = look_from(&node.state, LAB, &[]).await.unwrap();
        assert_eq!(found["signed"], json!([]), "{found}");
        assert_eq!(
            (&found["swept"], &found["swept_names"]),
            (&json!(1), &json!(["gone.md"])),
            "{found}"
        );

        let done = carry_name(&node.state, LAB, false).await.unwrap();
        assert_eq!((done.tally.carried, done.swept), (1, 1), "{done:?}");
        assert_eq!(done.says(LAB)["swept"], 1);
        assert_eq!(done.says(LAB)["swept_names"], json!(["gone.md"]));
        assert_eq!(node.text(LAB, "gone.md"), None);
        assert_eq!(
            node.text(LAB, "late.md").as_deref(),
            Some("only at the relay")
        );
    }

    fn from(keys: &[[u8; 32]], above: &[&str]) -> Allows {
        Allows::From {
            name: LAB.into(),
            keys: keys.iter().map(hex::encode).collect(),
            above: above.iter().map(|file| file.to_string()).collect(),
        }
    }

    /// What is said of each relay says how many entries of the channel
    /// that relay handed (decision 2026-10-04 §16). A read in part can
    /// have ended before any entry was handed: the word alone does not
    /// tell which. What does not pass the check is no entry, and is not
    /// counted; and a relay that was not read handed none. **It says how
    /// many bytes they come to, as a relay counts them against a
    /// channel's cap** (decision 2026-10-17 §3.3): each entry's content
    /// and ENTRY_OVERHEAD_BYTES.
    #[test]
    fn test_what_is_said_of_a_relay_says_how_many_entries_it_handed() {
        let mut s = Several::of_one_person(2);
        s.hold(&[1], LAB);
        let secret = s[1].own(LAB);
        s.write(1, LAB, "a.md", "one");
        s.write(1, LAB, "b.md", "two");
        let wire: Vec<Vec<u8>> = s[1]
            .stored_in(&secret)
            .iter()
            .map(|entry| entry.to_wire())
            .collect();
        assert_eq!(wire.len(), 2);
        let mut with_what_is_none = wire.clone();
        with_what_is_none.push(vec![1, 2, 3]);
        let at = |relay: &str, read: LeftRead| LeftAt {
            relay: relay.into(),
            read,
            key: None,
            out_of_time: false,
            away: false,
        };
        let read_as = |entries: &[Vec<u8>], whole: bool| LeftRead::Read {
            entries: entries.to_vec(),
            whole,
            reached: LeftPlace::START,
        };
        let read = [
            at("one", read_as(&wire, true)),
            at("two", read_as(&with_what_is_none, false)),
            at("three", read_as(&[], false)),
            at("four", read_as(&[], true)),
            at("five", LeftRead::NotHeld),
            at("six", LeftRead::NotReached),
            at("seven", LeftRead::NotRead("why".into())),
            at("eight", LeftRead::Changed),
        ];
        let (entries, said) = handed(&read);
        assert_eq!(entries.len(), 4);
        let said: Vec<(&str, &str, u64, u64)> = said
            .iter()
            .map(|of| {
                let text = |field: &str| of[field].as_str().unwrap();
                let number = |field: &str| of[field].as_u64().unwrap();
                (
                    text("relay"),
                    text("read"),
                    number("entries"),
                    number("bytes"),
                )
            })
            .collect();
        // Each entry of the two is a content of the smallest size.
        let two = 2 * (MIN_ENTRY_CONTENT_BYTES as u64 + ENTRY_OVERHEAD_BYTES as u64);
        let sizes: Vec<usize> = entries.iter().map(|entry| entry.content.len()).collect();
        assert_eq!(sizes, [MIN_ENTRY_CONTENT_BYTES; 4]);
        assert_eq!(
            said,
            [
                ("one", "whole", 2, two),
                ("two", "part", 2, two),
                ("three", "part", 0, 0),
                ("four", "whole", 0, 0),
                ("five", "not held", 0, 0),
                ("six", "not reached", 0, 0),
                ("seven", "not read: why", 0, 0),
                ("eight", CONNECTION_CHANGED, 0, 0),
            ]
        );
        // With the key of the connection that it was read on, as a key
        // is written, where it was read on one (decision 2026-10-19 §4,
        // rule 10).
        let on_one = [LeftAt {
            relay: "one".into(),
            read: read_as(&wire, true),
            key: Some([7; 32]),
            out_of_time: false,
            away: false,
        }];
        let (_, said) = handed(&on_one);
        let written = cordelia_crypto::bech32::encode_public_key(&[7; 32]).unwrap();
        assert_eq!(said[0]["key"], written.as_str());
        let (_, said) = handed(&read);
        assert!(said.iter().all(|of| of.get("key").is_none()), "{said:?}");
    }

    /// A carry by command, on the node (decision 2026-10-04 §7.3): the
    /// name is held, its new channel is fetched, and its channel in each
    /// generation that the device left is read at the relay, with the
    /// node's own proof. What keys that count signed there comes in, each
    /// version as this device's own entry. What another key signed is
    /// counted, and not taken. Run again, it takes what the new channel
    /// still lacks: nothing.
    #[actix_web::test]
    async fn test_a_carry_by_command_takes_what_keys_that_count_signed_and_counts_the_rest() {
        let mut s = Several::of_one_person(3);
        s.hold(&[1, 2], LAB);
        let old = s[1].own(LAB);
        // Device 1, which stays, and device 2, which is removed, each
        // write a file that only the relay is sent.
        s.write(1, LAB, "stays.md", "of device 1");
        s.write(2, LAB, "gone.md", "of device 2");
        let mut at_the_relay = s[1].stored_in(&old);
        at_the_relay.extend(s[2].stored_in(&old));
        s.change(0, &[0, 1], &[2]);
        let node = Node::of(s.machines.remove(0));
        node.relay_holds(&old, &at_the_relay);
        let before = node.stored();

        let done = carry_name(&node.state, LAB, false).await.unwrap();
        assert!(done.held_anew);
        assert!(done.read_all);
        assert_eq!(done.tally.carried, 1);
        assert_eq!(done.by_other_keys, 1);
        assert_eq!(done.nothing, None);
        assert_eq!(node.text(LAB, "stays.md").as_deref(), Some("of device 1"));
        assert_eq!(node.text(LAB, "gone.md"), None);
        // The name's word, and the version.
        assert_eq!(node.stored(), before + 2);
        // The new channel was fetched before anything was read, and the
        // one generation that was left was read with the node's proof.
        assert_eq!(*node.did.lock().unwrap(), ["pass", "read"]);
        let channel = derive::channel_id(&old).unwrap();
        assert_eq!(*node.asked.lock().unwrap(), [(channel, true)]);
        let said = done.says(LAB);
        assert_eq!(
            said["generations"],
            json!([{
                "number": 1,
                "relays": [{ "relay": "relay", "read": "whole", "entries": 2, "bytes": smallest(2) }],
                "by_other_keys": 1,
                "swept": 0,
            }])
        );

        // Again: the new channel holds it.
        let again = carry_name(&node.state, LAB, false).await.unwrap();
        assert!(!again.held_anew);
        assert_eq!((again.tally.carried, again.tally.held), (0, 1));
        assert_eq!(node.stored(), before + 2);

        // A relay that hands the channel in part: the carry says that it
        // did not read to the end, and where, with how many entries of
        // the channel the relay handed before the read ended.
        node.in_part
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let part = carry_name(&node.state, LAB, false).await.unwrap();
        assert!(!part.read_all);
        assert_eq!(
            part.says(LAB)["generations"][0]["relays"],
            json!([{ "relay": "relay", "read": "part", "entries": 2, "bytes": smallest(2) }])
        );
    }

    /// A carry by command never brings a removed device's late writing into
    /// a later generation (the second read of slice 8, its second finding).
    /// The desktop (0) removes the tablet (2). The tablet writes `f.md` in
    /// the generation left, and the laptop (1), which has not heard, writes
    /// over it; the laptop also writes `g.md`, which names nothing of the
    /// tablet's. `cordelia sync carry` on the desktop reads the laptop's
    /// `f.md`, since the laptop counts and its revision is higher: it is
    /// left out, and counted so. `g.md` is brought in. The same for the
    /// carry of `cordelia sync map`, of a name the desktop does not hold.
    #[actix_web::test]
    async fn test_a_carry_by_command_leaves_out_what_the_cut_would() {
        for mapped in [false, true] {
            let mut s = Several::of_one_person(3);
            // A carry by command judges by the wall clock: the fixture's is
            // set behind it.
            s.now = now() - 3600;
            match mapped {
                false => s.hold(&[0, 1, 2], LAB),
                true => s.hold(&[1, 2], LAB),
            }
            let old = s[1].own(LAB);
            s.change(0, &[0, 1], &[2]);
            s.write(2, LAB, "f.md", "the tablet's late text");
            s.pass(2, 1);
            s.write(
                1,
                LAB,
                "f.md",
                "the tablet's late text, and the laptop's line",
            );
            s.write(1, LAB, "g.md", "the laptop's own");
            let mut at_the_relay = s[1].stored_in(&old);
            at_the_relay.extend(s[2].stored_in(&old));
            let node = Node::of(s.machines.remove(0));
            node.relay_holds(&old, &at_the_relay);

            let done = carry_name(&node.state, LAB, mapped).await.unwrap();
            assert_eq!(done.held_anew, mapped);
            assert_eq!(done.nothing, None);
            assert_eq!(
                (done.tally.carried, done.tally.cut),
                (1, 1),
                "{:?}",
                done.tally
            );
            assert_eq!(done.says(LAB)["cut"], 1);
            assert_eq!(node.text(LAB, "f.md"), None);
            assert_eq!(node.text(LAB, "g.md").as_deref(), Some("the laptop's own"));
        }
    }

    /// A carry by command never trusts a chain that may have dropped links
    /// (the third read of slice 8, its second finding). The desktop (0)
    /// removes the tablet (2). The tablet writes `f.md` late, the laptop
    /// (1), which has not heard, writes over it, and then edits it 100 times
    /// more: the tablet's link falls off the end of the chain, which holds
    /// the laptop's 100. `cordelia sync carry` on the desktop leaves it out:
    /// a chain at the most a chain keeps names every removed key. The same
    /// for the carry of `cordelia sync map`.
    #[actix_web::test]
    async fn test_a_carry_by_command_leaves_out_a_version_whose_chain_is_full() {
        use cordelia_core::protocol::MAX_ENTRY_LINKS;
        for mapped in [false, true] {
            let mut s = Several::of_one_person(3);
            s.now = now() - 3600;
            match mapped {
                false => s.hold(&[0, 1, 2], LAB),
                true => s.hold(&[1, 2], LAB),
            }
            let old = s[1].own(LAB);
            s.change(0, &[0, 1], &[2]);
            s.write(2, LAB, "f.md", "the tablet's late text");
            s.pass(2, 1);
            s.write(1, LAB, "f.md", "the tablet's late text, and a line");
            for edit in 0..MAX_ENTRY_LINKS {
                let edited = format!("the tablet's late text, and a line, edited {edit}");
                s.write(1, LAB, "f.md", &edited);
            }
            s.write(1, LAB, "g.md", "the laptop's own");
            let at_the_relay = s[1].stored_in(&old);
            // What the relay holds of the laptop's `f.md` is its newest
            // version, whose chain is full and does not name the tablet.
            let tablet = cordelia_crypto::entry::Link::signer_of(&s.key(2));
            let laptop = s.key(1);
            let of_f: Vec<_> = at_the_relay
                .iter()
                .filter(|entry| entry.author == laptop)
                .map(|entry| entry.open(&old).unwrap())
                .filter(|inside| inside.name == "f.md")
                .collect();
            assert_eq!(of_f.len(), 1);
            let chain = of_f[0].chain.clone().unwrap();
            assert_eq!(chain.len(), MAX_ENTRY_LINKS);
            assert!(chain.iter().all(|link| link.signer != tablet));
            let node = Node::of(s.machines.remove(0));
            node.relay_holds(&old, &at_the_relay);

            let done = carry_name(&node.state, LAB, mapped).await.unwrap();
            assert_eq!(
                (done.tally.carried, done.tally.cut),
                (1, 1),
                "{mapped}: {:?}",
                done.tally
            );
            assert_eq!(node.text(LAB, "f.md"), None);
            assert_eq!(node.text(LAB, "g.md").as_deref(), Some("the laptop's own"));
        }
    }

    /// A carry by command knows the generation it reads by its statement's
    /// commitment, and judges there (the second read of slice 8, its second
    /// finding): in a generation that is a removal, nothing of the removed
    /// key is cut. The desktop (0) removes the tablet (2), and the laptop
    /// (1) applies it, carrying the tablet's early `f.md`, and writes over
    /// that in the removal's generation: its chain names the tablet. The
    /// desktop never takes it, and renews. `cordelia sync carry` reads the
    /// laptop's version in the removal's generation, and brings it in.
    #[actix_web::test]
    async fn test_a_carry_by_command_brings_in_from_a_generation_after_the_removal() {
        use cordelia_core::protocol::REMOVAL_TAKEN_MARGIN_SECS;
        let mut s = Several::of_one_person(3);
        s.hold(&[0, 1, 2], LAB);
        s.write(2, LAB, "f.md", "the tablet's early text");
        s.pass(2, 1);
        s.now += 10 * REMOVAL_TAKEN_MARGIN_SECS as i64;
        s.change(0, &[0, 1], &[2]);
        let taken = s.pass(0, 1);
        assert!(
            matches!(
                taken[0],
                crate::take::Taken::Shown(person::Shown::Applied(_))
            ),
            "{:?}",
            taken[0]
        );
        let removals = s[1].own(LAB);
        s.write(
            1,
            LAB,
            "f.md",
            "the tablet's early text, and the laptop's line",
        );
        let at_the_relay = s[1].stored_in(&removals);
        s.change(0, &[0, 1], &[]);
        let node = Node::of(s.machines.remove(0));
        node.relay_holds(&removals, &at_the_relay);

        let done = carry_name(&node.state, LAB, false).await.unwrap();
        assert_eq!(
            (done.tally.carried, done.tally.cut),
            (1, 0),
            "{:?}",
            done.tally
        );
        assert_eq!(
            node.text(LAB, "f.md").as_deref(),
            Some("the tablet's early text, and the laptop's line")
        );
    }

    /// A device that comes to sync a name carries it first, where the
    /// new channel holds nothing for it (decision 2026-10-04 §7.3). Where
    /// the new channel holds anything for the name, the mapping carries
    /// nothing, and says so: the command that is asked for by name does.
    #[actix_web::test]
    async fn test_a_mapping_carries_only_where_the_new_channel_holds_nothing() {
        let fixture = |holds_something: bool| {
            let mut s = Several::of_one_person(2);
            s.hold(&[1], LAB);
            let old = s[1].own(LAB);
            s.write(1, LAB, "theirs.md", "of device 1");
            let at_the_relay = s[1].stored_in(&old);
            s.change(0, &[0, 1], &[]);
            if holds_something {
                s.hold(&[0], LAB);
                s.write(0, LAB, "mine.md", "of device 0");
            }
            let node = Node::of(s.machines.remove(0));
            node.relay_holds(&old, &at_the_relay);
            node
        };
        // Nothing there: what the other device had sent is carried.
        let empty = fixture(false);
        let done = carry_name(&empty.state, LAB, true).await.unwrap();
        assert_eq!((done.tally.carried, &done.nothing), (1, &None));
        assert_eq!(empty.text(LAB, "theirs.md").as_deref(), Some("of device 1"));

        // Something there: nothing is carried for the mapping.
        let held = fixture(true);
        let before = held.stored();
        let done = carry_name(&held.state, LAB, true).await.unwrap();
        assert_eq!(done.tally.carried, 0);
        let nothing = done.nothing.unwrap();
        assert!(
            nothing.contains("already has something for this name"),
            "{nothing}"
        );
        // That nothing was carried is the command's to say, once.
        assert!(!nothing.contains("nothing was copied in"), "{nothing}");
        assert_eq!(held.stored(), before);
        assert_eq!(held.text(LAB, "theirs.md"), None);
        // Asked for by name, it is carried.
        let done = carry_name(&held.state, LAB, false).await.unwrap();
        assert_eq!(done.tally.carried, 1);
        assert_eq!(held.text(LAB, "theirs.md").as_deref(), Some("of device 1"));
    }

    /// `--from` with no key lists each removed key that signed in the
    /// generations that the device can read, with how much, and takes
    /// nothing (decision 2026-10-04 §7.3). With a key named, by its
    /// label or by the first six words of its fingerprint, it says what
    /// it found, and still takes nothing: how many versions would go
    /// into slots where the new channel holds none, which stand above a
    /// version that it holds, and how many are deletes.
    #[actix_web::test]
    async fn test_what_a_removed_key_signed_is_said_before_anything_is_taken() {
        let (node, _, removed, _) = after_a_removal();
        let before = node.stored();
        let listed = look_from(&node.state, LAB, &[]).await.unwrap();
        assert_eq!(listed["signed"].as_array().unwrap().len(), 1, "{listed}");
        let signed = &listed["signed"][0];
        assert_eq!(signed["key"], hex::encode(removed));
        assert_eq!(signed["words"], carry::naming_words(&removed));
        assert_eq!(signed["label"], "device 2");
        assert_eq!(signed["entries"], 3);
        assert_eq!(signed["by_words"], true);
        // The new channel lacks what it signed: it is not marked as
        // brought back.
        assert_eq!(signed["brought_back"], false);
        assert_eq!(listed["keys"], json!([]));
        assert_eq!(listed["empty"], 0);
        // Nothing was written.
        assert_eq!(node.stored(), before);
        // It was read through the door, with the secret that the node
        // holds of the generation it left. With no key named, nothing is
        // judged, and the new channel is not fetched first.
        assert_eq!(node.asked.lock().unwrap().len(), 1);
        assert!(node.asked.lock().unwrap()[0].1);
        assert_eq!(*node.did.lock().unwrap(), ["read"]);
        // With no key, a name that the device does not hold is not held
        // for the look.
        let other = look_from(&node.state, "another", &[]).await.unwrap();
        assert_eq!(other["signed"], json!([]));
        let held = held_rows::channel_of_name(&db(&node.state), "another");
        assert_eq!(held.unwrap(), None);

        // Named by its label, by its six words, and by its key written
        // whole.
        let written = cordelia_crypto::bech32::encode_public_key(&removed).unwrap();
        for named in [
            "device 2".to_string(),
            carry::naming_words(&removed),
            written,
        ] {
            let found = look_from(&node.state, LAB, &[named]).await.unwrap();
            assert_eq!(found["keys"][0]["key"], hex::encode(removed), "{found}");
            assert_eq!(found["empty"], 1, "{found}");
            assert_eq!(found["above"], json!(["kept.md"]));
            assert_eq!(found["deletes"], 1);
            assert_eq!(found["has_folder"], false);
            assert_eq!(found["read_all"], true);
            let under = person::followed_entry(&db(&node.state)).unwrap().id();
            assert_eq!(found["under"], hex::encode(under));
        }
        assert_eq!(node.stored(), before);
        assert_eq!(node.text(LAB, "only.md"), None);
        assert_eq!(node.text(LAB, "kept.md").as_deref(), Some("of device 0"));

        // What names no removed key is refused: a label that none goes
        // by, and a key that counts.
        for none in ["nobody", "device 1"] {
            let refused = look_from(&node.state, LAB, &[none.to_string()]).await;
            assert!(
                matches!(&refused, Err(PersonError::NotCarried(why)) if why.contains("names no removed device")),
                "{refused:?}"
            );
        }
        // **Where the six words would not tell the key apart, the look
        // says so,** for a command to name the key written whole: here
        // this device knows another removed key by a label that is those
        // very words. The words then name two keys, and the key does not.
        {
            let conn = db(&node.state);
            let held = person::held(&conn).unwrap().unwrap();
            let mut all = removed_keys(&conn, &held).unwrap();
            assert_eq!(all.len(), 1);
            assert!(removed_says(&all[0], &all)["by_words"] == true);
            all.push(Removed {
                key: [8; 32],
                label: carry::naming_words(&removed),
            });
            assert!(removed_says(&all[0], &all)["by_words"] == false);
            assert!(removed_says(&all[1], &all)["by_words"] == true);
        }

        // What is no name, and a device that follows no phrase.
        let no_name = look_from(&node.state, "Not A Name", &[]).await;
        assert!(matches!(no_name, Err(PersonError::NameNotHeld(_))));
        let alone = Node::of(Machine::new(9));
        let none = look_from(&alone.state, LAB, &[]).await;
        assert!(matches!(none, Err(PersonError::FollowsNoPhrase)));
    }

    /// Devices 1 and 2 sync a name that device 0 does not hold. Device 2
    /// writes over a file of device 1's, and a file of its own, and only
    /// the relay is sent them. It is then removed, on device 1, which
    /// carries what it holds into the new channel: the relay holds that.
    struct NotHeld {
        /// The node of device 0, with its stand-in for a relay.
        node: Option<Node>,
        /// The key of device 2.
        removed: [u8; 32],
        /// The secret of the name's channel in the generation that was
        /// left, and in the one applied, with what device 1 carried
        /// into that.
        old: [u8; 32],
        new: [u8; 32],
        in_the_new: Vec<CheckedEntry>,
        /// What device 2 wrote over device 1's file, and its own file.
        over: CheckedEntry,
        only: CheckedEntry,
    }

    fn a_name_not_held() -> NotHeld {
        let (machine, mut not_held) = a_machine_that_does_not_hold_the_name();
        let node = Node::of(machine);
        node.relay_holds(&not_held.new, &not_held.in_the_new);
        not_held.node = Some(node);
        not_held
    }

    /// [`a_name_not_held`], with the machine of device 0 and no node.
    fn a_machine_that_does_not_hold_the_name() -> (Machine, NotHeld) {
        let mut s = Several::of_one_person(3);
        s.hold(&[1, 2], LAB);
        s.write(1, LAB, "kept.md", "of device 1");
        s.meet(&[1, 2]);
        let old = s[2].own(LAB);
        let over = s.write(2, LAB, "kept.md", "over it");
        let only = s.write(2, LAB, "only.md", "of device 2");
        s.change(1, &[0, 1], &[2]);
        s.pass(1, 0);
        let new = s[1].own(LAB);
        assert_ne!(new, old);
        let in_the_new = s[1].stored_in(&new);
        assert_eq!(in_the_new.len(), 1);
        let removed = s.key(2);
        let not_held = NotHeld {
            node: None,
            removed,
            old,
            new,
            in_the_new,
            over,
            only,
        };
        (s.machines.remove(0), not_held)
    }

    /// **`--from` holds a name only once something is taken** (decision
    /// 2026-10-04 §7.3). On a device that does not hold the name, the
    /// look reads the name's new channel through the door and judges
    /// against it: the device holds nothing, lists nothing and stores
    /// nothing, and no pass is asked for. After a no, nothing was done.
    ///
    /// With the phrase's word: where nothing comes in, the device holds
    /// the name no more than it did. Where something does, it holds the
    /// name and lists it, as one held by a carry, and its store holds
    /// what the relays hold of the new channel.
    #[actix_web::test]
    async fn test_from_holds_a_name_only_once_something_is_taken() {
        use std::sync::atomic::Ordering::SeqCst;
        let phrase = Phrase::parse(crate::several::WORDS).unwrap();
        let held = |node: &Node| held_rows::channel_of_name(&db(&node.state), LAB).unwrap();
        let listed = |node: &Node| {
            let conn = db(&node.state);
            let said = names::said_here(&conn, &node.state.identity).unwrap();
            (
                said.contains(LAB),
                names::carried(&conn).unwrap().contains(LAB),
            )
        };
        let id = |secret: &[u8; 32]| derive::channel_id(secret).unwrap();

        let NotHeld {
            node,
            removed,
            old,
            new,
            over,
            only,
            ..
        } = a_name_not_held();
        let node = node.unwrap();
        node.relay_holds(&old, &[over, only]);
        let before = node.stored();
        let named = [carry::naming_words(&removed)];

        // The look: what would go into an empty slot, and what stands
        // above a version that the new channel holds at the relay.
        let found = look_from(&node.state, LAB, &named).await.unwrap();
        assert_eq!(found["new_read"], true, "{found}");
        assert_eq!(
            (&found["empty"], &found["above"]),
            (&json!(1), &json!(["kept.md"]))
        );
        assert_eq!(found["has_folder"], false);
        assert!(found.get("held_anew").is_none(), "{found}");
        // Nothing is held, listed or stored. No pass was asked for: the
        // new channel and the one that was left were read through the
        // door.
        assert_eq!(held(&node), None);
        assert_eq!(listed(&node), (false, false));
        assert_eq!(node.stored(), before);
        assert_eq!(*node.did.lock().unwrap(), ["read", "read"]);
        assert_eq!(
            *node.asked.lock().unwrap(),
            [(id(&new), true), (id(&old), true)]
        );
        // Where the new channel was not handed whole, nothing is judged.
        node.in_part.store(true, SeqCst);
        let found = look_from(&node.state, LAB, &named).await.unwrap();
        assert_eq!(found["new_read"], false, "{found}");
        assert_eq!((&found["empty"], &found["above"]), (&json!(0), &json!([])));
        // And nothing is taken, nor held.
        let word = node.word(&phrase, &from(&[removed], &["never.md"]));
        let refused = take_from(&node.state, &word).await;
        assert!(refused.is_err(), "{refused:?}");
        let word = node.word(&phrase, &from(&[removed], &[]));
        let done = take_from(&node.state, &word).await.unwrap();
        assert!(
            done["nothing"]
                .as_str()
                .unwrap()
                .contains("Cordelia could not read the new channel"),
            "{done}"
        );
        assert_eq!(held(&node), None);
        node.in_part.store(false, SeqCst);

        // A node with no network has no relay to read: nothing is all
        // that the new channel holds, and it is judged so.
        let (machine, _) = a_machine_that_does_not_hold_the_name();
        let mut state = crate::several::state_of(machine);
        state.networked = false;
        let found = look_from(&state, LAB, &named).await.unwrap();
        assert_eq!(found["new_read"], true, "{found}");
        assert_eq!(
            (&found["empty"], &found["read_all"]),
            (&json!(0), &json!(false))
        );

        // Whether a channel was read whole, from what each relay said.
        let said = |how: &[&str]| -> Vec<serde_json::Value> {
            how.iter()
                .enumerate()
                .map(|(at, how)| json!({ "relay": at.to_string(), "read": how }))
                .collect()
        };
        let stands = |read: bool, not_at: &[&str]| NewRead {
            read,
            not_at: not_at.iter().map(|relay| relay.to_string()).collect(),
        };
        assert_eq!(new_read_of(&said(&["whole"])), stands(true, &[]));
        assert_eq!(
            new_read_of(&said(&["not held", "not reached"])),
            stands(true, &[])
        );
        assert_eq!(new_read_of(&said(&[])), stands(false, &[]));
        assert_eq!(new_read_of(&said(&["not reached"])), stands(false, &[]));
        // One relay is enough, and each other that was reached is named.
        assert_eq!(new_read_of(&said(&["whole", "part"])), stands(true, &["1"]));
        assert_eq!(
            new_read_of(&said(&["not held", CONNECTION_CHANGED])),
            stands(true, &["1"])
        );
        assert_eq!(new_read_of(&said(&["part"])), stands(false, &["0"]));

        // A yes that brings nothing in: the relay holds of the removed
        // key only what stands above a version of the new channel, which
        // comes in on no first yes. The device holds the name no more
        // than it did, and its word is taken all the same.
        let nothing = a_name_not_held();
        let node = nothing.node.unwrap();
        node.relay_holds(&nothing.old, &[nothing.over]);
        let before = node.stored();
        let word = node.word(&phrase, &from(&[removed], &[]));
        let done = take_from(&node.state, &word).await.unwrap();
        assert_eq!(
            (&done["carried"], &done["held_anew"]),
            (&json!(0), &json!(false))
        );
        assert_eq!(done["above"], json!(["kept.md"]), "{done}");
        assert_eq!(held(&node), None);
        assert_eq!(listed(&node), (false, false));
        assert_eq!(node.stored(), before);
        let again = take_from(&node.state, &word).await;
        assert!(
            matches!(&again, Err(PersonError::NotCarried(why)) if why.contains(carry::WORD_TAKEN)),
            "{again:?}"
        );

        // A yes that brings something in: the device holds the name and
        // lists it, as one that it holds by a carry. Its store holds
        // what the relay holds of the new channel, and what was taken.
        let taken = a_name_not_held();
        let node = taken.node.unwrap();
        node.relay_holds(&taken.old, &[taken.over, taken.only]);
        let before = node.stored();
        let word = node.word(&phrase, &from(&[removed], &[]));
        let done = take_from(&node.state, &word).await.unwrap();
        assert_eq!(
            (&done["carried"], &done["held_anew"]),
            (&json!(1), &json!(true))
        );
        assert_eq!(done["above"], json!(["kept.md"]));
        assert_eq!(held(&node), Some(id(&taken.new)));
        assert_eq!(listed(&node), (true, true));
        assert_eq!(node.text(LAB, "only.md").as_deref(), Some("of device 2"));
        assert_eq!(node.text(LAB, "kept.md").as_deref(), Some("of device 1"));
        // The new channel's entry, the one carried, and the device's
        // word that it syncs the name.
        assert_eq!(node.stored(), before + 3);
    }

    /// What a removed key signed comes in only under a word that the
    /// phrase gave (decision 2026-10-04 §7.3): into slots where the new
    /// channel holds nothing, and never its delete. Above a version that
    /// the new channel holds, only for the files that the word names,
    /// and only for a name that has a folder on this device.
    #[actix_web::test]
    async fn test_what_a_removed_key_signed_comes_in_only_as_the_phrases_word_allows() {
        let (node, phrase, removed, counts) = after_a_removal();
        let before = node.stored();
        let own = node.state.identity.public_key();
        let under = person::followed_entry(&db(&node.state)).unwrap().id();
        let says = from(&[removed], &[]).says().unwrap();

        // No word that holds: nothing is read at a relay, and nothing is
        // taken.
        let other = Phrase::parse(OTHER_WORDS).unwrap();
        let no_words = [
            // Another phrase gave it.
            node.word(&other, &from(&[removed], &[])),
            // It was given for another device, and under another entry.
            Word::give(&phrase, &counts, &under, says.clone(), now()).unwrap(),
            Word::give(&phrase, &own, &[9; 32], says.clone(), now()).unwrap(),
            // Its ten minutes have gone by.
            Word::give(&phrase, &own, &under, says.clone(), now() - 601).unwrap(),
            // It allows another thing.
            node.word(
                &phrase,
                &Allows::Handed {
                    name: LAB.into(),
                    run: hex::encode(counts),
                },
            ),
            // Its text was changed after it was signed.
            Word {
                what: from(&[removed], &["kept.md"]).says().unwrap(),
                ..node.word(&phrase, &from(&[removed], &[]))
            },
        ];
        for word in &no_words {
            let refused = take_from(&node.state, word).await;
            assert!(matches!(refused, Err(PersonError::NoWord)), "{refused:?}");
        }
        // A word that holds, for a key that is not removed; and one that
        // names a file to come in above, for a name with no folder.
        let not_removed = take_from(&node.state, &node.word(&phrase, &from(&[counts], &[]))).await;
        assert!(
            matches!(&not_removed, Err(PersonError::NotCarried(why)) if why.contains("not a removed device")),
            "{not_removed:?}"
        );
        let no_folder = node.word(&phrase, &from(&[removed], &["kept.md"]));
        let refused = take_from(&node.state, &no_folder).await;
        assert!(
            matches!(&refused, Err(PersonError::NotCarried(why)) if why == NO_FOLDER_FOR_ABOVE),
            "{refused:?}"
        );
        assert_eq!(node.stored(), before);
        assert!(node.asked.lock().unwrap().is_empty());

        // The word: one version into the empty slot. The version that
        // stands above one that the new channel holds is left, and the
        // delete is never taken.
        let word = node.word(&phrase, &from(&[removed], &[]));
        let done = take_from(&node.state, &word).await.unwrap();
        assert_eq!(done["carried"], 1, "{done}");
        assert_eq!(done["above"], json!(["kept.md"]));
        assert_eq!(done["deletes"], 1);
        assert_eq!(node.text(LAB, "only.md").as_deref(), Some("of device 2"));
        assert_eq!(node.text(LAB, "kept.md").as_deref(), Some("of device 0"));
        assert_eq!(node.text(LAB, "deleted.md"), None);
        assert_eq!(node.stored(), before + 1);
        // **A word is taken once:** posted again, it is refused, whatever
        // case its signature is written in, and nothing is read for it.
        node.asked.lock().unwrap().clear();
        let in_capitals = Word {
            signature: word.signature.to_uppercase(),
            ..word.clone()
        };
        for posted_again in [&word, &in_capitals] {
            let refused = take_from(&node.state, posted_again).await;
            assert!(
                matches!(&refused, Err(PersonError::NotCarried(why)) if why.contains(carry::WORD_TAKEN)),
                "{refused:?}"
            );
        }
        assert!(node.asked.lock().unwrap().is_empty());
        assert_eq!(node.stored(), before + 1);
        // Run again, with a word given anew, it takes what the new
        // channel still lacks: nothing. (Another word than the first:
        // one that stands until another second.)
        let given = word.until - cordelia_core::protocol::CARRY_WORD_SECS - 2;
        let anew = Word::give(&phrase, &own, &under, says.clone(), given).unwrap();
        assert_ne!(anew.signature, word.signature);
        let again = take_from(&node.state, &anew).await.unwrap();
        assert_eq!((&again["carried"], &again["held"]), (&json!(0), &json!(1)));

        // With a folder mapped, the second yes named the file: it comes
        // in above the version that the new channel holds. The name is a
        // carried name from then (decision 2026-10-17 §4.3).
        let brought_in = || names::brought_in(&db(&node.state)).unwrap();
        assert!(brought_in().is_empty());
        node.maps_a_folder(LAB);
        let word = node.word(&phrase, &from(&[removed], &["kept.md"]));
        let done = take_from(&node.state, &word).await.unwrap();
        assert_eq!(done["carried"], 1, "{done}");
        assert_eq!(brought_in(), BTreeSet::from([LAB.to_string()]));
        assert_eq!(done["above"], json!([]));
        assert_eq!(node.text(LAB, "kept.md").as_deref(), Some("over it"));
        // A file that the word does not name stays where it is.
        assert_eq!(node.text(LAB, "deleted.md"), None);

        // The new channel now holds all that the removed key signed
        // there, but its delete, which is never taken: the list of the
        // removed keys that signed marks it as brought back.
        let listed = look_from(&node.state, LAB, &[]).await.unwrap();
        assert_eq!(listed["signed"][0]["key"], hex::encode(removed));
        assert_eq!(listed["signed"][0]["brought_back"], true, "{listed}");
    }

    /// "Already brought back" is said of a removed key only where the new
    /// channel holds what it signed, or holds in that slot a later
    /// revision written by the same author (decision 2026-10-04 §7.3). A
    /// version of that key that lies under a later revision which another
    /// key wrote was not brought back, and is not said to be.
    #[actix_web::test]
    async fn test_a_version_under_another_keys_later_revision_is_not_brought_back() {
        let mut s = Several::of_one_person(3);
        s.hold(&[0, 2], LAB);
        s.write(0, LAB, "kept.md", "of device 0");
        s.meet(&[0, 2]);
        let old = s[2].own(LAB);
        let first = s.write(2, LAB, "only.md", "first");
        let second = s.write(2, LAB, "only.md", "second");
        s.change(0, &[0, 1], &[2]);
        let (removed, phrase) = (s.key(2), Phrase::parse(crate::several::WORDS).unwrap());
        let node = Node::of(s.machines.remove(0));
        async fn said_of(node: &Node, removed: [u8; 32]) -> serde_json::Value {
            let listed = look_from(&node.state, LAB, &[]).await.unwrap();
            assert_eq!(listed["signed"][0]["key"], hex::encode(removed), "{listed}");
            listed["signed"][0]["brought_back"].clone()
        }

        // What the removed key signed is carried: it is held.
        node.relay_holds(&old, &[first.clone(), second.clone()]);
        assert_eq!(said_of(&node, removed).await, json!(false));
        let word = node.word(&phrase, &from(&[removed], &[]));
        let done = take_from(&node.state, &word).await.unwrap();
        assert_eq!(done["carried"], 1, "{done}");
        assert_eq!(node.text(LAB, "only.md").as_deref(), Some("second"));
        assert_eq!(said_of(&node, removed).await, json!(true));

        // Where the relay hands only its earlier version, the later
        // revision in the new channel is that key's own, carried: it is
        // brought back.
        node.relay_holds(&old, std::slice::from_ref(&first));
        assert_eq!(said_of(&node, removed).await, json!(true));

        // This device writes over it: the removed key's version lies under
        // a later revision that another key wrote, and is not brought back.
        {
            use crate::publish::{PlannedAgainst, Published, Write, publish, read};
            let conn = db(&node.state);
            let write = Write {
                name: LAB,
                file: "only.md",
                value: crate::several::text("of device 0, later"),
                planned: PlannedAgainst::what_is_in(&read(&conn, LAB, "only.md").unwrap().slot),
                merge: None,
            };
            let made = publish(&conn, &node.state.identity, &write, now()).unwrap();
            assert!(matches!(made, Published::Made(_)), "{made:?}");
        }
        node.relay_holds(&old, &[first, second]);
        assert_eq!(said_of(&node, removed).await, json!(false));
    }

    /// A later revision of a removed key's own work counts as its work
    /// brought back wherever it stands in its slot, and however it came
    /// (decision 2026-10-04 §7.3): where it lost the tie at its revision to
    /// another key's entry, and where it was carried from a carry of it, so
    /// that the removed key's link is not the first of its chain.
    #[actix_web::test]
    async fn test_a_later_revision_of_the_same_authors_work_is_its_own_wherever_it_stands() {
        use crate::publish::read;
        use crate::several::text;
        use cordelia_crypto::entry::Link;
        let mut s = Several::of_one_person(3);
        s.hold(&[0, 2], LAB);
        s.write(0, LAB, "kept.md", "of device 0");
        s.meet(&[0, 2]);
        let old = s[2].own(LAB);
        let first = s.write(2, LAB, "only.md", "first");
        let second = s.write(2, LAB, "only.md", "second");
        s.change(0, &[0, 1], &[2]);
        let new = s[0].own(LAB);
        let one =
            cordelia_crypto::identity::NodeIdentity::from_seed(*s[1].identity.seed()).unwrap();
        let (removed, phrase) = (s.key(2), Phrase::parse(crate::several::WORDS).unwrap());
        let node = Node::of(s.machines.remove(0));
        async fn said_of(node: &Node, removed: [u8; 32]) -> serde_json::Value {
            let listed = look_from(&node.state, LAB, &[]).await.unwrap();
            assert_eq!(listed["signed"][0]["key"], hex::encode(removed), "{listed}");
            listed["signed"][0]["brought_back"].clone()
        }
        let stored = |entry: &CheckedEntry| {
            cordelia_storage::entries::store(&db(&node.state), entry, now()).unwrap();
        };

        // The removed key's later version is carried; the relay then hands
        // only its earlier one.
        node.relay_holds(&old, &[first.clone(), second.clone()]);
        let word = node.word(&phrase, &from(&[removed], &[]));
        let done = take_from(&node.state, &word).await.unwrap();
        assert_eq!(done["carried"], 1, "{done}");
        let rev = {
            let conn = db(&node.state);
            read(&conn, LAB, "only.md")
                .unwrap()
                .slot
                .current
                .unwrap()
                .rev
        };
        node.relay_holds(&old, std::slice::from_ref(&first));
        assert_eq!(said_of(&node, removed).await, json!(true));

        // Device 1 writes at that revision a text that wins the tie: the
        // carried version lost it, and is held all the same.
        let wins = ["a", "b", "c", "d", "e", "f", "g", "h"]
            .into_iter()
            .find(|said| text(said).hash() > text("second").hash())
            .unwrap();
        stored(&entry_by(&one, &new, rev, "only.md", text(wins), &[]));
        assert_eq!(node.text(LAB, "only.md").as_deref(), Some(wins));
        assert_eq!(said_of(&node, removed).await, json!(true));

        // Device 1 writes above it the removed key's text, carried from a
        // carry of it by another key: the removed key's link is the second
        // of its chain. It is the removed key's work.
        let other = [7u8; 32];
        let chain = [
            Link::of(&text("second"), other),
            Link::of(&text("second"), removed),
        ];
        stored(&entry_by(
            &one,
            &new,
            rev + 1,
            "only.md",
            text("second"),
            &chain,
        ));
        assert_eq!(node.text(LAB, "only.md").as_deref(), Some("second"));
        assert_eq!(said_of(&node, removed).await, json!(true));
    }

    /// A later revision that another key wrote is not the removed key's
    /// work, even where it holds a text that the removed key wrote before
    /// (decision 2026-10-04 §7.3): a device that reverts a file to the
    /// removed key's earlier text writes over the removed key's later
    /// version, and its chain names both of the removed key's versions as
    /// what it was written over, not as what it carries. The removed key's
    /// later version lies under it, and is not brought back.
    #[actix_web::test]
    async fn test_another_keys_revert_to_an_earlier_text_is_not_brought_back() {
        use crate::several::text;
        use cordelia_crypto::entry::Link;
        let mut s = Several::of_one_person(3);
        s.hold(&[0, 2], LAB);
        s.write(0, LAB, "kept.md", "of device 0");
        s.meet(&[0, 2]);
        let old = s[2].own(LAB);
        let first = s.write(2, LAB, "only.md", "first");
        let second = s.write(2, LAB, "only.md", "second");
        s.change(0, &[0, 1], &[2]);
        let new = s[0].own(LAB);
        let one =
            cordelia_crypto::identity::NodeIdentity::from_seed(*s[1].identity.seed()).unwrap();
        let removed = s.key(2);
        let node = Node::of(s.machines.remove(0));
        node.relay_holds(&old, &[first.clone(), second.clone()]);

        // Device 1 puts the file back to the removed key's first text,
        // above the removed key's second: an ordinary write over both.
        let rev = cordelia_core::revision::lifted(second.rev) + 1;
        let chain = [
            Link::of(&text("second"), removed),
            Link::of(&text("first"), removed),
        ];
        let revert = entry_by(&one, &new, rev, "only.md", text("first"), &chain);
        cordelia_storage::entries::store(&db(&node.state), &revert, now()).unwrap();
        assert_eq!(node.text(LAB, "only.md").as_deref(), Some("first"));

        let listed = look_from(&node.state, LAB, &[]).await.unwrap();
        assert_eq!(listed["signed"][0]["key"], hex::encode(removed), "{listed}");
        assert_eq!(listed["signed"][0]["brought_back"], false, "{listed}");
    }

    /// **Which slots of the new channel hold nothing is judged only
    /// where the new channel was read at one relay just before** (decision
    /// 2026-10-04 §7.3). Where no relay answers, a plain carry, a
    /// mapping's carry, `--from` and `--phrase` take nothing, and each
    /// says that the new channel could not be read: nothing is read of
    /// what was left, and nothing is written. Once the relay answers,
    /// each does what it does.
    #[actix_web::test]
    async fn test_nothing_is_taken_where_the_new_channel_could_not_be_read() {
        use std::sync::atomic::Ordering::SeqCst;
        let (node, phrase, removed, _) = after_a_removal();
        let not_read = new_not_read_says(&[]);
        assert!(not_read.contains("No relay is connected."), "{not_read}");
        let before = node.stored();
        node.not_connected.store(true, SeqCst);

        for only_where_empty in [false, true] {
            let done = carry_name(&node.state, LAB, only_where_empty)
                .await
                .unwrap();
            assert_eq!(done.nothing.as_ref(), Some(&not_read));
            assert!(!done.read_all);
            assert_eq!(done.tally, Tally::default());
        }
        // `--from`: nothing is judged before the phrase, and nothing is
        // taken with its word.
        let found = look_from(&node.state, LAB, &["device 2".to_string()])
            .await
            .unwrap();
        assert_eq!(found["new_read"], false, "{found}");
        assert_eq!((&found["empty"], &found["above"]), (&json!(0), &json!([])));
        assert_eq!(found["deletes"], 0);
        let word = node.word(&phrase, &from(&[removed], &[]));
        let taken = take_from(&node.state, &word).await.unwrap();
        assert_eq!(taken["nothing"], not_read, "{taken}");
        assert_eq!(taken["carried"], 0);
        // `--phrase`: the command is handed nothing.
        let refused = look_for_phrase(&node.state, LAB).await;
        assert!(
            matches!(&refused, Err(PersonError::NotCarried(why)) if why.starts_with(&not_read)),
            "{refused:?}"
        );
        assert_eq!(node.stored(), before);
        assert_eq!(node.text(LAB, "only.md"), None);
        // No pass was waited for, and nothing that was left was taken: the
        // look before the phrase read it, to list who signed, and so did
        // the take, which was handed no reading.
        assert_eq!(*node.did.lock().unwrap(), ["read", "read"]);

        // The relay answers: the same word takes what it allows.
        node.not_connected.store(false, SeqCst);
        let found = look_from(&node.state, LAB, &["device 2".to_string()])
            .await
            .unwrap();
        assert_eq!(found["new_read"], true);
        assert_eq!(found["empty"], 1, "{found}");
        let taken = take_from(&node.state, &word).await.unwrap();
        assert_eq!(
            (&taken["carried"], &taken["nothing"]),
            (&json!(1), &json!(null))
        );
        assert_eq!(node.text(LAB, "only.md").as_deref(), Some("of device 2"));
        assert!(look_for_phrase(&node.state, LAB).await.is_ok());
    }

    /// Where a connection has no room left for the proof of a channel
    /// that was left, it is made again, and the read goes on there
    /// (decision 2026-10-04 §16): a relay remembers the proofs of so many
    /// channels for one connection, and a new connection starts with
    /// none. The node proves the channel anew where it holds its secret.
    /// Proofs that a command made were made for the connection that is
    /// gone: the relay is answered for as one whose connection changed,
    /// and never as one that holds none.
    #[actix_web::test]
    async fn test_a_read_goes_on_at_a_connection_that_was_made_again() {
        use std::sync::atomic::Ordering::SeqCst;
        let mut s = Several::of_one_person(3);
        s.hold(&[1], LAB);
        let old = s[1].own(LAB);
        s.write(1, LAB, "stays.md", "of device 1");
        let at_the_relay = s[1].stored_in(&old);
        s.change(0, &[0, 1], &[2]);
        let node = Node::of(s.machines.remove(0));
        node.relay_holds(&old, &at_the_relay);
        let own = node.state.identity.public_key();

        // The connection has no room, twice: it is made again each time,
        // and the channel is then read to its end.
        node.no_room.store(2, SeqCst);
        let done = carry_name(&node.state, LAB, false).await.unwrap();
        assert_eq!(
            *node.did.lock().unwrap(),
            ["pass", "no room", "remake", "no room", "remake", "read"]
        );
        assert_eq!(node.remade.load(SeqCst), 2);
        assert!(done.read_all);
        assert_eq!(done.tally.carried, 1);
        assert_eq!(node.text(LAB, "stays.md").as_deref(), Some("of device 1"));
        let said = done.says(LAB);
        assert_eq!(
            said["generations"][0]["relays"],
            json!([{ "relay": "relay", "read": "whole", "entries": 1, "bytes": smallest(1) }])
        );

        // With proofs that a command made: the connection is made again,
        // and the command is told that it changed.
        node.did.lock().unwrap().clear();
        node.no_room.store(1, SeqCst);
        let channel = derive::channel_id(&old).unwrap();
        let made_over = |session: [u8; 32]| {
            vec![ProofMade {
                relay: "relay".into(),
                session,
                proof: cordelia_crypto::proof::make(&old, &session, &own).unwrap(),
            }]
        };
        let before = crate::several::session_after(2);
        let read = reads(&node, channel, made_over(before), HashMap::new()).await;
        assert_eq!(*node.did.lock().unwrap(), ["no room", "remake"]);
        assert_eq!(read["entries"], 0, "{read}");
        let changed =
            json!([{ "relay": "relay", "read": CONNECTION_CHANGED, "entries": 0, "bytes": 0 }]);
        assert_eq!(CONNECTION_CHANGED, "not read: the connection changed");
        assert_eq!(read["relays"], changed);
        let now = crate::several::session_after(3);
        assert_eq!(
            sessions(&node.state).await,
            [("relay".to_string(), Some(now))]
        );

        // **A proof goes with the session it was made over** (§16): one
        // that was made for the connection from before is not sent on
        // the one there is now, and the relay is said to be one whose
        // connection changed. With proofs made again over the session
        // that the node says now, the channel is read.
        node.did.lock().unwrap().clear();
        let read = reads(&node, channel, made_over(before), HashMap::new()).await;
        assert_eq!(*node.did.lock().unwrap(), ["changed"]);
        assert_eq!((&read["entries"], &read["relays"]), (&json!(0), &changed));
        let read = reads(&node, channel, made_over(now), HashMap::new()).await;
        assert_eq!(*node.did.lock().unwrap(), ["changed", "read"]);
        assert_eq!(read["entries"], 1, "{read}");
        assert_eq!(
            read["relays"],
            json!([{ "relay": "relay", "read": "whole", "entries": 1, "bytes": smallest(1) }])
        );

        // The read goes on only once the connection is another: while
        // the node still says the session of the one that is being made
        // again, it waits, and asks nothing of the relay.
        node.did.lock().unwrap().clear();
        node.no_room.store(1, SeqCst);
        node.remake_takes.store(3, SeqCst);
        let within = Instant::now() + Duration::from_secs(30);
        let at = reads_until(&node, old, HashMap::new(), within).await;
        assert_eq!(*node.did.lock().unwrap(), ["no room", "remake", "read"]);
        assert!(matches!(at[0].read, LeftRead::Read { whole: true, .. }));
        node.remake_takes.store(0, SeqCst);

        // Where the connection is not there again in the time, the relay is
        // said to be one that was not read: for want of room, and not as
        // one that holds none. Where the time has gone by nothing is asked
        // of it, and it is said to be not read for that.
        node.did.lock().unwrap().clear();
        node.no_room.store(1, SeqCst);
        node.remake_takes.store(100, SeqCst);
        let soon = Instant::now() + Duration::from_secs(1);
        let at = reads_until(&node, old, HashMap::new(), soon).await;
        assert_eq!(*node.did.lock().unwrap(), ["no room", "remake"]);
        let not_read = |why: &str| {
            json!({
                "relay": "relay", "read": format!("not read: {why}"), "entries": 0, "bytes": 0,
            })
        };
        assert_eq!(
            handed(&at).1,
            [not_read("the connection has no room left for a proof")]
        );
        node.did.lock().unwrap().clear();
        let at = reads_until(&node, old, HashMap::new(), Instant::now()).await;
        assert!(node.did.lock().unwrap().is_empty());
        assert_eq!(handed(&at).1, [not_read(NO_TURN_CAME)]);
    }

    /// The one channel `channel`, read with `proofs` from `from`: what is
    /// said of it, with the read's number and how many entries it handed.
    async fn reads(
        node: &Node,
        channel: [u8; 32],
        proofs: Vec<ProofMade>,
        from: HashMap<String, LeftPlace>,
    ) -> serde_json::Value {
        let by = ProvedBy::Proofs(proofs);
        let channels = [ToRead {
            channel,
            by,
            from,
            at: None,
        }];
        let mut read = read_with_proofs(&node.state, &channels, CARRY_READ_MAX_SECS).await;
        for field in ["relays", "reached"] {
            read[field] = read["channels"][0][field].clone();
        }
        read
    }

    /// The channel of `secret`, which the node holds, read at the relays
    /// until `until`, from `from`.
    async fn reads_until(
        node: &Node,
        secret: [u8; 32],
        from: HashMap<String, LeftPlace>,
        until: Instant,
    ) -> Vec<LeftAt> {
        let mut channel = ToRead::of_a_secret(&Zeroizing::new(secret)).unwrap();
        channel.from = from;
        read_in_turns(&node.state, &[channel], until)
            .await
            .remove(0)
    }

    /// Read the channel `channel` at the relay of `node` with `proofs`,
    /// from `from`: what the node answered, and the entries it handed.
    async fn reads_from(
        node: &Node,
        channel: [u8; 32],
        proofs: Vec<ProofMade>,
        from: HashMap<String, LeftPlace>,
    ) -> (serde_json::Value, Vec<Vec<u8>>) {
        let read = reads(node, channel, proofs, from).await;
        let id = read["read"].as_u64().unwrap();
        let shelved = node.state.own_channels.shelved(id, 0, usize::MAX);
        (
            read,
            shelved.map(|(entries, _)| entries).unwrap_or_default(),
        )
    }

    /// **A read with proofs goes on from the place it is given at each
    /// relay, and says the place it reached there** (decision 2026-10-17
    /// §3.2). The relay hands one entry of three in a turn. Asked from no
    /// place, the read hands all three, a turn each, and says the place
    /// after them; asked from the place after the first, the other two. A
    /// place given for another relay, or under a mark that is not the
    /// relay's holding's, reads from the start. A relay that holds none of
    /// the channel has no place said.
    #[actix_web::test]
    async fn test_a_read_with_proofs_says_the_place_it_reached_at_each_relay() {
        use crate::several::RELAY_MARK;
        use std::sync::atomic::Ordering::SeqCst;
        let mut s = Several::of_one_person(3);
        s.hold(&[1], LAB);
        let old = s[1].own(LAB);
        for file in ["a.md", "b.md", "c.md"] {
            s.write(1, LAB, file, "of device 1");
        }
        let at_the_relay = s[1].stored_in(&old);
        assert_eq!(at_the_relay.len(), 3);
        s.change(0, &[0, 1], &[2]);
        let node = Node::of(s.machines.remove(0));
        node.relay_holds(&old, &at_the_relay);
        node.per_read.store(1, SeqCst);
        let own = node.state.identity.public_key();
        let made_for = |secret: &[u8; 32]| {
            vec![ProofMade {
                relay: "relay".into(),
                session: SESSION,
                proof: cordelia_crypto::proof::make(secret, &SESSION, &own).unwrap(),
            }]
        };
        let channel = derive::channel_id(&old).unwrap();
        let wire = |from: usize| -> Vec<Vec<u8>> {
            at_the_relay[from..].iter().map(|e| e.to_wire()).collect()
        };
        let from = |relay: &str, mark: [u8; 8], next: u64| {
            HashMap::from([(relay.to_string(), LeftPlace { mark, next })])
        };
        let said = |read: &serde_json::Value, how: &str, entries: u64, place: u64| {
            assert_eq!(
                read["relays"],
                json!([{ "relay": "relay", "read": how, "entries": entries, "bytes": smallest(entries) }])
            );
            assert_eq!(
                read["reached"],
                json!([{ "relay": "relay", "mark": hex::encode(RELAY_MARK), "place": place }])
            );
        };

        // From no place: every entry, a turn each, to the channel's end.
        let (read, entries) = reads_from(&node, channel, made_for(&old), HashMap::new()).await;
        assert_eq!(entries, wire(0));
        assert_eq!(*node.did.lock().unwrap(), ["read", "read", "read"]);
        said(&read, "whole", 3, 3);
        // From a place reached before: what follows it.
        let on = from("relay", RELAY_MARK, 1);
        let (read, entries) = reads_from(&node, channel, made_for(&old), on).await;
        assert_eq!(entries, wire(1));
        said(&read, "whole", 2, 3);

        // A place for a relay of another name, and a place under a mark
        // that is not the relay's holding's: read from the start.
        for on in [from("far", RELAY_MARK, 2), from("relay", [9; 8], 2)] {
            let (read, entries) = reads_from(&node, channel, made_for(&old), on).await;
            assert_eq!(entries, wire(0));
            said(&read, "whole", 3, 3);
        }

        // One that the relay hands in part, and no further: the place it
        // reached there.
        node.in_part.store(true, SeqCst);
        let (read, entries) = reads_from(&node, channel, made_for(&old), HashMap::new()).await;
        assert_eq!(entries, wire(0));
        said(&read, "part", 3, 3);
        node.in_part.store(false, SeqCst);

        // A channel that the relay holds none of: no place is said.
        let never = derive::own_secret(&old, "never-held").unwrap();
        let not_held = derive::channel_id(&never).unwrap();
        let on = from("relay", RELAY_MARK, 2);
        let (read, entries) = reads_from(&node, not_held, made_for(&never), on).await;
        assert!(entries.is_empty());
        assert_eq!(read["relays"][0]["read"], "not held", "{read}");
        assert_eq!(read["reached"], json!([]));

        // At the route, the places are handed as the node said them.
        let req = actix_web::test::TestRequest::post().to_http_request();
        let proof = &made_for(&old)[0];
        let body = web::Json(ReadRequest {
            channels: vec![ChannelToRead {
                channel: hex::encode(channel),
                proofs: vec![ProofFor {
                    relay: proof.relay.clone(),
                    session: hex::encode(proof.session),
                    proof: hex::encode(proof.proof),
                }],
                from: vec![PlaceFor {
                    relay: "relay".into(),
                    mark: hex::encode(RELAY_MARK),
                    place: 1,
                }],
            }],
            secs: None,
        });
        let state = web::Data::from(std::sync::Arc::clone(&node.state));
        let answered = read_proved(req, state, body).await.unwrap();
        let body = actix_web::body::to_bytes(answered.into_body()).await;
        let read: serde_json::Value = serde_json::from_slice(&body.unwrap()).unwrap();
        said(&read["channels"][0], "whole", 2, 3);

        // Where the connection is made again for room, the read there
        // goes on from the same place.
        node.did.lock().unwrap().clear();
        node.no_room.store(1, SeqCst);
        let within = Instant::now() + Duration::from_secs(30);
        let on = from("relay", RELAY_MARK, 2);
        let at = reads_until(&node, old, on, within).await;
        assert_eq!(*node.did.lock().unwrap(), ["no room", "remake", "read"]);
        let expected = LeftRead::Read {
            entries: wire(2),
            whole: true,
            reached: LeftPlace {
                mark: RELAY_MARK,
                next: 3,
            },
        };
        assert_eq!(at[0].read, expected);
    }

    /// **A read with proofs hands each entry once** (decision 2026-10-04
    /// §16), however many times the relays handed it: the command checks
    /// each, and a channel read on is handed in thousands.
    #[actix_web::test]
    async fn test_a_read_with_proofs_hands_each_entry_once() {
        let mut s = Several::of_one_person(3);
        s.hold(&[1], LAB);
        let old = s[1].own(LAB);
        s.write(1, LAB, "a.md", "of device 1");
        s.write(1, LAB, "b.md", "of device 1");
        let held = s[1].stored_in(&old);
        s.change(0, &[0, 1], &[2]);
        let node = Node::of(s.machines.remove(0));
        let twice: Vec<CheckedEntry> = held.iter().chain(&held).cloned().collect();
        node.relay_holds(&old, &twice);
        let own = node.state.identity.public_key();
        let made = vec![ProofMade {
            relay: "relay".into(),
            session: SESSION,
            proof: cordelia_crypto::proof::make(&old, &SESSION, &own).unwrap(),
        }];
        let channel = derive::channel_id(&old).unwrap();
        let read = reads(&node, channel, made, HashMap::new()).await;
        assert_eq!(read["entries"], 2, "{read}");
        let id = read["read"].as_u64().unwrap();
        let (shelved, _) = node.state.own_channels.shelved(id, 0, usize::MAX).unwrap();
        let wire: Vec<Vec<u8>> = held.iter().map(|entry| entry.to_wire()).collect();
        assert_eq!(shelved, wire);
    }

    /// The new channel was read where a whole pass that began after the
    /// asking read every channel to its end at one relay (decision
    /// 2026-10-04 §7.3). A pass that ends early is asked for again, after
    /// the time between two sends, for as long as the time allows. Where
    /// none goes to its end in that time, or no relay is connected, it was
    /// not.
    #[actix_web::test]
    async fn test_the_new_channel_is_read_by_a_pass_that_read_everything() {
        use std::sync::atomic::Ordering::SeqCst;
        let (node, _, _, _) = after_a_removal();
        let within = |secs: u64| Instant::now() + Duration::from_secs(secs);
        let passes = |node: &Node| node.did.lock().unwrap().len();
        let read = NewRead {
            read: true,
            not_at: Vec::new(),
        };
        let not_read = NewRead {
            read: false,
            not_at: vec!["relay".into()],
        };

        assert_eq!(fetched_new(&node.state, within(30)).await, read);
        assert_eq!(passes(&node), 1);
        // Two passes end early, and the next goes to its end: each is
        // asked for after a wait.
        node.short_passes.store(2, SeqCst);
        let began = Instant::now();
        assert_eq!(fetched_new(&node.state, within(30)).await, read);
        assert_eq!(passes(&node), 4);
        assert!(began.elapsed() >= 2 * Duration::from_secs(OUTBOX_FLUSH_INTERVAL_SECS));
        // Every pass ends early: not read, once the time has gone by, and
        // the relay is named.
        node.short_passes.store(usize::MAX, SeqCst);
        let began = Instant::now();
        assert_eq!(fetched_new(&node.state, within(1)).await, not_read);
        assert!(began.elapsed() < Duration::from_secs(5));
        // And so is one where only a pass that began before the asking read all: it says
        // nothing of what the relay was sent since.
        let own = &node.state.own_channels;
        let before = own.whole_pass_begins();
        own.whole_pass_read_all_at(before, "relay");
        assert_eq!(fetched_new(&node.state, within(1)).await, not_read);
        // No relay is connected: no pass is waited for.
        node.short_passes.store(0, SeqCst);
        node.not_connected.store(true, SeqCst);
        let asked = passes(&node);
        let none = fetched_new(&node.state, within(30)).await;
        assert_eq!(none, NewRead::default());
        assert_eq!(passes(&node), asked);
        // A node with no network has nothing to fetch.
        let alone = crate::several::state_of(Machine::new(9));
        assert_eq!(fetched_new(&alone, within(30)).await, read);
    }

    /// **A carry goes by the relays that gave it the new channel, and
    /// names each other that is connected** (decision 2026-10-17
    /// (recovery), rule 14.4). A relay that gives the device no leave does
    /// not void what another handed.
    #[actix_web::test]
    async fn test_a_relay_that_gives_no_leave_holds_no_carry_up() {
        let (node, _, _, _) = after_a_removal();
        *node.slow.lock().unwrap() = Some(Slow::Stalls(Duration::ZERO, Vec::new()));
        let deadline = Instant::now() + Duration::from_secs(3);
        let new = fetched_new(&node.state, deadline).await;
        let expected = NewRead {
            read: true,
            not_at: vec!["slow".into()],
        };
        assert_eq!(new, expected);
        // Where no relay gave it, that is said, with each that did not.
        node.not_connected
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let deadline = Instant::now() + Duration::from_secs(1);
        let new = fetched_new(&node.state, deadline).await;
        assert_eq!((new.read, &new.not_at), (false, &expected.not_at));
        let says = new_not_read_says(&new.not_at);
        assert!(
            says.contains("It did not read it to its end at slow."),
            "{says}"
        );
    }

    /// Three channels at the relay of a node: of the first it holds five
    /// entries, and of each other one.
    fn one_filled_of_three() -> (Node, Vec<ToRead>, Vec<Vec<CheckedEntry>>) {
        let mut s = Several::of_one_person(3);
        s.hold(&[1], LAB);
        let names = ["a-filled", LAB, "notes"];
        let mut channels = Vec::new();
        let mut held = Vec::new();
        for (name, files) in names.iter().zip([5, 1, 1]) {
            let secret = s[1].own(name);
            let entries: Vec<CheckedEntry> = (0..files)
                .map(|n| {
                    let file = format!("{n}.md");
                    entry_by(
                        &s[1].identity,
                        &secret,
                        1,
                        &file,
                        crate::several::text("of device 1"),
                        &[],
                    )
                })
                .collect();
            channels.push((secret, entries));
        }
        s.change(0, &[0, 1], &[2]);
        let node = Node::of(s.machines.remove(0));
        let mut to_read = Vec::new();
        for (secret, entries) in channels {
            node.relay_holds(&secret, &entries);
            to_read.push(ToRead::of_a_secret(&Zeroizing::new(secret)).unwrap());
            held.push(entries);
        }
        (node, to_read, held)
    }

    /// **At one relay the channels have turns** (decision 2026-10-17
    /// (recovery), rule 14.2). The relay hands one entry in a turn: the two
    /// small channels are read to their end after the first turn of the
    /// filled one, which goes on from the place it reached.
    #[actix_web::test]
    async fn test_what_fills_one_channel_does_not_keep_a_read_from_the_others() {
        use std::sync::atomic::Ordering::SeqCst;
        let (node, channels, held) = one_filled_of_three();
        node.per_read.store(1, SeqCst);
        let until = Instant::now() + Duration::from_secs(30);
        let read = read_in_turns(&node.state, &channels, until).await;
        let asked: Vec<[u8; 32]> = node.asked.lock().unwrap().iter().map(|a| a.0).collect();
        let id = |n: usize| channels[n].channel;
        assert_eq!(
            asked,
            [id(0), id(1), id(2), id(0), id(0), id(0), id(0)],
            "each has its turn before the filled one has a second"
        );
        for (read, held) in read.iter().zip(&held) {
            let wire: Vec<Vec<u8>> = held.iter().map(|entry| entry.to_wire()).collect();
            assert!(
                matches!(&read[0].read, LeftRead::Read { entries, whole: true, .. } if *entries == wire),
                "{read:?}"
            );
        }
        assert!(node.state.own_channels.reading().is_empty());
    }

    /// **What one relay does takes no time and no entry from another**
    /// (decision 2026-10-17 (recovery), rule 14.1). A relay that stalls,
    /// and always says that there is more, is read until the time is over;
    /// the other handed everything at once. So is one that never answers,
    /// and what the other handed is kept.
    #[actix_web::test]
    async fn test_a_relay_that_stalls_takes_nothing_from_another() {
        let (node, channels, held) = one_filled_of_three();
        let entry = held[0][0].to_wire();
        for slow in [
            Slow::Stalls(Duration::from_millis(700), entry.clone()),
            Slow::NeverAnswers,
        ] {
            *node.slow.lock().unwrap() = Some(slow.clone());
            let state = std::sync::Arc::clone(&node.state);
            let asked = channels.clone();
            let until = Instant::now() + Duration::from_secs(2);
            let reads = tokio::spawn(async move { read_in_turns(&state, &asked, until).await });
            // Long before the time is over the other relay is done, and
            // that is said.
            tokio::time::sleep(Duration::from_millis(400)).await;
            let at: Vec<(String, usize, usize)> = node
                .state
                .own_channels
                .reading()
                .into_iter()
                .map(|at| (at.relay, at.done, at.of))
                .collect();
            assert_eq!(at, [("relay".into(), 3, 3), ("slow".into(), 0, 3)]);
            let read = reads.await.unwrap();
            for (n, read) in read.iter().enumerate() {
                let (entries, said) = handed(&read[..1]);
                assert_eq!(entries, held[n]);
                assert_eq!(said[0]["read"], "whole", "{said:?}");
            }
            let of_slow: Vec<String> = read
                .iter()
                .map(|read| handed(&read[1..]).1[0]["read"].as_str().unwrap().into())
                .collect();
            match slow {
                // A turn each, and the time was over in the third's: what
                // it handed is kept, in part.
                Slow::Stalls(..) => assert_eq!(of_slow, ["part", "part", "part"]),
                Slow::Hands(..) | Slow::Away(..) | Slow::Goes(..) => unreachable!(),
                Slow::NeverAnswers => assert_eq!(
                    of_slow,
                    [NO_ANSWER_CAME, NO_TURN_CAME, NO_TURN_CAME]
                        .map(|why| format!("not read: {why}"))
                ),
            }
        }
    }

    /// **A relay that is away for a moment is not lost for the read**
    /// (decision 2026-10-17 (recovery), rule 14.2): each channel that it did
    /// not answer for goes back into its turns, and is asked for again after
    /// a while, until the time is over. One that has been away for longer
    /// than AWAY_FOR is not waited for.
    #[actix_web::test]
    async fn test_a_relay_that_is_away_for_a_moment_is_asked_again() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        let (node, channels, held) = one_filled_of_three();
        let entry = held[0][0].to_wire();
        // Each of the three finds it away once.
        let askings = Arc::new(AtomicUsize::new(3));
        *node.slow.lock().unwrap() = Some(Slow::Away(Arc::clone(&askings), vec![entry.clone()]));
        let began = Instant::now();
        let until = began + Duration::from_secs(60);
        let read = read_in_turns(&node.state, &channels, until).await;
        for read in &read {
            assert_eq!(handed(&read[1..]).1[0]["read"], "whole", "{read:?}");
        }
        let took = began.elapsed();
        assert!(took >= ASKED_AGAIN_AFTER, "{took:?}");
        assert!(took < Duration::from_secs(20), "{took:?}");

        // Where it stays away, that is what is said of it once the time is
        // over: not that no turn came.
        askings.store(usize::MAX, SeqCst);
        let until = Instant::now() + Duration::from_secs(3);
        let read = read_in_turns(&node.state, &channels, until).await;
        for read in &read {
            let said = handed(&read[1..]).1;
            assert_eq!(said[0]["read"], "not reached", "{said:?}");
        }

        // The stand-in's one relay has no connection as the read begins,
        // and the node has not said that it was connected lately: it is
        // asked once. Once the node has, it is asked again.
        *node.slow.lock().unwrap() = None;
        node.not_connected.store(true, SeqCst);
        node.away_for.store(1, SeqCst);
        let read_at = |until| read_in_turns(&node.state, &channels[..1], until);
        let read = read_at(Instant::now() + Duration::from_secs(30)).await;
        assert_eq!(read[0][0].read, LeftRead::NotReached);
        node.away_for.store(1, SeqCst);
        let own = &node.state.own_channels;
        own.relays_connected(&["relay"], Instant::now());
        own.relays_connected(&[], Instant::now());
        let read = read_at(Instant::now() + Duration::from_secs(30)).await;
        assert_eq!(handed(&read[0]).1[0]["read"], "whole", "{read:?}");
    }

    /// **A relay that is gone is told from one that is slow** (decision
    /// 2026-10-17 (recovery), rules 14.6 and 14.8). Each hands an entry, and
    /// is read in part when the time is over. The one that was away then is
    /// said so of, while the node reads and at the end.
    #[actix_web::test]
    async fn test_a_relay_that_went_away_is_told_from_a_slow_one() {
        use std::sync::Arc;
        use std::sync::atomic::AtomicUsize;
        let (node, channels, held) = one_filled_of_three();
        let entry = held[0][0].to_wire();
        for (slow, away) in [
            (
                Slow::Goes(Arc::new(AtomicUsize::new(1)), entry.clone()),
                true,
            ),
            (Slow::Stalls(Duration::from_millis(700), entry), false),
        ] {
            *node.slow.lock().unwrap() = Some(slow);
            let state = Arc::clone(&node.state);
            let asked = channels[..1].to_vec();
            let until = Instant::now() + Duration::from_secs(2);
            let reads = tokio::spawn(async move { read_in_turns(&state, &asked, until).await });
            tokio::time::sleep(Duration::from_secs(1)).await;
            let reading = node.state.own_channels.reading();
            let slow = reading.iter().find(|at| at.relay == "slow").unwrap();
            assert_eq!((slow.done, slow.away), (0, away));
            let said = handed(&reads.await.unwrap()[0]).1;
            assert_eq!(
                (&said[1]["read"], &said[1]["entries"]),
                (&json!("part"), &json!(1))
            );
            assert_eq!(said[1]["out_of_time"], true);
            assert_eq!(said[1].get("away"), away.then_some(&json!(true)));
            assert_eq!(said[0].get("away"), None);
        }
    }

    /// Which relays fell short in a reading (decision 2026-10-17
    /// (recovery), rule 14.8): those that did not answer for a channel, and
    /// those that sent little in all of the time. **One that was sending as
    /// it should is not among them,** nor one that had many channels to
    /// hand, each a short one.
    #[test]
    fn test_a_relay_that_was_sending_as_it_should_does_not_fall_short() {
        const MIB: u64 = 1024 * 1024;
        let at = |relay: &str, read: &str, bytes: u64| json!({ "relay": relay, "read": read, "bytes": bytes });
        let no_turn = format!("not read: {NO_TURN_CAME}");
        let no_answer = format!("not read: {NO_ANSWER_CAME}");
        let mut said = vec![
            at("whole", "whole", 10),
            at("whole", NOT_HELD, 0),
            at("paced", "part", 4 * MIB),
            at("paced", &no_turn, 0),
            at("slow", "part", MIB / 2),
            at("slow", &no_turn, 0),
            at("silent", &no_answer, 0),
            at("silent", &no_turn, 0),
            at("away", "whole", 3 * MIB),
            at("away", "not reached", 0),
        ];
        said.extend((0..16).map(|_| at("many", "whole", 10)));
        said.push(at("many", &no_turn, 0));
        assert_eq!(fell_short(said.iter()), ["away", "silent", "slow"]);
    }

    /// **What `--from` takes is what the person was shown** (decision
    /// 2026-10-17 (recovery), rule 14.13): the reading that the node keeps.
    /// What comes to the relay after it is not taken unseen, and nothing
    /// that was left is asked for again. A reading is taken once, and is of
    /// one name. Where nothing is taken from it, it stays.
    #[actix_web::test]
    async fn test_what_from_takes_is_what_was_shown() {
        let (node, phrase, removed, _) = after_a_removal();
        let state = web::Data::from(std::sync::Arc::clone(&node.state));
        let named = [carry::naming_words(&removed)];
        let shown = || async {
            let Asked::ToRead(mut kept) = asked_from(&state, Some(LAB), &named).unwrap() else {
                panic!("nothing to read")
            };
            kept.one_reading(&state).await.unwrap();
            let id = kept.id;
            kept.keep(&state);
            id
        };
        let id = shown().await;
        // The relay loses what it held.
        node.relay.lock().unwrap().clear();
        let asked = node.asked.lock().unwrap().len();
        let word = node.word(&phrase, &from(&[removed], &[]));
        // No relay is there after the yes: nothing is taken, and the reading
        // stays, and so does the word, for once one is.
        use std::sync::atomic::Ordering::SeqCst;
        node.not_connected.store(true, SeqCst);
        let done = take_what_was_read(&state, &word, Some(id)).await.unwrap();
        assert_eq!((&done["carried"], &done["kept"]), (&json!(0), &json!(true)));
        node.not_connected.store(false, SeqCst);
        // So it does where the word is for another name.
        let other = Allows::From {
            name: "another".into(),
            keys: vec![hex::encode(removed)],
            above: Vec::new(),
        };
        let another = node.word(&phrase, &other);
        let refused = take_what_was_read(&state, &another, Some(id)).await;
        let refused = refused.unwrap_err().to_string();
        assert!(refused.contains("is of another name"), "{refused}");
        let done = take_what_was_read(&state, &word, Some(id)).await.unwrap();
        assert_eq!((&done["carried"], &done["kept"]), (&json!(1), &json!(null)));
        assert_eq!(node.text(LAB, "only.md").as_deref(), Some("of device 2"));
        // The new channel is a channel of the device's own, which a pass
        // reads: nothing went through the door.
        assert_eq!(node.asked.lock().unwrap().len(), asked);
        // It is taken once, whatever word comes with it: this one says the
        // same in other bytes.
        let word = node.word(&phrase, &from(&[removed, removed], &[]));
        let gone = take_what_was_read(&state, &word, Some(id)).await;
        let gone = gone.unwrap_err().to_string();
        assert!(gone.contains("no longer has what it read"), "{gone}");
    }

    /// An entry that a relay hands twice in one read counts once (decision
    /// 2026-10-17 (recovery), rule 14.6): a relay cannot hand the same few
    /// again to be read on.
    #[test]
    fn test_an_entry_handed_twice_counts_once() {
        let mut s = Several::of_one_person(1);
        s.hold(&[0], LAB);
        s.write(0, LAB, "a.md", "text");
        let wire = s[0].stored_in(&s[0].own(LAB))[0].to_wire();
        let at = LeftAt {
            relay: "relay".into(),
            read: LeftRead::Read {
                entries: vec![wire.clone(), wire.clone(), wire],
                whole: false,
                reached: LeftPlace::START,
            },
            key: None,
            out_of_time: true,
            away: false,
        };
        let (entries, said) = handed(&[at]);
        assert_eq!(said[0]["out_of_time"], true);
        assert_eq!(entries.len(), 1);
        assert_eq!(
            (&said[0]["entries"], &said[0]["bytes"]),
            (&json!(1), &json!(smallest(1)))
        );
    }

    /// A generation whose secret this device never held is read by the
    /// command, and the node is handed no secret (decision 2026-10-04
    /// §7.3): it says which channels it can read itself, and each relay's
    /// session; it reads a channel with proofs that were made for it,
    /// and hands back what the relay handed, a part at a time; and it
    /// takes the versions that it is handed only under the phrase's
    /// word, and only where a key that counts signed them.
    ///
    /// **What is handed is bound to the word** (§16): a batch that the
    /// key of the run did not sign is refused, and so is a batch that is
    /// posted twice, and one that holds a version at a revision which no
    /// entry may have under the statement applied.
    #[actix_web::test]
    async fn test_a_generation_never_held_is_read_by_the_command_and_handed_in_the_clear() {
        let mut s = Several::of_one_person(3);
        s.hold(&[0, 2], LAB);
        s.write(0, LAB, "kept.md", "of device 0");
        s.meet(&[0, 2]);
        let old = s[2].own(LAB);
        s.write(2, LAB, "kept.md", "edited on device 2");
        s.write(2, LAB, "late.md", "sent before the change");
        let at_the_relay = s[2].stored_in(&old);
        // Device 2 still counts; device 1 is removed.
        s.change(0, &[0, 2], &[1]);
        let (two, one) = (s.key(2), s.key(1));
        let phrase = Phrase::parse(crate::several::WORDS).unwrap();
        let entry = s[0].latest();
        let node = Node::of(s.machines.remove(0));
        node.relay_holds(&old, &at_the_relay);
        let own = node.state.identity.public_key();

        // What the command is handed before it asks for the phrase.
        let handed = look_for_phrase(&node.state, LAB).await.unwrap();
        assert_eq!(handed["entry"], hex::encode(entry.to_wire()));
        assert_eq!(handed["under"], hex::encode(entry.id()));
        let old_channel = hex::encode(derive::channel_id(&old).unwrap());
        // It holds the secret of the generation it left, and of the one
        // applied: it says each of the name's channels that it can read.
        let held: Vec<&str> = handed["held"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|channel| channel.as_str())
            .collect();
        assert_eq!(held.len(), 2);
        assert!(held.contains(&old_channel.as_str()));
        let counts: Vec<String> = vec![hex::encode(own), hex::encode(two)];
        assert_eq!(handed["counts"], json!(counts));
        assert_eq!(
            handed["sessions"],
            json!([{ "relay": "relay", "session": hex::encode(SESSION) }])
        );

        // The command reads a channel with proofs of its own making: the
        // node is handed the proofs, and no secret.
        let (statement, for_phrase) = crate::change::read_with(&phrase, &entry).unwrap();
        assert_eq!(statement.statement.number, 2);
        assert_eq!(for_phrase.earlier.len(), 1);
        let first = derive::own_secret(&for_phrase.earlier[0].secret, LAB).unwrap();
        assert_eq!(first, old);
        let proof = cordelia_crypto::proof::make(&first, &SESSION, &own).unwrap();
        let channel = derive::channel_id(&first).unwrap();
        node.asked.lock().unwrap().clear();
        let made = ProofMade {
            relay: "relay".into(),
            session: SESSION,
            proof,
        };
        let read = reads(&node, channel, vec![made], HashMap::new()).await;
        assert_eq!(read["entries"], 3, "{read}");
        assert_eq!(
            read["relays"],
            json!([{ "relay": "relay", "read": "whole", "entries": 3, "bytes": smallest(3) }])
        );
        assert_eq!(*node.asked.lock().unwrap(), [(channel, false)]);
        // A part at a time, and nothing is kept of it after the last.
        let id = read["read"].as_u64().unwrap();
        let (part, next) = node.state.own_channels.shelved(id, 0, 1).unwrap();
        assert_eq!((part.len(), next), (1, Some(1)));
        let (rest, next) = node.state.own_channels.shelved(id, 1, usize::MAX).unwrap();
        assert_eq!((rest.len(), next), (2, None));
        assert_eq!(node.state.own_channels.shelved(id, 0, usize::MAX), None);

        // The command reads what was handed, and hands the node the
        // versions in the clear.
        let entries: Vec<CheckedEntry> = part
            .iter()
            .chain(&rest)
            .map(|bytes| Entry::from_wire(bytes).unwrap().check().unwrap())
            .collect();
        let was = carry::read(&entries, &first, 1, |key| *key == own || *key == two).unwrap();
        let versions: Vec<Handed> = carry::newest(was.versions)
            .iter()
            .filter_map(|version| Handed::of(version, &own))
            .collect();
        assert_eq!(versions.len(), 2);
        let before = node.stored();
        // The key of this run, which the word names: it signs each
        // batch over its number and its hash.
        let run = cordelia_crypto::identity::NodeIdentity::generate().unwrap();
        let handed = Allows::Handed {
            name: LAB.into(),
            run: hex::encode(run.public_key()),
        };
        let signed_by =
            |key: &cordelia_crypto::identity::NodeIdentity, number: u64, versions: &[Handed]| {
                hex::encode(key.sign(&carry::batch_signed(number, versions).unwrap()))
            };
        let takes = |word: &Word, number: u64, signature: &str, versions: &[Handed]| {
            let batch = Batch {
                number,
                signature,
                versions,
            };
            take_handed(&node.state, word, batch)
        };
        let first_batch = signed_by(&run, 0, &versions);
        // With no word that holds, nothing is taken.
        let other = Phrase::parse(OTHER_WORDS).unwrap();
        for word in [
            node.word(&other, &handed),
            node.word(&phrase, &from(&[one], &[])),
        ] {
            let refused = takes(&word, 0, &first_batch, &versions);
            assert!(matches!(refused, Err(PersonError::NoWord)), "{refused:?}");
        }
        let word = node.word(&phrase, &handed);
        let not_signed = |refused: Result<serde_json::Value, PersonError>| {
            assert!(
                matches!(&refused, Err(PersonError::NotCarried(why)) if why.contains(carry::BATCH_NOT_SIGNED)),
                "{refused:?}"
            );
        };
        // A batch that the key of the run did not sign: another key
        // signed it; the run's key signed another number, or other
        // versions; or it is signed by nothing.
        let another = cordelia_crypto::identity::NodeIdentity::generate().unwrap();
        not_signed(takes(
            &word,
            0,
            &signed_by(&another, 0, &versions),
            &versions,
        ));
        not_signed(takes(&word, 1, &first_batch, &versions));
        let mut changed = versions.clone();
        changed[0].text = Some("a text of somebody's own".into());
        not_signed(takes(&word, 0, &first_batch, &changed));
        not_signed(takes(&word, 0, &first_batch, &versions[..1]));
        not_signed(takes(&word, 0, "zz", &versions));
        // A version at a revision that no entry may have under the
        // statement applied, which is the second: one in a band above
        // it, and revision 0. The key of the run signed each batch.
        let above = (3u64 << cordelia_core::protocol::REV_COUNT_BITS) + 1;
        for rev in [above, 0] {
            let mut at_no_revision = versions.clone();
            at_no_revision[1].rev = rev;
            let refused = takes(
                &word,
                0,
                &signed_by(&run, 0, &at_no_revision),
                &at_no_revision,
            );
            assert!(
                matches!(&refused, Err(PersonError::NotCarried(why)) if why.contains(carry::REVISION_MAY_NOT_BE)),
                "{rev}: {refused:?}"
            );
        }
        assert_eq!(node.stored(), before);
        // With the phrase's word, and signed by the key of its run, each
        // comes in as a carry by command brings one in: under a folder,
        // the name is a carried name from then (decision 2026-10-17 §4.3).
        node.maps_a_folder(LAB);
        let brought_in = || names::brought_in(&db(&node.state)).unwrap();
        assert!(brought_in().is_empty());
        let done = takes(&word, 0, &first_batch, &versions).unwrap();
        assert_eq!(done["carried"], 2, "{done}");
        assert_eq!(brought_in(), BTreeSet::from([LAB.to_string()]));
        // **A batch is taken once:** posted again under its word, it is
        // refused, and nothing is judged again.
        let again = takes(&word, 0, &first_batch, &versions);
        assert!(
            matches!(&again, Err(PersonError::NotCarried(why)) if why.contains(carry::BATCH_TAKEN)),
            "{again:?}"
        );
        assert_eq!(
            node.text(LAB, "kept.md").as_deref(),
            Some("edited on device 2")
        );
        assert_eq!(
            node.text(LAB, "late.md").as_deref(),
            Some("sent before the change")
        );
        // A version that says a key signed it which does not count is
        // not taken: it is counted, and that is all.
        let theirs = Handed {
            name: "theirs.md".into(),
            signer: hex::encode(one),
            ..versions[0].clone()
        };
        let theirs = [theirs];
        let done = takes(&word, 1, &signed_by(&run, 1, &theirs), &theirs).unwrap();
        assert_eq!(
            (&done["carried"], &done["by_other_keys"]),
            (&json!(0), &json!(1))
        );
        assert_eq!(node.text(LAB, "theirs.md"), None);
    }
}
