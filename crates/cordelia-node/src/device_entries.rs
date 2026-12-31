//! A device's side of its relays, for the channels of its own: the entries
//! of channels from their secrets (decision 2026-10-04 §2.4, §4.6, §7.3).
//!
//! What a device does with an entry is in `cordelia_api`: plain functions
//! over its database ([`cordelia_api::at_relays`], and the one door,
//! [`cordelia_api::take`]). This is who asks them, and when: the passes
//! that the node makes on its timers, over the connections it has to the
//! relays it is set up with.
//!
//! **Only a personal node has any of it**, and it does nothing on a device
//! that follows no phrase: no stream is opened, and nothing is logged.
//!
//! ## A pass
//!
//! [`DeviceEntries::pass`] is run on the node's two timers. **Each relay
//! has its turn in a pass, by itself, and one turn runs at a time at one
//! relay:** a relay that is slow to answer, or does not answer at all,
//! holds up its own turn and no other relay's (§16). What couples the
//! relays is the rule for a device that wakes, below, and nothing else.
//!
//! - **The whole pass**, as often as the node fetches. The hand-overs
//!   that this device made and that are two hours old go from its store,
//!   and a delete is written over each that a relay was sent (§6). Then
//!   the device **shows** its change entries on every connection, and
//!   deals with what it is answered (§4.6): the change it follows first,
//!   and then each head it sets aside, every one at a relay that names the
//!   role `heads` and none numbered above the change it follows at one that
//!   does not (decision 2026-10-24 (removal), rule 18); each the first time
//!   on a connection whole, and from then on in short. A closed device
//!   then pushes the delete it wrote over each hand-over that a relay was
//!   sent, and nothing else (rules 5 and 10). And then, at each relay where it
//!   has leave, for each channel of its own: it **proves** the channel's
//!   key, once on a connection and again after a day; **pulls** the
//!   channel from the place it keeps, each page through the one door;
//!   and **pushes** what that relay has not been sent, and then what it
//!   carried into the channel of a name, by the rule of §7.3. Once a day
//!   it proves the channel of every name that its personal channel lists
//!   and that it does not hold (§2.5). The messages channel, where sync
//!   is on, is the last of its own, makes a pass short only where the
//!   device came to keep another change entry, and is passed over where
//!   the connection has no room for its proof (decision 2026-10-09
//!   §2.1).
//! - **The pass that sends**, as often as the node sends what waits, and
//!   when something is written: it pushes what each relay has not been
//!   sent, and nothing else.
//!
//! ## Leave
//!
//! Every stream for a channel of the device's own is opened through
//! [`Leave::open`], and through nothing else: [`leave`] says what leave
//! is. Whatever finds no leave shows again by itself, and tries once
//! more: the pass, the timer that sends, and a publish alike. So a lost
//! answer costs one short show, and a pass that is long shows again as it
//! goes.
//!
//! A device that wakes shows on every connection first, in either pass,
//! and does nothing more until each relay it is set up with has answered
//! or the wait has gone by. While it wakes, one pass at a time asks the
//! relays, and waits for all of them: that is the rule. Once it is
//! awake, no relay waits for another. **Where the wait runs out, it
//! pulls at once:** a whole pass is asked for the moment the wait is
//! over, and not left for the fetch's timer.
//!
//! ## A show that gets no leave
//!
//! A relay that answers a show with "show it whole" to the whole entry,
//! with word of another that it then does not hand, or with an entry
//! that is behind or that the device refuses, gives no leave, and would
//! be shown the whole entry again at every pass: 33 KB each time. Such a
//! show is made again after a wait that doubles, as what a relay refuses
//! for room is sent again ([`refused_wait`]), for that relay and that
//! entry. An answer that gives leave ends the wait, and so does another
//! entry to show. Where the entry that a relay answered with is one that
//! the device refuses, what a status reads says so for that relay.
//!
//! ## A carry that a person asked for
//!
//! `cordelia sync carry` and `cordelia recover` read, at each relay, a
//! channel of a generation that the device has left or never followed
//! (decision 2026-10-04 §7.3, §9). [`DeviceEntries::door`] takes such an
//! asking up: it reads the channel at each relay, page by page, through
//! the one door for that ([`Leave::left`]), within what the device takes
//! from a relay in a minute, and hands back what each relay handed. It
//! stores nothing, keeps no place, and pushes nothing.
//!
//! **Such a read counts each proof that it sends** (§16). A relay
//! remembers the proofs of so many channels for one connection, held or
//! not, and looks at none beyond them. The read keeps back as many places
//! as the device has channels of its own that are not yet proved on the
//! connection, and a margin ([`left_proofs_kept_back`]); where it has no
//! room left it says so, and whoever asked has the connection to that
//! relay made again and reads on: a new connection starts with none
//! remembered.
//!
//! ## A read of a channel of its own, with places of its own
//!
//! Before a carried name is let go, the device reads the name's channel
//! at each relay (decision 2026-10-17 §4.2): [`DeviceEntries::own`] takes
//! such an asking up. It is a pull under leave, as a pass makes it,
//! within the pass's budget at each relay, each page through the one
//! door; but its places are its own, kept in memory under the read's ID,
//! and it marks nothing as sent. It reads round by round, as it is
//! asked, outside the database's lock.
//!
//! ## The pass of shared channels
//!
//! A shared channel (decision 2026-10-10 §8.4) has a pass of its own, at
//! each relay after the turn of the device's own channels there, through
//! doors of their own ([`Leave::shared`], [`Leave::share_pair`]), with no
//! show and no leave, on a device that stands applied with sync on. It
//! goes through the shared channels whose card names the relay by a key
//! that the device's configuration knows it by, and nothing else: at a
//! whole pass a proof of each, after every channel of the device's own,
//! and pages in turn; at every pass a push of what waits. It counts its
//! requests against a counter of its own, the bytes a relay hands it
//! against a quarter of what a relay hands a connection, and what it
//! pushes against a quarter of what a device pushes, each beside the
//! device's whole count: so the device's own channels always have three
//! quarters. Nothing it is refused sets the status. A whole pass also
//! begins the reads again from the start that are due, and ends in steps
//! every take-out of shared entries that is begun.
//!
//! ## A channel read again from its start
//!
//! A device believes a relay in the place to go on from, and in what it
//! says it stored. So each whole pass has at most one channel of the
//! device's own, at each relay, read again there from its start, where that
//! was last begun a week ago or longer
//! ([`cordelia_api::at_relays::from_start`], decision 2026-10-04 §16). At
//! the end of any read from the start, what of the device's own the relay
//! said it stored and did not hand is sent there again, but for what
//! another device wrote over.
//!
//! ## What it keeps
//!
//! In its database, for each relay and channel: its place there, and how
//! far it has sent (`cordelia_storage::at_relays`). In memory, and gone
//! with the connection: which entry it showed whole there, and which
//! channels it proved there and when, as the relay remembers them. Where
//! channels that it no longer proves hold places there that another
//! channel needs, it has the connection made again
//! ([`DeviceEntries::make_again_where_full`], decision 2026-10-17 §4). In
//! memory, for as long as the node
//! runs: what a status reads, and how long a channel that found no room
//! at a relay is left before it is sent there again.

pub mod leave;
mod own_read;
pub mod reach;

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cordelia_api::adding::{self, Accepted, drop_old_hand_overs, write_over_dropped};
use cordelia_api::at_relays::from_start::{self, Handed};
use cordelia_api::at_relays::known::{self, Known, RelayId};
use cordelia_api::at_relays::{
    self, Answered, Batch, Found, Kind, Most, Own, Page, PageTaken, Places, Pushed, Sent, Stands,
    Which,
};
use cordelia_api::person::{PersonError, Shown};
use cordelia_api::sharing::{self, Became, OwnRelay};
use cordelia_api::state::{
    AppState, AtRelay, AtRelays, Came, CannotGoOn, DoorAsk, Holds, LeftAt, LeftPlace, LeftRead,
    NoRoom, ProvedBy, RefusedOf,
};
use cordelia_api::take::Taken;
use cordelia_api::{marks, members_read, secret_names, sender, shared_pass};
use cordelia_core::load::Kind as TakeKind;
use cordelia_core::lock::{LockWhole, take_as, taking};
use cordelia_core::protocol::{
    CARRY_TURN_BYTES, CHANNEL_PROOF_AGAIN_SECS, DEVICE_DELETE_SWEEP_INTERVAL_SECS,
    ENTRY_OVERHEAD_BYTES, ENTRY_PAGE_MAX_ENTRIES, ENTRY_WIRE_OVERHEAD_BYTES, MAX_CHANGE_HEADS,
    MAX_CHANNELS_PROVED_ON_A_CONNECTION, MAX_ITEM_BYTES, OUTBOX_BYTES_PER_MINUTE,
    OUTBOX_FLUSH_INTERVAL_SECS, OUTBOX_REFUSED_RETRY_MAX_SECS, PLACES_LET_GO_SHARE,
    PUSH_BYTES_PER_PEER_PER_MINUTE, RELAY_ENTRY_PULL_PAGES, RELAY_READS_SHORT_SECS,
    SECRETS_ASK_AGAIN_SECS, SHARED_BYTES_PER_MINUTE, SHARED_PUSH_BYTES_PER_MINUTE,
    SHARES_ASK_MAX_SECS, SHOW_ANSWER_ROOM_BYTES, SMALL_PAGE_BYTES, entry_cost,
    left_proofs_kept_back,
};
use cordelia_crypto::entry::{CheckedEntry, Entry};
use cordelia_network::messages::{
    ChannelProve, EntryPull, EntryPush, EntryRefused, PushAnswer, ShowAnswer, WireMessage,
};
use cordelia_network::rate_limit::ByteCounter;
use cordelia_storage::acts::TypedKey;
use cordelia_storage::db::one_read;
use cordelia_storage::entries::{self, Outcome};
use cordelia_storage::person::State;
use cordelia_storage::relay::{Mark, NO_MARK};
use rusqlite::Connection;

pub use leave::{
    Asked, Clock, KeyChannelRead, Leave, LeftPage, LeftRefused, Link, LinkId, NoLeave, PairRead,
    Refused, SharePairRead, SharedAsk, SharedDone, SharedRefused,
};
pub use reach::{Reach, Said};

/// How long no whole pass has read everything at a relay, nor brought
/// anything new from it, before the status says so (decision 2026-10-19 §4,
/// rule 15). And how long a read of a channel from its start keeps another
/// from being begun at that relay.
const READS_SHORT: Duration = Duration::from_secs(RELAY_READS_SHORT_SECS);

/// How long each relay is read in one asking for shares, over every key of
/// it (decision 2026-10-10 §3.3).
const SHARES_ASK_MAX: Duration = Duration::from_secs(SHARES_ASK_MAX_SECS);

/// How long each relay was read for in one asking for shares.
type AskedFor = HashMap<LinkId, Duration>;

/// How long a proof stands before the channel's key is proved again on a
/// connection that lasts.
const PROOF_AGAIN: Duration = Duration::from_secs(CHANNEL_PROOF_AGAIN_SECS);

/// How long the names of the person's secrets are left alone at a relay that
/// holds none ([`DeviceEntries::leaves_secrets_alone`]).
const SECRETS_ASK_AGAIN: Duration = Duration::from_secs(SECRETS_ASK_AGAIN_SECS);

/// The most shows on one connection in one round (decision 2026-10-24
/// (removal), rule 18): a short show and a whole show for each of the
/// eight heads a relay can hand, and a show of each of the seven heads the
/// device sets aside. Derived: three times MAX_CHANGE_HEADS, less one.
const SHOWS_IN_A_PASS: usize = 3 * MAX_CHANGE_HEADS - 1;

/// What a read through the door for a carry is said to have ended with
/// where it asked the relay nothing: the relay has refused for now as
/// many requests within BAN_WINDOW_SECS as the device gives one
/// ([`DeviceEntries::asks_after_refusals`]).
const AT_ITS_COUNT: &str =
    "the relay refused too many requests. This device asks it nothing more for a while.";

/// How long a read through the door for a carry waits before it asks
/// again, where the device has taken from the relay what it takes in a
/// minute, or has asked what it asks in one.
const LEFT_ROOM_WAIT: Duration = Duration::from_secs(OUTBOX_FLUSH_INTERVAL_SECS);

/// Lock a mutex, also one whose holder panicked: what it guards is whole
/// after any one step.
fn lock<L: LockWhole + ?Sized>(mutex: &L) -> L::Guard<'_> {
    mutex.lock_whole()
}

/// A relay that the device is set up with: what its configuration calls
/// it, the key the configuration gives it where it gives one, and the
/// connection to it where there is one.
#[derive(Debug, Clone)]
pub struct Relay {
    pub name: String,
    pub key: Option<[u8; 32]>,
    pub link: Option<Link>,
}

impl Relay {
    /// The relay by its name and key together, as what is known of it is
    /// kept (decision 2026-10-19 §1).
    pub fn id(&self) -> RelayId {
        RelayId {
            name: self.name.clone(),
            key: self.key,
        }
    }
}

/// One relay's turn: one pass at a time holds it, and whether a whole
/// pass holds it or waits for it is known.
#[derive(Debug, Default)]
struct Turn {
    held: tokio::sync::Mutex<()>,
    whole: AtomicBool,
}

/// A whole pass's claim on a relay's [`Turn`], from before it waits until
/// it lets the turn go: the flag is cleared when the claim is dropped,
/// whether the pass held the turn or was dropped while it waited.
struct WholeClaim<'a>(&'a AtomicBool);

impl Drop for WholeClaim<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// A hold of a relay's [`Turn`], for as long as it is not dropped. The
/// turn is let go before a whole pass's claim, so that no second whole
/// pass finds the claim gone while the first still holds the turn.
struct TurnHeld<'a> {
    _held: tokio::sync::MutexGuard<'a, ()>,
    _whole: Option<WholeClaim<'a>>,
}

impl Turn {
    /// Take the turn for a pass of `kind`, or `None` where the pass does
    /// nothing at this relay. A pass that sends does nothing where another
    /// pass holds the turn. A whole pass does nothing where another whole
    /// pass holds it or waits for it: that one will show and pull, and a
    /// second would only do it again. Otherwise a whole pass claims the
    /// turn first and then waits for the turn of a pass that sends, which
    /// is short: the node's two timers fire in step, the send's every 2 s
    /// and the fetch's every 10 s, a few milliseconds apart, and a whole
    /// pass that gave way to a send once gave way at every fetch after
    /// it, and never showed or pulled again.
    async fn take(&self, kind: Pass) -> Option<TurnHeld<'_>> {
        if kind != Pass::Whole {
            let held = self.held.try_lock().ok()?;
            return Some(TurnHeld {
                _held: held,
                _whole: None,
            });
        }
        if self.whole.swap(true, Ordering::AcqRel) {
            return None;
        }
        // Built before the wait, so that a pass dropped while it waits
        // leaves the turn unclaimed.
        let claim = WholeClaim(&self.whole);
        let held = match self.held.try_lock() {
            Ok(held) => held,
            Err(_) => self.held.lock().await,
        };
        Some(TurnHeld {
            _held: held,
            _whole: Some(claim),
        })
    }
}

/// The turn of each kind of asking, by its kind and the relay's name.
type AskingNow = HashMap<(Asking, String), Arc<tokio::sync::Mutex<()>>>;

/// What a whole pass asks its relays for beside its turns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Asking {
    /// What the device of a typed key hands over, at one relay.
    HandOver,
    /// ML-KEM keys, this device's own among them, at one relay.
    KemKeys,
    /// The shares of the keys typed for a channel, at relay after relay.
    Shares,
    /// The shares of the keys that a repository's list names, as above.
    ListedShares,
}

/// Which pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pass {
    /// Show, prove, pull and push: as often as the node fetches.
    Whole,
    /// Push what waits: at a publish, and at whatever else was written.
    Send,
    /// [`Pass::Send`], by the node's timer, as often as the node sends:
    /// it ends before its turns where nothing can wait ([`Settled`]).
    Timer,
}

/// What a pass that found nothing to send found, for the timer's passes
/// after it: SQLite's count of the rows changed on the node's connection,
/// read before the pass's turns, and the connections it had to relays.
///
/// **While both are as they were, a pass by the timer ends before its
/// turns.** The pass found nothing to send at any relay and nothing in its
/// way there ([`Read::quiet`]), and nothing was written since. So this can
/// only hold a sending pass back, and never cause one. A miss costs one
/// whole pass's wait: that pass asks nothing here, and runs every
/// REALTIME_SYNC_INTERVAL_SECS.
///
/// The count sees every writer, with no word from it: the sync cycle gives
/// none for what it publishes. A pass that a writer asks for
/// ([`Pass::Send`]) does not ask here either.
///
/// What comes to be due by the clock alone, with nothing written:
///
/// - What was in the way at that pass, which then is not quiet: the wait
///   after a relay's refusal for room, the minute's bytes and requests, a
///   relay that does not answer, a channel that a whole pass could not
///   prove. And a change to the person's devices that this device had not
///   dealt with (decision 2026-12-24 (no clean break), rule 9): dealing with
///   it writes as a rule, and not where only the memory held it
///   ([`DeviceEntries::try_again`]).
/// - What only a whole pass finds, within its interval: a list of the
///   messages channel that a bound or a mark leaves by its age, and what is
///   written again once the wait for a first fetch is over.
#[derive(Debug, PartialEq, Eq)]
struct Settled {
    rows: u64,
    links: HashSet<LinkId>,
}

/// What a device has asked of one relay since the node started, for a
/// status and for tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Counts {
    /// Shows of the whole entry that were answered.
    pub whole_shows: u64,
    /// Shows in short that were answered.
    pub short_shows: u64,
    /// The bytes of the shows that were answered.
    pub shown_bytes: u64,
    /// Proofs that were answered.
    pub proofs: u64,
    /// Pages that were taken.
    pub pages: u64,
    /// Entries of those pages.
    pub pulled: u64,
    /// Pushes that were answered.
    pub pushes: u64,
    /// Entries of those pushes.
    pub pushed: u64,
}

/// What the shared pass has asked of one relay since the node started
/// (decision 2026-10-10 §8.4), for tests: its own, apart from [`Counts`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SharedCounts {
    /// Proofs of shared channels that were answered.
    pub proofs: u64,
    /// Pages of shared channels that were taken.
    pub pages: u64,
    /// Entries of those pages.
    pub pulled: u64,
    /// What the relay handed in those pages, as it counts it.
    pub handed: u64,
    /// Pushes that were answered.
    pub pushes: u64,
    /// Entries of those pushes.
    pub pushed: u64,
    /// Entries of those pushes that the relay refused for room or for the
    /// address's allowance: they wait for a later pass.
    pub refused: u64,
    /// Requests the shared pass did not ask, its counter being spent.
    pub asked_enough: u64,
}

/// Where a pass asks: a connection to a relay, and what the change entry
/// was named by that the device kept when the pass read its channels.
struct At<'a> {
    link: &'a Link,
    under: [u8; 32],
    /// Whether each request is held to the relay's count of refusals for
    /// now ([`DeviceEntries::asks_after_refusals`]): a read's are, and a
    /// pass's are not.
    gated: bool,
    /// Whether the device is closed, and pushes through the one door of a
    /// closed device the deletes it wrote over hand-overs, and nothing else
    /// ([`Leave::withdraw`], decision 2026-10-24 (removal), rule 10).
    closed: bool,
}

/// The relays of `relays` by their keys, where every one is connected
/// and they are as many as the node said it is configured with
/// (`configured`): what [`DeviceEntries`] forgets by, drops what every
/// relay took by, and says it has sent what it carried by. `None`
/// otherwise: then nothing is forgotten, dropped or said. A relay that
/// another key answers for at its address is given with no connection
/// (decision 2026-10-17 §1), so while it fails this is `None`. **The keys
/// are counted once each:** one connection that serves two relays, as two
/// names given no key at one address are served, is one relay that holds
/// what it took, never two, so this is `None` then too.
pub fn every_relay_by_key(relays: &[Relay], configured: Option<usize>) -> Option<Vec<[u8; 32]>> {
    let set_up: Option<Vec<[u8; 32]>> = relays
        .iter()
        .map(|relay| {
            let link = relay.link.as_ref().filter(|link| link.is_open())?;
            Some(link.relay().0)
        })
        .collect();
    let distinct = |keys: &Vec<[u8; 32]>| {
        let mut each = keys.clone();
        each.sort_unstable();
        each.dedup();
        each.len() == keys.len()
    };
    set_up.filter(|keys| Some(keys.len()) == configured && distinct(keys))
}

/// What became of one step of a relay's pass.
enum Step {
    /// It was done, and this is whether nothing is left of it to do:
    /// the channel is read to its end, or everything was sent.
    Done(bool),
    /// The relay's pass ends here: there is no leave that a show gives
    /// back, or the relay did not answer.
    Stop,
}

/// What is kept of one connection, and gone with it.
#[derive(Default)]
struct OfLink {
    /// The change entries that were shown whole on it, or that the relay
    /// handed whole there, by what each is named by: only those may be
    /// shown in short (decision 2026-10-24 (removal), rule 16). At most
    /// twice MAX_CHANGE_HEADS, as a relay of this version remembers them.
    known_whole: VecDeque<[u8; 32]>,
    /// The heads set aside that the relay answered with another entry on
    /// it: none is shown there again (rule 18).
    not_again: HashSet<[u8; 32]>,
    /// The channels whose keys were proved on it, and when: those of the
    /// device's own, and those that were read as channels of a generation
    /// that was left, each from the moment its proof is sent. It is what
    /// the relay remembers for the connection, or more.
    proved: HashMap<[u8; 32], Instant>,
    /// Of those, the channels whose proof was answered no, by a relay
    /// that does not hold the channel, where whoever proved it did not act
    /// on that: a read with places of its own (decision 2026-10-17 §4.2).
    /// A pass proves such a channel again, and acts on the answer: the
    /// relay is sent the channel from the start.
    no_unheeded: HashSet<[u8; 32]>,
    /// When the channels of the names that the personal channel lists
    /// were last proved on it, all of them.
    listed_proved: Option<Instant>,
    /// When the names of the person's secrets were last pulled on it
    /// ([`DeviceEntries::leaves_secrets_alone`]).
    secrets_pulled: Option<Instant>,
    /// Whether the node was asked to make it again, because channels that
    /// the device no longer proves hold places there that its own need
    /// ([`DeviceEntries::make_again_where_full`]), and what it answered.
    made_again: Option<MadeAgain>,
    /// Whether a channel that is none of the device's own found no place
    /// on it: a shared channel, a share's pair channel or a key channel.
    no_place: bool,
    /// Whether the relay answered that it holds this device's signed
    /// ML-KEM key in its key channel (decision 2026-12-16 (post-quantum
    /// seals), rule 7): it is pushed on each connection until it does.
    kem_held: bool,
}

impl OfLink {
    /// Whether `channel`, none of the device's own, has a place among the
    /// `most` proofs of the connection, beside one for each of `own`, the
    /// device's own channels. Where it has none, that is kept
    /// ([`Self::no_place`]).
    fn has_place_beside(&mut self, own: &[[u8; 32]], channel: &[u8; 32], most: usize) -> bool {
        let own_not_proved = own.iter().filter(|own| !self.proved.contains_key(*own));
        let has =
            self.proved.contains_key(channel) || self.proved.len() + own_not_proved.count() < most;
        self.no_place |= !has;
        has
    }
}

/// A connection that the device asked the node to make again (decision
/// 2026-10-17 §4).
struct MadeAgain {
    /// Whether a channel of the device's memory had no place there: else
    /// the messages channel alone, or one that is none of its own.
    memory: bool,
    /// The node's answer, until it is read.
    answer: Option<tokio::sync::oneshot::Receiver<bool>>,
}

impl MadeAgain {
    /// What a pass makes of the connection while it is being made again.
    fn remade(&self) -> Remade {
        match self.memory {
            true => Remade::Memory,
            false => Remade::Messages,
        }
    }
}

/// Whether a connection is being made again, and for what (decision
/// 2026-10-17 §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Remade {
    /// It is not.
    No,
    /// It is, for a channel of the device's memory that has no place
    /// there: the pass at this relay ends, and is short.
    Memory,
    /// It is, for the messages channel alone, or for a channel that is
    /// none of the device's own: the pass is not ended for it. It passes
    /// the messages channel over where that has no place, which makes no
    /// pass short (decision 2026-10-09 §2.1). The node closes the
    /// connection as soon as it is asked, and the pass at this relay is
    /// short where it had more to ask.
    Messages,
}

/// What is kept of one relay, by its name, for as long as the node runs.
#[derive(Default)]
struct OfRelay {
    /// Whether it holds the entry named so, as it last answered a show of
    /// that entry.
    holds: Option<([u8; 32], bool)>,
    /// Its last refusal for room, with the pass it was in: the personal
    /// channel's refusal is kept over another's in one pass (decision
    /// 2026-10-19 §2, rule 6).
    no_room: Option<(NoRoom, u64)>,
    /// How many passes have begun there since the node started.
    passes: u64,
    /// The entries of the device's own that it said it holds in another
    /// form, each by its channel and its place in the store's own order.
    /// What a status says is how many of them the store still holds
    /// (§16): one goes when the file's next edit is above both.
    another_form: HashSet<([u8; 32], i64)>,
    /// The entry whose show last got no leave there, by what it is named
    /// by, how often in a row, and when it is shown there again.
    show_left: Option<([u8; 32], LeftFor)>,
    /// Why the device refuses the entry that the relay last answered a
    /// show with, where it does.
    refuses: Option<String>,
    /// Why it lacks the entry named in `holds`, by the latest answer in
    /// which it said so (decision 2026-10-19 §1): none once it holds it.
    lacks_for: Option<cordelia_api::state::LacksFor>,
    counts: Counts,
    /// What was pushed to it in the last minute: a device paces itself,
    /// so that it is never the one refused for going over.
    sent: Option<ByteCounter>,
    /// What it handed in pages in the last minute: a device takes from
    /// one relay no more than a relay may hand a connection.
    taken: Option<ByteCounter>,
    /// Of that, what it handed the shared pass: a quarter of what a relay
    /// may hand a connection (decision 2026-10-10 §8.4).
    shared_taken: Option<ByteCounter>,
    /// Of what was pushed to it, what the shared pass pushed: a quarter of
    /// what a device pushes (§8.4).
    shared_sent: Option<ByteCounter>,
    /// The shared channel at which the next pass begins its pages here:
    /// where the last one stopped (§8.4, channels in turn).
    shared_next: Option<[u8; 32]>,
    /// The shared channel at which the next pass begins its pushes here:
    /// the one after the channel that last pushed (§8.4, channels in turn).
    shared_push_next: Option<[u8; 32]>,
    shared: SharedCounts,
    /// Since when its whole passes have been short, with nothing new from
    /// it, one after another (decision 2026-10-19 §4, rule 15). None where
    /// the last one was not.
    short: Option<Short>,
}

/// The whole passes at a relay that ended short and brought nothing new, one
/// after another (decision 2026-10-19 §4, rule 15).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Short {
    /// When the first of them ended, by the node's own clock and by the time
    /// of day.
    since: (Instant, i64),
    /// When the last of them ended.
    last: Instant,
}

impl Short {
    /// What is kept once a pass that is one of them ended at `now`. Where
    /// the last ended READS_SHORT ago or longer, this is the first again: a
    /// device that comes back after a night away counts nothing of the
    /// evening before.
    fn after(kept: Option<Short>, now: (Instant, i64)) -> Short {
        let since = kept
            .filter(|short| short.goes_on(now.0))
            .map_or(now, |short| short.since);
        Short { since, last: now.0 }
    }

    /// Whether the last of them ended less than READS_SHORT before `now`.
    fn goes_on(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.last) < READS_SHORT
    }

    /// Since when a status says so at `now`, by the time of day: where they
    /// go on, and have for READS_SHORT.
    fn said(&self, now: Instant) -> Option<i64> {
        let long = now.saturating_duration_since(self.since.0) >= READS_SHORT;
        (long && self.goes_on(now)).then_some(self.since.1)
    }
}

/// What a pass read of the channels of the device's own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Read {
    /// Every channel to its end, at every relay it is said of.
    all: bool,
    /// The personal channel to its end, at one of them at least. It is
    /// asked no more than that, also where another relay's turn applied a
    /// change since: the door that applies a change works the person's lists
    /// out in the same transaction (`cordelia_api::take`), and doing it
    /// again at the end of the pass finds the same.
    personal: bool,
    /// Something the store did not hold, of a channel that was not read to
    /// its end, the messages channel aside.
    new: bool,
    /// Nothing waits to be sent there, and nothing was in the way of it.
    quiet: bool,
    /// The pass ended before its turns ([`Settled`]).
    idle: bool,
}

impl Read {
    const NOTHING: Read = Read {
        all: false,
        personal: false,
        new: false,
        quiet: false,
        idle: false,
    };
    /// Of a device with no channel of its own to read.
    const ALL: Read = Read {
        all: true,
        personal: true,
        ..Read::NOTHING
    };
}

/// A channel that a relay is handing from its start.
struct FromStart {
    /// What it has handed so far.
    handed: Handed,
    /// When it began.
    began: Instant,
}

/// What became of the shows of one round at a relay.
#[derive(Default)]
struct Round {
    /// What the entry that was shown last is named by.
    entry: Option<[u8; 32]>,
    /// Whether the relay answered a show of the whole entry. A whole
    /// show whose stream was reset, or that timed out, was not answered.
    whole_answered: bool,
    /// Whether a show was made: an attempt at the relay (decision
    /// 2026-10-19 §1).
    shown: bool,
    /// Whether a show was answered: once the round has judged what it was
    /// answered, the relay is heard while the device wakes (decision
    /// 2026-10-24 (removal), rule 5).
    answered: bool,
    /// What the latest show that counts said: "show it whole" to a short
    /// show, and a short show not answered, are followed by a whole one,
    /// whose answer is what counts.
    said: Option<Said>,
}

/// A channel that found no room at a relay, or a show that got no leave
/// there: how often in a row, and when it is sent or made there again.
struct LeftFor {
    refusals: u32,
    until: Instant,
}

/// What a relay refused, for room, of one part of a channel (decision
/// 2026-10-04 §16).
struct Left {
    wait: LeftFor,
    /// Whether nothing of it is sent until the wait has gone by: the
    /// relay stopped there, at a channel it would not begin or at what
    /// was carried. Otherwise only what it refused waits, and what
    /// follows is still offered.
    all: bool,
}

/// A relay by its key, and a channel by its ID.
type There = ([u8; 32], [u8; 32]);

/// A relay by its key, a channel by its ID, and the part of it.
type Part = ([u8; 32], [u8; 32], Which);

/// A change that the device was answered with and has not dealt with: it
/// could not apply it (decision 2026-10-04 §4.2), or this version cannot read
/// it (decision 2026-12-24 (no clean break), rule 9). It is kept, whatever
/// becomes of the connection it came on, and in the store too
/// ([`cordelia_api::undealt`]), so that a restart does not forget it.
#[derive(Clone)]
struct NotDealtWith {
    /// The relay that answered with it, by its name, and the entry.
    change: cordelia_api::undealt::Undealt,
    how: How,
    /// Whether the store keeps it, or a change made after it. One that came
    /// while the store took no write is written down once it does
    /// ([`DeviceEntries::try_again`]).
    written_down: bool,
    /// Why the disk took no write of it, as the last try said: the store could
    /// not keep it, or could not apply it. A person makes room on the disk
    /// (decision 2026-12-25 (full disk), rule 3).
    disk_refuses: Option<String>,
}

/// Why the disk took no write of a change: `noted` is whether the store kept
/// it, and `how` how far the device came with it.
fn disk_refuses(noted: &Result<(), PersonError>, how: &How) -> Option<String> {
    let why = match (noted, how) {
        (Err(e), _) => e.to_string(),
        (Ok(()), How::Unapplied(why)) => why.clone(),
        _ => return None,
    };
    cordelia_api::undealt::is_of_the_disk(&why).then_some(why)
}

/// Why the node's first pass could not go on: what the device had not dealt
/// with when the node last ran does not read, or the store takes no write.
enum StoreFails {
    ToRead(String),
    ToWrite(String),
}

/// How far the device came with such a change.
#[derive(Clone, PartialEq, Eq)]
enum How {
    /// It was kept when the node last ran, and has not been tried since.
    Untried,
    /// This version cannot read it, and does not try it again: what comes
    /// after it, or a later version, ends it.
    Unread,
    /// It could not be applied, and why, as the last try said. It is tried
    /// again at each pass.
    Unapplied(String),
}

#[derive(Default)]
struct Kept {
    links: HashMap<LinkId, OfLink>,
    relays: HashMap<String, OfRelay>,
    /// What a relay refused for room, and when it is sent there again.
    left: HashMap<Part, Left>,
    /// The changes that the device was answered with and has not dealt with.
    not_dealt_with: Vec<NotDealtWith>,
    /// Why the store kept the first pass from going on, as the last one said.
    store_fails: Option<StoreFails>,
    /// When the device last swept its old deletes, by the time of day in
    /// seconds: none since the node started.
    swept_at: Option<i64>,
}

/// A device's side of its relays, for the channels of its own (see the
/// module's documentation).
pub struct DeviceEntries {
    state: Arc<AppState>,
    clock: Clock,
    leave: Leave,
    /// The most channels whose keys are proved on one connection: what a
    /// relay remembers for one.
    most_proved: usize,
    kept: Mutex<Kept>,
    /// While the device wakes, one pass at a time asks every relay first.
    waking: tokio::sync::Mutex<()>,
    /// The end of the wake for which a whole pass is asked, once the wait
    /// is over ([`Self::whole_pass_once_awake`]): one asking a wake.
    wake_asked: Mutex<Option<Instant>>,
    /// One turn at a time at each relay, by the relay's name.
    turns: Mutex<HashMap<String, Arc<Turn>>>,
    /// What each relay, by its key, has handed so far of each channel that
    /// it is handing from its start (decision 2026-10-04 §16). Taken with
    /// the database's lock held, and never the other way round.
    handed: Mutex<HashMap<There, FromStart>>,
    /// One asking of each kind at a time ([`Self::asks_alone`]), by its kind
    /// and the relay's name, or by none where it asks relay after relay.
    asking: Mutex<AskingNow>,
    /// One round at a time of a read of a channel of the device's own
    /// (decision 2026-10-17 §4.2).
    own_rounds: tokio::sync::Mutex<()>,
    /// Whether each relay can be reached, and its class (decision
    /// 2026-10-19 §1): shared with the dial loop and the lookups of names.
    reach: Arc<Reach>,
    /// The relays that the device is set up with, as the last pass was
    /// given them.
    set_up: Mutex<Vec<RelayId>>,
    /// Whether the start was noted in what is known of the relays
    /// ([`known::started`]): once a node runs, at its first pass.
    started: AtomicBool,
    /// Whether the leave counts the commits of the node's database
    /// ([`Leave::watch_commits`]): from the first pass, which is the first
    /// that can push.
    watching: AtomicBool,
    /// What the last pass that ran its turns found, where it found nothing
    /// to send.
    settled: Mutex<Option<Settled>>,
    /// What the passes found last of what decides whether the lists of a
    /// person's reads and of bounds are due (issue #221).
    lists_seen: Mutex<marks::ListsSeen>,
    /// Whether the lists that the store held from before step 20 are known
    /// to have been read: once they are, a pass asks no more.
    held_lists_read: AtomicBool,
    /// Whether the steps after the upgrade have run (decision 2026-12-19
    /// (one reset), rules 3 and 4): once they have, a pass asks no more.
    upgrade_steps_done: AtomicBool,
    /// One read at a time of the repositories' lists the device follows
    /// (decision 2026-11-06 (joining), rules 3 and 4).
    members_reading: Mutex<()>,
    /// Whether the changes that the store keeps as not dealt with were read
    /// from it: at the node's first pass, before anything is sent.
    not_dealt_with_read: AtomicBool,
}

impl Kept {
    /// Why the device sends nothing, where a change waits to be dealt with, or
    /// the store could not keep one (decision 2026-12-24 (no clean break), rule
    /// 9).
    fn held_back(&self) -> Option<CannotGoOn> {
        match &self.store_fails {
            Some(StoreFails::ToWrite(why)) => {
                return Some(CannotGoOn::TakesNoWrite { why: why.clone() });
            }
            // What it kept says which relay sent the change, and does not read.
            Some(StoreFails::ToRead(why)) => {
                return Some(CannotGoOn::NotApplied {
                    relay: "a relay".into(),
                    why: why.clone(),
                });
            }
            None => {}
        }
        // That comes first, whatever else is said of a change: with no room on
        // the disk, no other step helps.
        let refused = |one: &NotDealtWith| one.disk_refuses.clone();
        if let Some(why) = self.not_dealt_with.iter().find_map(refused) {
            return Some(CannotGoOn::TakesNoWrite { why });
        }
        self.not_dealt_with.first().map(|one| {
            let relay = one.change.relay.clone();
            match &one.how {
                How::Unapplied(why) => CannotGoOn::NotApplied {
                    relay,
                    why: why.clone(),
                },
                How::Unread | How::Untried => CannotGoOn::NotRead { relay },
            }
        })
    }
}

impl DeviceEntries {
    /// For the node whose state is `state`, reading the time from `clock`.
    pub fn new(state: Arc<AppState>, clock: Clock) -> Arc<Self> {
        Self::proving_at_most(state, clock, MAX_CHANNELS_PROVED_ON_A_CONNECTION)
    }

    /// [`Self::new`], for a node whose relays remember the proofs of
    /// `most_proved` channels for one connection, where that is fewer
    /// than a relay does: no more than that are proved on one.
    pub fn proving_at_most(state: Arc<AppState>, clock: Clock, most_proved: usize) -> Arc<Self> {
        let reach = Reach::new(clock.clone());
        Self::reaching(state, clock, most_proved, reach)
    }

    /// [`Self::proving_at_most`], with `reach` shared with the dial loop
    /// and the lookups of names.
    pub fn reaching(
        state: Arc<AppState>,
        clock: Clock,
        most_proved: usize,
        reach: Arc<Reach>,
    ) -> Arc<Self> {
        let counts = state.load.device.clone();
        let leave = Leave::new(clock.clone())
            .counting(counts)
            .reading_dials_in(Arc::clone(&reach));
        // Nothing is sent before the first pass has read which changes this
        // device had not dealt with when the node last ran
        // ([`Self::try_again`]).
        leave.could_not_apply(true);
        Arc::new(Self {
            state,
            leave,
            watching: AtomicBool::new(false),
            clock,
            most_proved: most_proved.min(MAX_CHANNELS_PROVED_ON_A_CONNECTION),
            kept: Mutex::default(),
            waking: tokio::sync::Mutex::new(()),
            wake_asked: Mutex::default(),
            turns: Mutex::default(),
            handed: Mutex::default(),
            asking: Mutex::default(),
            own_rounds: tokio::sync::Mutex::new(()),
            reach,
            set_up: Mutex::default(),
            started: AtomicBool::new(false),
            settled: Mutex::default(),
            lists_seen: Mutex::default(),
            held_lists_read: AtomicBool::new(false),
            upgrade_steps_done: AtomicBool::new(false),
            members_reading: Mutex::default(),
            not_dealt_with_read: AtomicBool::new(false),
        })
    }

    /// Whether each relay can be reached, and its class.
    pub fn reach(&self) -> &Arc<Reach> {
        &self.reach
    }

    /// The leave to use each connection.
    pub fn leave(&self) -> &Leave {
        &self.leave
    }

    /// What the shared pass has asked of the relay called `relay` since
    /// the node started.
    pub fn shared_counts(&self, relay: &str) -> SharedCounts {
        lock(&self.kept)
            .relays
            .get(relay)
            .map(|of| of.shared)
            .unwrap_or_default()
    }

    /// What the relay called `relay` handed the device in pages in the last
    /// minute, and what the device pushed to it, as each is counted: the
    /// device's whole counts, what the shared pass took and pushed among
    /// them (decision 2026-10-10 §8.4). For tests and a status.
    pub fn in_the_last_minute(&self, relay: &str) -> (u64, u64) {
        let mut kept = lock(&self.kept);
        let of = kept.relays.entry(relay.to_string()).or_default();
        (taken_from(of).total(), paced(of).total())
    }

    /// What the device has asked of the relay called `relay` since the
    /// node started.
    pub fn counts(&self, relay: &str) -> Counts {
        lock(&self.kept)
            .relays
            .get(relay)
            .map(|of| of.counts)
            .unwrap_or_default()
    }

    /// Make one pass over `relays`: every relay that the device is set up
    /// with, each with its connection where there is one.
    ///
    /// Each relay has its turn, and the turns run beside one another: it
    /// comes back when each has ended. A relay at which a turn of an
    /// earlier pass is still running is left out of this one, and no
    /// other relay waits for it, except that a whole pass behind a pass
    /// that sends waits for its turn ([`Turn::take`]).
    ///
    /// The whole pass also asks each relay for what the device of a key
    /// typed at `cordelia accept` hands over, beside everything else and
    /// whatever state the device is in ([`Self::asks_for_a_hand_over`]).
    /// A whole pass is counted as it begins and as it ends, for a
    /// command that waits for one ([`cordelia_api::state::OwnChannels`]).
    ///
    /// **A node that is held up makes no pass** (decision 2026-10-04
    /// §10.1): nothing is shown, asked, sent or taken, of either kind of
    /// pass, until it is held up no longer.
    pub async fn pass(self: &Arc<Self>, relays: &[Relay], kind: Pass) {
        // Each take of the lock in a pass is of a pass (decision
        // 2026-10-22 §1.1, rule 4).
        take_as(TakeKind::Pass, self.passing(relays, kind)).await
    }

    /// [`Self::pass`], whose takes of the lock are said as its own.
    async fn passing(self: &Arc<Self>, relays: &[Relay], kind: Pass) {
        if self.state.held.why().is_some() {
            return;
        }
        // A push open at the commit after which the device may use the
        // connection no more is reset (decision 2026-10-24 (removal), rule
        // 5): from the first pass, which is the first that can push, the
        // commits of the node's database are counted.
        if !self.watching.swap(true, Ordering::SeqCst) {
            self.leave.watch_commits(&lock(&self.state.db));
        }
        let whole = kind == Pass::Whole;
        let number = whole.then(|| self.state.own_channels.whole_pass_begins());
        if let Some(number) = number {
            tracing::debug!(number, "a whole pass begins");
        }
        if whole {
            // Off the runtime's threads: a take-out of many keys is many
            // steps, each a short hold of the lock, and the turns wait for
            // them all. Its takes of the lock are of the pass.
            let engine = Arc::clone(self);
            let before = tokio::task::spawn_blocking(move || {
                let _pass = taking(TakeKind::Pass);
                engine.shared_before_turns();
            });
            if let Err(e) = before.await {
                tracing::warn!(error = %e, "the shared channels' work before a pass failed");
            }
        }
        let links: Vec<&Link> = relays
            .iter()
            .filter_map(|relay| relay.link.as_ref())
            .filter(|link| link.is_open())
            .collect();
        let mut asking = tokio::task::JoinSet::new();
        if whole {
            // This device's ML-KEM key at each relay, and the keys of others
            // it wants (decision 2026-12-16 (post-quantum seals), rules 7
            // and 9): on any device, one that follows no phrase among them.
            for link in &links {
                let (engine, link) = (Arc::clone(self), (*link).clone());
                asking.spawn(take_as(TakeKind::Pass, async move {
                    engine.kem_keys_at(&link).await
                }));
            }
            let at_a_pass = cordelia_api::kem::at_a_whole_pass(
                &lock(&self.state.db),
                &self.state.identity,
                self.unix(),
            );
            match at_a_pass {
                Ok(true) => self.state.own_channels.written(),
                Ok(false) => {}
                Err(e) => tracing::debug!(error = %e, "could not write this device's ML-KEM key"),
            }
            let typed = adding::key_that_reads(&lock(&self.state.db), self.unix());
            if let Ok(Some(typed)) = typed {
                for link in &links {
                    let (engine, link, typed) = (Arc::clone(self), (*link).clone(), typed.clone());
                    // A task of its own takes the lock as the pass does
                    // (decision 2026-10-22 §1.1, rule 4), and so below.
                    asking.spawn(take_as(TakeKind::Pass, async move {
                        engine.asks_for_a_hand_over(&link, &typed).await
                    }));
                }
            }
            // The keys typed for a channel are read at every relay of the
            // device's own by key, one after another, so that the shares
            // found at each are judged together (decision 2026-10-10 §3.2).
            let typed = sharing::keys_that_read(&lock(&self.state.db), self.unix());
            let typed = typed.unwrap_or_default();
            if !typed.is_empty() {
                let engine = Arc::clone(self);
                let links: Vec<Link> = links.iter().map(|link| (*link).clone()).collect();
                asking.spawn(take_as(TakeKind::Pass, async move {
                    engine.asks_for_shares(&links, &typed).await
                }));
            }
            // So are the keys the node typed at a read of a repository's
            // list, once after each read (decision 2026-11-06 (joining),
            // rule 4.4).
            let reached: Vec<[u8; 32]> = links
                .iter()
                .filter(|link| self.is_own_by_key(link))
                .map(|link| link.relay().0)
                .collect();
            let listed = members_read::to_ask(&lock(&self.state.db), &reached, self.unix());
            let listed = listed.unwrap_or_default();
            if !listed.is_empty() {
                let engine = Arc::clone(self);
                let links: Vec<Link> = links.iter().map(|link| (*link).clone()).collect();
                asking.spawn(take_as(TakeKind::Pass, async move {
                    engine.asks_for_listed_shares(&links, &listed).await
                }));
            }
        }
        let read = self.pass_at(relays, &links, kind, number).await;
        if read.idle {
            return;
        }
        // Where at least one relay handed the personal channel to its end,
        // the device works out the person's lists of shared channels again,
        // and writes its own where it differs (decision 2026-10-10 §3.4,
        // "what a device writes"). One is enough: the lists are worked out
        // from all that the device holds, whichever relay handed it, so a
        // relay that never lets a read finish keeps nothing from it that
        // another handed.
        if whole && (read.all || read.personal) {
            let now = self.unix();
            let followed = cordelia_api::lists::fetched_whole(
                &lock(&self.state.db),
                &self.state.identity,
                now,
            );
            match &followed {
                Ok(true) => self.state.own_channels.written(),
                Ok(false) => {}
                Err(e) => tracing::debug!(error = %e, "could not work the shared lists out"),
            }
            // Only with every channel of its own read to its end at each
            // relay reached, and the lists worked out under the change
            // applied: a reset by another device of the person's is
            // followed, and is not made twice. One relay is not enough
            // here: another may hold the reset that it lacks.
            if followed.is_ok() && read.all {
                self.shared_once_after_the_upgrade();
                self.shared_reset_after_the_switch();
            }
        }
        self.say_no_place(&links);
        self.taken_everywhere(relays);
        let mut taken = false;
        while let Some(done) = asking.join_next().await {
            taken |= done.unwrap_or(false);
        }
        // The device stands elsewhere than the pass found it: it says so
        // now, and makes its next pass at once, under what it was
        // handed.
        if taken {
            let stands = at_relays::stands(&lock(&self.state.db));
            if let Ok(stands) = stands {
                self.say(relays, stands);
            }
            self.state.own_channels.ask_whole();
        }
        if let Some(number) = number {
            // A whole pass that did not read every channel to its end,
            // at every relay it reached, says so before it ends: a
            // command that waited for it has not been fetched everything
            // (decision 2026-10-04 §7.1, step 1).
            if !read.all {
                self.state.own_channels.whole_pass_was_short(number);
            }
            self.state.own_channels.whole_pass_ended(number);
        }
    }

    /// Take up what a command's work asked through the door for a carry
    /// (decision 2026-10-04 §7.3, §9), and answer it. `relays` is every
    /// relay that the device is set up with, each with its connection
    /// where there is one.
    ///
    /// - **The sessions:** each relay by its name, with the value of the
    ///   session of its connection, which a proof for that connection is
    ///   made over. A command that was typed the phrase makes its proofs
    ///   with these, in its own process.
    /// - **A read:** the channel is read at every relay beside one
    ///   another, each through the one door ([`Self::read_left`]), and
    ///   each relay is answered for by its name: one that is not
    ///   connected as that. Where the asking names relays, it is read at
    ///   those alone. At a relay that it gives a place for, the read goes
    ///   on from that place (decision 2026-10-17 §3.2).
    /// - **A connection to be made again** is the node's own to make: it
    ///   holds the connections. Asked here, it is answered with no.
    ///
    /// **A node that is held up reads nothing** (decision 2026-10-04
    /// §10.1): every relay is answered for as not read.
    pub async fn door(self: &Arc<Self>, relays: &[Relay], ask: DoorAsk) {
        // What it asks of the relays is a pass's kind of take of the lock
        // (decision 2026-10-22 §1.1, rule 4).
        take_as(TakeKind::Pass, self.through_the_door(relays, ask)).await
    }

    /// [`Self::door`], whose takes of the lock are said as its own.
    async fn through_the_door(self: &Arc<Self>, relays: &[Relay], ask: DoorAsk) {
        let open = |relay: &Relay| relay.link.clone().filter(|link| link.is_open());
        match ask {
            DoorAsk::Sessions { answer } => {
                let sessions = relays
                    .iter()
                    .map(|relay| (relay.name.clone(), open(relay).and_then(|l| l.session())))
                    .collect();
                let _ = answer.send(sessions);
            }
            DoorAsk::Remake { answer, .. } => {
                let _ = answer.send(false);
            }
            DoorAsk::Read {
                channel,
                by,
                only,
                from,
                one_turn,
                until,
                answer,
            } => {
                let held_up = self.state.held.why().is_some();
                let own = self.state.identity.public_key();
                let mut reads = tokio::task::JoinSet::new();
                let mut read: Vec<LeftAt> = Vec::new();
                let asked_of = |relay: &&Relay| {
                    let only = only.as_ref();
                    only.is_none_or(|only| only.contains(&relay.name))
                };
                for relay in relays.iter().filter(asked_of) {
                    let name = relay.name.clone();
                    let Some(link) = open(relay) else {
                        let read_as = LeftRead::NotReached;
                        read.push(LeftAt {
                            relay: name,
                            read: read_as,
                            key: None,
                            out_of_time: false,
                            away: false,
                        });
                        continue;
                    };
                    // The key of the connection that it is read on.
                    let key = Some(link.relay().0);
                    if held_up {
                        let read_as = LeftRead::NotRead("the node cannot go on".into());
                        read.push(LeftAt {
                            relay: name,
                            read: read_as,
                            key,
                            out_of_time: false,
                            away: false,
                        });
                        continue;
                    }
                    // The proof for this connection: made here where the
                    // node holds the channel's secret, and otherwise the
                    // one that was made for this relay, over the value
                    // of this very connection's session (§16). A proof
                    // that was made over another session holds nowhere
                    // now, and is not sent: the relay would answer it as
                    // it answers for a channel that it does not hold.
                    let session = link.session();
                    let (proof, read_as) = match &by {
                        ProvedBy::Secret(secret) => {
                            let made = session.and_then(|session| {
                                cordelia_crypto::proof::make(secret, &session, &own).ok()
                            });
                            let none = LeftRead::NotRead("no proof for this connection".into());
                            (made, none)
                        }
                        ProvedBy::Proofs(proofs) => {
                            let made = proofs
                                .iter()
                                .find(|made| made.relay == name && Some(made.session) == session);
                            (made.map(|made| made.proof), LeftRead::Changed)
                        }
                    };
                    let Some(proof) = proof else {
                        read.push(LeftAt {
                            relay: name,
                            read: read_as,
                            key,
                            out_of_time: false,
                            away: false,
                        });
                        continue;
                    };
                    let engine = Arc::clone(self);
                    let place = from.get(&name).copied().unwrap_or(LeftPlace::START);
                    reads.spawn(take_as(TakeKind::Pass, async move {
                        let read = engine
                            .read_left(&link, &channel, &proof, place, one_turn, until)
                            .await;
                        LeftAt {
                            relay: name,
                            read,
                            key,
                            out_of_time: false,
                            away: false,
                        }
                    }));
                }
                while let Some(done) = reads.join_next().await {
                    if let Ok(done) = done {
                        read.push(done);
                    }
                }
                // In the order of the relays that the device is set up
                // with.
                let place = |at: &LeftAt| relays.iter().position(|relay| relay.name == at.relay);
                read.sort_by_key(place);
                let _ = answer.send(read);
            }
        }
    }

    /// Read the channel whose ID is `channel` at the relay at `link`,
    /// from the place `from`, through the one door for a carry
    /// ([`Leave::left`]): the proof once, and then page after page until
    /// a page holds nothing, until a page does not move the place, or
    /// until `until`.
    ///
    /// **A read says the place it reached** (decision 2026-10-17 §3.2):
    /// the place it would ask from next, which a later read is asked
    /// from to go on where this one stopped. From [`LeftPlace::START`] it
    /// reads from the channel's start. A relay that holds the channel
    /// under another mark than `from`'s reads it from the start, and the
    /// place it hands is under the mark it has now.
    ///
    /// **With `one_turn` it stops, in part, with the page that brings what
    /// the relay handed to CARRY_TURN_BYTES** (decision 2026-10-17
    /// (recovery), rule 14.2): the next channel has its turn there then,
    /// and this one goes on from its place at its next. What it handed is
    /// counted as the minute counts it ([`counted_as_handed`]), so that no
    /// channel takes more of the minute by being of many short entries.
    ///
    /// **A page of which nothing is an entry of the channel, though the
    /// relay handed something, is not the channel's end:** what the
    /// relay holds beyond it is not known. The reading stops there, and
    /// the channel is said to be read in part, not whole.
    ///
    /// **What the device takes from one relay in a minute is bounded
    /// here as in a pass** ([`Self::room_to_take`]): where the minute is
    /// used up it waits for room, and a relay is never asked for more
    /// than it may hand a connection. **A pull that the relay refuses for
    /// now, on a connection that is still open, is waited out the same
    /// way** (decision 2026-10-17 §3.2): the relay counts the answers to
    /// shows in its minute, which the device does not see, and a refusal
    /// for room is not the end of what it will hand. **But only within a
    /// minute of the last page the relay handed, or of the read's start,
    /// and only while the relay is below its count of refusals for now**
    /// ([`Self::asks_again_after_a_refusal`]), as a read of the device's
    /// own channel asks again: within its minute a relay has room again,
    /// and it resets with the same code a request over its rates, which it
    /// counts as a breach. Otherwise the read ends there in part. And **a
    /// relay at its count is asked nothing at all**
    /// ([`Self::asks_after_refusals`]): before each step of the read, the
    /// read looks, and the door holds its pull to the count again as it
    /// goes out ([`Leave::left`]); where the relay is at its count the read
    /// ends with what it had, or says that the relay was not read. A
    /// channel that is not read to its end by `until` is handed back as
    /// that.
    ///
    /// **The proof is counted from the moment it is sent, whatever the
    /// relay answers** (decision 2026-10-04 §16): a relay remembers every
    /// proof that holds, of a channel it holds or not. And it is sent
    /// only where the connection has room for it beyond what the
    /// device's own channels still need there ([`Self::room_for_left`]):
    /// where it has none, nothing is asked of the relay, and the read
    /// says so.
    async fn read_left(
        &self,
        link: &Link,
        channel: &[u8; 32],
        proof: &[u8; 64],
        from: LeftPlace,
        one_turn: bool,
        until: Instant,
    ) -> LeftRead {
        let mut place = (from.mark, from.next);
        let reached = |(mark, next): (Mark, u64)| LeftPlace { mark, next };
        let mut read: Vec<Vec<u8>> = Vec::new();
        let mut proved = false;
        let mut in_the_turn = 0u64;
        // When the relay last handed a page, or the read began.
        let mut paged = self.clock.now();
        loop {
            if Instant::now() >= until {
                return LeftRead::Read {
                    entries: read,
                    whole: false,
                    reached: reached(place),
                };
            }
            if !self.room_to_take(link) {
                tokio::time::sleep(LEFT_ROOM_WAIT).await;
                continue;
            }
            // A relay at its count of refusals for now is asked nothing:
            // one more may be the breach that has it cut off the address.
            if !self.asks_after_refusals(link) {
                return match read.is_empty() && !proved {
                    true => LeftRead::NotRead(AT_ITS_COUNT.into()),
                    false => LeftRead::Read {
                        entries: read,
                        whole: false,
                        reached: reached(place),
                    },
                };
            }
            // A relay remembers so many channels for a connection, and
            // looks at no proof beyond them: one for which there is no
            // room is not sent. One that is sent is counted now.
            if !proved {
                if !self.room_for_left(link, channel) {
                    return LeftRead::NoRoom;
                }
                let mut kept = lock(&self.kept);
                let of = kept.links.entry(link.id()).or_default();
                of.proved.entry(*channel).or_insert(self.clock.now());
            }
            let page = self
                .leave
                .left(&self.state, link, channel, proof, place, !proved)
                .await;
            match page {
                Ok(LeftPage::NotHeld) => return LeftRead::NotHeld,
                Ok(LeftPage::Page {
                    entries,
                    handed,
                    mark,
                    next,
                }) => {
                    // What the relay handed counts as taken from it,
                    // whatever is then done with it.
                    let counted: u64 = handed.iter().map(|bytes| counted_as_handed(*bytes)).sum();
                    self.took(link, counted);
                    // Said page by page to whoever waits for the read: a slow
                    // relay's turn lasts long (rule 14.8).
                    let own = &self.state.own_channels;
                    own.sent_more_at(link.name(), counted);
                    in_the_turn += counted;
                    {
                        let mut kept = lock(&self.kept);
                        let of = kept.relays.entry(link.name().to_string()).or_default();
                        of.counts.pages += 1;
                        of.counts.pulled += entries.len() as u64;
                    }
                    proved = true;
                    paged = self.clock.now();
                    let moved = (mark, next) != place;
                    let nothing = entries.is_empty();
                    read.extend(entries.iter().map(|entry| entry.to_wire()));
                    // The relay handed something, and nothing of it is an
                    // entry of the channel: that is no end of a channel.
                    // The place reached is the one before that page.
                    if nothing && !handed.is_empty() {
                        return LeftRead::Read {
                            entries: read,
                            whole: false,
                            reached: reached(place),
                        };
                    }
                    // A page that holds nothing, or that leaves the place
                    // where it was, is the channel's end.
                    if nothing || !moved {
                        return LeftRead::Read {
                            entries: read,
                            whole: true,
                            reached: reached((mark, next)),
                        };
                    }
                    place = (mark, next);
                    if one_turn && in_the_turn >= CARRY_TURN_BYTES as u64 {
                        return LeftRead::Read {
                            entries: read,
                            whole: false,
                            reached: reached(place),
                        };
                    }
                }
                // Asked enough for this minute: it waits, and asks again.
                Err(LeftRefused::AskedEnough) => tokio::time::sleep(LEFT_ROOM_WAIT).await,
                // Refused for now, on a connection that is still open:
                // the relay counts what it handed in this minute with the
                // answers to shows, which the device does not see. That
                // is no end of what it will hand: it waits, and asks
                // again (decision 2026-10-17 §3.2). The proof was
                // answered.
                //
                // But only within a minute of the last page, in which the
                // relay has room again, and while the relay is below its
                // count: it resets with the same code a request over its
                // rates, which it counts as a breach. The refusal was
                // counted where it was given ([`Leave`]); otherwise the
                // read ends there in part.
                Err(LeftRefused::NotNow) => {
                    proved = true;
                    let within = self.clock.now() < paged + own_read::A_MINUTE;
                    if !within || !self.asks_again_after_a_refusal(link) {
                        return LeftRead::Read {
                            entries: read,
                            whole: false,
                            reached: reached(place),
                        };
                    }
                    tokio::time::sleep(LEFT_ROOM_WAIT).await
                }
                // The door held its pull to the relay's count.
                Err(LeftRefused::AtItsCount) if read.is_empty() && !proved => {
                    return LeftRead::NotRead(AT_ITS_COUNT.into());
                }
                Err(LeftRefused::OwnChannel) if read.is_empty() => {
                    return LeftRead::NotRead(cordelia_api::state::OWN_CHANNEL.into());
                }
                Err(LeftRefused::NotAnswered(why)) if read.is_empty() => {
                    return LeftRead::NotRead(why);
                }
                Err(_) => {
                    return LeftRead::Read {
                        entries: read,
                        whole: false,
                        reached: reached(place),
                    };
                }
            }
        }
    }

    /// Whether the connection at `link` has room for the proof of
    /// `channel`, a channel of a generation that was left (decision
    /// 2026-10-04 §16). A relay remembers so many channels for one
    /// connection. Of those places, as many are kept back as the device
    /// has channels of its own that are not yet proved there, and a
    /// margin ([`left_proofs_kept_back`]): what is read of a generation
    /// that was left never takes the place of a channel of the device's
    /// own. A channel that was proved there already has its place.
    fn room_for_left(&self, link: &Link, channel: &[u8; 32]) -> bool {
        let own = at_relays::channels(&lock(&self.state.db), &self.state.identity);
        let own = own.unwrap_or_default();
        let shared = self.shared_at(link);
        let kept = lock(&self.kept);
        let none = HashMap::new();
        let proved = kept.links.get(&link.id()).map_or(&none, |of| &of.proved);
        if proved.contains_key(channel) {
            return true;
        }
        // A shared channel that lives at this relay is one the device still
        // proves: it keeps its place back too (decision 2026-10-10 §8.4).
        let not_proved = own
            .iter()
            .map(|own| own.id)
            .chain(shared)
            .filter(|channel| !proved.contains_key(channel));
        let kept_back = left_proofs_kept_back(not_proved.count(), self.most_proved);
        proved.len() + kept_back < self.most_proved
    }

    /// The turn of an asking of the kind `kind` at `relay`, until it is let
    /// go, or `None` where one runs. A whole pass starts each asking anew, as
    /// often as the node fetches, and waits for no other pass: beside a relay
    /// that answers slowly, each would wait for its answer with one page of
    /// it, and their number would grow with the wait (decision 2026-10-22
    /// (memory), rule 17).
    fn asks_alone(&self, kind: Asking, relay: &str) -> Option<tokio::sync::OwnedMutexGuard<()>> {
        let turn = {
            let mut asking = lock(&self.asking);
            Arc::clone(asking.entry((kind, relay.to_string())).or_default())
        };
        turn.try_lock_owned().ok()
    }

    /// Ask the relay at `link` for what the device of the key `typed`
    /// hands over, through the one door for that ([`Leave::pair`]): the
    /// key that a person typed at `cordelia accept` within the last hour
    /// (decision 2026-10-04 §4.6, §5.1, §16). Says whether a hand-over
    /// was taken, or what the device keeps of its person's changes changed
    /// by one that was refused.
    ///
    /// One asking runs at a time at a relay: one that finds another
    /// running there does nothing.
    async fn asks_for_a_hand_over(&self, link: &Link, typed: &TypedKey) -> bool {
        let Some(_asking) = self.asks_alone(Asking::HandOver, link.name()) else {
            return false;
        };
        let sync_on = |db: &Connection| cordelia_api::commands::sync_is_on(db).unwrap_or(true);
        // A refusal can close the device too (decision 2026-10-24
        // (removal), rule 8): a change in what it keeps wakes the pass
        // (rule 19).
        let kept_before = at_relays::what_it_keeps(&lock(&self.state.db));
        let mut taken = false;
        let read = self.leave.pair(&self.state, link, typed, sync_on).await;
        match read {
            Ok(PairRead::Read(each)) => {
                for accepted in &each {
                    tracing::info!(
                        relay = link.name(),
                        "what a typed key's device handed over: {}",
                        accepted.says()
                    );
                    taken |= !matches!(accepted, Accepted::Refused(_));
                }
            }
            Ok(PairRead::NotNow | PairRead::NotHeld) => {}
            Err(e) => {
                tracing::debug!(relay = link.name(), error = ?e, "could not ask for a hand-over");
            }
        }
        let kept_after = at_relays::what_it_keeps(&lock(&self.state.db));
        taken || kept_before.is_none() || kept_before != kept_after
    }

    /// [`Self::pass`], for the channels of the device's own. Says
    /// whether the pass read every channel to its end at every relay it
    /// reached, and the personal channel at one of them at least: where it
    /// has no channel to read, it has. `number` is a whole pass's: each
    /// relay at which it read everything is noted with it as that relay's
    /// turn ends
    /// ([`cordelia_api::state::OwnChannels::whole_pass_read_all_at`]), so
    /// that a carry goes by the relays that gave it, and waits for no
    /// other's turn (decision 2026-10-17 (recovery), rule 14.4).
    async fn pass_at(
        self: &Arc<Self>,
        relays: &[Relay],
        links: &[&Link],
        kind: Pass,
        number: Option<u64>,
    ) -> Read {
        let stands = at_relays::stands(&lock(&self.state.db));
        let stands = match stands {
            Ok(stands) => stands,
            Err(e) => {
                tracing::debug!(error = %e, "could not read where this device stands");
                return Read::NOTHING;
            }
        };
        // A device that follows no phrase has no channel of its own: it
        // opens no stream, and nothing is said of it but in the status.
        if stands == Stands::NoPhrase {
            self.observe(relays, stands);
            self.say(relays, stands);
            return Read::ALL;
        }
        // A device closed by what it knows of removals growing, at the
        // door or at `cordelia accept`, moves where a change it keeps is
        // clear and counts it (decision 2026-10-24 (removal), rules 8 and
        // 9): only the move waited for the cycle's turn (rule 5).
        let stands = match stands {
            Stands::Closed | Stands::Stopped(State::Fork) => match self.moves(self.unix()) {
                Some(Ok(Shown::Moved(_))) => {
                    at_relays::stands(&lock(&self.state.db)).unwrap_or(stands)
                }
                _ => stands,
            },
            _ => stands,
        };
        let names: Vec<String> = relays.iter().map(|relay| relay.name.clone()).collect();
        // A machine that slept moves every relay's reference: the five
        // minutes before a relay is out of reach start again (decision
        // 2026-10-19 §1). A pass that finds no connection open moves
        // none.
        if self.leave.reaches(&names, links) {
            self.reach.slept();
            // Nor is what a relay's reads were before the sleep told of
            // after it (rule 15).
            for of in lock(&self.kept).relays.values_mut() {
                of.short = None;
            }
        }
        self.observe(relays, stands);
        self.forget_gone(links);
        // A change that could not be applied is tried again, whichever
        // relays are reached now.
        if !self.try_again() {
            self.say(relays, stands);
            return Read::NOTHING;
        }

        let whole = kind == Pass::Whole;
        if whole {
            self.hand_overs();
            self.forget_done(relays);
        }
        // A device that was removed, is in no list, or could not open a
        // change shows nothing: it takes no change entry, and the way on
        // is a person's.
        if matches!(stands, Stands::Stopped(state) if state != State::Fork) {
            self.say(relays, stands);
            return Read::ALL;
        }

        // A device that wakes asks every relay first, in either pass, and
        // does nothing more until each has answered or the wait has gone
        // by (§4.6). That is the one thing that couples its relays: while
        // it wakes, one pass asks them all, and waits for them all.
        let mut shown: HashMap<LinkId, bool> = HashMap::new();
        if self.leave.is_waking() {
            let Ok(_waking) = self.waking.try_lock() else {
                return Read::NOTHING;
            };
            let mut shows = tokio::task::JoinSet::new();
            for link in links {
                if whole || !self.leave.has_heard(link.name()) {
                    let (engine, link) = (Arc::clone(self), (*link).clone());
                    shows.spawn(take_as(TakeKind::Pass, async move {
                        (link.id(), engine.show_at(&link, false).await)
                    }));
                }
            }
            while let Some(done) = shows.join_next().await {
                if let Ok((link, gave_leave)) = done {
                    shown.insert(link, gave_leave);
                }
            }
            if self.leave.is_waking() {
                self.whole_pass_once_awake();
                self.say(relays, stands);
                return Read::NOTHING;
            }
            // The wake ended in this pass, before its wait ran out: where
            // the pass only sends, a whole pass is asked, so that what
            // waits is pulled at once and not at the fetch's timer.
            if !whole {
                self.state.own_channels.ask_whole();
            }
        }

        // Awake: each relay has its turn, and none waits for another. But a
        // pass by the timer has nothing to do where nothing was written
        // since a pass that found nothing to send.
        let before = Settled {
            rows: lock(&self.state.db).total_changes(),
            links: links.iter().map(|link| link.id()).collect(),
        };
        if kind == Pass::Timer && lock(&self.settled).as_ref() == Some(&before) {
            // What waits is as it was noted. But a relay comes to be out of
            // reach by the clock, and a status says so.
            self.say_as_noted(relays, stands);
            return Read {
                idle: true,
                ..Read::NOTHING
            };
        }
        let mut turns = tokio::task::JoinSet::new();
        for link in links {
            let shown = shown.get(&link.id()).copied();
            let (engine, link) = (Arc::clone(self), (*link).clone());
            turns.spawn(take_as(TakeKind::Pass, async move {
                let read = engine.turn(&link, kind, shown).await;
                if let Some(number) = number.filter(|_| read.all) {
                    let own = &engine.state.own_channels;
                    own.whole_pass_read_all_at(number, link.name());
                }
                (link, read)
            }));
        }
        let mut read = Read {
            all: true,
            quiet: true,
            ..Read::NOTHING
        };
        while let Some(turn) = turns.join_next().await {
            let Ok((link, there)) = turn else {
                read.all = false;
                read.quiet = false;
                continue;
            };
            read.all &= there.all;
            read.quiet &= there.quiet;
            read.personal |= there.personal;
            read.new |= there.new;
            if whole {
                self.was_read(&link, there);
            }
        }
        *lock(&self.settled) = read.quiet.then_some(before);
        // Where it does not say that it has sent what it carried, it may
        // say that what it carried is at the relays it reaches (decision
        // 2026-10-19 §4, rule 4, condition 4).
        if whole && !self.say_sent(relays) {
            self.say_reached(relays);
        }
        let stands = at_relays::stands(&lock(&self.state.db)).unwrap_or(stands);
        self.say(relays, stands);
        read
    }

    /// A whole pass read `there` at the relay at `link` (decision 2026-10-19
    /// §4, rule 15): what is kept of the relay is since when its passes have
    /// been short with nothing new, whatever became of the connection
    /// between them. A pass that brought something new of a channel that it
    /// did not read to its end ends that as a whole one does: a relay signs
    /// no entry, so what is new came from a device, and a first read of a
    /// large memory is so at a relay that is well.
    fn was_read(&self, link: &Link, there: Read) {
        let now = (self.clock.now(), self.unix());
        let mut kept = lock(&self.kept);
        let of = kept.relays.entry(link.name().to_string()).or_default();
        of.short = match there.all || there.new {
            true => None,
            false => Some(Short::after(of.short, now)),
        };
    }

    /// A dial ended with no connection: where that ends the wake of the
    /// device (`waking` is whether it was waking before), a whole pass is
    /// asked at once (decision 2026-10-24 (removal), section 8). The wake
    /// waits no more for a relay whose dial, begun since it began, timed
    /// out, once another has answered; what waits is pulled then, and not at
    /// the end of the wait or at the fetch's timer.
    pub fn dial_failed(&self, waking: bool) {
        if waking && !self.leave.is_waking() {
            self.state.own_channels.ask_whole();
        }
    }

    /// Ask for a whole pass at the moment the wait of the device that
    /// wakes is over, where a relay it is set up with has not answered
    /// (decision 2026-10-04 §4.6). The wait is the rule's cost: a pass is
    /// not. A pass that ends the wait by its time finds the device awake
    /// at its start, and where it is a pass that sends it pulls nothing;
    /// without this, what came while the device reached no relay waited
    /// for the fetch's timer, up to REALTIME_SYNC_INTERVAL_SECS more.
    /// Asked once a wake: each pass that finds the device still waking
    /// calls this.
    fn whole_pass_once_awake(&self) {
        let Some(ends) = self.leave.wake_ends() else {
            return;
        };
        if lock(&self.wake_asked).replace(ends) == Some(ends) {
            return;
        }
        let wait = ends.saturating_duration_since(self.clock.now());
        let state = Arc::clone(&self.state);
        tokio::spawn(async move {
            tokio::time::sleep(wait).await;
            state.own_channels.ask_whole();
        });
    }

    /// What the pass finds of each relay in `relays`, for what is known of
    /// its reach (decision 2026-10-19 §1, rule 2): the change entry the
    /// device keeps, whether it has one to show (`stands`), and whether
    /// each relay holds it, from what the database keeps of the relay and
    /// the key of the connection to it. At the node's first pass, the
    /// start is noted there ([`known::started`]).
    fn observe(&self, relays: &[Relay], stands: Stands) {
        let ids: Vec<RelayId> = relays.iter().map(Relay::id).collect();
        *lock(&self.set_up) = ids.clone();
        let now = self.unix();
        // What a show that ends while this reads says stands over it.
        let shows_ended = self.reach.shows_ended();
        let read = {
            let db = lock(&self.state.db);
            if !self.started.swap(true, Ordering::SeqCst) {
                match known::started(&db, &ids, now) {
                    Ok(started) if started.marked => tracing::info!(
                        "the first start of this version, under statement 1: each relay is marked with its change entry"
                    ),
                    Ok(_) => {}
                    Err(e) => {
                        self.started.store(false, Ordering::SeqCst);
                        tracing::debug!(error = %e, "could not note the start in what is known of the relays");
                    }
                }
            }
            if let Err(e) = known::note_kept(&db, now) {
                tracing::debug!(error = %e, "could not note when the change entry came to be kept");
            }
            let _one = one_read(&db);
            at_relays::kept_id(&db).and_then(|kept| Ok((kept, known::read(&db)?)))
        };
        let (kept, known) = match read {
            Ok(read) => read,
            Err(e) => {
                tracing::debug!(error = %e, "could not read what is known of the relays");
                return;
            }
        };
        // A device in a fork, or closed, shows its own entry; one that has
        // stopped otherwise shows none.
        let shows = matches!(
            stands,
            Stands::Applied | Stands::Closed | Stands::Stopped(State::Fork)
        );
        let each: Vec<_> = relays
            .iter()
            .map(|relay| {
                let id = relay.id();
                let open = relay.link.as_ref().filter(|link| link.is_open());
                self.reach.connection(&id, open.map(Link::id));
                let of = known.of(&id);
                let holds = known::holds(of, kept, open.map(|link| link.relay().0));
                let answered = of
                    .and_then(|of| of.answer)
                    .filter(|answer| Some(answer.entry) == kept)
                    .map(|answer| answer.at);
                (id, holds, answered)
            })
            .collect();
        self.reach.observe_as_read(shows_ended, kept, shows, &each);
    }

    /// The relay that `link` is a connection to, by its name and key
    /// together, among the relays the device is set up with.
    fn id_of(&self, link: &Link) -> RelayId {
        let set_up = lock(&self.set_up);
        let named = || set_up.iter().filter(|id| id.name == link.name());
        let found = named()
            .find(|id| id.key == Some(link.relay().0))
            .or_else(|| named().find(|id| id.key.is_none()));
        found.cloned().unwrap_or_else(|| RelayId {
            name: link.name().to_string(),
            key: None,
        })
    }

    /// Write that this device has sent what it carried, once it has
    /// (decision 2026-10-04 §8): where nothing that it carried waits at
    /// any relay it is set up with. Which relays those are is known by
    /// their keys while every one of them is connected, and not
    /// otherwise: nothing is said then, as nothing is forgotten
    /// ([`Self::forget_done`]). The word waits in the store, and the pass
    /// that sends is woken for it.
    ///
    /// Says whether the word was written.
    fn say_sent(&self, relays: &[Relay]) -> bool {
        let Some(set_up) = self.set_up_by_key(relays) else {
            return false;
        };
        let said = {
            let db = lock(&self.state.db);
            at_relays::say_sent(&db, &self.state.identity, &set_up, self.unix())
        };
        match said {
            Ok(true) => {
                tracing::info!("this device has sent what it carried, and says so");
                self.state.own_channels.written();
                true
            }
            Ok(false) => false,
            Err(e) => {
                tracing::debug!(error = %e, "could not say that what was carried is sent");
                false
            }
        }
    }

    /// Write this device's carried word, where it has one to write
    /// (decision 2026-10-19 §4, rule 4; [`at_relays::say_reached`]): at
    /// the end of a whole pass that did not write `sent`, from each
    /// relay's class and the rows of what was sent to it. The word waits
    /// in the store, and the pass that sends is woken for it.
    fn say_reached(&self, relays: &[Relay]) {
        let said = {
            let db = lock(&self.state.db);
            // What waits at each relay that is reached says whether it is
            // in a class.
            self.note_waits(&db, relays);
            let Some(found) = self.found(&db, relays) else {
                return;
            };
            at_relays::say_reached(&db, &self.state.identity, &found, self.unix())
        };
        match said {
            Ok(true) => {
                tracing::info!(
                    "this device says that what it carried is at the relays it reaches: the others cannot be reached"
                );
                self.state.own_channels.written();
            }
            Ok(false) => {}
            Err(e) => {
                tracing::debug!(error = %e, "could not say where what was carried is");
            }
        }
    }

    /// Each relay of `relays`, as the carried word is written from it
    /// (decision 2026-10-19 §4, rule 4): its key, where the device knows
    /// one ([`Self::key_of`]), and its class, as the classes stand: what
    /// waits at each relay that is reached is noted before
    /// ([`Self::note_waits`]). `None` where `relays` are not as many as the
    /// node said it is configured with: whoever gives fewer is not
    /// believed.
    fn found(&self, db: &Connection, relays: &[Relay]) -> Option<Vec<Found>> {
        if Some(relays.len()) != self.state.own_channels.relays_set_up() {
            return None;
        }
        let known = known::read(db).unwrap_or_default();
        let found = relays
            .iter()
            .map(|relay| Found {
                key: Self::key_of(relay, &known),
                class: self.reach.of(&relay.id()).class,
            })
            .collect();
        Some(found)
    }

    /// The node key of `relay`, where the device knows one: the key its
    /// configuration gives it, the key of the connection open to it, or
    /// the key that gave its latest answer to a show. Rows of what was
    /// sent to a relay are kept by its key.
    fn key_of(relay: &Relay, known: &Known) -> Option<[u8; 32]> {
        let open = relay.link.as_ref().filter(|link| link.is_open());
        relay
            .key
            .or(open.map(|link| link.relay().0))
            .or_else(|| known.of(&relay.id())?.answer.map(|answer| answer.by))
    }

    /// Note what waits at each relay of `relays` that is reached: whether
    /// it is in a class goes by it (decision 2026-10-19 §1).
    fn note_waits(&self, db: &Connection, relays: &[Relay]) {
        let _one = one_read(db);
        for relay in relays {
            let (id, link) = (relay.id(), relay.link.as_ref());
            let Some(link) = link.filter(|link| link.is_open()) else {
                continue;
            };
            if self.reach.is_reached(&id) {
                let waits =
                    cordelia_api::leaving::waits_at(db, &self.state.identity, &link.relay().0);
                if let Ok(waits) = waits {
                    self.reach.waits(&id, waits > 0);
                }
            }
        }
    }

    /// One relay's turn in a pass: the show, where the pass makes one,
    /// and then the relay's pass. `shown` says that this pass has shown
    /// on the connection
    /// already, while the device woke, and whether that show gave leave.
    ///
    /// One turn runs at a time at a relay. A turn that finds another
    /// running there does nothing: that one is waiting for the relay,
    /// and a second would wait with it. But a whole pass waits for the
    /// turn of a pass that sends, where no other whole pass holds the
    /// turn or waits for it ([`Turn::take`]).
    ///
    /// The whole pass shows on every connection. Where the answer to
    /// this turn's show gave no leave, the relay is left for the next
    /// pass: it is what the relay answered here and now that is asked,
    /// and not how long ago another relay answered. The pass that sends
    /// makes no show of its own, and shows where it finds something to
    /// send and no leave.
    ///
    /// Says what the turn read to its end at the relay
    /// ([`Self::relay_pass`]): a turn that did nothing read nothing.
    async fn turn(&self, link: &Link, kind: Pass, shown: Option<bool>) -> Read {
        let turn = {
            let mut turns = lock(&self.turns);
            Arc::clone(turns.entry(link.name().to_string()).or_default())
        };
        let Some(_turn) = turn.take(kind).await else {
            return Read::NOTHING;
        };
        let whole = kind == Pass::Whole;
        let gave_leave = match shown {
            Some(gave_leave) => Some(gave_leave),
            None if whole => Some(self.show_at(link, false).await),
            None => None,
        };
        // A closed device sends the delete it wrote over a hand-over that
        // the relay was sent, and nothing else (decision 2026-10-24
        // (removal), rules 5 and 10).
        let closed = matches!(
            at_relays::stands(&lock(&self.state.db)),
            Ok(Stands::Closed | Stands::Stopped(State::Fork))
        );
        if closed {
            self.withdraw_at(link).await;
        }
        // (A device that has stopped, or is in a fork, has no channel
        // that a pass goes through. And one that wakes while this turn
        // runs has no leave from then on, anywhere: the one way in
        // refuses what the turn asks.)
        let mut read = match whole && gave_leave != Some(true) {
            true => Read::NOTHING,
            false => self.relay_pass(link, kind).await,
        };
        // The shared channels have their pass at each relay after the turn
        // of the device's own there, through doors of their own, with no
        // show and no leave (decision 2026-10-10 §8.4): a shared channel
        // holds nothing of the device's own up.
        read.quiet &= self.shared_pass(link, kind).await && !closed;
        read
    }

    /// A closed device's turn at `link`: it pushes the delete it wrote
    /// over each hand-over that the relay was sent, through the one door
    /// of a closed device ([`Leave::withdraw`]), and nothing else
    /// (decision 2026-10-24 (removal), rules 4, 5 and 10).
    async fn withdraw_at(&self, link: &Link) {
        let read = {
            let db = lock(&self.state.db);
            at_relays::withdrawals(&db, &self.state.identity)
                .and_then(|pairs| Ok((pairs, at_relays::kept_id(&db)?)))
        };
        let (pairs, under) = match read {
            Ok((pairs, Some(under))) => (pairs, under),
            Ok((_, None)) => return,
            Err(e) => {
                tracing::debug!(error = %e, "could not read what a closed device withdraws");
                return;
            }
        };
        let at = At {
            link,
            under,
            gated: false,
            closed: true,
        };
        for pair in &pairs {
            if matches!(self.push(&at, pair, Which::Since).await, Step::Stop) {
                return;
            }
        }
    }

    // ── Old deletes ─────────────────────────────────────────────────

    /// Drop from the device's own store each delete that it has held for
    /// 90 days and that may go (decision 2026-10-04 §2.3, §7.3, §16;
    /// [`cordelia_api::swept`]). A channel that a delete went from is
    /// read again from its start by the next whole pass. A node that is
    /// held up sweeps nothing.
    ///
    /// **Once a day.** The node's hourly timer asks, and the device
    /// sweeps where DEVICE_DELETE_SWEEP_INTERVAL_SECS have gone by since
    /// it last did, by the time of day, which goes on while a machine
    /// sleeps: so a channel in which deletes come of age one after
    /// another is read again from its start once a day at most. A node
    /// sweeps when it starts, and where its clock was set back.
    ///
    /// **It goes by the time that another node agreed to** (decision
    /// 2026-12-23 (forgetting), rule 1; [`Self::by_age`]): until one has,
    /// it sweeps nothing.
    ///
    /// **The time is noted once the sweep has succeeded** (decision
    /// 2026-10-04 §16): one that failed is tried again when the device is
    /// next asked, and not a day later.
    pub fn sweep_deletes(&self) {
        let _sweep = taking(TakeKind::Sweep);
        let held_up = self.state.held.why().is_some();
        if held_up {
            return;
        }
        let Some(now) = self.by_age() else {
            return;
        };
        let lately = lock(&self.kept).swept_at.is_some_and(|at| {
            let since = u64::try_from(now.saturating_sub(at));
            since.is_ok_and(|since| since < DEVICE_DELETE_SWEEP_INTERVAL_SECS)
        });
        if lately {
            return;
        }
        let own = self.state.identity.public_key();
        let swept = cordelia_api::swept::sweep_deletes(&lock(&self.state.db), &own, now);
        if swept.is_ok() {
            lock(&self.kept).swept_at = Some(now);
        }
        match swept {
            Ok(swept) if swept.slots > 0 => tracing::info!(
                slots = swept.slots,
                entries = swept.entries,
                channels = swept.read_again,
                "swept the deletes that this device has held for 90 days: each channel that \
                 one went from is read again from its start"
            ),
            Ok(_) => {}
            Err(e) => tracing::warn!(error = %e, "could not sweep old deletes"),
        }
    }

    /// The time of day, in seconds, in UTC, of everything this side of
    /// the node does: the node's clock, which a test sets
    /// ([`cordelia_api::state::SyncControl::now`]), and which the routes
    /// read too; so the time a pass gives the door, at which the reader
    /// first holds a message, and the time of the hourly task of
    /// messages are on the one clock that says when a message expires
    /// (decision 2026-10-09 §13). A test that runs this side's waits
    /// ahead ([`Clock::run_ahead`]) runs its time of day ahead with them.
    pub fn unix(&self) -> i64 {
        self.clock.unix_from(self.state.sync_control.now())
    }

    /// The time that what goes by age goes by, in seconds, in UTC: the time
    /// that another node agreed to
    /// ([`cordelia_api::state::SyncControl::by_age`]), and never this
    /// machine's clock alone. As far ahead of it as a test has run this
    /// side's clock ([`Self::unix`]).
    fn by_age(&self) -> Option<i64> {
        let agreed = self.state.sync_control.by_age()?;
        Some(self.clock.unix_from(agreed))
    }

    // ── The lists of the repositories followed ──────────────────────

    /// The read of each repository's list the device follows (decision
    /// 2026-11-06 (joining), rules 3 and 4;
    /// [`cordelia_api::members_read::read_each`]): every
    /// MEMBERS_READ_INTERVAL_SECS, at the node's start, and when a person
    /// follows a repository. Each clone is read with git outside the lock,
    /// and each read is then done under a hold of the lock of its own.
    /// One read at a time: one asked while another runs waits for it, and
    /// then reads, so a follow made meanwhile is read at once. A node that
    /// is held up does nothing.
    pub fn read_members(&self) {
        if self.state.held.why().is_some() {
            return;
        }
        let _one = lock(&self.members_reading);
        let read = cordelia_api::members_read::read_each(&self.state, || self.unix());
        let done = match read {
            Ok(done) => done,
            Err(e) => {
                tracing::warn!(error = %e, "could not read the lists of the repositories followed");
                return;
            }
        };
        use cordelia_api::members_read::Done;
        for (repository, done) in done {
            match done {
                Ok(Done::Read {
                    handed,
                    not_handing,
                }) => tracing::debug!(
                    %repository,
                    handed = handed.len(),
                    not_handing = not_handing.as_ref().map(|why| why.word()),
                    "a repository's list was read"
                ),
                Ok(Done::NotRead(not)) => tracing::info!(
                    %repository,
                    word = %not.word,
                    why = %not.why,
                    "a repository's list was not read: the last list read stands"
                ),
                Ok(Done::Stopped) => tracing::info!(
                    %repository,
                    "a repository is followed no more: its list names a channel that was dropped"
                ),
                Ok(Done::Nothing) => {}
                Err(e) => tracing::warn!(
                    %repository,
                    error = %e,
                    "could not do what a repository's list says"
                ),
            }
        }
    }

    // ── The hourly task of messages ─────────────────────────────────

    /// The hourly task of messages (decision 2026-10-09 §7.1;
    /// [`cordelia_api::reader::hourly`]): the index rows of messages that
    /// have expired, or are held at no live number, are written over and
    /// dropped, the secrets this device left 90 days ago are forgotten, and
    /// the write-ahead log is truncated, whatever the device's state:
    /// applied or not, with sync on or off.
    ///
    /// It goes by the time that another node agreed to (decision 2026-12-23
    /// (forgetting), rule 1; [`Self::by_age`]). Until one has, it truncates
    /// the log and does nothing else.
    ///
    /// **A log that was cut has no room on a full disk,** so the store is tried
    /// again, as at the first pass, which leaves the log room for a change
    /// ([`cordelia_api::undealt::takes_a_write`]; decision 2026-12-25 (full
    /// disk), rule 2). Where the store takes nothing now, the device goes on: it
    /// stops as it is answered with a change, and gives that to its relays.
    ///
    /// A node that is held up does nothing: over a database from a later
    /// version, or from before alpha.19, it writes nothing.
    pub fn messages_hourly(&self) {
        // Its takes of the lock end with the checkpoint, and are of its
        // kind (decision 2026-10-22 §1.2).
        let _checkpoint = taking(TakeKind::Checkpoint);
        if self.state.held.why().is_some() {
            return;
        }
        self.clears_and_cuts_the_log();
        let tried = cordelia_api::undealt::takes_a_write(&lock(&self.state.db));
        if let Err(e) = tried {
            tracing::warn!(error = %e, "the store takes no write now");
        }
    }

    /// The work of [`Self::messages_hourly`], on a node that is not held up.
    fn clears_and_cuts_the_log(&self) {
        let by_age = self.by_age();
        let db = lock(&self.state.db);
        let Some(now) = by_age else {
            if let Err(e) = cordelia_storage::db::checkpoint_truncating(&db) {
                tracing::warn!(error = %e, "could not truncate the log");
            }
            return;
        };
        let fetched = sender::fetched(&db, &self.state.own_channels, self.clock.now());
        let identity = &self.state.identity;
        match cordelia_api::reader::hourly(&db, identity, now, fetched.unwrap_or(false)) {
            Ok(task) => {
                let gone = task.gone.expired + task.gone.not_live;
                if gone > 0 {
                    tracing::info!(
                        expired = task.gone.expired,
                        not_live = task.gone.not_live,
                        "messages left the index, written over first"
                    );
                }
                if task.cleared > 0 {
                    tracing::info!(
                        cleared = task.cleared,
                        "messages of this device's whose 30 days are up were cleared"
                    );
                }
                if !task.checkpointed {
                    tracing::debug!("the log was not written back whole: the next hour will");
                }
            }
            Err(e) => tracing::warn!(error = %e, "could not drop the messages that went"),
        }
        drop(db);
        // The device's own messages in shared channels whose 30 days are up
        // are cleared there (decision 2026-10-10 §6.1).
        let fetched = cordelia_api::shared_sender::fetched_of(&self.state, self.clock.now());
        let db = lock(&self.state.db);
        match cordelia_api::shared_sender::clear_expired(&db, identity, now, &fetched) {
            Ok(0) => {}
            Ok(cleared) => {
                tracing::info!(cleared, "shared messages whose 30 days are up were cleared")
            }
            Err(e) => tracing::warn!(error = %e, "could not clear shared messages"),
        }
        drop(db);
        // What the hourly task began to take out of the shared channels
        // (quiet keys) goes in steps, each under a hold of the lock of its
        // own, of the hourly task's kind (decision 2026-10-10 §6.3, §8.4).
        self.take_out_in_steps(now);
    }

    /// End every take-out of shared channels' entries that is begun and not
    /// ended, in steps of one key's entries, each under a hold of the lock
    /// of its own (decision 2026-10-10 §6.3; §19, item 19): a drop, a move,
    /// a key that stopped being known, a quiet key, and one that a stop cut
    /// short. A node that is held up does nothing.
    pub fn take_out_in_steps(&self, now: i64) {
        if self.state.held.why().is_some() {
            return;
        }
        let own = self.state.identity.public_key();
        match cordelia_api::shared::take_out_in_steps(&self.state.db, &own, now) {
            Ok(done) => {
                // A channel is held again only once its take-out has ended:
                // what was fetched of each whose take-out ended is
                // forgotten here, after the steps, so that one held again
                // is fetched again before its first send there (decision
                // 2026-10-10 §3.4, `not_fetched`). A fetch that a pass
                // records after this is of the channel as it is now: a
                // page asked from a place since forgotten keeps no place
                // and says no end (`shared_pass::take_page`).
                for channel in &done.ended {
                    self.state.own_channels.forget_fetched(channel);
                }
                if done.steps > 0 {
                    tracing::info!(
                        steps = done.steps,
                        "shared channels' entries were taken out"
                    );
                }
            }
            Err(e) => tracing::warn!(error = %e, "could not take shared channels' entries out"),
        }
    }

    /// Write again, each under the next number, the device's own messages
    /// that wait to be sent again (decision 2026-10-09 §2.3;
    /// [`sender::write_again`]): only once the messages channel was
    /// fetched since the node started. Says whether it wrote any.
    fn write_again(&self) -> bool {
        let db = lock(&self.state.db);
        let fetched = sender::fetched(&db, &self.state.own_channels, self.clock.now());
        let identity = &self.state.identity;
        let again = sender::write_again(&db, identity, self.unix(), fetched.unwrap_or(false));
        match again {
            Ok(again) => {
                if !again.dropped.is_empty() {
                    tracing::info!(
                        messages = again.dropped.len(),
                        "messages that would need another number are sent no more: they may not have reached every relay"
                    );
                }
                !again.written.is_empty()
            }
            Err(e) => {
                tracing::debug!(error = %e, "could not send messages again");
                false
            }
        }
    }

    /// Write the device's list of what its agents read, where its table
    /// holds a mark that the list lacks (decision 2026-10-09 §2.4;
    /// [`cordelia_api::marks::write_list`]): only once the messages
    /// channel was fetched since the node started. Says whether it wrote
    /// one.
    fn write_list(&self) -> bool {
        let db = lock(&self.state.db);
        let fetched = sender::fetched(&db, &self.state.own_channels, self.clock.now());
        let identity = &self.state.identity;
        match marks::write_list(&db, identity, self.unix(), fetched.unwrap_or(false)) {
            Ok(written) => written.is_some(),
            Err(e) => {
                tracing::debug!(error = %e, "could not write the list of what this device's agents read");
                false
            }
        }
    }

    /// Write the device's list of what a person read on it, where its table
    /// holds an ID that the list lacks (decision 2026-10-25, rule 1;
    /// [`cordelia_api::marks::write_person_list`]): only once the messages
    /// channel was fetched since the node started. Says whether it wrote
    /// one.
    ///
    /// What decides it is read without opening or checking anything, and
    /// where it is what it was at a pass that changed nothing, nothing more
    /// is done ([`marks::ListsSeen`], issue #221).
    fn write_person_list(&self) -> bool {
        let db = lock(&self.state.db);
        let mut seen = lock(&self.lists_seen);
        let fetched = |channel: &[u8; 32]| {
            let now = self.clock.now();
            self.state.own_channels.first_fetch_done(channel, now)
        };
        let identity = &self.state.identity;
        match marks::write_person_list_where_changed(&db, identity, self.unix(), fetched, &mut seen)
        {
            Ok(written) => written.is_some(),
            Err(e) => {
                tracing::debug!(error = %e, "could not write the list of what a person read here");
                false
            }
        }
    }

    /// Write the device's list of the bounds a person set on it, where what
    /// it lists changed (decision 2026-10-25, rules 2 and 3.5;
    /// [`cordelia_api::bounds::write_bounds_list`]): a bound that left the
    /// list 7 days and 10 minutes after it was set, or that another
    /// device's later bound overrode, goes. Only once the messages channel
    /// was fetched since the node started. Says whether it wrote one.
    ///
    /// As [`Self::write_person_list`], what decides it is read without
    /// opening or checking anything first (issue #221).
    fn write_bounds_list(&self) -> bool {
        let db = lock(&self.state.db);
        let mut seen = lock(&self.lists_seen);
        let fetched = |channel: &[u8; 32]| {
            let now = self.clock.now();
            self.state.own_channels.first_fetch_done(channel, now)
        };
        let identity = &self.state.identity;
        let written = cordelia_api::bounds::write_bounds_list_where_changed(
            &db,
            identity,
            self.unix(),
            fetched,
            &mut seen,
        );
        match written {
            Ok(written) => written.is_some(),
            Err(e) => {
                tracing::debug!(error = %e, "could not write the list of bounds set here");
                false
            }
        }
    }

    /// Write the device's list of the shared messages its agents read and
    /// sent, where its table holds a mark that the list lacks (decision
    /// 2026-10-10 §6.1; [`cordelia_api::shared_messages::write_list`]): only
    /// once the messages channel was fetched since the node started. Says
    /// whether it wrote one.
    ///
    /// As [`Self::write_person_list`], what decides it is read without
    /// opening or checking anything first (issue #221).
    fn write_shared_list(&self) -> bool {
        let db = lock(&self.state.db);
        let mut seen = lock(&self.lists_seen);
        let fetched = |channel: &[u8; 32]| {
            let now = self.clock.now();
            self.state.own_channels.first_fetch_done(channel, now)
        };
        let identity = &self.state.identity;
        let written = cordelia_api::shared_messages::write_list_where_changed(
            &db,
            identity,
            self.unix(),
            fetched,
            &mut seen,
        );
        match written {
            Ok(written) => written.is_some(),
            Err(e) => {
                tracing::debug!(error = %e, "could not write the list of shared marks");
                false
            }
        }
    }

    /// Write again, each under the next number, the device's own messages in
    /// shared channels that wait to be sent again (decision 2026-10-10 §6.1,
    /// §6.4; [`cordelia_api::shared_sender::write_again`]): only in a channel
    /// fetched since the node started, each counted in its channel's hour
    /// alone.
    fn shared_write_again(&self) {
        let fetched = cordelia_api::shared_sender::fetched_of(&self.state, self.clock.now());
        let db = lock(&self.state.db);
        let identity = &self.state.identity;
        if let Err(e) =
            cordelia_api::shared_sender::write_again(&db, identity, self.unix(), &fetched)
        {
            tracing::debug!(error = %e, "could not send shared messages again");
        }
    }

    /// On the machine of a recovery, make anew each shared channel it owes
    /// that, once it was read since the node started (decision 2026-10-10
    /// §3.5; [`cordelia_api::shared_anew::make_owed`]): so that every key
    /// of its table stays.
    fn shared_make_owed(&self) {
        let fetched = cordelia_api::shared_sender::fetched_of(&self.state, self.clock.now());
        let db = lock(&self.state.db);
        match cordelia_api::shared_anew::make_owed(&db, &self.state.identity, self.unix(), &fetched)
        {
            Ok(0) => {}
            Ok(made) => {
                tracing::info!(made, "made shared channels anew after a recovery");
                self.state.own_channels.written();
            }
            Err(e) => tracing::debug!(error = %e, "could not make a shared channel anew"),
        }
    }

    /// Once after the upgrade, the late entry of each reset made before, and
    /// the test asked again of each channel made anew that is not clean
    /// (decision 2026-12-19 (one reset), rules 3 and 4;
    /// [`cordelia_api::shared_anew::once_after_the_upgrade`]). At a whole
    /// pass, once the lists are worked out. Once they have run, a pass takes
    /// no lock; until then, each whole pass asks again.
    fn shared_once_after_the_upgrade(&self) {
        if self.upgrade_steps_done.load(Ordering::Relaxed) {
            return;
        }
        let db = lock(&self.state.db);
        match cordelia_api::shared_anew::once_after_the_upgrade(
            &db,
            &self.state.identity,
            self.unix(),
        ) {
            Ok(wrote) => {
                if wrote > 0 {
                    tracing::info!(
                        wrote,
                        "wrote the record of each reset made before the update"
                    );
                    self.state.own_channels.written();
                }
                if cordelia_api::shared_anew::once_after_the_upgrade_done(&db) {
                    self.upgrade_steps_done.store(true, Ordering::Relaxed);
                }
            }
            Err(e) => tracing::warn!(error = %e, "could not run the steps after the update"),
        }
    }

    /// After the switch, reset each shared channel the person made and owes
    /// its reset, once it was read since the node started, on a device on a
    /// hybrid change (decision 2026-12-16 (post-quantum seals), rule 13;
    /// [`cordelia_api::shared_anew::reset_after_the_switch`]). At a whole
    /// pass that read every channel of the device's own, once the lists are
    /// worked out: a second device of the maker's has followed the first's
    /// reset by then, and makes none of its own.
    fn shared_reset_after_the_switch(&self) {
        let fetched = cordelia_api::shared_sender::fetched_of(&self.state, self.clock.now());
        let db = lock(&self.state.db);
        let identity = &self.state.identity;
        match cordelia_api::shared_anew::reset_after_the_switch(
            &db,
            identity,
            self.unix(),
            &fetched,
        ) {
            Ok(0) => {}
            Ok(made) => {
                tracing::info!(made, "reset shared channels after the update");
                self.state.own_channels.written();
            }
            Err(e) => tracing::debug!(error = %e, "could not reset a shared channel"),
        }
    }

    /// Read once the lists of a person's reads and of bounds that the store
    /// held from before step 20 (decision 2026-10-25, rule 1;
    /// [`cordelia_api::reader::read_held_lists`]): at the first pass at
    /// which the device stands applied, where the start did not.
    /// And the `sread/` lists held from before step 31. Once both are known
    /// to be read, a pass does nothing here, and takes no lock (issue #221).
    fn read_held_lists(&self) {
        if self.held_lists_read.load(Ordering::Relaxed) {
            return;
        }
        let db = lock(&self.state.db);
        match cordelia_api::reader::read_held_lists(&db, &self.state.identity, self.unix()) {
            Ok(true) => tracing::info!("read the lists of messages held from before this version"),
            Ok(false) => {}
            Err(e) => tracing::warn!(error = %e, "could not read the lists of messages held"),
        }
        // And the `sread/` lists held from before step 31 (decision
        // 2026-10-10 §14).
        let read =
            cordelia_api::reader::read_held_shared_lists(&db, &self.state.identity, self.unix());
        match read {
            Ok(true) => tracing::info!("read the lists of shared marks held from before"),
            Ok(false) => {}
            Err(e) => tracing::warn!(error = %e, "could not read the lists of shared marks held"),
        }
        // Only once both are read does a pass stop asking (issue #221).
        if cordelia_api::reader::held_lists_were_read(&db)
            && cordelia_api::reader::held_shared_lists_were_read(&db)
        {
            self.held_lists_read.store(true, Ordering::Relaxed);
        }
    }

    /// Drop each message of the device's own that every relay it is set up
    /// with has taken (decision 2026-10-09 §2.3). Which relays those are
    /// is known by their keys only while every one is connected
    /// ([`Self::set_up_by_key`]): nothing is dropped otherwise.
    fn taken_everywhere(&self, relays: &[Relay]) {
        let Some(set_up) = self.set_up_by_key(relays) else {
            return;
        };
        if let Err(e) = sender::taken_everywhere(&lock(&self.state.db), &set_up) {
            tracing::debug!(error = %e, "could not drop what every relay took");
        }
    }

    // ── What the adder of a device owes ─────────────────────────────

    /// The hand-overs that this device made and that are two hours old go
    /// from its store, and a delete is written over each hand-over that
    /// has gone and that a relay was sent (decision 2026-10-04 §6). The
    /// delete waits in the store, and a pass pushes it.
    fn hand_overs(&self) {
        let now = self.unix();
        let db = lock(&self.state.db);
        match drop_old_hand_overs(&db, now) {
            Ok(0) => {}
            Ok(dropped) => tracing::info!(dropped, "hand-overs left the store: two hours old"),
            Err(e) => tracing::debug!(error = %e, "could not drop the old hand-overs"),
        }
        // A closed device drops every hand-over it made: each carries the
        // secret it follows, which is not clear (decision 2026-10-24
        // (removal), rule 5). The delete over each that a relay was sent is
        // written below, and is all that a closed device sends.
        match adding::drop_hand_overs_not_clear(&db) {
            Ok(0) => {}
            Ok(dropped) => tracing::info!(
                dropped,
                "hand-overs left the store: they carry a secret that a removed device holds"
            ),
            Err(e) => {
                tracing::debug!(error = %e, "could not drop the hand-overs of a closed device")
            }
        }
        match write_over_dropped(&db, &self.state.identity, now) {
            Ok(0) => {}
            Ok(written) => {
                tracing::info!(
                    written,
                    "a delete was written over each hand-over that a relay was sent"
                );
            }
            Err(e) => tracing::debug!(error = %e, "could not write over the hand-overs"),
        }
    }

    // ── What is kept for nothing ────────────────────────────────────

    /// The relays that the device is set up with, by their keys: known
    /// while every one of them is connected, and not otherwise. `relays`
    /// is every relay that the node is configured with, a relay whose
    /// name does not resolve among them, with no connection. Whoever
    /// gives a pass fewer than that is not believed: every one is
    /// connected only where each of `relays` is, and they are as many as
    /// the node said it is configured with.
    fn set_up_by_key(&self, relays: &[Relay]) -> Option<Vec<[u8; 32]>> {
        every_relay_by_key(relays, self.state.own_channels.relays_set_up())
    }

    /// Forget what is kept of the relays and has no more use, in the
    /// store and in memory, since nothing else does (decision 2026-10-04
    /// §6, §16): of a relay that the device is no longer set up with, of
    /// a pair channel whose delete went everywhere, and of a channel that
    /// is the device's no longer.
    ///
    /// Which relays the device is set up with is known by their keys
    /// while every one of them is connected, and not otherwise
    /// ([`Self::set_up_by_key`]): nothing is forgotten of any relay
    /// then.
    fn forget_done(&self, relays: &[Relay]) {
        let set_up = self.set_up_by_key(relays);
        let own = {
            let db = lock(&self.state.db);
            let own = &self.state.identity;
            match at_relays::forget_what_is_done(&db, own, set_up.as_deref()) {
                Ok(forgotten) if forgotten == Default::default() => {}
                Ok(forgotten) => tracing::debug!(
                    relays = forgotten.relays,
                    pair_channels = forgotten.pairs,
                    "what was kept of relays that are set up no longer, and of pair channels whose delete went everywhere, is forgotten"
                ),
                Err(e) => tracing::debug!(error = %e, "could not forget what is kept for nothing"),
            }
            at_relays::channels(&db, own)
        };
        let Ok(own) = own else {
            return;
        };
        let own: Vec<[u8; 32]> = own.iter().map(|channel| channel.id).collect();
        lock(&self.kept).left.retain(|(relay, channel, _), _| {
            still_of_use(&(*relay, *channel), set_up.as_deref(), &own)
        });
        lock(&self.handed).retain(|there, _| still_of_use(there, set_up.as_deref(), &own));
    }

    // ── A change that was not dealt with ────────────────────────────

    /// Deal with each change that the device was answered with and has not
    /// dealt with, where there is one, at each pass, whatever became of the
    /// connection it came on. Until each is dealt with, there is no leave
    /// anywhere, and nothing is sent in a shared channel (decision 2026-12-24
    /// (no clean break), rule 9).
    ///
    /// - One that could not be applied is tried again (decision 2026-10-04
    ///   §4.2).
    /// - One that this version cannot read is not: only a change made after it
    ///   ends that ([`cordelia_api::undealt::waits`]), or a later version.
    /// - Those that the store kept are read at the node's first pass, and each
    ///   is tried then, so an update reads it with no relay to hand it again.
    /// - One that the store could not keep as it came is written down as soon as
    ///   it can: a restart then does not forget it.
    ///
    /// **A device whose store takes no write sends nothing** (the same rule): it
    /// could not keep a removal that a relay answers it with, and would forget
    /// it at the next start. So the first pass tries one write
    /// ([`cordelia_api::undealt::takes_a_write`]). Where that fails, or what was
    /// kept does not read, nothing is asked and nothing sent, the status says
    /// why, and the next pass tries again.
    ///
    /// It is asked in every pass before the timer's asks whether anything can
    /// wait ([`Settled`]), so no pass passes over it. **That a change was dealt
    /// with is written, but where the store never took it:** where it could not
    /// be read or written as the answer was judged, and the change is then one
    /// that this device is past.
    ///
    /// Returns whether the pass may go on: not where the store fails.
    fn try_again(&self) -> bool {
        if !self.not_dealt_with_read.load(Ordering::SeqCst) {
            let read = self.reads_what_it_kept();
            let mut kept = lock(&self.kept);
            match read {
                Ok(waiting) => {
                    kept.store_fails = None;
                    for change in waiting {
                        let known = |one: &NotDealtWith| one.change.entry.id() == change.entry.id();
                        if !kept.not_dealt_with.iter().any(known) {
                            kept.not_dealt_with.push(NotDealtWith {
                                change,
                                how: How::Untried,
                                written_down: true,
                                disk_refuses: None,
                            });
                        }
                    }
                    self.not_dealt_with_read.store(true, Ordering::SeqCst);
                }
                Err(fails) => {
                    // Said once: a log can be on the disk that is full.
                    if kept.store_fails.is_none() {
                        let (why, what) = match &fails {
                            StoreFails::ToRead(why) => (
                                why,
                                "could not read which changes to your devices this device has not dealt with: it sends nothing until it can",
                            ),
                            StoreFails::ToWrite(why) => (
                                why,
                                "the store takes no write: this device sends nothing until it does, since it could not keep a change that removes a device",
                            ),
                        };
                        tracing::warn!(error = %why, "{what}");
                    }
                    kept.store_fails = Some(fails);
                    self.says_what_holds(&kept);
                    return false;
                }
            }
        }
        let waiting = lock(&self.kept).not_dealt_with.clone();
        for one in waiting {
            let id = one.change.entry.id();
            match self.deals_with(&one) {
                Some(how) => {
                    let noted = match one.written_down {
                        true => Ok(()),
                        false => self.writes_down(&one.change),
                    };
                    let mut kept = lock(&self.kept);
                    let same = |one: &&mut NotDealtWith| one.change.entry.id() == id;
                    if let Some(one) = kept.not_dealt_with.iter_mut().find(same) {
                        one.disk_refuses = disk_refuses(&noted, &how);
                        one.how = how;
                        one.written_down |= noted.is_ok();
                    }
                }
                None => self.dealt_with(&id),
            }
        }
        self.goes_by_what_waits();
        true
    }

    /// What the store kept of the changes not dealt with when the node last ran,
    /// once it has shown that it takes a write.
    fn reads_what_it_kept(&self) -> Result<Vec<cordelia_api::undealt::Undealt>, StoreFails> {
        let db = lock(&self.state.db);
        let kept =
            cordelia_api::undealt::all(&db).map_err(|e| StoreFails::ToRead(e.to_string()))?;
        cordelia_api::undealt::takes_a_write(&db)
            .map_err(|e| StoreFails::ToWrite(e.to_string()))?;
        Ok(kept)
    }

    /// Have the store keep `change`. **Where it refuses, it is tried once more
    /// with the store's log written back** (decision 2026-12-25 (full disk),
    /// rule 2): that write goes over the blocks that the log has, which on a
    /// full disk of ext4 or xfs needs no new one.
    fn writes_down(&self, change: &cordelia_api::undealt::Undealt) -> Result<(), PersonError> {
        let db = lock(&self.state.db);
        let note = || cordelia_api::undealt::note(&db, &change.relay, &change.entry);
        // Where the log cannot be written back whole, there is no more room in
        // it than before.
        note().or_else(|e| match cordelia_storage::db::checkpoint_passive(&db) {
            Ok(true) => note(),
            _ => Err(e),
        })
    }

    /// The change entry of each change that waits to be dealt with: a device
    /// shows those too, at every relay it reaches (decision 2026-12-25 (full
    /// disk), rule 1).
    fn what_waits(&self) -> Vec<CheckedEntry> {
        let kept = lock(&self.kept);
        let entry = |one: &NotDealtWith| one.change.entry.clone();
        kept.not_dealt_with.iter().map(entry).collect()
    }

    /// Deal with `one`: how far the device came, or `None` where it is dealt
    /// with.
    fn deals_with(&self, one: &NotDealtWith) -> Option<How> {
        let entry = &one.change.entry;
        let (waits, followed) = {
            let db = lock(&self.state.db);
            (
                cordelia_api::undealt::waits(&db, &self.state.identity, entry),
                at_relays::to_show(&db).ok().flatten(),
            )
        };
        match waits {
            Ok(true) => {}
            Ok(false) => return None,
            Err(e) => return Some(How::Unapplied(e.to_string())),
        }
        if one.how == How::Unread {
            return Some(How::Unread);
        }
        // A device that keeps no change entry to show, or whose entry does not
        // read now: the change waits.
        let Some(followed) = followed else {
            return Some(one.how.clone());
        };
        // Tried at each pass, it counts as a change of settings only
        // once it is dealt with by applying a statement or by a change of
        // the device's state.
        match self.answered_as_a_change(&followed.entry, entry, self.unix()) {
            Ok(Answered::Shown(Shown::Refused(why))) if self.cannot_read(entry, &why) => {
                Some(How::Unread)
            }
            // A device that has stopped takes no change, and sends nothing: this
            // one waits until a person adds the device again.
            Ok(Answered::Shown(Shown::Refused(cordelia_api::person::Refused::Stopped))) => {
                Some(one.how.clone())
            }
            // The entry went through the one door, and the device did
            // with it what a change entry has it do: nothing waits now.
            Ok(done) => {
                tracing::info!(
                    ?done,
                    "a change that waited to be dealt with was dealt with"
                );
                // A move was said where it was made.
                if let Answered::Shown(Shown::Applied(applied)) = &done {
                    self.not_carried(applied);
                }
                None
            }
            Err(e) => Some(How::Unapplied(e.to_string())),
        }
    }

    /// Whether `entry`, which was refused for `why`, is a change of the
    /// person's that this version cannot read
    /// ([`cordelia_api::undealt::cannot_be_read`]). One that cannot be told
    /// is one.
    fn cannot_read(&self, entry: &CheckedEntry, why: &cordelia_api::person::Refused) -> bool {
        let cordelia_api::person::Refused::NotAChangeEntry(why) = why else {
            return false;
        };
        let db = lock(&self.state.db);
        cordelia_api::undealt::cannot_be_read(&db, &self.state.identity, entry, why).unwrap_or(true)
    }

    /// The device was answered by the relay called `relay` with the change
    /// `entry`, and came `how` far with it: it sends nothing from now, until
    /// it has dealt with it. That is so before anything is written down, and
    /// where nothing can be. A change that this one was made after waits no
    /// more by itself: dealing with the later one deals with it.
    ///
    /// **One that is new here wakes the pass at once,** which shows it to every
    /// relay that the device reaches (decision 2026-12-25 (full disk), rule 1):
    /// a restart may forget it. One that a relay gives again does not, or each
    /// pass would ask for the next.
    fn has_not_dealt_with(&self, relay: &str, entry: &CheckedEntry, how: How) {
        use cordelia_api::undealt::{Undealt, is_before};
        let change = Undealt {
            relay: relay.to_string(),
            entry: entry.clone(),
        };
        let mut is_new = false;
        {
            let mut kept = lock(&self.kept);
            let waiting = &mut kept.not_dealt_with;
            let same = |one: &&mut NotDealtWith| one.change.entry.id() == entry.id();
            if let Some(one) = waiting.iter_mut().find(same) {
                one.how = how;
            } else if !waiting
                .iter()
                .any(|one| is_before(entry, &one.change.entry))
            {
                waiting.retain(|one| !is_before(&one.change.entry, entry));
                // Any one is enough, and the store keeps as many.
                if waiting.len() < MAX_CHANGE_HEADS {
                    waiting.push(NotDealtWith {
                        change: change.clone(),
                        how,
                        written_down: false,
                        disk_refuses: None,
                    });
                    is_new = true;
                }
            }
            self.says_what_holds(&kept);
        }
        let noted = self.writes_down(&change);
        if let Err(e) = &noted {
            tracing::warn!(relay, error = %e, "could not keep the change that a relay answered with: it is known until this node stops, and this device tries again");
        }
        {
            let mut kept = lock(&self.kept);
            let same = |one: &&mut NotDealtWith| one.change.entry.id() == entry.id();
            if let Some(one) = kept.not_dealt_with.iter_mut().find(same) {
                one.written_down |= noted.is_ok();
                one.disk_refuses = disk_refuses(&noted, &one.how);
            }
            self.says_what_holds(&kept);
        }
        if is_new {
            self.state.own_channels.ask_whole();
        }
    }

    /// The change whose entry is named `id` was dealt with.
    fn dealt_with(&self, id: &[u8; 32]) {
        lock(&self.kept)
            .not_dealt_with
            .retain(|one| one.change.entry.id() != *id);
        let forgotten = cordelia_api::undealt::dealt_with(&lock(&self.state.db), id);
        if let Err(e) = forgotten {
            tracing::debug!(error = %e, "could not forget a change that was dealt with: it is looked at again when the node starts");
        }
    }

    /// There is leave again only once no change waits to be dealt with, and
    /// those that the store keeps were read.
    fn goes_by_what_waits(&self) {
        self.says_what_holds(&lock(&self.kept));
    }

    /// Have the leave, and whoever sends a message, go by what `kept` says waits
    /// to be dealt with. Said with that held, so that a change which another turn
    /// is answered with meanwhile is not passed over.
    fn says_what_holds(&self, kept: &Kept) {
        let why = kept.held_back();
        let read = self.not_dealt_with_read.load(Ordering::SeqCst);
        self.leave.could_not_apply(why.is_some() || !read);
        self.state
            .own_channels
            .hold_back(why.as_ref().and_then(cordelia_api::state::HeldBack::of));
        if let Some(why) = why {
            self.state.own_channels.cannot_go_on(why);
        }
    }

    /// Say in the log each file whose record could not be carried when
    /// the device applied a statement (decision 2026-10-04 §4.2): what
    /// its store held in that slot no longer opens. `cordelia devices`
    /// says the same.
    fn not_carried(&self, applied: &cordelia_api::person::Applied) {
        for (name, file) in &applied.not_carried {
            tracing::warn!(
                name,
                file,
                "what this device held of a file could not be read, and was not carried: it meets its channel as a new file does"
            );
        }
    }

    /// The device applied a change, or moved to one: each change that it is
    /// past by that is dealt with. Any other is looked at at the next pass.
    fn applied(&self) {
        let waiting = lock(&self.kept).not_dealt_with.clone();
        for one in waiting {
            let entry = &one.change.entry;
            let waits =
                cordelia_api::undealt::waits(&lock(&self.state.db), &self.state.identity, entry);
            if matches!(waits, Ok(false)) {
                self.dealt_with(&entry.id());
            }
        }
        self.goes_by_what_waits();
    }

    // ── The show ────────────────────────────────────────────────────

    /// Show the change entry that the device keeps on `link`, and deal
    /// with what it is answered, until an answer leaves nothing more to
    /// show (decision 2026-10-04 §2.4 item 5, §4.6). Returns whether the
    /// last answer gave leave to use the connection.
    ///
    /// Where the relay answered the entry shown whole, and there is no
    /// leave, the show is made again there only after a wait, a little
    /// longer each time (§16): the change followed is not shown while it
    /// lasts, and each head set aside is (decision 2026-10-24 (removal),
    /// rule 18), in a round that is no attempt at the relay. An answer
    /// that gives leave ends it. **Only an answer starts the wait:** a
    /// whole show whose stream is reset, which is how a relay says "not
    /// now" to an asker that is over its bytes for the minute, is made
    /// again at the next pass.
    async fn show_at(&self, link: &Link, gated: bool) -> bool {
        let mut round = Round::default();
        let gave_leave = self.show_round(link, &mut round, gated).await;
        if round.shown {
            self.round_ended(link, &round);
        }
        // Its answers are judged: the relay is heard (rule 5).
        if round.answered {
            self.leave.heard(link.name());
        }
        let now = self.clock.now();
        let mut kept = lock(&self.kept);
        let of = kept.relays.entry(link.name().to_string()).or_default();
        if gave_leave {
            of.show_left = None;
            of.refuses = None;
        } else if let (true, Some(entry)) = (round.whole_answered, round.entry) {
            let refusals = match &of.show_left {
                Some((shown, left)) if *shown == entry => left.refusals.saturating_add(1),
                _ => 1,
            };
            let until = now + refused_wait(refusals);
            of.show_left = Some((entry, LeftFor { refusals, until }));
        }
        gave_leave
    }

    /// A round of shows on `link` ended, and the attempt at the relay with
    /// it (decision 2026-10-19 §1): with what its latest show that counts
    /// said, or with nothing that says whether the relay holds the entry.
    fn round_ended(&self, link: &Link, round: &Round) {
        let relay = self.id_of(link);
        let said = round.said.unwrap_or(Said::Neither);
        // An answer that it does not hold the entry is believed though it
        // could not be written down.
        let holds = if said == Said::Lacks {
            Holds::Lacks
        } else {
            let db = lock(&self.state.db);
            let _one = one_read(&db);
            let kept = at_relays::kept_id(&db).ok().flatten();
            let known = known::read(&db).unwrap_or_default();
            known::holds(known.of(&relay), kept, Some(link.relay().0))
        };
        self.reach.show_ends(&relay, link.id(), said, holds);
    }

    /// Whether a show of the entry named `entry` waits at the relay
    /// called `relay`: its last show there got no leave, and the wait
    /// since has not gone by.
    fn show_waits(&self, relay: &str, entry: &[u8; 32]) -> bool {
        let now = self.clock.now();
        lock(&self.kept)
            .relays
            .get(relay)
            .and_then(|of| of.show_left.as_ref())
            .is_some_and(|(shown, left)| shown == entry && now < left.until)
    }

    /// [`Self::show_at`], for one round of shows, with what became of
    /// them said in `round` (decision 2026-10-24 (removal), rule 18).
    ///
    /// **The change followed first, and then each head set aside:** at a
    /// relay that names the role RELAY_ROLE_HEADS every one, and at one
    /// that does not none numbered above the change followed
    /// ([`at_relays::Shows::heads_shown`]). A head that a relay answers
    /// with another entry is not shown again in the round, nor on the
    /// connection at a relay that does not name the role.
    ///
    /// **A change that waits to be dealt with is shown as a head is, after
    /// them** (decision 2026-12-25 (full disk), rule 1). The device does not
    /// keep it as one: a relay that hands it gives it to the one door again.
    ///
    /// **Leave comes from the answer to the change followed**, and a later
    /// show of a head does not take it away ([`Leave::show`]). An answer
    /// that hands a head the device keeps gives no leave, and does not end
    /// the round: the change followed is shown again. The same head handed
    /// twice in the round ends it: at a relay that does not name the role,
    /// with leave, since a relay of the version before does that and holds
    /// that head alone; at one that names it, with none, since a relay of
    /// this version hands a head twice only where it lacks the change. An
    /// `Other` is always followed by a whole show, of the entry shown.
    ///
    /// **While the show of the change followed waits** after an answer
    /// that gave no leave ([`Self::show_waits`]), only that show is left
    /// out: each head is shown, on every pass, and the round gives no
    /// leave, and is no attempt at the relay for the status.
    ///
    /// Only the answer to the show of the change followed is the relay's
    /// latest answer (decision 2026-10-19 §1): what `round` says of it.
    async fn show_round(&self, link: &Link, round: &mut Round, gated: bool) -> bool {
        // Whether the change followed is to be shown, the heads shown in
        // this round, how often each entry was handed whole in it, and the
        // entry that is shown whole next.
        let mut followed_due = true;
        let mut heads_shown: HashSet<[u8; 32]> = HashSet::new();
        let mut handed: HashMap<[u8; 32], u32> = HashMap::new();
        let mut whole_of: Option<[u8; 32]> = None;
        let mut leave = false;
        // Whether the show of the change followed waits in this round.
        let mut waits = false;
        for _ in 0..SHOWS_IN_A_PASS {
            let mut shows = match at_relays::to_show(&lock(&self.state.db)) {
                Ok(Some(shows)) => shows,
                Ok(None) => return false,
                Err(e) => {
                    tracing::debug!(error = %e, "could not read the change entry to show");
                    return false;
                }
            };
            shows.heads.extend(self.what_waits());
            let followed = shows.entry.clone();
            round.entry = Some(followed.id());
            let not_again = lock(&self.kept)
                .links
                .get(&link.id())
                .map(|of| of.not_again.clone())
                .unwrap_or_default();
            let mut heads = shows.heads_shown(link.keeps_heads()).filter(|head| {
                !heads_shown.contains(&head.id()) && !not_again.contains(&head.id())
            });
            let next = match whole_of {
                // A head to be shown whole goes on being shown.
                Some(id) if !followed_due && id != followed.id() => {
                    heads.find(|head| head.id() == id).cloned()
                }
                _ if followed_due => Some(followed.clone()),
                _ => heads.next().cloned(),
            };
            // Every head is shown: the round ends with what the change
            // followed was answered.
            let Some(entry) = next else {
                return leave;
            };
            let id = entry.id();
            let is_followed = id == followed.id();
            if is_followed {
                // While the device wakes, a relay that it has not heard
                // from since it woke is shown the entry whatever wait its
                // last show there left (§16): the device goes on only
                // once every relay has answered, and a relay that is not
                // asked is one that every wake would wait its whole time
                // for.
                let must_be_heard = self.leave.is_waking() && !self.leave.has_heard(link.name());
                if !must_be_heard && self.show_waits(link.name(), &id) {
                    // Only the show of the change followed waits: each head
                    // is still shown, on every pass (rule 18). The round
                    // gives no leave, and says nothing of whether the relay
                    // holds the change.
                    (waits, followed_due) = (true, false);
                    continue;
                }
            }
            let short = whole_of != Some(id) && self.known_whole(link, &id);
            // A show of a read is held to the relay's count of refusals
            // for now, as each of its requests is: a short show refused
            // for now is followed by a whole one only below the count.
            if gated && !self.asks_after_refusals(link) {
                return leave;
            }
            // A round in which only heads are shown, while the show of the
            // change followed waits, is no attempt at the relay (decision
            // 2026-10-19 §1): what the status says of it stands.
            if !round.shown && (is_followed || !waits) {
                round.shown = true;
                self.reach.show_begins(&self.id_of(link));
            }
            let answered = match self.leave.show(link, &entry, short, is_followed).await {
                Ok(answered) => answered,
                // A short show that is not answered is followed by a
                // whole one.
                Err(_) if short => {
                    whole_of = Some(id);
                    continue;
                }
                Err(e) => {
                    tracing::debug!(relay = link.name(), error = %e, "a show was not answered");
                    if is_followed {
                        round.said = None;
                        return false;
                    }
                    return leave;
                }
            };
            round.answered = true;
            if is_followed {
                round.whole_answered |= !short;
            }
            if !short {
                whole_of = None;
            }
            self.shown(link, &entry, short, answered.bytes);
            match answered.answer {
                ShowAnswer::Held | ShowAnswer::Taken if is_followed => {
                    self.holds(link, &entry, true);
                    round.said = Some(Said::Holds);
                    (leave, followed_due) = (true, false);
                }
                ShowAnswer::Refused(EntryRefused::NoRoom | EntryRefused::OverLimit)
                    if is_followed =>
                {
                    // The relay holds none, or an earlier one, and would
                    // have taken this one: it holds no later change.
                    let over_allowance =
                        answered.answer == ShowAnswer::Refused(EntryRefused::OverLimit);
                    self.holds(link, &entry, false);
                    round.said = Some(Said::Lacks);
                    let refused = self.no_room(link, over_allowance, RefusedOf::Change);
                    self.lacks_for_room(link, refused);
                    (leave, followed_due) = (true, false);
                }
                ShowAnswer::Refused(EntryRefused::NotSigned) => {
                    tracing::warn!(
                        relay = link.name(),
                        "a relay says that a change entry this device keeps is not signed as it must be"
                    );
                    if is_followed {
                        round.said = None;
                        return false;
                    }
                    heads_shown.insert(id);
                }
                // A head that the relay holds, took, or has no room for:
                // the next.
                ShowAnswer::Held | ShowAnswer::Taken | ShowAnswer::Refused(_) => {
                    heads_shown.insert(id);
                }
                // "Show it whole" to a short show is no answer: the whole
                // show that follows is what counts.
                ShowAnswer::Whole if short => whole_of = Some(id),
                // "Show it whole" is no answer to the whole entry.
                ShowAnswer::Whole if is_followed => {
                    round.said = None;
                    return false;
                }
                ShowAnswer::Whole => {
                    heads_shown.insert(id);
                }
                ShowAnswer::Other { .. } => {
                    // The relay holds another, and says only its name. An
                    // `Other` hands nothing: the entry shown is shown whole,
                    // and the relay hands the other whole (rules 16 and 18).
                    if is_followed {
                        self.holds(link, &entry, false);
                        round.said = Some(Said::Lacks);
                        self.lacks_for_another(link, None);
                        leave = false;
                    }
                    if !short {
                        if is_followed {
                            return false;
                        }
                        heads_shown.insert(id);
                        continue;
                    }
                    whole_of = Some(id);
                }
                ShowAnswer::Another(bytes) => {
                    if is_followed {
                        self.holds(link, &entry, false);
                        round.said = Some(Said::Lacks);
                        self.lacks_for_another(link, None);
                        leave = false;
                    } else {
                        // A head answered with another entry is not shown
                        // again in the round, nor on the connection at a
                        // relay that does not name the role `heads`. One
                        // that names it remembers what it was shown whole,
                        // and is shown it in short at the next pass.
                        heads_shown.insert(id);
                        if !link.keeps_heads() {
                            self.not_again(link, &id);
                        }
                    }
                    let Some(another) = Entry::from_wire(&bytes)
                        .ok()
                        .and_then(|entry| entry.check().ok())
                    else {
                        tracing::warn!(
                            relay = link.name(),
                            "a relay answered a show with what is no entry; nothing is done with it"
                        );
                        return leave;
                    };
                    // The relay handed it whole on this connection.
                    self.knows_whole(link, &another.id());
                    let times = handed.entry(another.id()).or_insert(0);
                    *times += 1;
                    if shows.keeps(&another.id()) {
                        // An answer that hands a head the device keeps gives
                        // no leave, and does not end the round. Handed twice
                        // in it, it ends it.
                        if *times >= 2 {
                            return match link.keeps_heads() {
                                // A relay of this version lacks the change.
                                true => false,
                                // A relay of the version before holds that
                                // head alone: leave, and it lacks the change.
                                false => {
                                    self.leave.grant(link, &followed);
                                    true
                                }
                            };
                        }
                        followed_due = true;
                        continue;
                    }
                    // One it does not keep goes through the one door. Where
                    // the device keeps it then, applied, moved to, set
                    // aside or kept by a close, it shows what it follows
                    // again: the hand gave no leave.
                    if !self.answered_with(link, &entry, &another) {
                        if is_followed {
                            return false;
                        }
                        continue;
                    }
                    followed_due = true;
                }
            }
        }
        leave
    }

    /// Whether the relay at `link` was shown whole on this connection the
    /// entry named `id`, or handed it whole there: it may be shown in
    /// short there (decision 2026-10-24 (removal), rule 16).
    fn known_whole(&self, link: &Link, id: &[u8; 32]) -> bool {
        lock(&self.kept)
            .links
            .get(&link.id())
            .is_some_and(|of| of.known_whole.contains(id))
    }

    /// The relay at `link` was shown whole, or handed whole, the entry
    /// named `id` on this connection. As a relay of this version
    /// remembers them, at most twice MAX_CHANGE_HEADS are kept, the one
    /// kept longest put out first. A relay that remembers fewer answers a
    /// short show of one it forgot with "show it whole", and is shown it.
    fn knows_whole(&self, link: &Link, id: &[u8; 32]) {
        let mut kept = lock(&self.kept);
        let known = &mut kept.links.entry(link.id()).or_default().known_whole;
        known.retain(|known| known != id);
        if known.len() >= 2 * MAX_CHANGE_HEADS {
            known.pop_front();
        }
        known.push_back(*id);
    }

    /// The head set aside named `id` was answered with another entry on
    /// the connection at `link`, a relay that does not name the role
    /// `heads`: it is not shown there again (decision 2026-10-24
    /// (removal), rule 18). A relay of the version before
    /// remembers one entry shown whole in a slot: shown two, each would
    /// cost a whole entry each way at every pass.
    fn not_again(&self, link: &Link, id: &[u8; 32]) {
        let mut kept = lock(&self.kept);
        let of = kept.links.entry(link.id()).or_default();
        if of.not_again.len() < MAX_CHANGE_HEADS {
            of.not_again.insert(*id);
        }
    }

    /// Give the one door the entry `another` that the device was answered
    /// with where it showed `shown` ([`at_relays::answered`]).
    ///
    /// Applying a statement waits for a sync cycle that is running to
    /// stop, and counts as a change of settings (decision 2026-10-04
    /// §4.2): no file is written, and nothing is published, in an old
    /// channel after it. So does a change of the device's state. **An
    /// entry that does neither counts as no change**
    /// ([`AppState::as_a_change_where`]): one that the device keeps, one
    /// behind the statement it has applied, one that is refused. A relay
    /// answers with such an entry as often as it is shown one, and a
    /// cycle is not stopped for it.
    ///
    /// **Nor does a head set aside, or a close** (decision 2026-10-24
    /// (removal), rules 5 and 10): the transaction that keeps the head and
    /// the keys it removes commits at once, and is not undone to wait for
    /// the cycle. A closed device seals nothing from that commit, whatever
    /// a running cycle does (`Standing::to_write`), so its close commits
    /// with it. A refusal that closed the device is a close: it commits at
    /// once, and wakes the pass (rule 19), wherever it was answered.
    ///
    /// **A move waits for the cycle's turn, and nothing else does** (rules
    /// 5 and 9): the move is held back where the entry is judged, so that
    /// the device is closed in the transaction that commits at once; it
    /// then moves as a change of settings ([`Self::moves`]), and the
    /// outcome is the move.
    fn answered_as_a_change(
        &self,
        shown: &CheckedEntry,
        another: &CheckedEntry,
        now: i64,
    ) -> Result<Answered, PersonError> {
        let identity = &self.state.identity;
        // What the entry says of removals commits first, with the close it
        // brings, before anything waits for the cycle's turn (rule 5): an
        // apply or a move then waits with the device closed, and no turn
        // at another relay sends under the change it leaves meanwhile.
        if another.channel == shown.channel
            && another.author == shown.author
            && another.slot == shown.slot
        {
            let known = cordelia_api::person::know_what_is_shown(
                &lock(&self.state.db),
                identity,
                another,
                now,
            );
            match known {
                Ok(true) => {
                    tracing::warn!(
                        "a change shown removes a device that holds the secret this device follows: it sends nothing more under it"
                    );
                    self.state.own_channels.ask_whole();
                }
                Ok(false) => {}
                Err(e) => return Err(e),
            }
        }
        let (outcome, changed) = self.state.as_a_change_where(
            |db| {
                cordelia_api::person::with_moves_held_back(|| {
                    at_relays::telling_a_change(db, |db| {
                        at_relays::answered(db, identity, shown, another, now)
                    })
                })
            },
            |(outcome, changed)| match (outcome, changed) {
                (Ok(Answered::Shown(Shown::SetAside | Shown::Closed | Shown::Refused(_))), _) => {
                    Came::Nothing
                }
                (_, true) => Came::Changed,
                (_, false) => Came::Nothing,
            },
        );
        // A refusal changes where the device stands only where the keys it
        // kept closed it.
        if changed && matches!(outcome, Ok(Answered::Shown(Shown::Refused(_)))) {
            tracing::warn!(
                "a change was refused, and the keys it removes leave the change this device follows not clear: it is closed until the two are settled"
            );
            self.state.own_channels.ask_whole();
        }
        // Closed where the move was held back, or by a refusal: it moves
        // now, where a change it keeps is clear and counts it.
        let closed = matches!(
            outcome,
            Ok(Answered::Shown(Shown::Closed | Shown::Refused(_)))
        );
        if closed && let Some(Ok(Shown::Moved(applied))) = self.moves(now) {
            return Ok(Answered::Shown(Shown::Moved(applied)));
        }
        outcome
    }

    /// Move the device, where the change it follows is not clear and a
    /// change it keeps as a head set aside is clear and counts it (decision
    /// 2026-10-24 (removal), rules 8 and 9), as a change of settings: it
    /// waits for the sync cycle's turn. `None` where there is no move to
    /// make, as the database says before it asks for the change; the move
    /// itself asks again, in its own transaction.
    fn moves(&self, now: i64) -> Option<Result<Shown, PersonError>> {
        let identity = &self.state.identity;
        let due = cordelia_api::person::would_move(&lock(&self.state.db), identity);
        match due {
            Ok(true) => {}
            Ok(false) => return None,
            Err(e) => return Some(Err(e)),
        }
        let moved = self
            .state
            .as_a_change(|db| cordelia_api::person::move_to_a_clear_change(db, identity, now));
        match moved {
            Ok(Some(Shown::Moved(applied))) => {
                tracing::warn!(
                    statement = applied.number,
                    carried = applied.carried,
                    "the change this device followed lists a device that was removed: it moved, with no phrase, to a clear change that lists it"
                );
                self.not_carried(&applied);
                self.applied();
                // A change in what the device keeps: it shows at every
                // relay it reaches at once (rule 19).
                self.state.own_channels.ask_whole();
                Some(Ok(Shown::Moved(applied)))
            }
            Ok(shown) => shown.map(Ok),
            Err(e) => {
                tracing::warn!(error = %e, "could not move to a clear change");
                Some(Err(e))
            }
        }
    }

    /// The device was answered on `link` with `another`, where it showed
    /// `shown`: the entry goes through the one door. Returns whether the
    /// device keeps it now: it applied it, moved, set it aside, or kept it
    /// as it closed (decision 2026-10-24 (removal), rule 18: an answer
    /// that hands a head the device keeps does not end a round).
    fn answered_with(&self, link: &Link, shown: &CheckedEntry, another: &CheckedEntry) -> bool {
        let now = self.unix();
        let outcome = self.answered_as_a_change(shown, another, now);
        let relay = link.name();
        match outcome {
            // Moved where it was answered: what the move says is said
            // where it was made ([`Self::moves`]).
            Ok(Answered::Shown(Shown::Moved(_))) => true,
            Ok(Answered::Shown(Shown::Applied(applied))) => {
                tracing::info!(
                    relay,
                    statement = applied.number,
                    carried = applied.carried,
                    "applied a change that a relay held"
                );
                self.not_carried(&applied);
                self.applied();
                // A change in what the device keeps: it shows at every
                // relay it reaches at once (decision 2026-10-24 (removal),
                // rule 19).
                self.state.own_channels.ask_whole();
                true
            }
            Ok(Answered::Shown(Shown::SetAside)) => {
                tracing::info!(
                    relay,
                    "a relay holds a change made apart from the one this device follows: it is set aside, and this device goes on"
                );
                self.state.own_channels.ask_whole();
                true
            }
            Ok(Answered::Shown(Shown::Closed)) => {
                tracing::warn!(
                    relay,
                    "a relay holds a change made apart, and no change that lists this device is clear of a removed device: it is closed until the two are settled"
                );
                self.state.own_channels.ask_whole();
                true
            }
            Ok(Answered::Shown(
                stopped @ (Shown::Removed | Shown::NotListed | Shown::NotOpened),
            )) => {
                tracing::warn!(
                    relay,
                    ?stopped,
                    "a relay holds a change by which this device stops"
                );
                false
            }
            Ok(Answered::Shown(Shown::Held | Shown::Behind)) => false,
            Ok(Answered::Shown(Shown::Refused(why))) => {
                tracing::debug!(
                    relay,
                    ?why,
                    "the entry that a relay answered a show with was refused"
                );
                // An entry that is no change entry this device takes, held
                // by the relay in the place of its own: the relay gives
                // no leave for as long as it holds it, and the status
                // says so.
                if self.cannot_read(another, &why) {
                    tracing::warn!(
                        relay,
                        "a relay answered with a change to your devices that this version cannot read: this device sends nothing until it is updated"
                    );
                    self.has_not_dealt_with(relay, another, How::Unread);
                }
                if let cordelia_api::person::Refused::NotAChangeEntry(why) = &why {
                    let mut kept = lock(&self.kept);
                    let of = kept.relays.entry(relay.to_string()).or_default();
                    of.refuses = Some(why.to_string());
                    of.lacks_for = Some(cordelia_api::state::LacksFor::Another {
                        why: Some(why.to_string()),
                    });
                }
                false
            }
            Ok(Answered::NotOfTheSlot | Answered::NotTaken) => {
                tracing::warn!(
                    relay,
                    "a relay answered a show with an entry of another slot; nothing is done with it"
                );
                false
            }
            // The device's own fault, and not the entry's: it has been
            // answered with a change that it has not applied, and neither
            // sends nor takes anywhere until it has. The entry is kept,
            // and tried again at each pass.
            Err(e) => {
                tracing::warn!(relay, error = %e, "could not apply the change that a relay answered with");
                self.has_not_dealt_with(relay, another, How::Unapplied(e.to_string()));
                false
            }
        }
    }

    /// A show on `link` was answered: of `entry`, in short or whole, in
    /// so many bytes.
    fn shown(&self, link: &Link, entry: &CheckedEntry, short: bool, bytes: usize) {
        if !short {
            self.knows_whole(link, &entry.id());
        }
        let mut kept = lock(&self.kept);
        let of = kept.relays.entry(link.name().to_string()).or_default();
        if short {
            of.counts.short_shows += 1;
        } else {
            of.counts.whole_shows += 1;
        }
        of.counts.shown_bytes += bytes as u64;
        // A show counts at the relay as what is pushed does.
        let cost = if short {
            ENTRY_OVERHEAD_BYTES as u64
        } else {
            entry_cost(entry.content.len())
        };
        paced(of).record(cost);
    }

    /// The relay at `link` answered a show of `entry`: it holds it, or it
    /// does not. The answer writes over the one before in what is known of
    /// the relay, kept across starts (decision 2026-10-19 §1, rule 2).
    fn holds(&self, link: &Link, entry: &CheckedEntry, holds: bool) {
        {
            let mut kept = lock(&self.kept);
            let of = kept.relays.entry(link.name().to_string()).or_default();
            of.holds = Some((entry.id(), holds));
            if holds {
                of.lacks_for = None;
            }
        }
        let relay = self.id_of(link);
        let (by, now) = (link.relay().0, self.unix());
        let noted = known::note_answer(&lock(&self.state.db), &relay, &entry.id(), holds, &by, now);
        if let Err(e) = noted {
            tracing::debug!(relay = link.name(), error = %e, "could not note a relay's answer to a show");
        }
    }

    /// The relay at `link` said that it lacks the change entry shown it
    /// because it had no room for it: `refused`, that refusal, is why the
    /// wait says that it refuses the change (decision 2026-10-19 §5, S8).
    /// It is the change's own refusal, and not the relay's last kept
    /// ([`NoRoom::keep`]), which may be of the personal channel in the
    /// same pass.
    fn lacks_for_room(&self, link: &Link, refused: NoRoom) {
        let mut kept = lock(&self.kept);
        let of = kept.relays.entry(link.name().to_string()).or_default();
        of.lacks_for = Some(cordelia_api::state::LacksFor::Room(refused));
    }

    /// The relay at `link` said that it lacks the change entry shown it
    /// because it holds another: `why` this device does not take that
    /// one, where it is known.
    fn lacks_for_another(&self, link: &Link, why: Option<String>) {
        let mut kept = lock(&self.kept);
        let of = kept.relays.entry(link.name().to_string()).or_default();
        of.lacks_for = Some(cordelia_api::state::LacksFor::Another { why });
    }

    /// The relay at `link` refused something that it would have taken:
    /// the change entry, or an entry of the channel `refused`. One
    /// refusal is kept for each relay ([`NoRoom::keep`]). Returns the
    /// refusal, kept or not.
    fn no_room(&self, link: &Link, over_allowance: bool, refused: RefusedOf) -> NoRoom {
        let at = self.unix();
        let mut kept = lock(&self.kept);
        let of = kept.relays.entry(link.name().to_string()).or_default();
        if of.no_room.is_none() {
            tracing::info!(
                relay = link.name(),
                over_allowance,
                refused = ?refused,
                "a relay had no room for what this device sent; it is kept, and sent again"
            );
        }
        let refused = NoRoom {
            at,
            over_allowance,
            of: refused,
        };
        NoRoom::keep(&mut of.no_room, refused.clone(), of.passes);
        refused
    }

    // ── One relay's pass ────────────────────────────────────────────

    /// The pass at one relay: each channel of the device's own, in the
    /// order that [`at_relays::channels`] gives.
    ///
    /// The channels are those of the statement whose change entry the
    /// device keeps when the pass begins, and each request of the pass is
    /// built under that entry ([`Leave::open`]). Where the device comes
    /// to keep another, by a show on this connection or on any other,
    /// the pass ends there: the next reads the device's channels afresh.
    ///
    /// Says whether a whole pass read every channel that it pulls to its
    /// end here: not where it ended early, not where a pull stopped
    /// short of the end of what the relay holds, and not where a channel
    /// was passed by because its proof was not sent or not answered.
    ///
    /// **The messages channel never makes a pass short** (decision
    /// 2026-10-09 §2.1, D13): a proof of it that was not sent or not
    /// answered, a pull of it that did not reach its end, and a relay that
    /// stopped answering there, leave the pass as it was. A filled
    /// messages channel never makes a change warn or wait. It is last, so
    /// nothing of the device's own follows it. But where the pass stops
    /// there because the device came to keep another change entry, the
    /// channels of that generation were not read here, and the pass is
    /// short.
    ///
    /// **Past the limit on proofs the messages channel is passed over**
    /// in either kind of pass: nothing of it is proved, pulled or pushed
    /// where `prove` finds no room for it on the connection, and that is
    /// what the device says as the pass ends ([`Self::say_no_place`]).
    ///
    /// And whether it read the personal channel to its end here, whatever
    /// became of the channels after it, and whether it brought anything new.
    async fn relay_pass(&self, link: &Link, kind: Pass) -> Read {
        // A pass begins: what a relay refuses from here is of this pass.
        lock(&self.kept)
            .relays
            .entry(link.name().to_string())
            .or_default()
            .passes += 1;
        let read = {
            let db = lock(&self.state.db);
            let _one = one_read(&db);
            let own = at_relays::channels(&db, &self.state.identity);
            own.and_then(|own| Ok((own, at_relays::kept_id(&db)?)))
        };
        let (own, under) = match read {
            Ok((own, Some(under))) => (own, under),
            Ok((_, None)) => return Read::ALL,
            Err(e) => {
                tracing::debug!(error = %e, "could not read this device's channels");
                return Read::NOTHING;
            }
        };
        let at = At {
            link,
            under,
            gated: false,
            closed: false,
        };
        let mut read = Read::NOTHING;
        read.all = self.channels_at(&at, &own, kind, &mut read).await;
        read
    }

    /// [`Self::relay_pass`], over `own`, the channels of the device's own:
    /// says whether it read every one to its end, and notes in `read`, as it
    /// goes, the rest of what it read; and at its end, whether nothing waits
    /// to be sent. One that stops before its end leaves that unsaid.
    async fn channels_at(&self, at: &At<'_>, own: &[Own], kind: Pass, read: &mut Read) -> bool {
        let link = at.link;
        let whole = kind == Pass::Whole;
        // A connection that is to be made again for the device's memory
        // is used no more: the pass at this relay ends, and is short. One
        // made again for the messages channel alone is used as before
        // (decision 2026-10-17 §4).
        if whole && self.make_again_where_full(link, own) == Remade::Memory {
            return false;
        }
        if whole {
            self.reads_one_again(link, own);
        }
        let mut read_all = true;
        let mut quiet = true;
        for channel in own {
            let messages = channel.kind == Kind::Messages;
            // The messages channel, or the names of the person's secrets: a
            // pass that does not read one is as good as one that does. But
            // where a change of devices waits for the pass, the names count as
            // any channel of the person's: what this relay alone has of them
            // would stay behind, with no word of it.
            let counts =
                channel.kind == Kind::Secrets && self.state.own_channels.everything_is_wanted();
            let aside = !channel.kind.is_memory() && !counts;
            // What a pass that stops at this channel says, where the
            // device still keeps the change entry it began under.
            let stopped = aside && read_all;
            // Past the limit on proofs the messages channel is not proved,
            // and nothing of it is pulled or pushed: the device has no
            // messages (decision 2026-10-09 §2.1). Its memory comes first.
            // Its place is what `prove` would find here and now. The names
            // of the person's secrets are passed over so too.
            if aside && !self.has_room(link, &channel.id) {
                quiet = false;
                continue;
            }
            let mut read_to_its_end = false;
            if whole && channel.is_pulled() {
                let has_any = self.has_any(channel);
                match self.prove(at, channel, has_any).await {
                    Step::Done(true) => {}
                    // The proof was not sent, or not answered: the
                    // channel is passed by, and the pass has not read it.
                    Step::Done(false) => {
                        read_all &= aside;
                        quiet = false;
                        continue;
                    }
                    Step::Stop => return self.stopped(at, stopped),
                }
                if !has_any && self.leaves_secrets_alone(link, channel) {
                    // The pass stays quiet: this device has none to send, and
                    // the first name that it adds is a row written.
                    continue;
                }
                let mut new = false;
                let pulled = self.pull(at, channel, &mut new).await;
                read_to_its_end = matches!(pulled, Step::Done(true));
                read.new |= new && !aside && !read_to_its_end;
                if matches!(pulled, Step::Stop) {
                    return self.stopped(at, stopped);
                }
                read_all &= read_to_its_end || aside;
                if channel.kind == Kind::Secrets && read_to_its_end {
                    self.secrets_were_read(link, channel);
                }
                read.personal |= read_to_its_end && channel.kind == Kind::Personal;
                // The relay has handed the whole of a name's channel: a
                // folder with no record there yet waits for that before
                // its first cycle (decision 2026-10-04 §6). And the whole
                // of the messages channel: a device writes nothing there
                // before that, after it starts (decision 2026-10-09 §2.3).
                if read_to_its_end && matches!(channel.kind, Kind::Name(_) | Kind::Messages) {
                    let (now, own) = (self.clock.now(), &self.state.own_channels);
                    let was = own.was_fetched(&channel.id, now);
                    own.fetched_from(&channel.id, link.name(), now);
                    // What a folder has to send waits for that: its cycle is woken.
                    if !was && own.was_fetched(&channel.id, now) {
                        self.state.sync_control.ask_cycle();
                    }
                }
            }
            let mut sent = match self.push(at, channel, Which::Since).await {
                Step::Done(sent) => sent,
                Step::Stop => return self.stopped(at, stopped),
            };
            // A message that waits to be sent again is written again under
            // the next number, and pushed in this pass: the pull may have
            // handed back the device's own later entry over it, or the push
            // been answered that the relay holds another entry of the
            // device's at its revision (decision 2026-10-09 §2.3). So is
            // the device's list of what its agents read, where its table
            // holds a mark the list lacks: a mark made before the first
            // fetch, the first list of a generation, or the list after the
            // device's own later one that the pull handed back (§2.4). And
            // its lists of what a person read on it and of the bounds a
            // person set on it, by the same rules, the lists the store held
            // from before step 20 having been read first (decision
            // 2026-10-25, rules 1 and 2).
            if messages {
                self.read_held_lists();
            }
            // And its list of shared marks, `sread/`, by the same rules
            // (decision 2026-10-10 §6.1).
            if messages
                && (self.write_again()
                    | self.write_list()
                    | self.write_person_list()
                    | self.write_bounds_list()
                    | self.write_shared_list())
            {
                sent = match self.push(at, channel, Which::Since).await {
                    Step::Done(sent) => sent,
                    Step::Stop => return self.stopped(at, stopped),
                };
            }
            quiet &= sent;
            // What was carried into a name goes after the channel was
            // fetched from the relay, and after what came since (§7.3).
            if read_to_its_end
                && sent
                && channel.kind.has_versions()
                && matches!(self.push(at, channel, Which::Carried).await, Step::Stop)
            {
                return self.stopped(at, stopped);
            }
        }
        if whole {
            self.prove_listed(at, own.len()).await;
        }
        read.quiet = quiet;
        read_all
    }

    /// Whether this device has anything of `channel`, one of its own. It is
    /// asked of the names of the person's secrets alone (decision 2026-12-22
    /// (secrets), rule 8): every device holds that channel, and most people
    /// never have a name in it. A relay that answers no for it is then owed
    /// nothing. Of any other the answer is yes.
    fn has_any(&self, channel: &Own) -> bool {
        channel.kind != Kind::Secrets
            || secret_names::has_any(&lock(&self.state.db), &channel.id).unwrap_or(true)
    }

    /// Whether `channel` is not pulled at `link` in this pass: it is the names
    /// of the person's secrets, of which this device holds none, secrets are
    /// off here, and the relay said that it holds none either (decision
    /// 2026-12-22 (secrets), rule 8). **So whoever never turns secrets on pays
    /// for the proof on each connection, and for one pull in
    /// SECRETS_ASK_AGAIN_SECS,** by which a device hears of the first secret
    /// that another device sets. While a command waits for all that the relays
    /// have, as a removal does, it is pulled in each pass.
    fn leaves_secrets_alone(&self, link: &Link, channel: &Own) -> bool {
        if self.state.secrets.on() || self.state.own_channels.everything_is_wanted() {
            return false;
        }
        let now = self.clock.now();
        let mut kept = lock(&self.kept);
        let of = kept.links.entry(link.id()).or_default();
        // The proof was made with nothing to send: a "no" to it stands there.
        if !of.no_unheeded.contains(&channel.id) {
            return false;
        }
        let alone = match of.secrets_pulled {
            // The proof was made just now, and says as much as a pull.
            None => true,
            Some(at) => now.saturating_duration_since(at) < SECRETS_ASK_AGAIN,
        };
        if !alone || of.secrets_pulled.is_none() {
            of.secrets_pulled = Some(now);
        }
        alone
    }

    /// The relay at `link` handed `channel`, the names of the person's secrets,
    /// to its end. Where it holds any, that is kept, though the proof said no.
    /// And a name that this device kept in no channel moves in
    /// ([`secret_names::move_in`]).
    fn secrets_were_read(&self, link: &Link, channel: &Own) {
        let (relay, moved) = (link.relay().0, {
            let db = lock(&self.state.db);
            secret_names::move_in(&db, &self.state.identity, self.unix())
        });
        let place = at_relays::place(&lock(&self.state.db), &relay, &channel.id);
        if place.is_ok_and(|(mark, _)| mark != NO_MARK) {
            let mut kept = lock(&self.kept);
            let of = kept.links.entry(link.id()).or_default();
            of.no_unheeded.remove(&channel.id);
        }
        match moved {
            Ok(0) => {}
            Ok(names) => {
                tracing::info!(
                    relay = link.name(),
                    names,
                    "secrets: this device's names sync now"
                );
                self.state.own_channels.written();
            }
            Err(e) => {
                tracing::warn!(error = %e, "secrets: a name could not be moved to where it syncs")
            }
        }
    }

    /// Have one channel of `own`, the channels of the device's own, read
    /// again from its start at the relay at `link`, where one is due
    /// (decision 2026-10-04 §16; [`from_start::begin_one`]): this pass
    /// pulls it. **One at a time,** and none while the relay has handed
    /// more than half of what it hands in a minute: so what is new in every
    /// other channel is not kept waiting for what is read again. A read that
    /// has not ended in READS_SHORT keeps no other waiting: a full channel
    /// is read in less.
    fn reads_one_again(&self, link: &Link, own: &[Own]) {
        let (relay, now) = (link.relay().0, self.clock.now());
        let one_goes_on = lock(&self.handed).iter().any(|((at, _), read)| {
            *at == relay && now.saturating_duration_since(read.began) < READS_SHORT
        });
        if one_goes_on {
            return;
        }
        let taken = {
            let mut kept = lock(&self.kept);
            taken_from(kept.relays.entry(link.name().to_string()).or_default()).total()
        };
        if taken > PUSH_BYTES_PER_PEER_PER_MINUTE / 2 {
            return;
        }
        match from_start::begin_one(&lock(&self.state.db), &relay, own, self.unix()) {
            Ok(None) => {}
            Ok(Some(_)) => tracing::debug!(
                relay = link.name(),
                "a channel is read again at a relay from its start"
            ),
            Err(e) => tracing::debug!(error = %e, "could not begin to read a channel again"),
        }
    }

    /// A page of `channel` was taken at the relay called `name`, asked for
    /// from `asked`. Where the relay has now handed the channel from its
    /// start to its end, what of the device's own it said it stored and did
    /// not hand waits to be sent there again (decision 2026-10-04 §16;
    /// [`from_start::ended`]). `db` is the database, whose lock is held.
    fn handed(&self, db: &Connection, name: &str, asked: (Mark, u64), page: &Page<'_>) {
        let at = (*page.relay, page.channel.id);
        let handed = {
            let mut kept = lock(&self.handed);
            let (so_far, began) = match kept.remove(&at) {
                Some(read) => (Some(read.handed), read.began),
                None => (None, self.clock.now()),
            };
            let Some(handed) = Handed::after_page(so_far, asked, page) else {
                return;
            };
            if !page.entries.is_empty() {
                kept.insert(at, FromStart { handed, began });
                return;
            }
            handed
        };
        let own = &self.state.identity;
        match from_start::ended(db, own, page.relay, page.channel, &handed) {
            Ok(0) => {}
            // Not above debug: a relay at fault can have it so at every pass.
            Ok(entries) => tracing::debug!(
                relay = name,
                entries,
                "a relay did not hand entries that this device sent it: they are sent there again"
            ),
            Err(e) => {
                tracing::debug!(error = %e, "could not say what a relay lacks of what it was sent")
            }
        }
    }

    /// What a relay's pass that stopped says, where it would say `whole`
    /// had the device kept the change entry it began under: where it
    /// keeps another now, the channels of that generation were not read
    /// at this relay, and the pass is short.
    fn stopped(&self, at: &At<'_>, whole: bool) -> bool {
        whole
            && matches!(at_relays::kept_id(&lock(&self.state.db)), Ok(Some(kept)) if kept == at.under)
    }

    /// Say, as every pass ends, whether the messages channel has no place
    /// among the proofs of a connection (decision 2026-10-09 §2.1): of
    /// one of `links`, those that are open, by the room that `prove`
    /// finds there ([`Self::has_room`]), which a pass also passes the
    /// channel over by. No where no relay is connected, and where the
    /// device has no messages channel: sync is off, or it does not stand
    /// applied.
    fn say_no_place(&self, links: &[&Link]) {
        let own = at_relays::channels(&lock(&self.state.db), &self.state.identity);
        let messages = own.ok().and_then(|own| {
            let messages = own.into_iter().find(|own| own.kind == Kind::Messages);
            messages.map(|messages| messages.id)
        });
        let no_place = messages
            .is_some_and(|messages| links.iter().any(|link| !self.has_room(link, &messages)));
        self.state.own_channels.say_no_place(no_place);
    }

    /// Ask `request` on a stream for a channel of the device's own, at
    /// `at`. Where there is no leave that a show gives, the device shows
    /// again, and asks once more. Where that show had it apply a change,
    /// it keeps another entry than the one the request was built under:
    /// the one way in refuses the request then, as it refuses any that
    /// was built under an entry the device keeps no more, and the pass
    /// at this relay ends (decision 2026-10-04 §16).
    ///
    /// `opened` is called under the database's lock once a stream is
    /// about to be opened, and not for one that is refused.
    ///
    /// **A read's request is held to the relay's count of refusals for
    /// now** ([`At::gated`]): each show, and the request as it is sent and
    /// as it is sent again after a show, is sent only below that count
    /// ([`Leave::at_its_count`]); at it, nothing is ([`Refused::RefusedEnough`]).
    async fn through<R, T>(
        &self,
        at: &At<'_>,
        request: &WireMessage,
        opened: impl Fn(&Connection),
        read: impl Fn(WireMessage) -> R,
        take: impl Fn(&Connection, R) -> T,
    ) -> Result<T, Refused> {
        let db = &self.state.db;
        let asked = Asked {
            under: &at.under,
            request,
            gated: at.gated,
        };
        let link = at.link;
        if at.closed {
            return self
                .leave
                .withdraw(&self.state, link, request, &opened, &read, &take)
                .await;
        }
        let open = || self.leave.open(db, link, asked, &opened, &read, &take);
        match open().await {
            Err(Refused::NoLeave(NoLeave::NotGiven)) => {
                self.show_at(link, at.gated).await;
                open().await
            }
            done => done,
        }
    }

    /// Prove the key of `channel` on `link`, where it was not proved
    /// there within the day (decision 2026-10-04 §2.4 item 3, §2.5).
    /// `held` says that the device holds the channel: a relay that
    /// answers no does not hold it, and is sent it from the start.
    ///
    /// What is remembered is that the proof was made and answered, and
    /// not what was answered: a relay remembers a proof that held for a
    /// channel it does not hold yet. **But a "no" that was not acted on is
    /// remembered too:** where the device holds the channel, it proves it
    /// again, so that the relay is sent it from the start.
    async fn prove(&self, at: &At<'_>, channel: &Own, held: bool) -> Step {
        let link = at.link;
        let now = self.clock.now();
        {
            let kept = lock(&self.kept);
            let of = kept.links.get(&link.id());
            let lately = of
                .and_then(|of| of.proved.get(&channel.id))
                .is_some_and(|at| now.saturating_duration_since(*at) < PROOF_AGAIN);
            let unheeded = of.is_some_and(|of| of.no_unheeded.contains(&channel.id));
            if lately && !(held && unheeded) {
                return Step::Done(true);
            }
        }
        if !self.has_room(link, &channel.id) {
            return Step::Done(false);
        }
        let own_key = self.state.identity.public_key();
        let Some(proof) = link
            .session()
            .and_then(|session| channel.proof(&session, &own_key))
        else {
            return Step::Done(false);
        };
        let request = WireMessage::ChannelProve(ChannelProve {
            channel: channel.id,
            proof,
        });
        let relay = link.relay().0;
        let by_age = self.by_age();
        let answered = self
            .through(
                at,
                &request,
                |_| (),
                |answer| match answer {
                    WireMessage::ChannelProved(proved) => Some(proved.proved),
                    _ => None,
                },
                |db, proved| {
                    if proved == Some(false) && held {
                        let _ = at_relays::not_held_at(db, &own_key, &relay, &channel.id, by_age);
                    }
                    proved
                },
            )
            .await;
        match answered {
            Ok(Some(proved)) => {
                let mut kept = lock(&self.kept);
                let of = kept.links.entry(link.id()).or_default();
                of.proved.insert(channel.id, now);
                match !proved && !held {
                    true => of.no_unheeded.insert(channel.id),
                    false => of.no_unheeded.remove(&channel.id),
                };
                kept.relays
                    .entry(link.name().to_string())
                    .or_default()
                    .counts
                    .proofs += 1;
                Step::Done(true)
            }
            Ok(None) => Step::Done(false),
            Err(_) => Step::Stop,
        }
    }

    /// Have the connection at `link` made again where a channel of the
    /// device's own, of `own`, that a pass proves finds no place among
    /// its proofs, and some of those places are held by channels that the
    /// device no longer proves (decision 2026-10-17 §4): those of a
    /// generation that it left when it applied a statement, or that a
    /// carry read.
    ///
    /// A relay remembers every proof made on a connection for as long as
    /// the connection lives, and the device keeps what the relay
    /// remembers: a channel it no longer proves still holds its place
    /// there, and is not forgotten while the connection lives. A new
    /// connection starts with none, and its places are the current
    /// channels'. The node makes it again, as it does for a carry
    /// ([`DoorAsk::Remake`]), found by the relay's key. Where every place
    /// is held by a channel the device still proves, nothing is asked: a
    /// new connection would have no more room.
    ///
    /// **So it is for a channel that is none of the device's own** (a
    /// shared channel, a share's pair channel, a key channel), once what
    /// the device no longer proves holds one place in PLACES_LET_GO_SHARE.
    /// Each key channel read takes a place, and a repository's list names
    /// keys that others chose.
    ///
    /// **It is asked once, while the node carries it out.** Where the node
    /// answers that it did not (it found no such connection), the next
    /// whole pass may ask again: at most one asking a pass.
    ///
    /// Says what the pass makes of the connection ([`Remade`]): where a
    /// channel of the device's memory has no place, the pass ends; for any
    /// other channel it goes on until the node closes the connection, and
    /// the next pass runs on the new one.
    fn make_again_where_full(&self, link: &Link, own: &[Own]) -> Remade {
        let (memory, own_need, others_need) = {
            let mut kept = lock(&self.kept);
            let Some(of) = kept.links.get_mut(&link.id()) else {
                return Remade::No;
            };
            if let Some(made) = &mut of.made_again {
                use tokio::sync::oneshot::error::TryRecvError;
                let answered = made.answer.as_mut().map(|answer| answer.try_recv());
                let refused = match answered {
                    Some(Ok(true)) => {
                        made.answer = None;
                        false
                    }
                    Some(Ok(false) | Err(TryRecvError::Closed)) => true,
                    Some(Err(TryRecvError::Empty)) | None => false,
                };
                if !refused {
                    return made.remade();
                }
                tracing::info!(
                    relay = link.name(),
                    "the connection was not made again: a later pass may ask again"
                );
                of.made_again = None;
            }
            let not_proved = |own: &&Own| own.is_pulled() && !of.proved.contains_key(&own.id);
            let memory = own
                .iter()
                .filter(not_proved)
                .filter(|own| own.kind.is_memory())
                .count();
            let messages = own
                .iter()
                .filter(not_proved)
                .filter(|own| !own.kind.is_memory())
                .count();
            let held = of.proved.len();
            (
                held + memory > self.most_proved,
                held + memory + messages > self.most_proved,
                of.no_place,
            )
        };
        if !own_need && !others_need {
            return Remade::No;
        }
        // How many places must be let go: any, for the device's own.
        let least = match own_need {
            true => 1,
            false => (self.most_proved / PLACES_LET_GO_SHARE).max(1),
        };
        let Ok(listed) = at_relays::listed(&lock(&self.state.db), self.most_proved) else {
            return Remade::No;
        };
        // A shared channel is one that the device still proves (decision
        // 2026-10-10 §8.4).
        let shared = shared_pass::held(&lock(&self.state.db)).unwrap_or_default();
        let (answer, answered) = tokio::sync::oneshot::channel();
        let left = {
            let mut kept = lock(&self.kept);
            let Some(of) = kept.links.get_mut(&link.id()) else {
                return Remade::No;
            };
            let proves = |channel: &[u8; 32]| {
                own.iter().chain(&listed).any(|o| o.id == *channel) || shared.contains(channel)
            };
            let left = of.proved.keys().filter(|channel| !proves(channel)).count();
            if left >= least {
                of.made_again = Some(MadeAgain {
                    memory,
                    answer: Some(answered),
                });
            }
            left
        };
        if left < least {
            return Remade::No;
        }
        tracing::info!(
            relay = link.name(),
            left,
            "channels this device no longer proves hold places among a connection's proofs that others need: the connection is made again"
        );
        self.state.own_channels.ask_door(DoorAsk::Remake {
            relay: link.name().to_string(),
            peer: Some(link.relay().0),
            answer,
        });
        match memory {
            true => Remade::Memory,
            false => Remade::Messages,
        }
    }

    /// Whether the connection at `link` has room for the proof of
    /// `channel`: a relay remembers so many channels for a connection,
    /// and looks at no proof beyond them. One that was proved there has
    /// its place.
    fn has_room(&self, link: &Link, channel: &[u8; 32]) -> bool {
        let kept = lock(&self.kept);
        let proved = kept.links.get(&link.id()).map(|of| &of.proved);
        proved.is_none_or(|proved| proved.contains_key(channel) || proved.len() < self.most_proved)
    }

    /// Once a day on a connection, prove the channel of every name that
    /// the personal channel lists and that the device does not hold
    /// (decision 2026-10-04 §2.5): a name whose only device is gone is
    /// not dropped while any device of the person's is on. `own` is how
    /// many channels the device holds: with those, at most as many as a
    /// relay remembers for a connection.
    async fn prove_listed(&self, at: &At<'_>, own: usize) {
        let link = at.link;
        let now = self.clock.now();
        let due = lock(&self.kept)
            .links
            .get(&link.id())
            .and_then(|of| of.listed_proved)
            .is_none_or(|at| now.saturating_duration_since(at) >= PROOF_AGAIN);
        if !due {
            return;
        }
        let most = self.most_proved.saturating_sub(own);
        let listed = at_relays::listed(&lock(&self.state.db), most);
        let Ok(listed) = listed else { return };
        for channel in &listed {
            if !matches!(self.prove(at, channel, false).await, Step::Done(true)) {
                return;
            }
        }
        lock(&self.kept)
            .links
            .entry(link.id())
            .or_default()
            .listed_proved = Some(now);
    }

    /// Pull `channel` from the relay at `link`, from the place that the
    /// device keeps there: so many pages in one pass, each through the
    /// one door, with its place (decision 2026-10-04 §2.4 item 3, §16).
    /// Says whether the channel was read to its end.
    ///
    /// **A pull goes on only while it gets somewhere** (§16). A page that
    /// does not move the device's place in the relay's holding, or that
    /// comes under no mark and holds nothing the store did not hold, ends
    /// the channel's pull for this pass: a relay that hands the same page
    /// again and again is asked once a pass, and not ten times. And what
    /// a device takes from one relay in a minute is bounded at what a
    /// relay may hand a connection, counted for the relay and not for
    /// the connection: a new connection has no allowance of its own.
    ///
    /// `new` is set once the store took an entry that it did not hold.
    async fn pull(&self, at: &At<'_>, channel: &Own, new: &mut bool) -> Step {
        let link = at.link;
        let relay = link.relay().0;
        for _ in 0..RELAY_ENTRY_PULL_PAGES {
            if !self.room_to_take(link) {
                return Step::Done(false);
            }
            let place = at_relays::place(&lock(&self.state.db), &relay, &channel.id);
            let Ok((mark, after)) = place else {
                return Step::Done(false);
            };
            let request = WireMessage::EntryPull(EntryPull {
                channel: channel.id,
                mark,
                after,
                limit: ENTRY_PAGE_MAX_ENTRIES,
            });
            let now = self.unix();
            let by_age = self.by_age();
            let taken = self
                .through(
                    at,
                    &request,
                    |_| (),
                    |answer| {
                        let WireMessage::EntryPulled(page) = answer else {
                            return None;
                        };
                        // A page is bounded where it is read, and again
                        // here. Each entry is checked as whatever a
                        // device is sent is checked: one that fails makes
                        // this no page.
                        if page.entries.len() > ENTRY_PAGE_MAX_ENTRIES as usize {
                            return None;
                        }
                        // What the relay handed counts as taken from it,
                        // whatever is then done with it.
                        let handed: u64 = page
                            .entries
                            .iter()
                            .map(|bytes| counted_as_handed(bytes.len()))
                            .sum();
                        self.took(link, handed);
                        let entries: Option<Vec<CheckedEntry>> = page
                            .entries
                            .iter()
                            .map(|bytes| Entry::from_wire(bytes).ok()?.check().ok())
                            .collect();
                        Some((entries?, page.mark, page.next))
                    },
                    |db, page| {
                        let (entries, page_mark, next) = page?;
                        let page = Page {
                            relay: &relay,
                            channel,
                            entries: &entries,
                            mark: page_mark,
                            next,
                        };
                        // Where every place was forgotten while the page
                        // was asked for, the place it was asked from is
                        // not the one kept: its entries are taken, and it
                        // moves no place, so that the channel is read
                        // again from the start (§16).
                        let asked_from = at_relays::place(db, &relay, &channel.id);
                        let places = match asked_from {
                            Ok(kept) if kept == (mark, after) => Places::Kept,
                            _ => Places::Own,
                        };
                        let kept_before = at_relays::what_it_keeps(db);
                        match at_relays::take_page(
                            db,
                            &self.state.identity,
                            &page,
                            places,
                            now,
                            by_age,
                        ) {
                            Ok(PageTaken::Taken { each, read_again }) => {
                                if places == Places::Kept {
                                    self.handed(db, link.name(), (mark, after), &page);
                                }
                                Some(PageSeen {
                                    entries: entries.len(),
                                    read_again,
                                    kept_changed: kept_before.is_none()
                                        || kept_before != at_relays::what_it_keeps(db),
                                    stored: stored_one(&each),
                                    // A page asked from a place forgotten
                                    // since is no end of the channel: the pull
                                    // goes on, from the start.
                                    stale: places == Places::Own,
                                    got_somewhere: places == Places::Own
                                        || got_somewhere(
                                            (mark, after),
                                            (page_mark, next),
                                            &each,
                                            read_again,
                                        ),
                                })
                            }
                            Ok(PageTaken::NotThePage) => None,
                            Err(e) => {
                                tracing::debug!(error = %e, "could not take a page");
                                None
                            }
                        }
                    },
                )
                .await;
            match taken {
                Ok(Some(page)) if page.entries == 0 && !page.stale => return Step::Done(true),
                Ok(Some(page)) => {
                    tracing::debug!(
                        relay = link.name(),
                        entries = page.entries,
                        stored = page.stored,
                        "a page was taken"
                    );
                    // A change in what the device keeps wakes the pass
                    // (decision 2026-10-24 (removal), rule 19).
                    if page.kept_changed {
                        self.state.own_channels.ask_whole();
                    }
                    *new |= page.stored;
                    // What the store took of a name is written to its
                    // folder at once: the sync cycle is woken, and not
                    // waited for. Its timer and the pass's run in step,
                    // so a page taken just after the cycle's tick waited
                    // for the whole of the next one, a cycle's time
                    // added to every edit (decision 2026-10-22, bars 2
                    // and 15). A publish wakes the pass that sends in the
                    // same way.
                    if page.stored && matches!(channel.kind, Kind::Name(_)) {
                        self.state.sync_control.ask_cycle();
                    }
                    let mut kept = lock(&self.kept);
                    let of = kept.relays.entry(link.name().to_string()).or_default();
                    of.counts.pages += 1;
                    of.counts.pulled += page.entries as u64;
                    if page.read_again {
                        tracing::debug!(
                            relay = link.name(),
                            "a key came to count, or to may add: every channel is read again from the start"
                        );
                    }
                    // A page that got nowhere: the channel is left for
                    // the next pass.
                    if !page.got_somewhere {
                        return Step::Done(false);
                    }
                }
                // What came back was no page of the channel: it is left
                // for the next pass.
                Ok(None) => return Step::Done(false),
                Err(_) => return Step::Stop,
            }
        }
        Step::Done(false)
    }

    /// Push to the relay at `link` what it has not been sent of
    /// `channel`, and act on each answer (decision 2026-10-04 §2.4 items
    /// 1 and 2, §7.3). Says whether everything was sent.
    ///
    /// The device goes on past an entry that the relay has no room for
    /// (§16): what follows it is still offered, at this pass and at each
    /// one after, and the entry is offered again once a wait has gone
    /// by, which doubles each time. Where the relay will not begin the
    /// channel, nothing of it is offered until then.
    async fn push(&self, at: &At<'_>, channel: &Own, which: Which) -> Step {
        let link = at.link;
        let relay = link.relay().0;
        let part = (relay, channel.id, which);
        let mut again = match self.left(&part) {
            Some(true) => return Step::Done(false),
            Some(false) => false,
            None => true,
        };
        loop {
            let Some(bytes) = self.room_to_push(link) else {
                return Step::Done(false);
            };
            let most = Most {
                entries: ENTRY_PAGE_MAX_ENTRIES as usize,
                bytes,
            };
            let batch = {
                let db = lock(&self.state.db);
                let own = &self.state.identity;
                at_relays::to_send(&db, own, &relay, channel, which, most, again)
            };
            let batch = match batch {
                Ok(batch) if batch.is_empty() => {
                    // Nothing waits there: no wait is kept.
                    if !batch.waits {
                        lock(&self.kept).left.remove(&part);
                    }
                    return Step::Done(!batch.waits);
                }
                Ok(batch) => batch,
                Err(e) => {
                    tracing::debug!(error = %e, "could not read what to send");
                    return Step::Done(false);
                }
            };
            // Nothing of it is sent: what was passed over is said so,
            // under the change entry that this pass read its channels
            // under and no other (§16). Where the device keeps another,
            // a turn at another relay applied a change since: this
            // channel is one that it has left, nothing is written of it,
            // and the pass at this relay ends.
            if batch.entries.is_empty() {
                let db = lock(&self.state.db);
                match at_relays::passed_over(&db, &relay, channel, &batch, &at.under) {
                    Ok(true) => continue,
                    Ok(false) => return Step::Stop,
                    Err(_) => return Step::Done(false),
                }
            }
            let done = match self.push_batch(at, channel, &batch).await {
                Ok(Some(done)) => done,
                Ok(None) => return Step::Done(false),
                Err(_) => return Step::Stop,
            };
            if done.do_not_check > 0 {
                tracing::warn!(
                    relay = link.name(),
                    entries = done.do_not_check,
                    "a relay refused entries as not signed as they must be; they are not sent there again"
                );
            }
            // A relay's answer of another form to an entry of the messages
            // channel is not said where a status reads (decision
            // 2026-10-09 §8, F7): what is written there again goes under
            // another revision. Nor is one of the names of secrets.
            if done.another > 0 && channel.kind.is_memory() {
                tracing::warn!(
                    relay = link.name(),
                    entries = done.another,
                    "a relay holds entries of this device's own in another form, at their revisions; they are not sent there again, and the next edit goes above both"
                );
                let mut kept = lock(&self.kept);
                let of = kept.relays.entry(link.name().to_string()).or_default();
                of.another_form
                    .extend(done.another_at.iter().map(|seq| (channel.id, *seq)));
            }
            let stopped = done.refused.is_some();
            // What of the device's own a relay takes, or refuses at each
            // offer, says whether it refuses what waits there (decision
            // 2026-10-19 §1).
            let (took, refused) = what_waits_heard(&channel.kind, &done);
            let relay = self.id_of(link);
            if took {
                self.reach.took_what_waits(&relay);
            }
            if refused {
                self.reach.refused_what_waits(&relay);
            }
            if stopped || done.no_room > 0 {
                // A relay with no room for the messages channel sets no
                // hold, and changes no status's line (decision 2026-10-09
                // §8): what it refused still waits, and is sent again.
                if let Some(refused) = refused_of(&channel.kind) {
                    self.no_room(link, done.refused == Some(Pushed::OverAllowance), refused);
                } else if channel.kind == Kind::Messages
                    && (done.no_room > 0 || done.refused == Some(Pushed::NoRoom))
                {
                    // It is kept for `send`, which says so (§4.1, §10).
                    self.state
                        .own_channels
                        .say_no_room_for_messages(&channel.id);
                }
                // The wait begins, or doubles, once for what was offered:
                // and not for what is refused while it lasts.
                if again || stopped {
                    self.leave_for_a_while(part, stopped);
                }
                again = false;
                if stopped {
                    return Step::Done(false);
                }
            } else if done == Sent::default() {
                return Step::Done(false);
            }
        }
    }

    /// Push one batch, and tell the store what the relay answered.
    /// `None` where what came back was no answer to it.
    async fn push_batch(
        &self,
        at: &At<'_>,
        channel: &Own,
        batch: &Batch,
    ) -> Result<Option<Sent>, Refused> {
        let link = at.link;
        let relay = link.relay().0;
        let request = WireMessage::EntryPush(EntryPush {
            entries: batch
                .entries
                .iter()
                .map(|entry| entry.to_wire().into())
                .collect(),
        });
        let cost: u64 = batch
            .entries
            .iter()
            .map(|entry| entry_cost(entry.content.len()))
            .sum();
        {
            let mut kept = lock(&self.kept);
            paced(kept.relays.entry(link.name().to_string()).or_default()).record(cost);
        }
        let sent = batch.entries.len();
        let done = self
            .through(
                at,
                &request,
                // That the relay is sent something of a pair channel is
                // kept from before it is sent, whatever comes back: and
                // only once there is leave to send it.
                |db| {
                    if let Err(e) = at_relays::opened_for(db, &relay, channel, batch) {
                        tracing::debug!(error = %e, "could not keep that a relay is sent a channel");
                    }
                },
                |answer| {
                    let WireMessage::EntryPushed(pushed) = answer else {
                        return None;
                    };
                    // One answer for each entry, or the answer says
                    // nothing of any.
                    if pushed.answers.len() != sent {
                        return None;
                    }
                    let answers: Vec<Pushed> = pushed.answers.iter().map(pushed_as).collect();
                    Some(answers)
                },
                |db, answers| {
                    let answers = answers?;
                    // For the messages channel, what the relay took of the
                    // device's own messages, what waits to be sent again,
                    // and the list written again above another the relay
                    // holds, in the same write (decision 2026-10-09 §2.3,
                    // §2.4).
                    let own = &self.state.identity;
                    let fetched = sender::fetched(db, &self.state.own_channels, self.clock.now());
                    let at = sender::AnsweredAt {
                        now: self.unix(),
                        fetched: fetched.unwrap_or(false),
                    };
                    sender::pushed(db, own, &relay, channel, batch, &answers, &at).ok()
                },
            )
            .await?;
        if done.is_some() {
            let mut kept = lock(&self.kept);
            let of = kept.relays.entry(link.name().to_string()).or_default();
            of.counts.pushes += 1;
            of.counts.pushed += sent as u64;
        }
        Ok(done)
    }

    /// Whether the device takes a page more from the relay at `link`
    /// now: what that relay handed it in the last minute leaves room for
    /// one entry of the largest size, within what a relay may hand a
    /// connection in a minute, **less the room that the relay keeps for
    /// the answer to a show** (SHOW_ANSWER_ROOM_BYTES). A relay hands no
    /// page from that room, and refuses for now a pull that would need
    /// it: the device does not ask for such a page, and waits for the
    /// minute instead (decision 2026-10-17 §3.1, §3.2).
    fn room_to_take(&self, link: &Link) -> bool {
        let mut kept = lock(&self.kept);
        let of = kept.relays.entry(link.name().to_string()).or_default();
        taken_from(of).room() >= entry_cost(MAX_ITEM_BYTES) + SHOW_ANSWER_ROOM_BYTES
    }

    /// Whether a read asks the relay at `link` at all, in a round: only
    /// while the relay has refused fewer than BAN_THRESHOLD - 1 requests
    /// for now within BAN_WINDOW_SECS ([`Leave::refused_for_now`]). A
    /// relay at that count is not asked, by a read of any channel, until a
    /// refusal has left the window: the device knows that one more refusal
    /// may be the breach that has the relay cut off its address.
    ///
    /// **Why:** a relay refuses with ERR_RATE_LIMIT a pull it has no room
    /// for now, which is no breach, and also a breach of its rates, and
    /// cuts off an address at BAN_THRESHOLD breaches within that window.
    /// The device cannot tell the two apart. Every request that a relay
    /// refuses so is counted for it, by its node key, where it was given
    /// ([`Leave`]): a show, a proof, a pull or a push, of a pass or of a
    /// read, on any connection. A page does not reset the count; each
    /// refusal leaves it once the window has gone by.
    ///
    /// **What it cannot count:** what other devices behind the same
    /// address are refused, which the relay counts against the address;
    /// and anything from before the node started. A pass is not held back
    /// by the count: it asks at its next pass.
    ///
    /// **What it costs a relay that is honest:** a relay near what it may
    /// hand a connection in a minute refuses pulls for room, which are no
    /// breach. For BAN_WINDOW_SECS after one such refusal, the next leaves
    /// the relay not reached in that round, where it would have had room
    /// again within its minute; after two, it is not asked at all. A read
    /// there then ends in part where it could have read on (decision
    /// 2026-10-17 §11).
    pub fn asks_after_refusals(&self, link: &Link) -> bool {
        !self.leave.at_its_count(&link.relay().0)
    }

    /// The relay at `link` refused a request for now ([`Refused::NotNow`]),
    /// which was counted for it where it was given: whether a read asks
    /// the relay again ([`Self::asks_after_refusals`]).
    pub fn asks_again_after_a_refusal(&self, link: &Link) -> bool {
        self.asks_after_refusals(link)
    }

    /// How many requests the relay whose node key is `relay` refused for
    /// now within BAN_WINDOW_SECS, as the device counts them.
    pub fn refused_for_now(&self, relay: &[u8; 32]) -> usize {
        self.leave.refused_for_now(relay)
    }

    /// The relay at `link` handed a page that is counted at `bytes`.
    fn took(&self, link: &Link, bytes: u64) {
        let mut kept = lock(&self.kept);
        let of = kept.relays.entry(link.name().to_string()).or_default();
        taken_from(of).record(bytes);
    }

    /// How many bytes may go to the relay at `link` in the next push,
    /// given what went to it in the last minute. `None` where there is
    /// not room for one entry of the largest size.
    ///
    /// A push is at most a small message (decision 2026-10-22 (memory),
    /// rule 5): a device of this version puts no more than SMALL_PAGE_BYTES
    /// of entries in one, so it never needs a large permit at a relay of
    /// this version or of the version before.
    fn room_to_push(&self, link: &Link) -> Option<usize> {
        let mut kept = lock(&self.kept);
        let room = paced(kept.relays.entry(link.name().to_string()).or_default()).room();
        (room >= entry_cost(MAX_ITEM_BYTES)).then(|| SMALL_PAGE_BYTES.min(room as usize))
    }

    /// Whether something of `part` is left for now: the relay found no
    /// room for it, and the wait since has not gone by. `Some(true)`
    /// where nothing of the part is sent until then, and `Some(false)`
    /// where only what the relay refused waits.
    fn left(&self, part: &Part) -> Option<bool> {
        let now = self.clock.now();
        lock(&self.kept)
            .left
            .get(part)
            .filter(|left| now < left.wait.until)
            .map(|left| left.all)
    }

    /// The relay found no room for something of `part`: that is left for
    /// a while, a little longer each time, as the node leaves what a
    /// relay refuses today. `all` says that the relay stopped there, and
    /// nothing of the part is sent until then.
    fn leave_for_a_while(&self, part: Part, all: bool) {
        let now = self.clock.now();
        let mut kept = lock(&self.kept);
        let left = kept.left.entry(part).or_insert(Left {
            wait: LeftFor {
                refusals: 0,
                until: now,
            },
            all,
        });
        left.all = all;
        left.wait.refusals = left.wait.refusals.saturating_add(1);
        left.wait.until = now + refused_wait(left.wait.refusals);
    }

    // ── The pass of shared channels ─────────────────────────────────

    /// What a whole pass does of the shared channels before the turns at
    /// its relays (decision 2026-10-10 §6.3, §8.4): the reads again from
    /// the start that may begin now begin (once a day for each channel at
    /// most), and every take-out begun is ended in steps, each under a
    /// hold of the lock of its own.
    fn shared_before_turns(&self) {
        let (now, own) = (self.unix(), self.state.identity.public_key());
        let begun = shared_pass::begin_reads_again(&lock(&self.state.db), &own, now);
        match begun {
            Ok(begun) if !begun.is_empty() => tracing::debug!(
                channels = begun.len(),
                "shared channels are read again from their start"
            ),
            Ok(_) => {}
            Err(e) => tracing::debug!(error = %e, "could not begin a read again"),
        }
        {
            // A share is kept two hours, and then written over (decision
            // 2026-10-10 §3.1); a channel the device comes to hold has its
            // empty anew record written (§6.1, §7).
            let conn = lock(&self.state.db);
            let identity = &self.state.identity;
            if let Err(e) = sharing::drop_old_shares(&conn, identity, now) {
                tracing::debug!(error = %e, "could not write over old shares");
            }
            if let Err(e) = sharing::write_empty_anew_records(&conn, identity, now) {
                tracing::debug!(error = %e, "could not write an empty anew record");
            }
        }
        self.take_out_in_steps(now);
    }

    /// The relays the device is set up with that it knows by their keys
    /// (decision 2026-10-10 §8.2): the only relays of a card that are its
    /// own.
    fn own_by_key(&self) -> Vec<OwnRelay> {
        let mut own: Vec<OwnRelay> = Vec::new();
        for id in lock(&self.set_up).iter() {
            if let Some(key) = id.key
                && !own.iter().any(|one| one.key == key)
            {
                own.push(OwnRelay {
                    name: id.name.clone(),
                    key,
                });
            }
        }
        own
    }

    /// Whether the relay of `link` is one the device knows by the key that
    /// answered there (decision 2026-10-10 §8.2).
    fn is_own_by_key(&self, link: &Link) -> bool {
        self.id_of(link).key == Some(link.relay().0)
    }

    /// Ask, at each relay of `links` that is the device's own by key, the
    /// share pair channel of each key in `typed`, and take the one share
    /// found of each key where there is one (decision 2026-10-10 §3.2,
    /// §8.4), as [`Self::shares_from`] reads them. Says whether a share was
    /// taken. One that finds another running does nothing.
    async fn asks_for_shares(
        &self,
        links: &[Link],
        typed: &[cordelia_storage::shared_sharing::TypedForChannel],
    ) -> bool {
        let Some(_asking) = self.asks_alone(Asking::Shares, "") else {
            return false;
        };
        let identity = &self.state.identity;
        let own_relays = self.own_by_key();
        let (mut taken, mut spent) = (false, AskedFor::new());
        for typing in typed {
            let reads = |conn: &Connection, now: i64| {
                sharing::keys_that_read(conn, now).is_ok_and(|keys| {
                    keys.iter()
                        .any(|key| key.key == typing.key && key.typed_at == typing.typed_at)
                })
            };
            let accept = |conn: &Connection, entry: &CheckedEntry, now: i64| {
                cordelia_api::shared::accept_typed(
                    conn,
                    identity,
                    &typing.key,
                    typing.typed_at,
                    entry,
                    now,
                )
                .map_err(|e| e.to_string())
            };
            let asked = self.shares_from(links, &typing.key, &mut spent, reads, accept);
            let (found, _) = asked.await;
            let now = self.unix();
            let became = sharing::take_share(
                &lock(&self.state.db),
                identity,
                typing,
                &found,
                &own_relays,
                now,
            );
            match became {
                Ok(Became::Taken(_)) => {
                    tracing::info!("a shared channel was taken with a key typed for it");
                    taken = true;
                }
                Ok(Became::Refused(word)) => {
                    tracing::info!(word, "a share was found and not taken");
                }
                Ok(Became::Nothing | Became::NotNow) => {}
                Err(e) => tracing::warn!(error = %e, "could not take a share"),
            }
        }
        taken
    }

    /// Ask, at each relay of `links` that is the device's own by key and
    /// that the list's channel line names, the share pair channel of each
    /// key in `listed`, which the node typed at a read of a repository's
    /// list, and take the one share found of the channel the list names
    /// where there is one (decision 2026-11-06 (joining), rule 4.4), as
    /// [`Self::shares_from`] reads them. Each is asked for once: where a
    /// relay was read, what became of it is kept, and it is not asked for
    /// again until the next read types its key again; where none was, it is
    /// asked for at the next pass. Says whether a share was taken. One that
    /// finds another running does nothing.
    async fn asks_for_listed_shares(
        &self,
        links: &[Link],
        listed: &[members_read::Typing],
    ) -> bool {
        let Some(_asking) = self.asks_alone(Asking::ListedShares, "") else {
            return false;
        };
        let identity = &self.state.identity;
        let own_relays = self.own_by_key();
        let (mut taken, mut spent) = (false, AskedFor::new());
        for typing in listed {
            let reads = |conn: &Connection, now: i64| {
                members_read::reads_now(conn, typing, now).unwrap_or(false)
            };
            let accept = |conn: &Connection, entry: &CheckedEntry, now: i64| {
                members_read::judge(conn, identity, typing, entry, now).map_err(|e| e.to_string())
            };
            let at: Vec<Link> = links
                .iter()
                .filter(|link| typing.relays.contains(&link.relay().0))
                .cloned()
                .collect();
            let asked = self.shares_from(&at, &typing.key, &mut spent, reads, accept);
            let (found, read) = asked.await;
            if !read {
                continue;
            }
            let now = self.unix();
            let became = members_read::take(
                &lock(&self.state.db),
                identity,
                typing,
                &found,
                &own_relays,
                now,
            );
            match became {
                Ok(Became::Taken(_)) => {
                    tracing::info!(
                        repository = %typing.of,
                        "a repository's shared channel was taken from a key its list names"
                    );
                    taken = true;
                }
                Ok(Became::Refused(word)) => tracing::info!(
                    repository = %typing.of,
                    word,
                    "a repository's shared channel was not taken"
                ),
                Ok(Became::Nothing | Became::NotNow) => {}
                Err(e) => tracing::warn!(
                    repository = %typing.of,
                    error = %e,
                    "could not take a repository's shared channel"
                ),
            }
        }
        taken
    }

    /// Read, at each relay of `links` that is the device's own by key, the
    /// share pair channel of `key`, through its one door
    /// ([`Leave::share_pair`]), while `reads` says the key reads, each
    /// entry given to `accept` (decision 2026-10-10 §3.2, §8.4). What each
    /// relay hands is counted in the device's whole count and in the
    /// shared pass's quarter, each page asked with a `limit` sized to that
    /// quarter; a share pair channel is proved only where the connection
    /// has room for its proof beside every channel of the device's own.
    /// Returns the shares `accept` passed, and whether any relay was read.
    ///
    /// **The relays are read one after another, and each has
    /// SHARES_ASK_MAX_SECS in one asking, over every key of it** (`spent`;
    /// decision 2026-10-10 §3.3). Once that is over, the relay is passed
    /// over until the next asking, with what it was handing, and what the
    /// others gave is judged: so one of two relays holds back no share that
    /// the other has. **What a person loses by it:** a share that only a
    /// very slow relay holds is taken at a later asking, once the relay
    /// answers sooner. While it is always that slow, it is never taken.
    async fn shares_from<R, A>(
        &self,
        links: &[Link],
        key: &[u8; 32],
        spent: &mut AskedFor,
        reads: R,
        accept: A,
    ) -> (Vec<CheckedEntry>, bool)
    where
        R: Fn(&Connection, i64) -> bool,
        A: Fn(
            &Connection,
            &CheckedEntry,
            i64,
        ) -> Result<Option<cordelia_api::shared::Judged>, String>,
    {
        let largest = entry_cost(MAX_ITEM_BYTES);
        let mut found: Vec<CheckedEntry> = Vec::new();
        let mut read_any = false;
        for link in links.iter().filter(|link| self.is_own_by_key(link)) {
            let used = spent.get(&link.id()).copied().unwrap_or_default();
            let left = SHARES_ASK_MAX.saturating_sub(used);
            if left.is_zero() || !self.room_for_a_share_pair(link, key) {
                continue;
            }
            let share = self.shared_room_to_take(link);
            if !self.room_to_take(link) || share < largest {
                continue;
            }
            let limit = (share / largest).min(u64::from(ENTRY_PAGE_MAX_ENTRIES));
            let counted = |handed: u64| {
                self.took(link, handed);
                let mut kept = lock(&self.kept);
                let of = kept.relays.entry(link.name().to_string()).or_default();
                shared_taken_from(of).record(handed);
            };
            let reading = self.leave.share_pair(
                &self.state,
                link,
                key,
                u32::try_from(limit).unwrap_or(ENTRY_PAGE_MAX_ENTRIES),
                counted,
                &reads,
                &accept,
            );
            let began = tokio::time::Instant::now();
            let read = tokio::time::timeout(left, reading).await;
            *spent.entry(link.id()).or_default() += began.elapsed();
            let Ok(read) = read else {
                tracing::debug!(
                    relay = link.name(),
                    "a relay is passed over: it used its time in this asking for shares"
                );
                continue;
            };
            match read {
                Ok(SharePairRead::Read(judged)) => {
                    read_any = true;
                    self.share_pair_proved(link, key);
                    for judged in judged {
                        match judged {
                            cordelia_api::shared::Judged::Share(entry) => found.push(*entry),
                            cordelia_api::shared::Judged::Not(why) => tracing::debug!(
                                relay = link.name(),
                                ?why,
                                "an entry of a share pair channel is no share to take"
                            ),
                        }
                    }
                }
                Ok(SharePairRead::NotHeld) => {
                    read_any = true;
                    self.share_pair_proved(link, key);
                }
                Ok(SharePairRead::NotNow) => {}
                Err(refused) => self.shared_refused(link, &refused),
            }
        }
        (found, read_any)
    }

    /// At the relay of `link`, at a whole pass (decision 2026-12-16
    /// (post-quantum seals), rules 7 and 9): push this device's own signed
    /// ML-KEM key in its key channel, where the relay has not answered on
    /// this connection that it holds it; and read the key channel of each
    /// key this device wants a key of and may ask this relay for
    /// ([`cordelia_api::kem::wanted_at`]: another person's key, only where
    /// a channel with it lives), keeping each key found, and saying of each
    /// read that found none that it did. A key channel is proved only where
    /// the connection has room for its proof beside every channel of the
    /// device's own, and what the relay hands is counted in the shared
    /// pass's quarter. Says whether a key was found: a command may wait for
    /// it. Nothing is said of the status. One that finds another running at
    /// that relay does nothing.
    async fn kem_keys_at(&self, link: &Link) -> bool {
        let Some(_asking) = self.asks_alone(Asking::KemKeys, link.name()) else {
            return false;
        };
        let id = link.id();
        let held = lock(&self.kept)
            .links
            .get(&id)
            .is_some_and(|of| of.kem_held);
        if !held {
            match self.leave.key_channel_push(&self.state, link).await {
                Ok(Pushed::Holds | Pushed::HoldsLater | Pushed::HoldsAnother) => {
                    lock(&self.kept).links.entry(id).or_default().kem_held = true;
                }
                Ok(other) => tracing::debug!(
                    relay = link.name(),
                    answer = ?other,
                    "this device's ML-KEM key was not taken in its key channel"
                ),
                Err(refused) => self.shared_refused(link, &refused),
            }
        }
        let now = self.unix();
        let typed = self.state.own_channels.kem_asked_at(now);
        let by_key = self.is_own_by_key(link).then(|| link.relay().0);
        let wanted = cordelia_api::kem::wanted_at(
            &lock(&self.state.db),
            &self.state.identity,
            &typed,
            by_key.as_ref(),
            now,
        );
        let wanted = match wanted {
            Ok(wanted) => wanted,
            Err(e) => {
                tracing::debug!(error = %e, "could not read which ML-KEM keys are wanted");
                return false;
            }
        };
        let largest = entry_cost(MAX_ITEM_BYTES);
        let mut found = false;
        for key in wanted {
            let Ok(channel) = cordelia_crypto::key_channel::id(&key) else {
                continue;
            };
            if !self.room_for_a_proof(link, &channel) {
                continue;
            }
            // The read is of one entry, which may be of the largest size
            // where the key wrote something else there first: the room for
            // that is asked before it, as for any page of a shared pass.
            if !self.room_to_take(link) || self.shared_room_to_take(link) < largest {
                break;
            }
            let counted = |handed: u64| {
                self.took(link, handed);
                let mut kept = lock(&self.kept);
                let of = kept.relays.entry(link.name().to_string()).or_default();
                shared_taken_from(of).record(handed);
            };
            let read = self
                .leave
                .key_channel(&self.state, link, &key, counted)
                .await;
            let now = self.unix();
            match read {
                Ok(KeyChannelRead::Read(Some(signed))) => {
                    self.proved_on(link, &channel);
                    match cordelia_api::kem::found(&lock(&self.state.db), &key, &signed) {
                        Ok(kept) => found |= kept,
                        Err(e) => tracing::debug!(error = %e, "could not keep an ML-KEM key"),
                    }
                }
                Ok(KeyChannelRead::Read(None) | KeyChannelRead::NotHeld) => {
                    self.proved_on(link, &channel);
                    if let Err(e) = cordelia_api::kem::not_found(&lock(&self.state.db), &key, now) {
                        tracing::debug!(error = %e, "could not note a key channel read");
                    }
                }
                Err(refused) => self.shared_refused(link, &refused),
            }
        }
        found
    }

    /// Whether the connection at `link` has room for the proof of
    /// `channel`, a channel that is none of the device's own (decision
    /// 2026-10-10 §8.4, §19 item 29): one proved there already has its
    /// place; otherwise a place is kept back for each channel of the
    /// device's own not yet proved there. Where there is none, that is
    /// kept: the connection may be made again for it
    /// ([`Self::make_again_where_full`]).
    fn room_for_a_proof(&self, link: &Link, channel: &[u8; 32]) -> bool {
        let own: Vec<[u8; 32]> = at_relays::channels(&lock(&self.state.db), &self.state.identity)
            .unwrap_or_default()
            .iter()
            .filter(|own| own.is_pulled())
            .map(|own| own.id)
            .collect();
        let mut kept = lock(&self.kept);
        let of = kept.links.entry(link.id()).or_default();
        of.has_place_beside(&own, channel, self.most_proved)
    }

    /// `channel`, none of the device's own, was proved on the connection at
    /// `link`: it keeps its place among the connection's proofs.
    fn proved_on(&self, link: &Link, channel: &[u8; 32]) {
        let now = self.clock.now();
        lock(&self.kept)
            .links
            .entry(link.id())
            .or_default()
            .proved
            .insert(*channel, now);
    }

    /// Whether the connection at `link` has room for the proof of the share
    /// pair channel of `key` (decision 2026-10-10 §8.4, §19 item 29): one
    /// proved there already has its place; otherwise a place is kept back for
    /// each channel of the device's own not yet proved there.
    fn room_for_a_share_pair(&self, link: &Link, key: &[u8; 32]) -> bool {
        shared_pass::share_pair(&self.state.identity, key)
            .is_some_and(|(pair, _)| self.room_for_a_proof(link, &pair))
    }

    /// The share pair channel of `key` was proved on the connection at
    /// `link`: it keeps its place among the connection's proofs.
    fn share_pair_proved(&self, link: &Link, key: &[u8; 32]) {
        if let Some((pair, _)) = shared_pass::share_pair(&self.state.identity, key) {
            let now = self.clock.now();
            lock(&self.kept)
                .links
                .entry(link.id())
                .or_default()
                .proved
                .insert(pair, now);
        }
    }

    /// Push what waits of the shares this device wrote, and of the deletes
    /// over them, to the relay at `link` (decision 2026-10-10 §3.1, §8.4):
    /// only where that relay is the device's own by key and the share's card
    /// names it; each within what the device pushes to the relay and the
    /// shared pass's quarter of it, and counted in both. A share the relay
    /// refused for room waits for a later pass. Says whether none waited.
    async fn share_pushes(&self, link: &Link) -> bool {
        if !self.is_own_by_key(link) {
            return true;
        }
        let relay = link.relay().0;
        let waiting = sharing::shares_to_push(&lock(&self.state.db), &self.state.identity, &relay);
        let waiting = match waiting {
            Ok(waiting) => waiting,
            Err(e) => {
                tracing::debug!(error = %e, "could not read the shares that wait");
                return false;
            }
        };
        let none = waiting.is_empty();
        for (key, channel, entry) in waiting {
            let cost = entry_cost(entry.content.len());
            let Some(whole) = self.room_to_push(link) else {
                return none;
            };
            if (whole as u64) < cost || self.shared_room_to_push(link) < cost {
                return none;
            }
            {
                let mut kept = lock(&self.kept);
                let of = kept.relays.entry(link.name().to_string()).or_default();
                paced(of).record(cost);
                shared_sent_to(of).record(cost);
            }
            match self
                .leave
                .share_pair_push(&self.state, link, &key, &channel, &entry)
                .await
            {
                Ok(Pushed::NoRoom | Pushed::OverAllowance) => {}
                Ok(_) => {
                    let answered = sharing::share_pushed(
                        &lock(&self.state.db),
                        &key,
                        &channel,
                        &relay,
                        entry.rev,
                    );
                    if let Err(e) = answered {
                        tracing::debug!(error = %e, "could not keep what a relay answered a share");
                    }
                }
                Err(refused) => {
                    self.shared_refused(link, &refused);
                    return none;
                }
            }
        }
        none
    }

    /// The shared channels that live at the relay of `link`: none where
    /// the device's configuration does not know that relay by the key that
    /// answered there (decision 2026-10-10 §8.2), or where it does not
    /// stand applied with sync on.
    fn shared_at(&self, link: &Link) -> Vec<[u8; 32]> {
        let key = link.relay().0;
        if self.id_of(link).key != Some(key) {
            return Vec::new();
        }
        shared_pass::at_relay(&lock(&self.state.db), &key).unwrap_or_default()
    }

    /// The pass of shared channels at the relay of `link` (decision
    /// 2026-10-10 §8.4), after the turn of the device's own channels there,
    /// through the door of their own ([`Leave::shared`]):
    ///
    /// - **At a whole pass,** for each shared channel that lives there: a
    ///   proof, where it is not proved on the connection or was a day ago,
    ///   and only where the connection has room for it beside every
    ///   channel of the device's own; then pages, in turn, one for each
    ///   channel at a time, each pass starting where the last one stopped,
    ///   up to RELAY_ENTRY_PULL_PAGES for each, while each gets somewhere
    ///   and while both byte counts have room ([`Self::shared_pages`]).
    /// - **At every pass,** a push of what waits there, within both what
    ///   the device pushes and the shared pass's quarter of it
    ///   ([`Self::shared_pushes`]).
    ///
    /// Past its counter of requests, or where the relay does not answer,
    /// it stops at that relay until the next pass; what it did not ask
    /// waits. Nothing it is refused sets the status (§9).
    ///
    /// Says whether nothing waits to be pushed there, and nothing was in the
    /// way of it.
    async fn shared_pass(&self, link: &Link, kind: Pass) -> bool {
        // Nor is anything written for a shared channel, or asked in one, while
        // a change to the person's devices waits to be dealt with: the doors
        // refuse it ([`Leave::shared`]; decision 2026-12-24 (no clean break),
        // rule 9). That is in the way of whatever waits.
        if self.leave.is_not_applied() {
            return false;
        }
        let no_share = self.share_pushes(link).await;
        // A shared message that waits to be sent again is written again
        // under the next number before the pushes (decision 2026-10-10
        // §6.1).
        self.shared_write_again();
        let channels = self.shared_at(link);
        if channels.is_empty() {
            return no_share;
        }
        if kind == Pass::Whole {
            let own: Vec<[u8; 32]> =
                at_relays::channels(&lock(&self.state.db), &self.state.identity)
                    .unwrap_or_default()
                    .iter()
                    .filter(|own| own.is_pulled())
                    .map(|own| own.id)
                    .collect();
            let mut proved = Vec::with_capacity(channels.len());
            for channel in &channels {
                match self.shared_prove(link, channel, &own).await {
                    Some(true) => proved.push(*channel),
                    Some(false) => {}
                    None => return false,
                }
            }
            if !self.shared_pages(link, &proved).await {
                return false;
            }
            self.shared_make_owed();
        }
        self.shared_pushes(link, &channels).await && no_share
    }

    /// Prove the key of the shared channel `channel` at `link`, where it was
    /// not proved there within the day (decision 2026-10-10 §8.4). **Shared
    /// channels are proved after every channel of the device's own** (`own`,
    /// those it pulls): a proof's place is not taken from one of those that
    /// is not yet proved on the connection. Says whether the channel may be
    /// pulled there: `Some(false)` where it has no room for its proof, or
    /// the door refused it; `None` where the pass at this relay stops.
    async fn shared_prove(
        &self,
        link: &Link,
        channel: &[u8; 32],
        own: &[[u8; 32]],
    ) -> Option<bool> {
        let now = self.clock.now();
        {
            let mut kept = lock(&self.kept);
            let of = kept.links.entry(link.id()).or_default();
            let lately = of
                .proved
                .get(channel)
                .is_some_and(|at| now.saturating_duration_since(*at) < PROOF_AGAIN);
            if lately {
                return Some(true);
            }
            if !of.has_place_beside(own, channel, self.most_proved) {
                tracing::debug!(
                    relay = link.name(),
                    "a shared channel is not proved: no room for more proofs on the connection"
                );
                // Said in the status's `shared` object (§8.4, §9).
                self.state
                    .own_channels
                    .say_no_proof_room(channel, &link.relay().0, true);
                return Some(false);
            }
        }
        self.state
            .own_channels
            .say_no_proof_room(channel, &link.relay().0, false);
        let done = self
            .leave
            .shared(&self.state, link, channel, SharedAsk::Prove, |_| ())
            .await;
        match done {
            Ok(SharedDone::Proved(_)) => {
                let mut kept = lock(&self.kept);
                kept.links
                    .entry(link.id())
                    .or_default()
                    .proved
                    .insert(*channel, now);
                kept.relays
                    .entry(link.name().to_string())
                    .or_default()
                    .shared
                    .proofs += 1;
                Some(true)
            }
            Ok(_) | Err(SharedRefused::NotUsable(_)) => Some(false),
            Err(refused) => {
                self.shared_refused(link, &refused);
                None
            }
        }
    }

    /// Pull pages of `channels` at `link`, in turn (decision 2026-10-10
    /// §8.4): one page of each channel at a time, starting where the last
    /// pass stopped, so that between two pages of one channel each other is
    /// asked for at most one. A channel is read until a page holds nothing
    /// or gets nowhere, or RELAY_ENTRY_PULL_PAGES pages were read. **A page
    /// waits on the share:** it is asked only where what the relay handed in
    /// the last minute leaves room as `room_to_take` asks it, and the shared
    /// pass's quarter has room for one entry of the largest size; and it is
    /// asked with a `limit` of no more entries of that size than the quarter
    /// has room for. Where a page waits, the next pass begins with its
    /// channel. Says whether the pass at this relay goes on.
    async fn shared_pages(&self, link: &Link, channels: &[[u8; 32]]) -> bool {
        let largest = entry_cost(MAX_ITEM_BYTES);
        let order = self.shared_order(link, channels);
        let mut pages: HashMap<[u8; 32], usize> = HashMap::new();
        let mut read: HashSet<[u8; 32]> = HashSet::new();
        loop {
            let mut asked = false;
            for channel in &order {
                if read.contains(channel) {
                    continue;
                }
                let share = self.shared_room_to_take(link);
                if !self.room_to_take(link) || share < largest {
                    self.shared_waits_at(link, Some(*channel));
                    return true;
                }
                let limit = (share / largest).min(u64::from(ENTRY_PAGE_MAX_ENTRIES));
                let ask = SharedAsk::Pull {
                    limit: u32::try_from(limit).unwrap_or(ENTRY_PAGE_MAX_ENTRIES),
                };
                let counted = |handed: u64| {
                    self.took(link, handed);
                    let mut kept = lock(&self.kept);
                    let of = kept.relays.entry(link.name().to_string()).or_default();
                    shared_taken_from(of).record(handed);
                };
                let done = self
                    .leave
                    .shared(&self.state, link, channel, ask, counted)
                    .await;
                asked = true;
                match done {
                    Ok(SharedDone::Page {
                        entries,
                        handed,
                        got_somewhere,
                        end,
                    }) => {
                        let mut kept = lock(&self.kept);
                        let of = kept.relays.entry(link.name().to_string()).or_default();
                        of.shared.pages += 1;
                        of.shared.pulled += entries as u64;
                        of.shared.handed += handed;
                        let read_here = pages.entry(*channel).or_default();
                        *read_here += 1;
                        // Read to its end at this relay: a device writes in a
                        // shared channel only once it has read it there since
                        // it started (decision 2026-10-10 §6.1, `not_fetched`).
                        if end {
                            self.state.own_channels.fetched_from(
                                channel,
                                link.name(),
                                self.clock.now(),
                            );
                        }
                        if end || !got_somewhere || *read_here >= RELAY_ENTRY_PULL_PAGES {
                            read.insert(*channel);
                        }
                    }
                    Ok(_) | Err(SharedRefused::NotUsable(_)) => {
                        read.insert(*channel);
                    }
                    Err(refused) => {
                        self.shared_refused(link, &refused);
                        self.shared_waits_at(link, Some(*channel));
                        return false;
                    }
                }
            }
            if !asked {
                break;
            }
        }
        self.shared_waits_at(link, None);
        true
    }

    /// `channels` in the order the next pages are asked in at `link`: from
    /// the channel where the last pass stopped, and round.
    fn shared_order(&self, link: &Link, channels: &[[u8; 32]]) -> Vec<[u8; 32]> {
        let next = lock(&self.kept)
            .relays
            .get(link.name())
            .and_then(|of| of.shared_next);
        in_turn(channels, next)
    }

    /// The next pass at `link` begins its pages with `channel`: where this
    /// one stopped. `None` where it read every channel it could.
    fn shared_waits_at(&self, link: &Link, channel: Option<[u8; 32]>) {
        let mut kept = lock(&self.kept);
        kept.relays
            .entry(link.name().to_string())
            .or_default()
            .shared_next = channel;
    }

    /// Push what waits in each of `channels` at `link` (decision 2026-10-10
    /// §8.4): each push within what the device pushes to the relay
    /// (`room_to_push`, which counts it) and within the shared pass's
    /// quarter of it. A push refused for room, or past either, waits for a
    /// later pass. **The channels push in turn:** a pass begins with the
    /// channel after the one that last pushed there, so that one channel
    /// that a relay refuses for room, pushed again at every pass, does not
    /// come first in each and take the quarter from the others.
    ///
    /// Says whether nothing waits in any of them: each was asked with room
    /// for an entry of the largest size, since one that does not fit is not
    /// said to wait, and none had anything to push.
    async fn shared_pushes(&self, link: &Link, channels: &[[u8; 32]]) -> bool {
        let mut quiet = true;
        let next = lock(&self.kept)
            .relays
            .get(link.name())
            .and_then(|of| of.shared_push_next);
        for channel in &in_turn(channels, next) {
            loop {
                let Some(whole) = self.room_to_push(link) else {
                    return false;
                };
                let share = self.shared_room_to_push(link);
                let most = Most {
                    entries: ENTRY_PAGE_MAX_ENTRIES as usize,
                    bytes: whole.min(usize::try_from(share).unwrap_or(usize::MAX)),
                };
                quiet &= most.bytes as u64 >= entry_cost(MAX_ITEM_BYTES);
                let counted = |cost: u64| {
                    let mut kept = lock(&self.kept);
                    let of = kept.relays.entry(link.name().to_string()).or_default();
                    paced(of).record(cost);
                    shared_sent_to(of).record(cost);
                };
                let done = self
                    .leave
                    .shared(
                        &self.state,
                        link,
                        channel,
                        SharedAsk::Push { most },
                        counted,
                    )
                    .await;
                match done {
                    Ok(SharedDone::Pushed { sent, refused, .. }) => {
                        quiet = false;
                        let mut kept = lock(&self.kept);
                        let of = kept.relays.entry(link.name().to_string()).or_default();
                        let at = channels.iter().position(|one| one == channel);
                        of.shared_push_next = at.map(|at| channels[(at + 1) % channels.len()]);
                        of.shared.pushes += 1;
                        of.shared.pushed += sent as u64;
                        of.shared.refused += refused as u64;
                        if refused > 0 {
                            break;
                        }
                    }
                    // A turn at another relay was answered meanwhile with a
                    // change that this device has not dealt with: what waits
                    // here is held by that ([`Self::shared_pass`]).
                    Err(SharedRefused::NotUsable(shared_pass::NotUsable::NotApplied)) => {
                        return false;
                    }
                    Ok(_) | Err(SharedRefused::NotUsable(_)) => break,
                    Err(refused) => {
                        self.shared_refused(link, &refused);
                        return false;
                    }
                }
            }
        }
        quiet
    }

    /// What the shared pass may still be handed by the relay at `link` in
    /// this minute: its quarter, less what it was handed in the last one.
    fn shared_room_to_take(&self, link: &Link) -> u64 {
        let mut kept = lock(&self.kept);
        let of = kept.relays.entry(link.name().to_string()).or_default();
        shared_taken_from(of).room()
    }

    /// What the shared pass may still push to the relay at `link` in this
    /// minute: its quarter, less what it pushed in the last one.
    fn shared_room_to_push(&self, link: &Link) -> u64 {
        let mut kept = lock(&self.kept);
        let of = kept.relays.entry(link.name().to_string()).or_default();
        shared_sent_to(of).room()
    }

    /// The shared pass stopped at `link` for `refused`: past its counter of
    /// requests, that is counted; otherwise it is said in the log.
    fn shared_refused(&self, link: &Link, refused: &SharedRefused) {
        if *refused == SharedRefused::AskedEnough {
            let mut kept = lock(&self.kept);
            let of = kept.relays.entry(link.name().to_string()).or_default();
            of.shared.asked_enough += 1;
            return;
        }
        tracing::debug!(
            relay = link.name(),
            ?refused,
            "the shared pass stops at a relay"
        );
    }

    // ── What is kept, and what is said ──────────────────────────────

    /// Forget what was kept of each connection that is gone: a proof, and
    /// what a relay remembers of what it was shown, are for the one
    /// connection.
    fn forget_gone(&self, links: &[&Link]) {
        let mut kept = lock(&self.kept);
        kept.links
            .retain(|id, _| links.iter().any(|link| link.id() == *id));
    }

    /// Say where the device stands at its relays, for a status, once what
    /// waits at each relay that is reached is noted: whether it is in a
    /// class goes by that (decision 2026-10-19 §1).
    fn say(&self, relays: &[Relay], stands: Stands) {
        self.note_waits(&lock(&self.state.db), relays);
        self.say_as_noted(relays, stands);
    }

    /// [`Self::say`], by what was noted last of what waits.
    fn say_as_noted(&self, relays: &[Relay], stands: Stands) {
        // The entries that a relay holds in another form are counted
        // from what the store holds (§16): one that the store holds no
        // more at its place was replaced by the file's next edit, which
        // is above both, and is counted no more. Each lock is held by
        // itself.
        let said: HashSet<([u8; 32], i64)> = {
            let kept = lock(&self.kept);
            let of_each = kept.relays.values();
            of_each
                .flat_map(|of| of.another_form.iter().copied())
                .collect()
        };
        let (latest, gone, keys, word_to_come) = {
            let db = lock(&self.state.db);
            let _one = one_read(&db);
            let latest = at_relays::kept_id(&db).ok().flatten();
            let gone: HashSet<([u8; 32], i64)> = said
                .into_iter()
                .filter(|(channel, seq)| matches!(entries::holds_at(&db, channel, *seq), Ok(false)))
                .collect();
            let known = known::read(&db).unwrap_or_default();
            let keys: Vec<Option<[u8; 32]>> = relays
                .iter()
                .map(|relay| Self::key_of(relay, &known))
                .collect();
            // Whether the next whole pass would write either word, by the
            // functions that write them (decision 2026-10-19 §4, rule 8).
            let by_key = self.set_up_by_key(relays);
            let found = self.found(&db, relays);
            let identity = &self.state.identity;
            let to_come =
                at_relays::word_to_come(&db, identity, by_key.as_deref(), found.as_deref());
            (latest, gone, keys, to_come.unwrap_or(false))
        };
        let mut kept = lock(&self.kept);
        for of in kept.relays.values_mut() {
            of.another_form.retain(|entry| !gone.contains(entry));
        }
        let kept = kept;
        let now = self.clock.now();
        let relays = relays
            .iter()
            .zip(keys)
            .map(|(relay, key)| {
                let of = kept.relays.get(&relay.name);
                AtRelay {
                    relay: relay.name.clone(),
                    // What it answered of an entry that the device keeps
                    // no more says nothing of the one it keeps now.
                    holds_latest: of
                        .and_then(|of| of.holds)
                        .filter(|(entry, _)| Some(*entry) == latest)
                        .map(|(_, holds)| holds),
                    heard_since_woke: self.leave.has_heard(&relay.name),
                    no_room: of.and_then(|of| of.no_room.clone()).map(|(kept, _)| kept),
                    another_form: of.map_or(0, |of| of.another_form.len()),
                    refuses: of.and_then(|of| of.refuses.clone()),
                    // Of a relay that is reached: of any other the status
                    // says that it is not.
                    read_short_since: of
                        .and_then(|of| of.short)
                        .filter(|_| self.reach.is_reached(&relay.id()))
                        .and_then(|short| short.said(now)),
                    reach: cordelia_api::state::Reach {
                        // Why it lacks the entry it was last shown, where
                        // that is the kept entry.
                        lacks_for: of
                            .filter(|of| of.holds.map(|(entry, _)| entry) == latest)
                            .and_then(|of| of.lacks_for.clone()),
                        ..self.reach.of(&relay.id())
                    },
                    key,
                }
            })
            .collect();
        let cannot_go_on = match stands {
            Stands::NoPhrase => Some(CannotGoOn::NoPhrase),
            Stands::Stopped(State::Removed) => Some(CannotGoOn::Removed),
            Stands::Stopped(State::NotListed) => Some(CannotGoOn::NotListed),
            Stands::Stopped(State::NotOpened) => Some(CannotGoOn::NotOpened),
            // A device that is closed, as its disk had room for no more of a
            // removal, needs room: a change made here would need it too
            // (decision 2026-12-25 (full disk), rule 3).
            Stands::Stopped(State::Fork) | Stands::Closed => match kept.held_back() {
                Some(why @ CannotGoOn::TakesNoWrite { .. }) => Some(why),
                _ if stands == Stands::Closed => Some(CannotGoOn::Closed),
                _ => Some(CannotGoOn::Fork),
            },
            Stands::Stopped(State::Applied) | Stands::Applied => kept.held_back(),
        };
        self.state.own_channels.say(AtRelays {
            relays,
            cannot_go_on,
            word_to_come,
            woke_at: self.leave.woke_at(),
        });
    }
}

/// What became of a page that a relay handed.
struct PageSeen {
    /// How many entries it held.
    entries: usize,
    /// Whether a key came to count by it, so that every channel is read
    /// again from the start.
    read_again: bool,
    /// Whether the pull got somewhere by it ([`got_somewhere`]).
    got_somewhere: bool,
    /// Whether it was asked from a place that is no longer the one kept:
    /// every place was forgotten while it was asked for.
    stale: bool,
    /// Whether what the device keeps of its person's changes changed by
    /// it: a record that hands a removed key the secret it follows closes
    /// it (decision 2026-10-24 (removal), rules 3, 8 and 19).
    kept_changed: bool,
    /// Whether the store took an entry of it that it did not hold.
    stored: bool,
}

/// Whether the store took one of `each`, the entries of a page, that it
/// did not hold: a new entry, or a later revision of one it held.
fn stored_one(each: &[Taken]) -> bool {
    each.iter().any(|taken| {
        matches!(
            taken,
            Taken::Own {
                stored: Outcome::Stored,
                ..
            }
        )
    })
}

/// What the answer `done` to a push of a channel of `kind` says of what of
/// the device's own waits at the relay (decision 2026-10-19 §1): whether
/// the relay took something of it, and whether it refused something, for
/// room or for the address's allowance. The messages channel says neither, nor
/// do the names of secrets: what waits there makes no relay STUCK (decision
/// 2026-10-09 §8).
fn what_waits_heard(kind: &Kind, done: &Sent) -> (bool, bool) {
    if !kind.is_memory() {
        return (false, false);
    }
    (done.held > 0, done.refused.is_some() || done.no_room > 0)
}

/// Whether a pull got somewhere by a page: it was `asked` from a mark and
/// a place, the page says the mark and the place to ask from next
/// (`told`), and `each` is what became of its entries.
///
/// It did where the place moved on within the holding, or the holding is
/// another than the one asked in. Under the mark of no holding there is
/// no place to move: it did only where the store took an entry that it
/// did not hold. A page by which every channel is read again from the
/// start is one that got somewhere, though every place went back.
fn got_somewhere(asked: (Mark, u64), told: (Mark, u64), each: &[Taken], read_again: bool) -> bool {
    if read_again {
        return true;
    }
    if told.0 == NO_MARK {
        return each.iter().any(|taken| {
            matches!(
                taken,
                Taken::Own {
                    stored: Outcome::Stored,
                    ..
                }
            )
        });
    }
    told.0 != asked.0 || told.1 > asked.1
}

/// What the bytes of an entry that a relay handed are counted at, as the
/// relay counts what it hands: the entry's content, and what an entry
/// takes beyond it.
fn counted_as_handed(wire_bytes: usize) -> u64 {
    entry_cost(wire_bytes.saturating_sub(ENTRY_WIRE_OVERHEAD_BYTES))
}

/// What a relay has handed a device in pages in the last minute, within
/// what a relay may hand a connection in one.
fn taken_from(of: &mut OfRelay) -> &mut ByteCounter {
    of.taken.get_or_insert_with(|| {
        ByteCounter::new(Duration::from_secs(60), PUSH_BYTES_PER_PEER_PER_MINUTE)
    })
}

/// What a relay has handed the shared pass in the last minute, within its
/// quarter of what a relay may hand a connection (decision 2026-10-10 §8.4).
fn shared_taken_from(of: &mut OfRelay) -> &mut ByteCounter {
    of.shared_taken
        .get_or_insert_with(|| ByteCounter::new(Duration::from_secs(60), SHARED_BYTES_PER_MINUTE))
}

/// What the shared pass has pushed to a relay in the last minute, within
/// its quarter of what a device pushes (decision 2026-10-10 §8.4).
fn shared_sent_to(of: &mut OfRelay) -> &mut ByteCounter {
    of.shared_sent.get_or_insert_with(|| {
        ByteCounter::new(Duration::from_secs(60), SHARED_PUSH_BYTES_PER_MINUTE)
    })
}

/// What a refusal of an entry of a channel of `kind` is kept as (decision
/// 2026-10-19 §2, rule 6): which channel it was, as the device knows its
/// channels. None for the messages channel and for the names of secrets, which
/// set no hold and change no status's line (decision 2026-10-09 §8; decision
/// 2026-12-22 (secrets), rule 8).
fn refused_of(kind: &Kind) -> Option<RefusedOf> {
    match kind {
        Kind::Personal => Some(RefusedOf::Personal),
        Kind::Name(name) => Some(RefusedOf::Name(name.clone())),
        Kind::Pair => Some(RefusedOf::Pair),
        Kind::Messages | Kind::Secrets => None,
    }
}

/// What a device has pushed to a relay in the last minute.
fn paced(of: &mut OfRelay) -> &mut ByteCounter {
    of.sent
        .get_or_insert_with(|| ByteCounter::new(Duration::from_secs(60), OUTBOX_BYTES_PER_MINUTE))
}

/// What a relay's answer for one entry means for sending it.
fn pushed_as(answer: &PushAnswer) -> Pushed {
    match answer {
        PushAnswer::Stored | PushAnswer::Held => Pushed::Holds,
        PushAnswer::Older => Pushed::HoldsLater,
        PushAnswer::Another => Pushed::HoldsAnother,
        PushAnswer::Refused(EntryRefused::NotSigned) => Pushed::DoesNotCheck,
        PushAnswer::Refused(EntryRefused::NoRoom) => Pushed::NoRoom,
        PushAnswer::Refused(EntryRefused::OverLimit) => Pushed::OverAllowance,
    }
}

/// Whether what is kept in memory of `channel` at `relay` still has a use:
/// the channel is among `own`, the channels of the device's own now, and
/// the relay is among `set_up`, the relays that the device is set up with,
/// where those are known.
fn still_of_use(there: &There, set_up: Option<&[[u8; 32]]>, own: &[[u8; 32]]) -> bool {
    let (relay, channel) = there;
    own.contains(channel) && set_up.is_none_or(|set_up| set_up.contains(relay))
}

/// How long a channel is left after the `refusals`-th refusal for room in
/// a row, and a show after the `refusals`-th in a row that got no leave:
/// the time between two sends, doubled each time, up to
/// OUTBOX_REFUSED_RETRY_MAX_SECS.
/// `channels` from `next`, and round: all of them from the first where
/// `next` is none of them.
fn in_turn(channels: &[[u8; 32]], next: Option<[u8; 32]>) -> Vec<[u8; 32]> {
    let start = next
        .and_then(|next| channels.iter().position(|channel| *channel == next))
        .unwrap_or(0);
    channels[start..]
        .iter()
        .chain(&channels[..start])
        .copied()
        .collect()
}

fn refused_wait(refusals: u32) -> Duration {
    let secs = OUTBOX_FLUSH_INTERVAL_SECS
        .saturating_mul(1u64 << refusals.min(16))
        .min(OUTBOX_REFUSED_RETRY_MAX_SECS);
    Duration::from_secs(secs)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whether a pass of `kind` does nothing at `turn` at once: `false`
    /// where it takes the turn or waits for it. The take is polled once,
    /// so that a take that waits fails the test instead of hanging it.
    async fn gives_way(turn: &Turn, kind: Pass) -> bool {
        matches!(
            tokio::time::timeout(Duration::ZERO, turn.take(kind)).await,
            Ok(None)
        )
    }

    /// **A whole pass waits for the turn of a pass that sends**, and no
    /// other pass waits for a turn held: a pass that sends does nothing
    /// where any pass holds the turn, and a whole pass does nothing where
    /// a whole pass holds it or waits for it.
    #[tokio::test]
    async fn a_whole_pass_waits_only_for_the_turn_of_a_pass_that_sends() {
        let turn = Arc::new(Turn::default());
        // A whole pass holds it: no other pass takes it, and none waits.
        let held = turn.take(Pass::Whole).await.unwrap();
        assert!(gives_way(&turn, Pass::Send).await);
        assert!(gives_way(&turn, Pass::Whole).await);
        drop(held);
        // A pass that sends holds it: another that sends does nothing, and
        // a whole pass waits until it is let go, and then holds it.
        let sending = turn.take(Pass::Send).await.unwrap();
        assert!(gives_way(&turn, Pass::Send).await);
        let waiting = {
            let turn = Arc::clone(&turn);
            tokio::spawn(async move { turn.take(Pass::Whole).await.is_some() })
        };
        tokio::task::yield_now().await;
        assert!(!waiting.is_finished());
        // A second whole pass behind the send does nothing: the first
        // will show and pull, and the second would only do it again.
        assert!(gives_way(&turn, Pass::Whole).await);
        drop(sending);
        assert!(waiting.await.unwrap());
        // Let go, it is free for either.
        drop(turn.take(Pass::Send).await.unwrap());
        drop(turn.take(Pass::Whole).await.unwrap());
    }

    /// **A whole pass dropped while it waits leaves the turn unclaimed**:
    /// the next whole pass behind the same send waits for it, and holds it
    /// once it is let go.
    #[tokio::test]
    async fn a_whole_pass_dropped_while_it_waits_leaves_the_turn_unclaimed() {
        let turn = Arc::new(Turn::default());
        let sending = turn.take(Pass::Send).await.unwrap();
        let waiting = {
            let turn = Arc::clone(&turn);
            tokio::spawn(async move { turn.take(Pass::Whole).await.is_some() })
        };
        tokio::task::yield_now().await;
        assert!(!waiting.is_finished());
        waiting.abort();
        assert!(waiting.await.unwrap_err().is_cancelled());
        assert!(!turn.whole.load(Ordering::Acquire));
        let next = {
            let turn = Arc::clone(&turn);
            tokio::spawn(async move { turn.take(Pass::Whole).await.is_some() })
        };
        tokio::task::yield_now().await;
        assert!(!next.is_finished());
        drop(sending);
        assert!(next.await.unwrap());
        assert!(!turn.whole.load(Ordering::Acquire));
    }

    /// The state of a node over a store of its own in memory, which
    /// follows no phrase.
    fn a_node() -> Arc<cordelia_api::state::AppState> {
        Arc::new(cordelia_api::state::AppState {
            load: Default::default(),
            db: cordelia_core::lock::TimedLock::new(
                cordelia_storage::db::open_in_memory().unwrap(),
            ),
            identity: cordelia_crypto::identity::NodeIdentity::generate().unwrap(),
            home_dir: std::env::temp_dir().join("cordelia-hourly-test-no-such-directory"),
            started_at: Instant::now(),
            sync_errors: Default::default(),
            peers_hot: Default::default(),
            peers_warm: Default::default(),
            networked: false,
            peers: Default::default(),
            relays: Default::default(),
            sync_control: Default::default(),
            own_channels: Default::default(),
            secrets: Default::default(),
            held: Default::default(),
            history: Default::default(),
        })
    }

    /// **A shared channel held again is fetched again before its first
    /// send there** (decision 2026-10-10 §3.4, §6.1, `not_fetched`): the
    /// device fetched `review` at its relay, and a bound then left its
    /// filing out. Once the node has ended its take-out, it keeps nothing of
    /// that fetch: the closure that the send route gives `send_of` says the
    /// channel is not fetched, which `send --channel` refuses as
    /// `not_fetched`, until a pass reads the channel to its end again.
    #[test]
    fn a_shared_channel_held_again_is_fetched_again_before_it_is_sent_in() {
        use cordelia_storage::shared::{self as kept, Came, State};
        use cordelia_storage::shared_pass::{self as pass_rows, ChannelOut};
        let state = a_node();
        let channel = [7u8; 32];
        let relay = [3u8; 32];
        let mut card = vec![1u8; 32];
        card.push(1);
        card.extend_from_slice(&relay);
        let now = 1_800_000_000;
        let id = kept::hold(&lock(&state.db), &channel, &card, "review", Came::Made, now).unwrap();
        state
            .own_channels
            .fetched_from(&channel, "relay.example.org:9474", Instant::now());
        // The route's closure, as `shared_routes::send` builds it.
        let fetched = |channel: &[u8; 32]| {
            state
                .own_channels
                .shared_fetch_done(channel, 1, Instant::now())
        };
        assert!(fetched(&channel));
        // A bound leaves its filing out: the first step of its take-out.
        {
            let conn = lock(&state.db);
            kept::set_state(&conn, id, State::NotInForce, now).unwrap();
            pass_rows::begin_channel(&conn, id, ChannelOut::Dropped).unwrap();
        }
        let device = DeviceEntries::new(state.clone(), Clock::system());
        device.take_out_in_steps(now);
        assert!(
            pass_rows::channel_out(&lock(&state.db), id)
                .unwrap()
                .is_none(),
            "the take-out ended"
        );
        // Held again, as the lists bring it back within the bound.
        kept::hold(
            &lock(&state.db),
            &channel,
            &card,
            "review",
            Came::Made,
            now + 1,
        )
        .unwrap();
        assert!(!fetched(&channel), "sent in before it was fetched again");
    }

    /// A change that the phrase signed, which undoes a removal of the
    /// change this device follows and removes a key that the change lists,
    /// is refused, and its removed key is kept: the change followed is not
    /// clear, and the device is closed (decision 2026-10-24 (removal),
    /// rules 2, 8 and 10). The close is no change of settings that waits
    /// for a cycle, and it wakes the pass at once (rule 19).
    #[tokio::test]
    async fn a_refusal_that_closes_the_device_commits_at_once_and_wakes_the_pass() {
        use cordelia_crypto::change_entry::{ForPhrase, entry_of};
        use cordelia_crypto::phrase::Phrase;
        use cordelia_crypto::statement::Device;

        let state = a_node();
        let phrase = Phrase::parse(
            "legal winner thank year wave sausage worth useful legal winner thank yellow",
        )
        .unwrap();
        let own = state.identity.public_key();
        let key = |seed: u8| {
            cordelia_crypto::identity::NodeIdentity::from_seed([seed; 32])
                .unwrap()
                .public_key()
        };
        let (k, x) = (key(0x4b), key(0x58));
        // The ML-KEM key of each device a statement lists (decision
        // 2026-12-16 (post-quantum seals), rule 1): this node's, and those
        // of the seeds of one repeated byte.
        let kem_of = |key: &[u8; 32]| {
            if *key == own {
                return state.identity.kem_public_key().unwrap();
            }
            (0..=u8::MAX)
                .map(|seed| cordelia_crypto::identity::NodeIdentity::from_seed([seed; 32]).unwrap())
                .find(|device| device.public_key() == *key)
                .unwrap()
                .kem_public_key()
                .unwrap()
        };
        let entry = |statement: &cordelia_crypto::statement::Statement, secret: [u8; 32]| {
            let signed = statement
                .clone()
                .sign(&phrase.signing_key().unwrap())
                .unwrap();
            let kem: cordelia_crypto::hybrid::KemKeys = statement
                .devices
                .iter()
                .map(|device| (device.key, kem_of(&device.key)))
                .collect();
            let entry = entry_of(
                &phrase,
                &signed,
                &ForPhrase::first(secret),
                &kem,
                1_800_000_000,
            )
            .unwrap()
            .check()
            .unwrap();
            (signed, entry)
        };
        // It follows change 2, which lists K and removes X.
        let (followed, refused) = {
            let db = lock(&state.db);
            cordelia_api::person::first_statement(
                &db,
                &state.identity,
                &phrase,
                "d",
                1_800_000_000,
            )
            .unwrap();
            let one = cordelia_api::person::held(&db)
                .unwrap()
                .unwrap()
                .statement
                .statement;
            let two = one
                .next(
                    own,
                    &[2; 32],
                    vec![Device::new(own, "d").unwrap(), Device::new(k, "k").unwrap()],
                    &[x],
                )
                .unwrap();
            let (signed, followed) = entry(&two, [2; 32]);
            cordelia_api::person::apply(
                &db,
                &state.identity,
                &signed,
                &[2; 32],
                &followed,
                1_800_000_001,
            )
            .unwrap();
            // Change 3 removes K, and drops the removal of X.
            let mut three = two
                .next(own, &[3; 32], vec![Device::new(own, "d").unwrap()], &[k])
                .unwrap();
            three.removed.retain(|key| *key != x);
            three.validate().unwrap();
            (followed, entry(&three, [3; 32]).1)
        };

        let device = DeviceEntries::new(state.clone(), Clock::system());
        let generation = state.sync_control.generation();
        let outcome = device.answered_as_a_change(&followed, &refused, 1_800_000_002);
        assert!(
            matches!(outcome, Ok(Answered::Shown(Shown::Refused(_)))),
            "{outcome:?}"
        );
        let held = cordelia_api::person::held(&lock(&state.db))
            .unwrap()
            .unwrap();
        assert_eq!(held.state, State::Fork);
        // Committed with no change of settings counted.
        assert_eq!(state.sync_control.generation(), generation);
        // And the pass was asked for.
        let asked =
            tokio::time::timeout(Duration::from_millis(50), state.own_channels.wait_asked()).await;
        assert!(asked.is_ok(), "the pass was not woken");

        // The same refusal again closes nothing more, and wakes nothing.
        device
            .answered_as_a_change(&followed, &refused, 1_800_000_003)
            .unwrap();
        let asked =
            tokio::time::timeout(Duration::from_millis(50), state.own_channels.wait_asked()).await;
        assert!(
            asked.is_err(),
            "a refusal that changed nothing woke the pass"
        );
    }

    /// The hourly task of messages runs on a node whatever the device's
    /// state, here one that follows no phrase: a message whose 30 days
    /// are up leaves the index (decision 2026-10-09 §7.1). A node that is
    /// held up changes nothing.
    #[test]
    fn the_hourly_task_of_messages_drops_what_expired_unless_the_node_is_held_up() {
        let state = a_node();
        lock(&state.db)
            .execute_batch(
                "INSERT INTO message_generations (id, channel, statement, first_held)
                     VALUES (1, zeroblob(32), 1, 100);
                 INSERT INTO message_index (id, signer, label, generation, to_kind, to_name,
                                            from_name, sent, subject, thread, answers, asks,
                                            link, body, first_held, placed_at)
                     VALUES (zeroblob(16), zeroblob(32), 'laptop', 1, 2, NULL, '~', 100, 'a',
                             zeroblob(16), zeroblob(16), 0, NULL, 'a', 100, 100);
                 INSERT INTO message_numbers (signer, generation, number, id)
                     VALUES (zeroblob(32), 1, 1, zeroblob(16));
                 INSERT INTO message_signers (signer, generation, highest, counted_from)
                     VALUES (zeroblob(32), 1, 1, 1);",
            )
            .unwrap();
        let held = || -> i64 {
            lock(&state.db)
                .query_row("SELECT COUNT(*) FROM message_index", [], |row| row.get(0))
                .unwrap()
        };
        let device = DeviceEntries::new(state.clone(), Clock::system());
        state.sync_control.agreed();
        state
            .held
            .hold(cordelia_api::state::Held::LaterDatabase("a test".into()));
        device.messages_hourly();
        assert_eq!(held(), 1);
        state.held.release();
        device.messages_hourly();
        assert_eq!(held(), 0);
    }

    /// The hourly task of messages reads the node's clock, the one a test
    /// sets and the routes read (decision 2026-10-09 §13), as another node
    /// agreed to it: set to a time long before the system's, the task drops
    /// a message whose 30 days are up by it and keeps one with an hour
    /// left; an hour on, it drops that one too. The time this side gives
    /// the door is the same.
    #[test]
    fn the_hourly_task_of_messages_reads_the_nodes_clock() {
        const DAYS_30: i64 = 30 * 24 * 60 * 60;
        const HOUR: i64 = 60 * 60;
        let state = a_node();
        let set = 1_000_000_000;
        state.sync_control.set_now(Some(set));
        lock(&state.db)
            .execute_batch(&format!(
                "INSERT INTO message_generations (id, channel, statement, first_held)
                     VALUES (1, zeroblob(32), 1, 100);
                 INSERT INTO message_index (id, signer, label, generation, to_kind, to_name,
                                            from_name, sent, subject, thread, answers, asks,
                                            link, body, first_held, placed_at)
                     VALUES (X'01010101010101010101010101010101', zeroblob(32), 'laptop', 1,
                             2, NULL, '~', {expired}, 'a', zeroblob(16), zeroblob(16), 0, NULL,
                             'expired', {expired}, NULL),
                            (X'02020202020202020202020202020202', zeroblob(32), 'laptop', 1,
                             2, NULL, '~', {left}, 'a', zeroblob(16), zeroblob(16), 0, NULL,
                             'an hour left', {left}, NULL);
                 INSERT INTO message_numbers (signer, generation, number, id)
                     VALUES (zeroblob(32), 1, 1, X'01010101010101010101010101010101'),
                            (zeroblob(32), 1, 2, X'02020202020202020202020202020202');
                 INSERT INTO message_signers (signer, generation, highest, counted_from)
                     VALUES (zeroblob(32), 1, 2, 1);",
                expired = set - DAYS_30,
                left = set - DAYS_30 + HOUR,
            ))
            .unwrap();
        let bodies = || -> Vec<String> {
            lock(&state.db)
                .prepare("SELECT body FROM message_index ORDER BY body")
                .unwrap()
                .query_map([], |row| row.get(0))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap()
        };
        let device = DeviceEntries::new(state.clone(), Clock::system());
        assert_eq!(device.unix(), set);
        state.sync_control.agreed();
        device.messages_hourly();
        assert_eq!(bodies(), ["an hour left"]);
        state.sync_control.set_now(Some(set + HOUR));
        assert_eq!(device.unix(), set + HOUR);
        state.sync_control.agreed();
        device.messages_hourly();
        assert!(bodies().is_empty());
    }

    /// **One jump of the clock deletes nothing** (decision 2026-12-23
    /// (forgetting), rule 1). A device holds a secret it left, a message,
    /// and a delete, none of them of age. Its clock is 100 days ahead when
    /// it starts, and no relay connects with such a clock: the hourly work
    /// takes nothing. The clock is set right, a relay agrees to it, and it
    /// jumps ahead again while the device is connected: nothing goes. Once
    /// a relay agrees that the 100 days have gone by, each goes. A clock
    /// that is set back deletes nothing either.
    #[test]
    fn a_clock_that_jumps_ahead_deletes_nothing() {
        const DAY: i64 = 24 * 60 * 60;
        let state = a_node();
        let now = 1_800_000_000;
        lock(&state.db)
            .execute_batch(&format!(
                "INSERT INTO person_secrets (number, secret, left_at)
                     VALUES (1, X'{left}', {now}), (2, X'{applied}', NULL);
                 INSERT INTO message_generations (id, channel, statement, first_held)
                     VALUES (1, zeroblob(32), 1, {now});
                 INSERT INTO message_index (id, signer, label, generation, to_kind, to_name,
                                            from_name, sent, subject, thread, answers, asks,
                                            link, body, first_held, placed_at)
                     VALUES (zeroblob(16), zeroblob(32), 'laptop', 1, 2, NULL, '~', {now}, 'a',
                             zeroblob(16), zeroblob(16), 0, NULL, 'a', {now}, {now});
                 INSERT INTO message_numbers (signer, generation, number, id)
                     VALUES (zeroblob(32), 1, 1, zeroblob(16));
                 INSERT INTO message_signers (signer, generation, highest, counted_from)
                     VALUES (zeroblob(32), 1, 1, 1);",
                left = "11".repeat(32),
                applied = "22".repeat(32),
            ))
            .unwrap();
        let device = DeviceEntries::new(state.clone(), Clock::system());
        let held = || -> (i64, i64) {
            lock(&state.db)
                .query_row(
                    "SELECT (SELECT COUNT(*) FROM person_secrets),
                            (SELECT COUNT(*) FROM message_index)",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap()
        };
        let an_hour_goes_by = || {
            device.messages_hourly();
            device.sweep_deletes();
        };
        let later = now + 100 * DAY;
        state.sync_control.set_now(Some(later));
        an_hour_goes_by();
        assert_eq!(held(), (2, 1), "no relay agreed to that time");
        // Not even a sweep of deletes was begun: its day was not counted.
        assert_eq!(lock(&device.kept).swept_at, None);

        state.sync_control.set_now(Some(now));
        state.sync_control.agreed();
        state.sync_control.set_now(Some(later));
        an_hour_goes_by();
        assert_eq!(held(), (2, 1), "the clock jumped after");

        state.sync_control.agreed();
        an_hour_goes_by();
        assert_eq!(held(), (1, 0));
        let applied: Vec<u8> = lock(&state.db)
            .query_row("SELECT secret FROM person_secrets", [], |row| row.get(0))
            .unwrap();
        assert_eq!(applied, [0x22; 32]);

        // The clock is set 100 days back while the device is connected: a
        // secret left now is dated by that clock, and stays.
        state.sync_control.set_now(Some(later - 100 * DAY));
        lock(&state.db)
            .execute(
                "INSERT INTO person_secrets (number, secret, left_at) VALUES (1, ?1, ?2)",
                rusqlite::params![&[0x33u8; 32][..], state.sync_control.now()],
            )
            .unwrap();
        an_hour_goes_by();
        assert_eq!(held(), (2, 0), "the clock was set back");
    }

    /// A node whose store is in a file, as a personal node opens its own, and
    /// the size of that store's log.
    fn a_node_with_a_file() -> (
        tempfile::TempDir,
        Arc<cordelia_api::state::AppState>,
        impl Fn() -> u64,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cordelia.db");
        let state = a_node();
        let conn = cordelia_storage::db::open_as(&path, true).unwrap();
        // The log is long from the steps of the schema, and is cut as the node
        // starts.
        cordelia_storage::db::checkpoint_truncating(&conn).unwrap();
        *lock(&state.db) = conn;
        let log = move || {
            let log = path.with_extension("db-wal");
            std::fs::metadata(log).unwrap().len()
        };
        (dir, state, log)
    }

    /// **A change that the store refuses is tried once more, over the blocks
    /// that the log has** (decision 2026-12-25 (full disk), rule 2). The log
    /// holds what was not written back, so a write would make it longer: on a
    /// full disk the store refuses that. It takes the next, and the log is no
    /// longer than it was. Where it refuses that too, the change is not kept.
    #[test]
    fn a_change_that_the_store_refuses_is_tried_over_the_blocks_of_the_log() {
        use std::sync::atomic::AtomicU32;
        for (refuses, kept) in [(1, 1), (2, 0)] {
            let (_dir, state, log) = a_node_with_a_file();
            let device = DeviceEntries::new(state.clone(), Clock::system());
            assert!(device.try_again());
            let phrase = cordelia_crypto::phrase::Phrase::generate().unwrap();
            let now = 1_800_000_000;
            let change = {
                let (db, identity) = (lock(&state.db), &state.identity);
                cordelia_api::person::first_statement(&db, identity, &phrase, "d", now).unwrap();
                cordelia_api::undealt::Undealt {
                    relay: "one.example:1".into(),
                    entry: at_relays::to_show(&db).unwrap().unwrap().entry,
                }
            };
            // What waits in the log reaches to its end.
            let as_large = "0".repeat(2 * cordelia_core::protocol::CHANGE_ENTRY_BYTES);
            for n in 0..3 {
                let name = format!("fills the log {n}");
                cordelia_storage::meta::set(&lock(&state.db), &name, &as_large).unwrap();
            }
            let (before, left) = (log(), Arc::new(AtomicU32::new(refuses)));
            let of_hook = left.clone();
            let refuse = move || {
                let less = |left: u32| left.checked_sub(1);
                let (set, read) = (Ordering::SeqCst, Ordering::SeqCst);
                of_hook.fetch_update(set, read, less).is_ok()
            };
            lock(&state.db).commit_hook(Some(refuse));
            assert_eq!(device.writes_down(&change).is_ok(), kept == 1);
            assert_eq!(left.load(Ordering::SeqCst), 0);
            let all = cordelia_api::undealt::all(&lock(&state.db)).unwrap();
            assert_eq!((all.len(), log()), (kept, before));
        }
    }

    /// **The hourly task cuts the log, and leaves it room for a change** (decision
    /// 2026-12-25 (full disk), rule 2): on a full disk a log that was cut takes
    /// nothing. What was deleted within the hour is not in the log then, nor in
    /// the database.
    #[test]
    fn the_hourly_task_leaves_the_log_room_for_a_change_and_no_text_in_it() {
        let (dir, state, log) = a_node_with_a_file();
        let room = 2 * cordelia_core::protocol::CHANGE_ENTRY_BYTES as u64;
        let device = DeviceEntries::new(state.clone(), Clock::system());
        let text = "what a person wrote";
        let stands_in = |file: &str| {
            let bytes = std::fs::read(dir.path().join(file)).unwrap();
            bytes.windows(text.len()).any(|at| at == text.as_bytes())
        };
        for agreed in [false, true] {
            if agreed {
                state.sync_control.agreed();
            }
            {
                let db = lock(&state.db);
                cordelia_storage::meta::set(&db, "a text", &text.repeat(500)).unwrap();
                cordelia_storage::meta::remove(&db, "a text").unwrap();
            }
            assert!(stands_in("cordelia.db-wal"));
            device.messages_hourly();
            assert!((room..3 * room).contains(&log()), "{}", log());
            assert!(!stands_in("cordelia.db-wal") && !stands_in("cordelia.db"));
        }
    }

    /// A device's sweep of old deletes and its hourly task each take the
    /// lock as their own kind, and as no other (decision 2026-10-22 §1.1,
    /// rule 4; §1.2): the sweep as a sweep, and the hourly task, which ends
    /// with the checkpoint, as the checkpoint.
    #[test]
    fn a_devices_sweep_and_its_hourly_task_take_the_lock_each_as_its_kind() {
        let state = a_node();
        state.sync_control.agreed();
        let device = DeviceEntries::new(state.clone(), Clock::system());
        let kinds = || -> Vec<TakeKind> {
            TakeKind::ALL
                .into_iter()
                .filter(|kind| state.db.times().hold(*kind).count > 0)
                .collect()
        };
        device.sweep_deletes();
        assert_eq!(kinds(), [TakeKind::Sweep]);
        device.messages_hourly();
        assert_eq!(kinds(), [TakeKind::Sweep, TakeKind::Checkpoint]);
    }

    /// What is kept in memory of a relay and a channel is kept while
    /// the channel is the device's own and the relay is one it is set up
    /// with: and, where the relays it is set up with are not all known,
    /// whatever the relay.
    #[test]
    fn what_is_kept_of_a_part_is_of_use_while_its_channel_and_its_relay_are_the_devices() {
        let (relay, other_relay) = ([1u8; 32], [2u8; 32]);
        let (channel, other_channel) = ([3u8; 32], [4u8; 32]);
        let there = (relay, channel);
        assert!(still_of_use(&there, Some(&[relay]), &[channel]));
        assert!(still_of_use(
            &there,
            Some(&[other_relay, relay]),
            &[other_channel, channel]
        ));
        // The channel is the device's no longer.
        assert!(!still_of_use(&there, Some(&[relay]), &[other_channel]));
        assert!(!still_of_use(&there, Some(&[relay]), &[]));
        assert!(!still_of_use(&there, None, &[other_channel]));
        // The relay is set up no longer.
        assert!(!still_of_use(&there, Some(&[other_relay]), &[channel]));
        assert!(!still_of_use(&there, Some(&[]), &[channel]));
        // Which relays are set up is not known: nothing is forgotten of
        // any.
        assert!(still_of_use(&there, None, &[channel]));
    }

    /// A channel that finds no room is left a little longer each time, up
    /// to ten minutes.
    #[test]
    fn a_channel_that_found_no_room_is_left_a_little_longer_each_time() {
        let waits: Vec<u64> = (1..=10).map(|n| refused_wait(n).as_secs()).collect();
        assert_eq!(waits, [4, 8, 16, 32, 64, 128, 256, 512, 600, 600]);
        assert_eq!(refused_wait(u32::MAX).as_secs(), 600);
    }

    /// A pull got somewhere by a page where its place moved on within the
    /// holding, or the holding is another; under no mark, only where the
    /// store took something new; and always where everything is read
    /// again.
    #[test]
    fn a_pull_gets_somewhere_by_a_page_that_moves_its_place_or_brings_something_new() {
        const MARK: Mark = [7; 8];
        let own = |stored: Outcome| Taken::Own {
            stored,
            record: None,
            came_to_count: 0,
            came_to_add: 0,
        };
        let stored = [own(Outcome::Stored)];
        let held = [own(Outcome::AlreadyHeld)];
        let held_and_stored = [own(Outcome::AlreadyHeld), own(Outcome::Stored)];
        let held_and_refused = [
            own(Outcome::AlreadyHeld),
            Taken::Refused(cordelia_api::take::NotTaken::SignerDoesNotCount),
        ];
        // Within one holding: the place moved on, or it did not.
        assert!(got_somewhere((MARK, 4), (MARK, 5), &held, false));
        assert!(!got_somewhere((MARK, 4), (MARK, 4), &stored, false));
        assert!(!got_somewhere((MARK, 4), (MARK, 3), &stored, false));
        // Another holding than the one asked in, from its start.
        assert!(got_somewhere((MARK, 4), ([8; 8], 0), &held, false));
        assert!(got_somewhere((NO_MARK, 0), (MARK, 1), &held, false));
        // Under no mark: only what the store did not hold.
        assert!(got_somewhere(
            (NO_MARK, 0),
            (NO_MARK, 9),
            &held_and_stored,
            false
        ));
        assert!(!got_somewhere(
            (NO_MARK, 0),
            (NO_MARK, 9),
            &held_and_refused,
            false
        ));
        assert!(!got_somewhere((MARK, 4), (NO_MARK, 9), &held, false));
        // Everything is read again from the start: that is somewhere.
        assert!(got_somewhere((MARK, 4), (MARK, 4), &held, true));
        // What a relay handed is counted as the relay counts it.
        assert_eq!(
            counted_as_handed(ENTRY_WIRE_OVERHEAD_BYTES + 256),
            256 + 1024
        );
        assert_eq!(counted_as_handed(3), entry_cost(0));
        // A page wakes the sync cycle only where the store took something
        // it did not hold.
        assert!(stored_one(&stored));
        assert!(stored_one(&held_and_stored));
        assert!(!stored_one(&held));
        assert!(!stored_one(&held_and_refused));
        assert!(!stored_one(&[own(Outcome::OlderThanHeld)]));
        assert!(!stored_one(&[]));
    }

    /// What a push's answer says of what waits at a relay (decision
    /// 2026-10-19 §1): something taken, and something refused for room or
    /// for the allowance, of a channel of the device's memory; and nothing
    /// of the messages channel, whatever its answer.
    #[test]
    fn what_waits_is_heard_of_memory_and_not_of_messages() {
        let took = Sent {
            held: 1,
            ..Sent::default()
        };
        let no_room = Sent {
            no_room: 1,
            ..Sent::default()
        };
        let over = Sent {
            refused: Some(Pushed::OverAllowance),
            ..Sent::default()
        };
        let name = Kind::Name("notes".into());
        for kind in [Kind::Personal, name.clone()] {
            assert_eq!(what_waits_heard(&kind, &took), (true, false));
            assert_eq!(what_waits_heard(&kind, &no_room), (false, true));
            assert_eq!(what_waits_heard(&kind, &over), (false, true));
            assert_eq!(what_waits_heard(&kind, &Sent::default()), (false, false));
        }
        for done in [&took, &no_room, &over] {
            assert_eq!(what_waits_heard(&Kind::Messages, done), (false, false));
        }
    }

    /// Each answer to a push says one of six things for sending: the
    /// relay holds the entry, whichever way; it holds a later one, which
    /// in the messages channel is not taken (decision 2026-10-09 §2.3,
    /// F6); it holds another at that revision; it does not check; there
    /// is no room; or the address is over its allowance.
    #[test]
    fn each_answer_to_a_push_is_read_as_what_it_means_for_sending() {
        for holds in [PushAnswer::Stored, PushAnswer::Held] {
            assert_eq!(pushed_as(&holds), Pushed::Holds);
        }
        assert_eq!(pushed_as(&PushAnswer::Older), Pushed::HoldsLater);
        assert_eq!(pushed_as(&PushAnswer::Another), Pushed::HoldsAnother);
        assert_eq!(
            pushed_as(&PushAnswer::Refused(EntryRefused::NotSigned)),
            Pushed::DoesNotCheck
        );
        assert_eq!(
            pushed_as(&PushAnswer::Refused(EntryRefused::NoRoom)),
            Pushed::NoRoom
        );
        assert_eq!(
            pushed_as(&PushAnswer::Refused(EntryRefused::OverLimit)),
            Pushed::OverAllowance
        );
    }

    /// Once the lists that the store held from before step 20, and the
    /// `sread/` lists held from before step 31, are known to have been
    /// read, a pass asks no more, and takes no lock for them (issue #221).
    /// Before, and while only one of them is, each pass asks.
    #[test]
    fn a_pass_takes_no_lock_for_the_held_lists_once_they_were_read() {
        let state = a_node();
        let device = DeviceEntries::new(state.clone(), Clock::system());
        let takes = || state.db.times().hold(TakeKind::Other).count;
        let before = takes();
        device.read_held_lists();
        device.read_held_lists();
        assert_eq!(takes(), before + 2);
        cordelia_storage::meta::set(
            &lock(&state.db),
            cordelia_storage::meta::MESSAGES_LISTS_READ,
            "1",
        )
        .unwrap();
        let before = takes();
        device.read_held_lists();
        device.read_held_lists();
        assert_eq!(takes(), before + 2);
        cordelia_storage::meta::set(
            &lock(&state.db),
            cordelia_storage::meta::MESSAGES_SREAD_LISTS_READ,
            "1",
        )
        .unwrap();
        let before = takes();
        device.read_held_lists();
        assert_eq!(takes(), before + 1);
        for _ in 0..10 {
            device.read_held_lists();
        }
        assert_eq!(takes(), before + 1);
    }
}
